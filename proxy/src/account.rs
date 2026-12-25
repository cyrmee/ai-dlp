//! Account attribution: which local account opened a connection, from the kernel's socket
//! tables, as 0.6.0 does (`uid_from_proc` and `client_uid`, core/ai_dlp.py).
//!
//! The client's own socket points at the destination it chose (the redirect is invisible to
//! it), so its row in `/proc/net/tcp` or `/proc/net/tcp6` has the client's address and port
//! as local and the original destination as remote. Both ends must match, the row must not
//! be a listening one, and when the rows for that exact pair name different owners the
//! answer is None: a request is never attributed to an account by guesswork.

#[cfg(target_os = "macos")]
#[path = "account/macos.rs"]
mod table;
#[cfg(windows)]
#[path = "account/windows.rs"]
mod table;
#[cfg(windows)]
pub(crate) use table::connection_pid;
#[cfg(windows)]
pub use table::own_account;
#[cfg(windows)]
pub use table::{number_of_text, program_at};

use crate::http::Conn;
use crate::listen::Destination;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The account of one connection, once looked up.
pub(crate) type UidCell = tokio::sync::OnceCell<Option<u32>>;

/// Who the proxy keeps requests for, and where it finds out who sent one.
pub(crate) struct Accounts {
    requests_uid: Option<u32>,
    keep_requests: u64,
    proc_net: PathBuf,
}

impl Accounts {
    pub(crate) fn new(config: &crate::Config) -> Accounts {
        Accounts {
            requests_uid: config.requests_uid,
            keep_requests: config.keep_requests,
            proc_net: config.proc_net.clone(),
        }
    }

    /// Starts the lookup of the account behind an intercepted connection at once, off the
    /// runtime, and returns the cell the answer lands in (the connection's `uid`). 0.6.0
    /// asks for every inspected request's account (learning is per account), so the lookup
    /// is made for every intercepted connection, and early: a client that has closed its
    /// socket leaves a row in TIME_WAIT, which the kernel gives uid 0.
    pub(crate) fn start(
        self: &Arc<Self>,
        peer: Option<SocketAddr>,
        dest: &Destination,
    ) -> Arc<UidCell> {
        let cell = Arc::new(UidCell::new());
        if let (Some(peer), Some(ip)) = (peer, dest.ip()) {
            let (accounts, cell, dest) =
                (self.clone(), cell.clone(), SocketAddr::new(ip, dest.port));
            tokio::spawn(async move {
                cell.get_or_init(|| uid_of(accounts.proc_net.clone(), peer, dest))
                    .await;
            });
        } else {
            let _ = cell.set(None);
        }
        cell
    }

    /// The account of `conn`'s client: the lookup [`Accounts::start`] began, awaited, and
    /// kept (a connection with many requests reads the table once). None: unknown (a
    /// destination that is a name, a connection that came through the CONNECT front-end,
    /// whose client socket points at the proxy, or a socket that is gone).
    pub(crate) async fn uid(&self, conn: &Conn) -> Option<u32> {
        self.uid_in_cell(&conn.uid, conn.peer, &conn.dest).await
    }

    /// [`Accounts::uid`] for a connection that has no [`Conn`] yet (one still in its TLS
    /// handshake): the same cell, the same lookup.
    pub(crate) async fn uid_in_cell(
        &self,
        cell: &UidCell,
        peer: Option<SocketAddr>,
        dest: &Destination,
    ) -> Option<u32> {
        *cell
            .get_or_init(|| async {
                let (peer, ip) = (peer?, dest.ip()?);
                uid_of(self.proc_net.clone(), peer, SocketAddr::new(ip, dest.port)).await
            })
            .await
    }

    /// `uid` when it is the installer's account (`requests_uid`), else None: reveal fills
    /// markers for that account only (0.6.0's `_reveal_vault`: `uid is None or uid !=
    /// REQUESTS_UID` reveals nothing).
    pub(crate) fn installer(&self, uid: Option<u32>) -> Option<u32> {
        uid.filter(|uid| self.requests_uid == Some(*uid))
    }

    /// 0.6.0's `_may_store`: stored copies, and the sending port in events, only for
    /// requests of the installer's account, and only while copies are kept at all. The
    /// account is looked up only when both are set.
    pub(crate) async fn may_store(&self, conn: &Conn) -> bool {
        match self.requests_uid {
            Some(own) if self.keep_requests > 0 => self.uid(conn).await == Some(own),
            _ => false,
        }
    }
}

/// The uid owning the client's socket `peer` -> `dest`, looked up off the runtime: the
/// tables are read on a blocking thread. The tables are `/proc/net` in a packaged build; a
/// test harness build may point them at synthetic ones (`Config::proc_net`).
pub(crate) async fn uid_of(proc_net: PathBuf, peer: SocketAddr, dest: SocketAddr) -> Option<u32> {
    tokio::task::spawn_blocking(move || uid_in(&proc_net, peer, dest))
        .await
        .ok()
        .flatten()
}

/// The uid owning the client's socket `peer` -> `dest`, read from the tables in `proc_net`
/// (`/proc/net`), or None. Blocking. As `client_uid`: `tcp` is asked first, then `tcp6`
/// (an unreadable table is skipped); the first answer wins.
pub(crate) fn uid_in(proc_net: &Path, peer: SocketAddr, dest: SocketAddr) -> Option<u32> {
    let (peer_ip, dest_ip) = (canonical(peer.ip()), canonical(dest.ip()));
    #[cfg(not(target_os = "linux"))]
    if proc_net == Path::new("/proc/net") {
        return table::uid_of((peer_ip, peer.port()), (dest_ip, dest.port()));
    }
    ["tcp", "tcp6"].iter().find_map(|table| {
        let file = std::fs::File::open(proc_net.join(table)).ok()?;
        uid_from_table(
            BufReader::new(file),
            (peer_ip, peer.port()),
            (dest_ip, dest.port()),
        )
    })
}

/// `::ffff:a.b.c.d` is a.b.c.d (0.6.0's `removeprefix("::ffff:")` and `_proc_ip`'s
/// `ipv4_mapped`).
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// `uid_from_proc`: the owner of the row for exactly `local` -> `remote`. The header line
/// and rows with fewer than 8 columns, no `addr:port` in the address columns, or the
/// listening state (0A) are skipped, as are rows that do not parse. When the rows of that
/// pair name more than one owner the answer is None.
fn uid_from_table(
    mut table: impl BufRead,
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
) -> Option<u32> {
    let mut uids: Vec<i64> = Vec::new();
    let mut line = Vec::new();
    let mut first = true;
    while {
        line.clear();
        table.read_until(b'\n', &mut line).ok()? > 0
    } {
        if std::mem::take(&mut first) {
            continue;
        }
        let text = String::from_utf8_lossy(&line);
        let cols: Vec<&str> = text.split_whitespace().collect();
        if cols.len() < 8 || cols[3] == "0A" {
            continue;
        }
        let (Some((laddr, lport)), Some((raddr, rport))) =
            (cols[1].rsplit_once(':'), cols[2].rsplit_once(':'))
        else {
            continue;
        };
        if hex_port(lport) != Some(local.1) || hex_port(rport) != Some(remote.1) {
            continue;
        }
        if proc_ip(laddr) != Some(local.0) || proc_ip(raddr) != Some(remote.0) {
            continue;
        }
        if let Some(uid) = python_int(cols[7])
            && !uids.contains(&uid)
        {
            uids.push(uid);
        }
    }
    match uids[..] {
        [uid] => u32::try_from(uid).ok(),
        _ => None,
    }
}

/// The accounts whose sockets take the connections made to `address`, from the tables in
/// `proc_net` (`/proc/net`): those that listen at the very address, or, when none does, at
/// every address (`0.0.0.0`, `::`). Empty: nothing listens there. An error is an IPv4 table
/// that cannot be read.
pub fn listener_uids(proc_net: &Path, address: SocketAddr) -> std::io::Result<Vec<u32>> {
    let mut tables = std::fs::read_to_string(proc_net.join("tcp"))?;
    tables.push_str(&std::fs::read_to_string(proc_net.join("tcp6")).unwrap_or_default());
    let (mut exact, mut every) = (Vec::new(), Vec::new());
    for line in tables.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 || cols[3] != "0A" {
            continue;
        }
        let local = cols[1].rsplit_once(':');
        let local = local.and_then(|(ip, port)| Some((proc_ip(ip)?, hex_port(port)?)));
        let (Some((ip, port)), Ok(uid)) = (local, cols[7].parse()) else {
            continue;
        };
        if port != address.port() {
            continue;
        }
        if ip == canonical(address.ip()) {
            exact.push(uid);
        } else if ip.is_unspecified() {
            every.push(uid);
        }
    }
    Ok(if exact.is_empty() { every } else { exact })
}

/// `int(text, 16)` as far as the kernel's output goes.
fn hex_port(text: &str) -> Option<u16> {
    u16::from_str_radix(text, 16).ok()
}

/// `int(text)`: an optional sign and digits.
fn python_int(text: &str) -> Option<i64> {
    text.parse().ok()
}

/// `_proc_ip`: 8 hex digits are an IPv4 address, 32 an IPv6 one, each 32-bit word written
/// byte-reversed; anything else is invalid. A mapped IPv6 address is its IPv4 address.
fn proc_ip(hex: &str) -> Option<IpAddr> {
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let word = |i: usize| {
        u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16)
            .ok()
            .map(u32::swap_bytes)
    };
    match hex.len() {
        8 => Some(IpAddr::V4(Ipv4Addr::from(word(0)?))),
        32 => {
            let mut octets = [0u8; 16];
            for i in 0..4 {
                octets[i * 4..i * 4 + 4].copy_from_slice(&word(i)?.to_be_bytes());
            }
            Some(canonical(IpAddr::V6(Ipv6Addr::from(octets))))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const HEAD: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    fn row(local: &str, remote: &str, state: &str, uid: &str) -> String {
        format!(
            "   0: {local} {remote} {state} 00000000:00000000 00:00000000 00000000  {uid}        0 12345 1 0000000000000000 100 0 0 10 0\n"
        )
    }

    fn dir(tcp: &str, tcp6: Option<&str>) -> crate::test_support::Scratch {
        let d = crate::test_support::Scratch::new("aidlp-account");
        std::fs::write(d.join("tcp"), tcp).unwrap();
        if let Some(t) = tcp6 {
            std::fs::write(d.join("tcp6"), t).unwrap();
        }
        d
    }

    fn v4(a: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::new(Ipv4Addr::from(a).into(), port)
    }

    // 10.0.0.5:40000 -> 93.184.216.34:443 in /proc's order (each u32 byte-reversed).
    const L4: &str = "0500000A:9C40";
    const R4: &str = "22D8B85D:01BB";

    #[test]
    fn ipv4_row_gives_its_uid() {
        let d = dir(&format!("{HEAD}{}", row(L4, R4, "01", "1000")), None);
        assert_eq!(
            uid_in(&d, v4([10, 0, 0, 5], 40000), v4([93, 184, 216, 34], 443)),
            Some(1000)
        );
    }

    #[test]
    fn missing_entry_or_either_end_wrong_gives_none() {
        let d = dir(&format!("{HEAD}{}", row(L4, R4, "01", "1000")), None);
        let peer = v4([10, 0, 0, 5], 40000);
        let dest = v4([93, 184, 216, 34], 443);
        assert_eq!(uid_in(&d, v4([10, 0, 0, 5], 40001), dest), None);
        assert_eq!(uid_in(&d, v4([10, 0, 0, 6], 40000), dest), None);
        assert_eq!(uid_in(&d, peer, v4([93, 184, 216, 34], 444)), None);
        assert_eq!(uid_in(&d, peer, v4([93, 184, 216, 35], 443)), None);
        // no tables at all
        assert_eq!(uid_in(Path::new("/nonexistent-aidlp"), peer, dest), None);
    }

    #[test]
    fn listening_rows_are_skipped_other_states_count() {
        // Same local port in LISTEN (0A) and ESTABLISHED: only the second is the connection.
        let t = format!(
            "{HEAD}{}{}",
            row(L4, R4, "0A", "0"),
            row(L4, R4, "01", "1000")
        );
        let d = dir(&t, None);
        let (p, q) = (v4([10, 0, 0, 5], 40000), v4([93, 184, 216, 34], 443));
        assert_eq!(uid_in(&d, p, q), Some(1000));
        // Only a listening row: none.
        let d = dir(&format!("{HEAD}{}", row(L4, R4, "0A", "7")), None);
        assert_eq!(uid_in(&d, p, q), None);
        // Another state (TIME_WAIT 06) is not skipped, as in 0.6.0.
        let d = dir(&format!("{HEAD}{}", row(L4, R4, "06", "0")), None);
        assert_eq!(uid_in(&d, p, q), Some(0));
    }

    #[test]
    fn listeners_at_an_address() {
        let at = v4([127, 0, 0, 1], 18443);
        let none = "00000000:0000";
        let row = |local: &str, state: &str, uid: &str| row(local, none, state, uid);
        let uids = |tcp: String, tcp6: String| {
            let d = dir(&format!("{HEAD}{tcp}"), Some(&format!("{HEAD}{tcp6}")));
            listener_uids(&d, at).unwrap()
        };
        let own = row("0100007F:480B", "0A", "961");
        let every = row("00000000:480B", "0A", "7");
        let every6 = row("00000000000000000000000000000000:480B", "0A", "8");
        // Other ports and states do not count, and the very address comes before every one.
        let other = row("0100007F:480C", "0A", "5") + &row("0100007F:480B", "01", "6");
        assert_eq!(uids(own + &every + &other, every6.clone()), [961]);
        assert_eq!(uids(every, String::new()), [7]);
        assert_eq!(uids(other.clone(), every6), [8]);
        assert!(uids(other, String::new()).is_empty());
        assert!(listener_uids(Path::new("/nonexistent-aidlp"), at).is_err());
    }

    #[test]
    fn disagreeing_owners_of_one_pair_give_none_agreeing_ones_give_the_uid() {
        let p = v4([10, 0, 0, 5], 40000);
        let q = v4([93, 184, 216, 34], 443);
        let t = format!(
            "{HEAD}{}{}",
            row(L4, R4, "01", "1000"),
            row(L4, R4, "06", "0")
        );
        assert_eq!(uid_in(&dir(&t, None), p, q), None);
        let t = format!(
            "{HEAD}{}{}",
            row(L4, R4, "01", "1000"),
            row(L4, R4, "08", "1000")
        );
        assert_eq!(uid_in(&dir(&t, None), p, q), Some(1000));
    }

    #[test]
    fn ipv6_row_and_mapped_addresses() {
        // 2001:db8::1 port 50000 -> 2001:db8::2 port 443.
        let l6 = "B80D0120000000000000000001000000:C350";
        let r6 = "B80D0120000000000000000002000000:01BB";
        let d = dir(HEAD, Some(&format!("{HEAD}{}", row(l6, r6, "01", "1001"))));
        let a = |last: u16| {
            SocketAddr::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last).into(),
                if last == 1 { 50000 } else { 443 },
            )
        };
        assert_eq!(uid_in(&d, a(1), a(2)), Some(1001));
        assert_eq!(uid_in(&d, a(1), a(3)), None);
        // An IPv4 connection seen by a dual-stack socket: ::ffff:10.0.0.5 in tcp6 (the
        // fourth word is the address, byte-reversed), and peers given in either form.
        let lm = "0000000000000000FFFF00000500000A:9C40";
        let rm = "0000000000000000FFFF000022D8B85D:01BB";
        let d = dir(HEAD, Some(&format!("{HEAD}{}", row(lm, rm, "01", "1002"))));
        let (p, q) = (v4([10, 0, 0, 5], 40000), v4([93, 184, 216, 34], 443));
        assert_eq!(uid_in(&d, p, q), Some(1002));
        let mapped =
            |a: [u8; 4], port| SocketAddr::new(Ipv4Addr::from(a).to_ipv6_mapped().into(), port);
        assert_eq!(
            uid_in(
                &d,
                mapped([10, 0, 0, 5], 40000),
                mapped([93, 184, 216, 34], 443)
            ),
            Some(1002)
        );
        // And a mapped peer finds a plain tcp row.
        let d = dir(&format!("{HEAD}{}", row(L4, R4, "01", "1000")), None);
        assert_eq!(
            uid_in(
                &d,
                mapped([10, 0, 0, 5], 40000),
                mapped([93, 184, 216, 34], 443)
            ),
            Some(1000)
        );
    }

    #[test]
    fn tcp_none_falls_through_to_tcp6_and_tcp_wins_when_it_answers() {
        let p = v4([10, 0, 0, 5], 40000);
        let q = v4([93, 184, 216, 34], 443);
        let lm = "0000000000000000FFFF00000500000A:9C40";
        let rm = "0000000000000000FFFF000022D8B85D:01BB";
        let t6 = format!("{HEAD}{}", row(lm, rm, "01", "2000"));
        assert_eq!(uid_in(&dir(HEAD, Some(&t6)), p, q), Some(2000));
        let t4 = format!("{HEAD}{}", row(L4, R4, "01", "1000"));
        assert_eq!(uid_in(&dir(&t4, Some(&t6)), p, q), Some(1000));
        // Disagreement inside tcp: None there, then tcp6 is asked, as 0.6.0 does.
        let t4 = format!("{HEAD}{}{}", row(L4, R4, "01", "1"), row(L4, R4, "06", "2"));
        assert_eq!(uid_in(&dir(&t4, Some(&t6)), p, q), Some(2000));
    }

    #[test]
    fn malformed_rows_are_skipped_the_uid_is_read_as_python_int() {
        let p = v4([10, 0, 0, 5], 40000);
        let q = v4([93, 184, 216, 34], 443);
        let good = row(L4, R4, "01", "1000");
        let t = format!(
            "{HEAD}garbage\n 0: nocolon x 01\n{}{}{good}",
            row("ZZZZZZZZ:9C40", R4, "01", "5"),
            row("0500000A:9C40", R4, "01", "notanumber"),
        );
        assert_eq!(uid_in(&dir(&t, None), p, q), Some(1000));
        let short = "   0: 0500000A:9C40 22D8B85D:01BB 01 0 0 1000\n";
        assert_eq!(uid_in(&dir(&format!("{HEAD}{short}"), None), p, q), None);
        // A row whose address has an odd length is invalid, never a match.
        let t = format!("{HEAD}{}", row("500000A:9C40", R4, "01", "5"));
        assert_eq!(uid_in(&dir(&t, None), p, q), None);
        // A uid that is not a valid account number is no answer.
        let t = format!("{HEAD}{}", row(L4, R4, "01", "-1"));
        assert_eq!(uid_in(&dir(&t, None), p, q), None);
    }

    /// The account is looked up for every intercepted connection, whether or not an
    /// installer's account is set (learning is per account), and the lookup starts at once.
    #[tokio::test]
    async fn start_looks_up_the_account_with_no_installer_set() {
        let d = dir(&format!("{HEAD}{}", row(L4, R4, "01", "1234")), None);
        let accounts = Arc::new(Accounts {
            requests_uid: None,
            keep_requests: 0,
            proc_net: d.to_path_buf(),
        });
        let dest = Destination {
            host: "93.184.216.34".into(),
            port: 443,
        };
        let cell = accounts.start(Some(v4([10, 0, 0, 5], 40000)), &dest);
        // Gone before anyone asks: the lookup was made when it started.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(*cell.get_or_init(|| async { None }).await, Some(1234));
        // A destination that is a name, or no peer: unknown.
        let name = Destination {
            host: "example.com".into(),
            port: 443,
        };
        assert_eq!(
            *accounts
                .start(Some(v4([10, 0, 0, 5], 40000)), &name)
                .get()
                .unwrap(),
            None
        );
        assert_eq!(*accounts.start(None, &dest).get().unwrap(), None);
    }
}
