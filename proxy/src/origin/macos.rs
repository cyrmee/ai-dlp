//! pf keeps, for each connection it redirected, where that connection was going: DIOCNATLOOK on
//! /dev/pf answers for a pair of addresses. It answers root only, whoever opened the device. The
//! proxy does not run as root, so before it gives root up it leaves a process behind that
//! answers this one question over a socket, and nothing else ([`open_firewall`]).

use crate::listen::fold_mapped;
use crate::log;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;

/// The socket to the process that asks pf.
static FIREWALL: OnceLock<Mutex<UnixStream>> = OnceLock::new();

/// How long pf may take to answer (it takes microseconds).
const ANSWER_TIMEOUT: Duration = Duration::from_secs(5);

/// Opens /dev/pf and leaves a process behind to ask it, as root. To be called before the proxy
/// has any other thread. Called again it does nothing.
pub fn open_firewall() -> io::Result<()> {
    if FIREWALL.get().is_some() {
        return Ok(());
    }
    let device = File::options().read(true).write(true).open("/dev/pf")?;
    let (ours, theirs) = UnixStream::pair()?;
    // SAFETY: no other thread runs yet, so the child may do whatever this process may.
    match unsafe { libc::fork() } {
        -1 => return Err(io::Error::last_os_error()),
        0 => {
            drop(ours);
            answer_questions(&device, theirs);
            // SAFETY: ends the child at once, without what the parent set up for its own end.
            unsafe { libc::_exit(0) }
        }
        _ => {}
    }
    ours.set_read_timeout(Some(ANSWER_TIMEOUT))?;
    ours.set_write_timeout(Some(ANSWER_TIMEOUT))?;
    let _ = FIREWALL.set(Mutex::new(ours));
    Ok(())
}

/// A question: the client's address, then the proxy's, each a family (4 or 6), 16 bytes and a
/// port. An answer: an error number (0: none), then such an address.
const ADDRESS: usize = 19;
const QUESTION: usize = 2 * ADDRESS;
const ANSWER: usize = 4 + ADDRESS;

fn write_address(addr: SocketAddr) -> [u8; ADDRESS] {
    let mut out = [0; ADDRESS];
    out[0] = if addr.is_ipv4() { 4 } else { 6 };
    out[1..17].copy_from_slice(&put(addr.ip()));
    out[17..].copy_from_slice(&addr.port().to_be_bytes());
    out
}

fn read_address(raw: &[u8]) -> SocketAddr {
    let port = u16::from_be_bytes([raw[17], raw[18]]);
    SocketAddr::new(get(raw[0] == 4, &raw[1..17]), port)
}

/// The process that runs as root: it takes addresses, asks pf, and gives an address back, until
/// the proxy is gone.
fn answer_questions(device: &File, mut proxy: UnixStream) {
    let mut question = [0; QUESTION];
    while proxy.read_exact(&mut question).is_ok() {
        let (client, listener) = question.split_at(ADDRESS);
        let mut said = [0; ANSWER];
        match ask(device, read_address(client), read_address(listener)) {
            Ok(going) => said[4..].copy_from_slice(&write_address(going)),
            Err(e) => {
                let number = e.raw_os_error().unwrap_or(libc::EIO).max(1);
                said[..4].copy_from_slice(&number.to_ne_bytes());
            }
        }
        if proxy.write_all(&said).is_err() {
            return;
        }
    }
}

/// `struct pfioc_natlook` (net/pfvar.h; not in the SDK).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NatLook {
    saddr: [u8; 16],
    daddr: [u8; 16],
    rsaddr: [u8; 16],
    rdaddr: [u8; 16],
    /// Each a union as large as a u32, the port in its first two bytes.
    sxport: [u8; 4],
    dxport: [u8; 4],
    rsxport: [u8; 4],
    rdxport: [u8; 4],
    af: u8,
    proto: u8,
    proto_variant: u8,
    direction: u8,
}

/// `_IOWR('D', 23, struct pfioc_natlook)`.
const DIOCNATLOOK: libc::c_ulong =
    0xC000_0000 | (size_of::<NatLook>() as libc::c_ulong) << 16 | (b'D' as libc::c_ulong) << 8 | 23;
const PF_IN: u8 = 1;
const PF_OUT: u8 = 2;

fn get(v4: bool, raw: &[u8]) -> IpAddr {
    match v4 {
        true => IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3])),
        false => {
            let mut all = [0; 16];
            all.copy_from_slice(&raw[..16]);
            IpAddr::V6(Ipv6Addr::from(all))
        }
    }
}

fn put(addr: IpAddr) -> [u8; 16] {
    let mut out = [0; 16];
    match addr {
        IpAddr::V4(ip) => out[..4].copy_from_slice(&ip.octets()),
        IpAddr::V6(ip) => out = ip.octets(),
    }
    out
}

fn question(client: SocketAddr, proxy: SocketAddr, direction: u8) -> NatLook {
    let port = |port: u16| {
        let [a, b] = port.to_be_bytes();
        [a, b, 0, 0]
    };
    NatLook {
        saddr: put(client.ip()),
        daddr: put(proxy.ip()),
        sxport: port(client.port()),
        dxport: port(proxy.port()),
        af: match client {
            SocketAddr::V4(_) => libc::AF_INET as u8,
            SocketAddr::V6(_) => libc::AF_INET6 as u8,
        },
        proto: libc::IPPROTO_TCP as u8,
        direction,
        ..NatLook::default()
    }
}

fn answer(look: &NatLook) -> SocketAddr {
    let port = u16::from_be_bytes([look.rdxport[0], look.rdxport[1]]);
    let ip = get(look.af == libc::AF_INET as u8, &look.rdaddr);
    SocketAddr::new(ip, port)
}

/// Where pf says the connection of `client` to the proxy's listener at `proxy` was going.
fn ask(device: &File, client: SocketAddr, proxy: SocketAddr) -> io::Result<SocketAddr> {
    let mut failed = io::Error::from_raw_os_error(libc::ENOENT);
    for direction in [PF_OUT, PF_IN] {
        let mut look = question(client, proxy, direction);
        // SAFETY: the device is open, and `look` is the struct the request names, valid for the
        // kernel to read and write.
        if unsafe { libc::ioctl(device.as_raw_fd(), DIOCNATLOOK, &raw mut look) } == 0 {
            return Ok(answer(&look));
        }
        failed = io::Error::last_os_error();
    }
    Err(failed)
}

/// The destination the client meant before the redirect. Fails when pf did not redirect the
/// connection, or cannot be asked.
pub(crate) fn original_destination(conn: &TcpStream) -> io::Result<SocketAddr> {
    let firewall = FIREWALL
        .get()
        .ok_or_else(|| io::Error::other("pf cannot be asked: the proxy was not started as root"))?;
    let (client, proxy) = (
        fold_mapped(conn.peer_addr()?),
        fold_mapped(conn.local_addr()?),
    );
    let mut question = [0; QUESTION];
    question[..ADDRESS].copy_from_slice(&write_address(client));
    question[ADDRESS..].copy_from_slice(&write_address(proxy));
    let mut said = [0; ANSWER];
    {
        let mut asked = firewall.lock().unwrap_or_else(|e| e.into_inner());
        let done = asked.write_all(&question);
        if let Err(e) = done.and_then(|()| asked.read_exact(&mut said)) {
            // Without it no connection can be served, and a late answer would be another
            // connection's. The service starts the proxy again, as root, with a new one.
            log::line(format_args!(
                "ai-dlp: the process that asks the firewall is gone ({e}): stopping"
            ));
            std::process::exit(1);
        }
    }
    let number = i32::from_ne_bytes([said[0], said[1], said[2], said[3]]);
    if number == 0 {
        return Ok(read_address(&said[4..]));
    }
    let e = io::Error::from_raw_os_error(number);
    static SAID: AtomicBool = AtomicBool::new(false);
    if number != libc::ENOENT && !SAID.swap(true, Ordering::Relaxed) {
        log::line(format_args!(
            "ai-dlp: the firewall does not say where connections go: {e}"
        ));
    }
    Err(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_is_the_kernels() {
        assert_eq!(size_of::<NatLook>(), 84);
        assert_eq!(DIOCNATLOOK, 0xC054_4417);
    }

    #[test]
    fn an_answer_is_read_as_it_is_asked() {
        for (client, proxy) in [
            ("192.0.2.7:50123", "198.51.100.9:443"),
            ("[2001:db8::7]:50123", "[2001:db8::9]:443"),
        ] {
            let (client, proxy) = (client.parse().unwrap(), proxy.parse().unwrap());
            let mut look = question(client, proxy, PF_OUT);
            (look.rdaddr, look.rdxport) = (look.daddr, look.dxport);
            assert_eq!(answer(&look), proxy);
        }
    }

    #[test]
    fn addresses_go_over_the_socket_and_back() {
        for at in ["192.0.2.7:50123", "[2001:db8::7]:443"] {
            let at: SocketAddr = at.parse().unwrap();
            assert_eq!(read_address(&write_address(at)), at);
        }
    }
}
