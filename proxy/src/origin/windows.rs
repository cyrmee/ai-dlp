//! Windows has no firewall that redirects, so ai-dlp turns the packets itself, with WinDivert (a
//! signed driver and its library, installed beside the program). What an app at C sends to a site
//! S on port 443 is given back to this machine as if S had sent it to C's port 18443, where the
//! proxy listens; what the proxy answers goes back to the app as if it came from S:443. So the
//! proxy sees S as its client's address, and with it knows where the app was going.
//!
//! Whose connection it is, is asked at its first packet (SYN), of the system's table: the
//! proxy's own go out as they are. Until that is known the packet is not let through: the app
//! sends it again. Connections that were open before ai-dlp started are left alone.

use crate::account::connection_pid;
use crate::listen::fold_mapped;
use crate::log;
use std::collections::HashMap;
use std::ffi::{CString, c_char, c_void};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::windows::ffi::OsStrExt;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use windows_sys::Win32::Foundation::{FALSE, FreeLibrary, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

/// Where the proxy listens for turned connections. On every address: they arrive at the one the
/// app used. A connection nobody turned is refused.
pub const PORT: u16 = 18443;
const HTTPS: u16 = 443;

/// What the driver hands over: HTTPS to a public address, and the proxy's answers. (Its `not` stands
/// before one test only, never before brackets.)
const FILTER: &str = "outbound and !loopback and ip and tcp and (tcp.SrcPort == 18443 or \
     (tcp.DstPort == 443 and \
     ip.DstAddr > 0.255.255.255 and \
     (ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and \
     (ip.DstAddr < 100.64.0.0 or ip.DstAddr > 100.127.255.255) and \
     (ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255) and \
     (ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255) and \
     (ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and \
     (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255) and \
     (ip.DstAddr < 224.0.0.0 or ip.DstAddr > 239.255.255.255)))";

/// A connection: the app's address and port, and the site's address.
type Flow = (Ipv4Addr, u16, Ipv4Addr);

struct Known {
    turned: bool,
    seen: Instant,
}

static FLOWS: LazyLock<Mutex<HashMap<Flow, Known>>> = LazyLock::new(Mutex::default);

/// A connection silent for this long is forgotten.
const SILENT: Duration = Duration::from_secs(24 * 3600);

fn flows() -> std::sync::MutexGuard<'static, HashMap<Flow, Known>> {
    FLOWS.lock().unwrap_or_else(|e| e.into_inner())
}

/// The app's own address, for a turned connection (its peer's is the site's).
pub(crate) fn client(conn: &TcpStream) -> io::Result<SocketAddr> {
    let (site, here) = (conn.peer_addr()?, conn.local_addr()?);
    Ok(SocketAddr::new(fold_mapped(here).ip(), site.port()))
}

/// The destination the app meant. Fails for a connection that was not turned.
pub(crate) fn original_destination(conn: &TcpStream) -> io::Result<SocketAddr> {
    let (site, app) = (fold_mapped(conn.peer_addr()?), client(conn)?);
    if let (IpAddr::V4(site), IpAddr::V4(at)) = (site.ip(), app.ip())
        && let Some(Known { turned: true, .. }) = flows().get(&(at, app.port(), site))
    {
        return Ok(SocketAddr::new(site.into(), HTTPS));
    }
    Err(io::Error::other("the connection was not turned"))
}

/// `WINDIVERT_ADDRESS`: 80 bytes, handed back as they came but for the direction.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Address {
    timestamp: i64,
    flags: u32,
    reserved: u32,
    rest: [u8; 64],
}
const OUTBOUND: u32 = 1 << 17;

type Open = unsafe extern "C" fn(*const c_char, u32, i16, u64) -> HANDLE;
type Recv = unsafe extern "C" fn(HANDLE, *mut c_void, u32, *mut u32, *mut Address) -> i32;
type Send = unsafe extern "C" fn(HANDLE, *const c_void, u32, *mut u32, *const Address) -> i32;
type Checksums = unsafe extern "C" fn(*mut c_void, u32, *mut Address, u64) -> i32;
type SetParam = unsafe extern "C" fn(HANDLE, u32, u64) -> i32;

struct Divert {
    handle: HANDLE,
    recv: Recv,
    send: Send,
    checksums: Checksums,
}
// SAFETY: WinDivert's handle and functions may be used from several threads at once.
unsafe impl std::marker::Send for Divert {}
unsafe impl Sync for Divert {}

/// Starts turning. The library is taken from the program's own folder, and nowhere else.
pub fn start() -> Result<(), String> {
    let file = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("WinDivert.dll");
    let wide: Vec<u16> = file.as_os_str().encode_wide().chain([0]).collect();
    let failed = |what: &str| format!("{what}: {}", io::Error::last_os_error());
    let filter = CString::new(FILTER).expect("no NUL in it");
    // SAFETY: the path ends with a NUL. The functions are those of windivert.h 2.2, by name, with
    // its types; the library stays loaded for as long as the process runs.
    let divert = unsafe {
        let library = LoadLibraryW(wide.as_ptr());
        if library.is_null() {
            return Err(failed(&format!("cannot load {}", file.display())));
        }
        macro_rules! function {
            ($name:literal, $kind:ty) => {
                match GetProcAddress(library, $name.as_ptr().cast()) {
                    Some(f) => {
                        std::mem::transmute::<unsafe extern "system" fn() -> isize, $kind>(f)
                    }
                    None => {
                        FreeLibrary(library);
                        return Err(format!("{} is not WinDivert 2.2", file.display()));
                    }
                }
            };
        }
        let open = function!(c"WinDivertOpen", Open);
        let set = function!(c"WinDivertSetParam", SetParam);
        let divert = Divert {
            handle: open(filter.as_ptr(), 0, 0, 0),
            recv: function!(c"WinDivertRecv", Recv),
            send: function!(c"WinDivertSend", Send),
            checksums: function!(c"WinDivertHelperCalcChecksums", Checksums),
        };
        if divert.handle == INVALID_HANDLE_VALUE {
            return Err(failed("the WinDivert driver does not open"));
        }
        // The longest queue: packets, milliseconds, bytes.
        for (param, value) in [(0, 16_384), (1, 8_000), (2, 32 << 20)] {
            set(divert.handle, param, value);
        }
        Arc::new(divert)
    };
    for _ in 0..2 {
        let divert = divert.clone();
        std::thread::Builder::new()
            .name("ai-dlp-packets".into())
            .spawn(move || divert.run())
            .map_err(|e| e.to_string())?;
    }
    std::thread::Builder::new()
        .name("ai-dlp-flows".into())
        .spawn(|| {
            loop {
                std::thread::sleep(Duration::from_secs(600));
                flows().retain(|_, known| known.seen.elapsed() < SILENT);
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// What becomes of a packet.
#[derive(Debug, PartialEq)]
enum Fate {
    /// Out, as it is.
    Pass,
    /// Back into this machine, changed.
    Turn,
    /// Nowhere.
    Drop,
}

/// Decides about `packet` (IPv4, TCP, outbound) and changes it when it is to be turned. `ours`:
/// whether the proxy itself opened a connection; None when that is not known.
fn turn(packet: &mut [u8], ours: impl Fn(SocketAddr, SocketAddr) -> Option<bool>) -> Fate {
    let ihl = packet.first().map_or(0, |b| usize::from(b & 0xf) * 4);
    if ihl < 20 || packet.len() < ihl + 20 || packet[0] >> 4 != 4 || packet[9] != 6 {
        return Fate::Pass;
    }
    let ip = |p: &[u8], at: usize| Ipv4Addr::new(p[at], p[at + 1], p[at + 2], p[at + 3]);
    let port = |p: &[u8], at: usize| u16::from_be_bytes([p[at], p[at + 1]]);
    let (source, target) = (ip(packet, 12), ip(packet, 16));
    let (from, to) = (port(packet, ihl), port(packet, ihl + 2));
    if from == PORT {
        // The proxy's answer, addressed to the site: to the app, from the site.
        swap(packet);
        packet[ihl..ihl + 2].copy_from_slice(&HTTPS.to_be_bytes());
        return Fate::Turn;
    }
    if to != HTTPS {
        return Fate::Pass;
    }
    let flow = (source, from, target);
    let flags = packet[ihl + 13];
    // SYN without ACK: a connection begins.
    if flags & 0x12 == 0x02 {
        let app = SocketAddr::new(source.into(), from);
        let Some(own) = ours(app, SocketAddr::new(target.into(), to)) else {
            return Fate::Drop;
        };
        let (turned, seen) = (!own, Instant::now());
        flows().insert(flow, Known { turned, seen });
    }
    match flows().get_mut(&flow) {
        Some(known) => {
            known.seen = Instant::now();
            if !known.turned {
                return Fate::Pass;
            }
        }
        // Open before ai-dlp started.
        None => return Fate::Pass,
    }
    swap(packet);
    packet[ihl + 2..ihl + 4].copy_from_slice(&PORT.to_be_bytes());
    Fate::Turn
}

/// The packet's two addresses, each in the other's place.
fn swap(packet: &mut [u8]) {
    let (head, tail) = packet.split_at_mut(16);
    head[12..16].swap_with_slice(&mut tail[..4]);
}

/// Whether this process opened the connection. Asked a few times: the table may be behind.
fn ours(app: SocketAddr, site: SocketAddr) -> Option<bool> {
    for wait in [0, 1, 5, 20] {
        std::thread::sleep(Duration::from_millis(wait));
        if let Some(pid) = connection_pid(app, site) {
            return Some(pid == std::process::id());
        }
    }
    None
}

impl Divert {
    fn run(&self) {
        let mut packet = vec![0u8; 0xffff + 40];
        let mut failures = 0;
        loop {
            // SAFETY: plain numbers, any bytes are one.
            let mut address: Address = unsafe { std::mem::zeroed() };
            let mut len = 0;
            // SAFETY: the buffer is as long as said, and the address the struct of the header.
            let got = unsafe {
                (self.recv)(
                    self.handle,
                    packet.as_mut_ptr().cast(),
                    packet.len() as u32,
                    &mut len,
                    &mut address,
                )
            };
            if got == FALSE {
                failures += 1;
                if failures > 100 {
                    // Without it traffic goes out unscanned: the service starts anew.
                    let e = io::Error::last_os_error();
                    log::line(format_args!(
                        "ai-dlp: WinDivert gives no packets ({e}): stopping"
                    ));
                    std::process::exit(1);
                }
                continue;
            }
            failures = 0;
            let data = &mut packet[..len as usize];
            match turn(data, ours) {
                Fate::Drop => continue,
                Fate::Pass => {}
                Fate::Turn => address.flags &= !OUTBOUND,
            }
            // SAFETY: as above; the packet is `len` bytes.
            unsafe {
                (self.checksums)(data.as_mut_ptr().cast(), len, &mut address, 0);
                let none = std::ptr::null_mut();
                (self.send)(self.handle, data.as_ptr().cast(), len, none, &address);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: [u8; 4] = [192, 0, 2, 7];
    const SITE: [u8; 4] = [198, 51, 100, 9];

    fn packet(from: ([u8; 4], u16), to: ([u8; 4], u16), flags: u8) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        (p[0], p[9]) = (0x45, 6);
        p[12..16].copy_from_slice(&from.0);
        p[16..20].copy_from_slice(&to.0);
        p[20..22].copy_from_slice(&from.1.to_be_bytes());
        p[22..24].copy_from_slice(&to.1.to_be_bytes());
        p[33] = flags;
        p
    }

    #[test]
    fn the_filter_is_one_the_driver_takes() {
        assert!(!FILTER.contains("not (") && !FILTER.contains("!("));
        assert!(!FILTER.contains("  "), "{FILTER}");
        assert_eq!(FILTER.matches('(').count(), FILTER.matches(')').count());
    }

    #[test]
    fn an_apps_connection_goes_to_the_proxy_and_back() {
        assert_eq!(size_of::<Address>(), 80);
        let (syn, ack) = (0x02, 0x10);
        let out = |port, flags| packet((APP, port), (SITE, 443), flags);
        for flags in [syn, ack] {
            let mut p = out(50_001, flags);
            assert_eq!(turn(&mut p, |_, _| Some(false)), Fate::Turn);
            assert_eq!(p, packet((SITE, 50_001), (APP, PORT), flags));
        }
        let mut p = packet((APP, PORT), (SITE, 50_001), 0x12);
        assert_eq!(turn(&mut p, |_, _| None), Fate::Turn);
        assert_eq!(p, packet((SITE, 443), (APP, 50_001), 0x12));
        // The proxy's own; one open before; one whose owner is not known; not HTTPS.
        for (port, flags, own, fate) in [
            (50_002, syn, Some(true), Fate::Pass),
            (50_002, ack, None, Fate::Pass),
            (50_003, ack, None, Fate::Pass),
            (50_004, syn, None, Fate::Drop),
        ] {
            let mut p = out(port, flags);
            assert_eq!(turn(&mut p, |_, _| own), fate, "{port}");
            assert_eq!(p, out(port, flags));
        }
        assert_eq!(turn(&mut [0x45; 30], |_, _| None), Fate::Pass);
    }
}
