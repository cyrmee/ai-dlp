//! pf keeps, for each connection it redirected, where that connection was going: DIOCNATLOOK on
//! /dev/pf answers for a pair of addresses. The device opens for root only, so it is opened
//! once, before the proxy gives root up ([`open_firewall`]).

use crate::listen::fold_mapped;
use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::OnceLock;
use tokio::net::TcpStream;

static FIREWALL: OnceLock<File> = OnceLock::new();

/// Opens /dev/pf, as root. Called again it does nothing.
pub fn open_firewall() -> io::Result<()> {
    if FIREWALL.get().is_none() {
        let device = File::options().read(true).write(true).open("/dev/pf")?;
        let _ = FIREWALL.set(device);
    }
    Ok(())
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
    let ip = match look.af {
        af if af == libc::AF_INET as u8 => {
            let [a, b, c, d, ..] = look.rdaddr;
            IpAddr::V4(Ipv4Addr::new(a, b, c, d))
        }
        _ => IpAddr::V6(Ipv6Addr::from(look.rdaddr)),
    };
    SocketAddr::new(ip, port)
}

/// The destination the client meant before the redirect. Fails when pf did not redirect the
/// connection, or its device was not opened.
pub(crate) fn original_destination(conn: &TcpStream) -> io::Result<SocketAddr> {
    let device = FIREWALL
        .get()
        .ok_or_else(|| io::Error::other("pf's device is not open"))?;
    let (client, proxy) = (
        fold_mapped(conn.peer_addr()?),
        fold_mapped(conn.local_addr()?),
    );
    let mut failed = io::Error::other("not asked");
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
}
