//! The owner of a socket on macOS, from the list `netstat` reads too: the sysctl
//! `net.inet.tcp.pcblist_n`. For each connection it holds a few records one after the other,
//! each with its length and kind in front, padded to 8 bytes: among them the addresses
//! (`struct xinpcb_n`) and the socket (`struct xsocket_n`), which names the owner. A
//! connection's records start with its addresses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

type End = (IpAddr, u16);

const XSO_SOCKET: u32 = 0x001;
const XSO_INPCB: u32 = 0x010;
/// `INP_IPV4`, in `inp_vflag`.
const INP_IPV4: u8 = 0x1;

/// The owner of the connection `local` -> `remote`; None when it is not listed, or listed with
/// more than one owner.
pub(super) fn uid_of(local: End, remote: End) -> Option<u32> {
    uid_in(&list()?, local, remote)
}

fn list() -> Option<Vec<u8>> {
    let name = c"net.inet.tcp.pcblist_n";
    // The list may grow between the question for its size and the one for itself.
    for _ in 0..4 {
        let mut len = 0;
        // SAFETY: with no buffer the kernel only writes the size to `len`.
        let asked = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if asked != 0 {
            return None;
        }
        len += len / 4 + 4096;
        let mut buf = vec![0u8; len];
        // SAFETY: the buffer is `len` bytes long.
        let read = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if read == 0 {
            buf.truncate(len);
            return Some(buf);
        }
    }
    None
}

fn u32_at(record: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(record.get(at..at + 4)?.try_into().ok()?))
}

/// The two ends of an `xinpcb_n`: (local, remote).
fn ends(record: &[u8]) -> Option<(End, End)> {
    let port = |at: usize| Some(u16::from_be_bytes(record.get(at..at + 2)?.try_into().ok()?));
    let v4 = *record.get(44)? & INP_IPV4 != 0;
    let ip = |at: usize| -> Option<IpAddr> {
        let raw: [u8; 16] = record.get(at..at + 16)?.try_into().ok()?;
        Some(match v4 {
            // `struct in_addr_4in6`: the address is in the last four bytes.
            true => IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15])),
            false => super::canonical(IpAddr::V6(Ipv6Addr::from(raw))),
        })
    };
    Some(((ip(64)?, port(18)?), (ip(48)?, port(16)?)))
}

fn uid_in(list: &[u8], local: End, remote: End) -> Option<u32> {
    // First a header (`struct xinpgen`), its length in front.
    let mut at = (u32_at(list, 0)? as usize).next_multiple_of(8);
    let (mut ours, mut owner) = (false, None);
    while let (Some(len), Some(kind)) = (u32_at(list, at), u32_at(list, at + 4)) {
        let len = len as usize;
        // The list ends with the header again, which is shorter than any record.
        if len <= 24 {
            break;
        }
        let record = list.get(at..at + len)?;
        match kind {
            XSO_INPCB => ours = ends(record) == Some((local, remote)),
            XSO_SOCKET if ours => {
                let uid = u32_at(record, 64)?;
                if owner.is_some_and(|o| o != uid) {
                    return None;
                }
                owner = Some(uid);
            }
            _ => {}
        }
        at += len.next_multiple_of(8);
    }
    owner
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    /// This test's own connections, found in the kernel's list.
    #[test]
    fn a_connection_of_ours_is_ours() {
        // SAFETY: getuid cannot fail.
        let me = unsafe { libc::getuid() };
        for at in ["127.0.0.1:0", "[::1]:0"] {
            let server = TcpListener::bind(at).unwrap();
            let app = TcpStream::connect(server.local_addr().unwrap()).unwrap();
            let (local, remote) = (app.local_addr().unwrap(), app.peer_addr().unwrap());
            let (local, remote) = ((local.ip(), local.port()), (remote.ip(), remote.port()));
            assert_eq!(uid_of(local, remote), Some(me), "{at}");
            assert_eq!(uid_of(local, (remote.0, 1)), None, "{at}");
        }
    }
}
