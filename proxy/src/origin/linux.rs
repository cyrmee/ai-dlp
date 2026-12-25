use crate::listen::fold_mapped;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use tokio::net::TcpStream;

// `SO_ORIGINAL_DST` (linux/netfilter_ipv4.h) and `IP6T_SO_ORIGINAL_DST`
// (linux/netfilter_ipv6/ip6_tables.h), both 80, at levels SOL_IP and SOL_IPV6.
const SO_ORIGINAL_DST: libc::c_int = 80;
const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;

fn original_v4(fd: libc::c_int) -> io::Result<SocketAddr> {
    // SAFETY: `fd` is open for the call; `raw` and `len` are valid for the kernel to write.
    let mut raw: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&raw mut raw).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let ip = Ipv4Addr::from(u32::from_be(raw.sin_addr.s_addr));
    Ok(SocketAddr::new(IpAddr::V4(ip), u16::from_be(raw.sin_port)))
}

fn original_v6(fd: libc::c_int) -> io::Result<SocketAddr> {
    // SAFETY: as in `original_v4`.
    let mut raw: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IPV6,
            IP6T_SO_ORIGINAL_DST,
            (&raw mut raw).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let ip = Ipv6Addr::from(raw.sin6_addr.s6_addr);
    Ok(SocketAddr::new(IpAddr::V6(ip), u16::from_be(raw.sin6_port)))
}

/// The destination the client meant before the redirect, from conntrack: `SO_ORIGINAL_DST`
/// for an IPv4 connection, `IP6T_SO_ORIGINAL_DST` for IPv6 (an IPv6 socket is asked for
/// both, since an IPv4 client reaches it as a mapped address). An IPv4-mapped answer is
/// folded to IPv4. Fails when the connection was not redirected (no conntrack entry).
pub(crate) fn original_destination(conn: &TcpStream) -> io::Result<SocketAddr> {
    let fd = conn.as_raw_fd();
    if conn.local_addr()?.is_ipv6() {
        match original_v6(fd) {
            Ok(addr) => return Ok(fold_mapped(addr)),
            Err(e6) => return original_v4(fd).map_err(|_| e6),
        }
    }
    original_v4(fd)
}
