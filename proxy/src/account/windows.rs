//! The owner of a connection on Windows: the process that has it (`GetExtendedTcpTable`), and the
//! account that process runs as. Accounts have no numbers there but security identifiers, of
//! many bytes: a digest of them stands for the account, as a uid does elsewhere.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, FALSE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Security::{
    GetLengthSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

type End = (IpAddr, u16);

/// The process that has the connection `local` -> `remote`; None when it is not listed.
fn pid_of(local: End, remote: End) -> Option<u32> {
    match local.0 {
        IpAddr::V4(_) => find(&table(AF_INET)?, |row: &MIB_TCPROW_OWNER_PID| {
            let ip = |raw: u32| IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()));
            let ends = [
                (ip(row.dwLocalAddr), port(row.dwLocalPort)),
                (ip(row.dwRemoteAddr), port(row.dwRemotePort)),
            ];
            (ends == [local, remote]).then_some(row.dwOwningPid)
        }),
        IpAddr::V6(_) => find(&table(AF_INET6)?, |row: &MIB_TCP6ROW_OWNER_PID| {
            let ip = |raw: [u8; 16]| IpAddr::V6(Ipv6Addr::from(raw));
            let ends = [
                (ip(row.ucLocalAddr), port(row.dwLocalPort)),
                (ip(row.ucRemoteAddr), port(row.dwRemotePort)),
            ];
            (ends == [local, remote]).then_some(row.dwOwningPid)
        }),
    }
}

/// [`pid_of`], for the one that turns connections (crate::origin).
pub(crate) fn connection_pid(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    pid_of((local.ip(), local.port()), (remote.ip(), remote.port()))
}

/// The account of the connection `local` -> `remote`; None when it is not listed.
pub(super) fn uid_of(local: End, remote: End) -> Option<u32> {
    let pid = pid_of(local, remote)?;
    // SAFETY: the handle, when there is one, is new and owned from here on.
    let process = unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        (!process.is_null()).then(|| OwnedHandle::from_raw_handle(process))
    }?;
    account_of(process.as_raw_handle())
}

/// The account this program runs as.
pub fn own_account() -> Option<u32> {
    // SAFETY: it only names the process itself.
    account_of(unsafe { GetCurrentProcess() })
}

/// A port as the table has it: in network order, in the low half.
fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

/// The table for `family`: a count, then the rows. As u32, so that they are aligned.
fn table(family: u16) -> Option<Vec<u32>> {
    let mut size = 64 << 10;
    // It may grow between two calls.
    for _ in 0..6 {
        let mut table = vec![0u32; (size as usize).div_ceil(4)];
        // SAFETY: the buffer has at least `size` bytes.
        let failed = unsafe {
            GetExtendedTcpTable(
                table.as_mut_ptr().cast(),
                &mut size,
                FALSE,
                family.into(),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        match failed {
            0 => return Some(table),
            ERROR_INSUFFICIENT_BUFFER => size += 16 << 10,
            _ => return None,
        }
    }
    None
}

/// What `of` gives for the first row it knows. `Row` is one of the two structs above: numbers
/// only, any bytes are one.
fn find<Row>(table: &[u32], of: impl Fn(&Row) -> Option<u32>) -> Option<u32> {
    let (&count, rows) = table.split_first()?;
    let words = size_of::<Row>() / 4;
    rows.chunks_exact(words)
        .take(count as usize)
        .find_map(|row| {
            // SAFETY: the row has the struct's size and alignment (u32), and any bytes are valid.
            of(unsafe { &*row.as_ptr().cast::<Row>() })
        })
}

fn account_of(process: windows_sys::Win32::Foundation::HANDLE) -> Option<u32> {
    let mut token = std::ptr::null_mut();
    // SAFETY: the token is a new handle, owned from here on. The buffer has the size given, as
    // u64 so that the struct in it is aligned; the identifier it points at is inside it.
    unsafe {
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == FALSE {
            return None;
        }
        let token = OwnedHandle::from_raw_handle(token);
        let mut buffer = [0u64; 32];
        let mut size = 0;
        let got = GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut size,
        );
        if got == FALSE {
            return None;
        }
        let sid = (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let sid = std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize);
        Some(number_of(sid))
    }
}

/// A number for a security identifier: FNV-1a of its bytes. Below 2^31, as uids are.
fn number_of(sid: &[u8]) -> u32 {
    let digest = sid.iter().fold(0x811c_9dc5_u32, |n, &byte| {
        (n ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    });
    digest & 0x7fff_ffff
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    /// This test's own connections, found in the system's table.
    #[test]
    fn a_connection_of_ours_is_ours() {
        let me = own_account();
        assert!(me.is_some());
        for at in ["127.0.0.1:0", "[::1]:0"] {
            let server = TcpListener::bind(at).unwrap();
            let app = TcpStream::connect(server.local_addr().unwrap()).unwrap();
            let (local, remote) = (app.local_addr().unwrap(), app.peer_addr().unwrap());
            let (local, remote) = ((local.ip(), local.port()), (remote.ip(), remote.port()));
            assert_eq!(uid_of(local, remote), me, "{at}");
            assert_eq!(uid_of(local, (remote.0, 1)), None, "{at}");
        }
    }
}
