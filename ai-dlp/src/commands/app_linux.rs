//! Which program has a connection, on Linux: /proc.

use std::path::PathBuf;

/// The inode of this account's TCP socket whose local port is `port`.
fn socket_inode(port: u16) -> Option<String> {
    // SAFETY: getuid has no arguments and cannot fail.
    let me = unsafe { libc::getuid() }.to_string();
    let end = format!(":{port:04X}");
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .find_map(|table| {
            let table = std::fs::read_to_string(table).ok()?;
            table.lines().skip(1).find_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                (f.len() > 9 && f[1].ends_with(&end) && f[7] == me && f[9] != "0")
                    .then(|| f[9].to_string())
            })
        })
}

/// The name of this account's program whose connection has the local port `port`.
pub fn program_at(port: u16) -> Option<String> {
    let target = PathBuf::from(format!("socket:[{}]", socket_inode(port)?));
    for process in std::fs::read_dir("/proc").ok()?.flatten() {
        let name = process.file_name();
        if !name.as_encoded_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if std::fs::read_link(fd.path()).is_ok_and(|to| to == target) {
                return std::fs::read_to_string(process.path().join("comm")).ok();
            }
        }
    }
    None
}
