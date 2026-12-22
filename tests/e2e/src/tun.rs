//! `e2e-helper tun-pair NAME PID`: a network link between this network namespace (interface
//! NAME) and the one of process PID (interface `eth0`), as a container engine's bridge and
//! veth pair make one. Two tun devices, and this process copies the packets between them
//! until it is killed: a veth pair or a bridge would make the host load a kernel module,
//! which no test may. It needs /dev/net/tun (run-arch.sh passes it in).

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;

/// More than any packet: the devices keep their MTU of 1500, and nothing is offloaded.
const PACKET_MAX: usize = 65_536;

/// Makes the pair, prints `ready`, and copies packets until killed.
pub fn run_pair(name: &str, pid: &str) -> io::Result<()> {
    let here = open(name)?;
    // The device belongs to the namespace /dev/net/tun is opened in.
    let there = File::open(format!("/proc/{pid}/ns/net"))?;
    // SAFETY: setns on a descriptor we own; this process has one thread so far.
    if unsafe { libc::setns(there.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let there = open("eth0")?;
    println!("ready");
    io::stdout().flush()?;
    let (from, to) = (here.try_clone()?, there.try_clone()?);
    std::thread::spawn(move || copy(from, to));
    copy(there, here);
    Err(io::Error::other("the link ended"))
}

/// A new tun device `name` in this thread's network namespace.
fn open(name: &str) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    // SAFETY: an all-zero ifreq is a valid one.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    if name.len() >= request.ifr_name.len() {
        return Err(io::Error::other("the interface name is too long"));
    }
    for (to, from) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *to = from as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: TUNSETIFF reads and writes the ifreq, which is ours and lives through the call.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut request) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

/// Copies packets, one a read. A device that is not up yet (EIO) drops them, as a cable that
/// is not plugged in.
fn copy(mut from: File, mut to: File) {
    let mut packet = vec![0; PACKET_MAX];
    loop {
        match from.read(&mut packet) {
            Ok(n) => {
                let _ = to.write(&packet[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
        }
    }
}
