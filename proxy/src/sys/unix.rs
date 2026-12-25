//! Linux and macOS.

use super::{StopJob, run_jobs};
use aidlp_scan::pypatterns as pp;
use std::ffi::OsString;
use std::fs::{Metadata, OpenOptions};
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

/// `options` for a file of the proxy's own: with `mode` when it is made, and no link followed.
pub(crate) fn private(options: &mut OpenOptions, mode: u32) -> &mut OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(mode).custom_flags(libc::O_NOFOLLOW)
}

/// A new folder with `mode`.
pub(crate) fn make_dir(dir: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(mode).create(dir)
}

/// What tells a file from the one that had its name before.
pub(crate) fn file_id(meta: &Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

pub(crate) fn is_program(file: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(file).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// The names a program called `name` may have as a file.
pub(crate) fn program_names(name: &str) -> [String; 1] {
    [name.to_string()]
}

/// Random bytes in `bytes`; false when there are none to be had.
pub(crate) fn random(bytes: &mut [u8; 4]) -> bool {
    // SAFETY: the buffer is as long as said.
    unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), bytes.len()) == 0 }
}

/// `os.confstr("CS_PATH")` (glibc: `/bin:/usr/bin`), else `os.defpath` (`/bin:/usr/bin`).
pub(crate) fn default_path() -> OsString {
    use std::os::unix::ffi::OsStringExt;
    let mut buf = vec![0u8; 256];
    // SAFETY: confstr writes at most buf.len() bytes, NUL included, into buf.
    let n = unsafe { libc::confstr(libc::_CS_PATH, buf.as_mut_ptr().cast(), buf.len()) };
    match n {
        n if n > 1 && n <= buf.len() => {
            buf.truncate(n - 1);
            OsString::from_vec(buf)
        }
        _ => OsString::from("/bin:/usr/bin"),
    }
}

/// The addresses of this host's network interfaces (`getifaddrs`); empty if it fails.
pub(crate) fn interface_addresses() -> Vec<IpAddr> {
    let mut found = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `list` is filled by getifaddrs and freed below; every node is read only
    // while the list is alive, and `ifa_addr` is checked for null and its family before it
    // is read as a sockaddr_in or sockaddr_in6.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return found;
        }
        let mut node = list;
        while !node.is_null() {
            let addr = (*node).ifa_addr;
            if !addr.is_null() {
                match i32::from((*addr).sa_family) {
                    libc::AF_INET => {
                        let a = &*addr.cast::<libc::sockaddr_in>();
                        found.push(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(
                            a.sin_addr.s_addr,
                        ))));
                    }
                    libc::AF_INET6 => {
                        let a = &*addr.cast::<libc::sockaddr_in6>();
                        found.push(IpAddr::V6(std::net::Ipv6Addr::from(a.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            node = (*node).ifa_next;
        }
        libc::freeifaddrs(list);
    }
    found
}

/// Limits what `cmd` may use once it runs (`_limit_resources`).
pub(crate) fn limit_before(cmd: &mut tokio::process::Command) {
    // SAFETY: limit_resources only calls setrlimit, which is async-signal-safe, so it
    // may run between fork and exec; it allocates nothing and takes no lock.
    unsafe {
        cmd.pre_exec(limit_resources);
    }
}

/// Nothing to hold: the limits are the process's own.
pub(crate) struct Limited;

/// Limits what the running `child` may use, where that is not done before it starts.
pub(crate) fn limit_running(_: &tokio::process::Child) -> io::Result<Limited> {
    Ok(Limited)
}

/// `_limit_resources`, in the tool's process between fork and exec: its address space at
/// most `OCR_MEMORY`, and no file it writes over `OCR_FILE_SIZE`. Only setrlimit, which is
/// async-signal-safe; on failure the tool does not run.
fn limit_resources() -> std::io::Result<()> {
    for (resource, limit) in [
        // macOS refuses it: programs there have terabytes reserved from the start.
        #[cfg(target_os = "linux")]
        (libc::RLIMIT_AS, pp::OCR_MEMORY),
        (libc::RLIMIT_FSIZE, pp::OCR_FILE_SIZE),
    ] {
        let limit = libc::rlimit {
            rlim_cur: limit as libc::rlim_t,
            rlim_max: limit as libc::rlim_t,
        };
        // SAFETY: a plain system call on a value on this stack.
        if unsafe { libc::setrlimit(resource, &limit) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The write end of the pipe the stop signals are reported on.
static SIGNAL_PIPE: AtomicI32 = AtomicI32::new(-1);
/// A stop signal came already.
static STOPPING: AtomicBool = AtomicBool::new(false);

/// Where this thread's errno is.
fn errno_place() -> *mut libc::c_int {
    // SAFETY: it only tells the place.
    #[cfg(target_os = "macos")]
    return unsafe { libc::__error() };
    #[cfg(not(target_os = "macos"))]
    return unsafe { libc::__errno_location() };
}

extern "C" fn on_stop_signal(sig: libc::c_int) {
    // SAFETY: errno is this thread's; it is put back as it was before the handler returns.
    let errno = unsafe { *errno_place() };
    if STOPPING.swap(true, Ordering::SeqCst) {
        // A second stop signal: the process ends by it at once (it is delivered as the
        // handler returns). signal(2) and raise(3) are async-signal-safe.
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    } else {
        let byte = sig as u8;
        // SAFETY: write(2) is async-signal-safe; the byte is on this stack frame.
        unsafe {
            libc::write(
                SIGNAL_PIPE.load(Ordering::SeqCst),
                (&raw const byte).cast(),
                1,
            );
        }
    }
    // SAFETY: as above.
    unsafe { *errno_place() = errno };
}

/// Runs `jobs` when the process is told to stop (SIGTERM or SIGINT); then the signal takes its
/// default course. A second signal meanwhile ends the process at once. False: no thread for it.
pub(crate) fn on_stop(jobs: Vec<(&'static str, StopJob)>) -> bool {
    use std::io::Read;
    use std::os::fd::IntoRawFd;
    // Closed in programs the proxy starts, as std opens it.
    let Ok((mut stops, on_signal)) = io::pipe() else {
        return false;
    };
    SIGNAL_PIPE.store(on_signal.into_raw_fd(), Ordering::SeqCst);
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: a plain sigaction with a handler that only writes one byte or re-raises;
        // SA_RESETHAND gives the signal back its default action once it has been caught.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_stop_signal as *const () as libc::sighandler_t;
            action.sa_flags = libc::SA_RESETHAND | libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(sig, &action, std::ptr::null_mut());
        }
    }
    let spawned = std::thread::Builder::new()
        .name("ai-dlp-stop".into())
        .spawn(move || {
            let mut sig = [0u8; 1];
            if stops.read_exact(&mut sig).is_err() {
                return;
            }
            run_jobs(jobs);
            let sig = libc::c_int::from(sig[0]);
            // SAFETY: raising the signal with its default action ends the process by it.
            unsafe {
                libc::signal(sig, libc::SIG_DFL);
                libc::raise(sig);
            }
        });
    spawned.is_ok()
}

/// What macOS allows one process, whatever its hard limit says (`kern.maxfilesperproc`).
#[cfg(target_os = "macos")]
fn open_files_of_a_process() -> u64 {
    let (mut most, mut size) = (0 as libc::c_int, size_of::<libc::c_int>());
    // SAFETY: the kernel writes one int into `most`, and its size into `size`.
    let failed = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&raw mut most).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    // OPEN_MAX, which every version takes.
    match failed {
        0 if most > 0 => most as u64,
        _ => 10_240,
    }
}

/// The open-file limit, raised as far as it goes; None when there is none.
pub(crate) fn raise_open_files() -> Option<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is valid for the kernel to write and read.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return None;
    }
    let mut now = lim.rlim_cur;
    // macOS has a limit of its own for each process, whatever the hard one says.
    #[cfg(target_os = "macos")]
    let most = lim.rlim_max.min(open_files_of_a_process());
    #[cfg(not(target_os = "macos"))]
    let most = lim.rlim_max;
    if lim.rlim_cur < most {
        let raised = libc::rlimit {
            rlim_cur: most,
            rlim_max: lim.rlim_max,
        };
        // SAFETY: as above.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
            now = most;
        } else {
            crate::log::line(format_args!(
                "ai-dlp: cannot raise the open-file limit above {}: {}",
                lim.rlim_cur,
                io::Error::last_os_error()
            ));
        }
    }
    (now != libc::RLIM_INFINITY).then_some(now)
}

/// Gives the allocator's free pages back to the system.
pub(crate) fn trim() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim takes an integer and locks what it needs.
    unsafe {
        libc::malloc_trim(0);
    }
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut libc::c_void, goal: usize) -> usize;
        }
        // SAFETY: no zone means all of them, and a goal of 0 as much as there is.
        unsafe {
            malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}

/// The memory in use (resident), in bytes; 0 when it is not known.
#[cfg(target_os = "linux")]
pub(crate) fn resident() -> u64 {
    let pages = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok());
    // SAFETY: sysconf takes an integer.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    pages.unwrap_or(0) * u64::try_from(page).unwrap_or(0)
}

/// The memory in use (resident), in bytes; 0 when it is not known.
#[cfg(target_os = "macos")]
pub(crate) fn resident() -> u64 {
    // SAFETY: the kernel writes at most the struct's size into it.
    unsafe {
        let mut info: libc::proc_taskinfo = std::mem::zeroed();
        let size = size_of::<libc::proc_taskinfo>() as libc::c_int;
        let got = libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            (&raw mut info).cast(),
            size,
        );
        if got == size {
            info.pti_resident_size
        } else {
            0
        }
    }
}
