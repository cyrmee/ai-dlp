//! Windows. Its files have no modes: the installer locks ai-dlp's folders, and what is made in
//! them takes over who may read it.

use super::{StopJob, run_jobs};
use aidlp_scan::pypatterns as pp;
use std::ffi::OsString;
use std::fs::{Metadata, OpenOptions};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, FALSE, TRUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, SetConsoleCtrlHandler, SetStdHandle};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::Memory::{GetProcessHeap, HeapCompact};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// `options` for a file of the proxy's own: no link is followed.
pub(crate) fn private(options: &mut OpenOptions, _mode: u32) -> &mut OpenOptions {
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
}

pub(crate) fn make_dir(dir: &Path, _mode: u32) -> io::Result<()> {
    std::fs::create_dir(dir)
}

/// What tells a file from the one that had its name before: when it was made.
pub(crate) fn file_id(meta: &Metadata) -> (u64, u64) {
    (0, meta.creation_time())
}

pub(crate) fn is_program(file: &Path) -> bool {
    file.is_file()
}

/// The names a program called `name` may have as a file.
pub(crate) fn program_names(name: &str) -> [String; 1] {
    match name.to_ascii_lowercase().ends_with(".exe") {
        true => [name.to_string()],
        false => [format!("{name}.exe")],
    }
}

/// Where programs are looked for when PATH is not set: the system's folder, as Windows says it is
/// (no variable is asked, a program's caller can set those).
pub(crate) fn default_path() -> OsString {
    system_folder().into_os_string()
}

/// C:\\Windows\\System32.
pub fn system_folder() -> std::path::PathBuf {
    use std::os::windows::ffi::OsStringExt;
    let mut buffer = [0u16; 260];
    // SAFETY: the buffer has as many characters as said.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    match len {
        n if n > 0 && n < buffer.len() => OsString::from_wide(&buffer[..n]).into(),
        _ => r"C:\Windows\System32".into(),
    }
}

/// Random bytes in `bytes`; false when there are none to be had.
pub(crate) fn random(bytes: &mut [u8; 4]) -> bool {
    // SAFETY: the buffer is as long as said; the flag means that no algorithm is given.
    unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        ) == 0
    }
}

/// The addresses of this machine's network interfaces; empty if they are not known.
pub(crate) fn interface_addresses() -> Vec<IpAddr> {
    let mut found = Vec::new();
    let mut size = 32 << 10;
    for _ in 0..4 {
        // As u64, so that the structs in it are aligned.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let first: *mut IP_ADAPTER_ADDRESSES_LH = buffer.as_mut_ptr().cast();
        // SAFETY: the buffer has at least `size` bytes; the list written into it is read only
        // while the buffer is alive, and an address only as its family says.
        unsafe {
            let failed = GetAdaptersAddresses(
                AF_UNSPEC.into(),
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                std::ptr::null(),
                first,
                &mut size,
            );
            if failed == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            if failed != 0 {
                return found;
            }
            let mut adapter = first.cast_const();
            while !adapter.is_null() {
                let mut unicast = (*adapter).FirstUnicastAddress.cast_const();
                while !unicast.is_null() {
                    let addr = (*unicast).Address.lpSockaddr;
                    match (!addr.is_null()).then(|| (*addr).sa_family) {
                        Some(AF_INET) => {
                            let raw = (*addr.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr;
                            found.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(raw))));
                        }
                        Some(AF_INET6) => {
                            let raw = (*addr.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte;
                            found.push(IpAddr::V6(Ipv6Addr::from(raw)));
                        }
                        _ => {}
                    }
                    unicast = (*unicast).Next;
                }
                adapter = (*adapter).Next;
            }
        }
        return found;
    }
    found
}

/// Nothing: what a program may use is limited once it runs ([`limit_running`]).
pub(crate) fn limit_before(_: &mut tokio::process::Command) {}

/// The job that holds a program to its limits. The program ends when this is dropped.
pub(crate) struct Limited {
    _job: OwnedHandle,
}

/// Limits the memory of the running `child` (`_limit_resources`).
pub(crate) fn limit_running(child: &tokio::process::Child) -> io::Result<Limited> {
    let process = child
        .raw_handle()
        .ok_or_else(|| io::Error::other("it ended"))?;
    // SAFETY: the job is a new handle, owned from here on; the limits are the struct the call
    // names, with its size; the process's handle is the child's, which is alive.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(job);
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        limits.ProcessMemoryLimit = pp::OCR_MEMORY as usize;
        let set = SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if set == FALSE || AssignProcessToJobObject(job.as_raw_handle(), process) == FALSE {
            return Err(io::Error::last_os_error());
        }
        Ok(Limited { _job: job })
    }
}

static STOP: Mutex<Vec<(&'static str, StopJob)>> = Mutex::new(Vec::new());

/// Runs what is to be done before the proxy ends, once. The service calls it when it is told
/// to stop.
pub fn run_stop_jobs() {
    let jobs = std::mem::take(&mut *STOP.lock().unwrap_or_else(|e| e.into_inner()));
    run_jobs(jobs);
}

/// Ctrl-C, Ctrl-Break, the closing of the window.
unsafe extern "system" fn on_console(_: u32) -> i32 {
    run_stop_jobs();
    // The next handler: the process ends.
    FALSE
}

/// Runs `jobs` when the process is told to stop; then it ends.
pub(crate) fn on_stop(jobs: Vec<(&'static str, StopJob)>) -> bool {
    *STOP.lock().unwrap_or_else(|e| e.into_inner()) = jobs;
    // SAFETY: the handler is a function of this program; Windows runs it on a thread of its own.
    unsafe { SetConsoleCtrlHandler(Some(on_console), TRUE) != FALSE }
}

/// No limit but memory.
pub(crate) fn raise_open_files() -> Option<u64> {
    None
}

/// Gives the allocator's free pages back to the system.
pub(crate) fn trim() {
    // SAFETY: the process's own heap, with its lock.
    unsafe {
        HeapCompact(GetProcessHeap(), 0);
    }
}

/// The memory in use (its working set), in bytes; 0 when it is not known.
pub(crate) fn resident() -> u64 {
    // SAFETY: the struct is written at most to its size.
    unsafe {
        let mut info: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        let size = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        match K32GetProcessMemoryInfo(GetCurrentProcess(), &mut info, size) {
            FALSE => 0,
            _ => info.WorkingSetSize as u64,
        }
    }
}

/// Sends what the program prints on stderr to the end of `file`: a service has no window. A file
/// over 8 MB is put aside first, over the one before.
pub fn log_to(file: &Path) {
    use std::os::windows::io::IntoRawHandle;
    if std::fs::metadata(file).is_ok_and(|m| m.len() > 8 << 20) {
        let _ = std::fs::rename(file, file.with_extension("log.1"));
    }
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    if let Ok(log) = options.open(file) {
        // SAFETY: the handle is open and stays so: it is given away here.
        unsafe {
            SetStdHandle(STD_ERROR_HANDLE, log.into_raw_handle());
        }
    }
}
