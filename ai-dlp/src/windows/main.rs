//! ai-dlp on Windows: the service `ai-dlp` (the proxy, and the turning of packets to it), and the
//! commands `on`, `off`, `status` and `log`. Everything else is set in the files of
//! C:\ProgramData\ai-dlp, as an administrator.
//!
//! The service runs as SYSTEM, which the packet driver asks for. When it is stopped, or dies,
//! nothing turns the packets: AI traffic then goes out unscanned. Windows starts it again at
//! once. While ai-dlp is on, two rules of Windows' firewall refuse what would go past it: QUIC,
//! and HTTPS over IPv6 (apps then use IPv4).

use crate::commands;
use aidlp_scan::VERSION;
use proxy::config::{DEFAULT_CONFIG_DIR, DEFAULT_LOG_DIR, DEFAULT_STATE_DIR};
use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicPtr, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};
use windows_sys::core::PWSTR;

const SERVICE: &str = "ai-dlp";
/// The firewall rules' group (windows/install.ps1 makes them, off).
const RULES: &str = "ai-dlp routing";

const USAGE: &str = "\
ai-dlp: redact secrets from everything sent to AI services

  ai-dlp on        scan the HTTPS of all apps (as administrator)
  ai-dlp off       stop: AI traffic goes out unscanned (as administrator)
  ai-dlp status    whether it is on
  ai-dlp log       the last lines of its log: redactions and notes, never values
  ai-dlp version

Settings, in C:\\ProgramData\\ai-dlp (edit them as administrator; they are read at the next request):
  options.conf     for example: pii-email = off
  secrets.txt      your own secret values, one per line
  domains.txt      the sites that are inspected; after a change, for a certificate that covers
                   them: powershell -ExecutionPolicy Bypass -File \"C:\\Program Files\\ai-dlp\\install.ps1\"
";

/// Runs the command line `args` and returns the exit code.
pub fn run(args: Vec<OsString>) -> i32 {
    let rest = args.get(1..).unwrap_or_default().to_vec();
    match args.first().and_then(|a| a.to_str()) {
        Some("proxy") => commands::proxy::run(rest),
        Some("make-ca") => commands::make_ca::run(&rest),
        Some("service") => service(),
        Some("on") => on(),
        Some("off") => off(),
        Some("status" | "doctor") => status(),
        Some("log") => log(),
        Some("version" | "--version") => {
            println!("ai-dlp {VERSION}");
            0
        }
        _ => {
            print!("{USAGE}");
            0
        }
    }
}

// ---------------------------------------------------------------- the commands

/// A program of the system's folder: whether it ended well, and what it printed.
fn system(program: &str, args: &[&str]) -> (bool, String) {
    let done = Command::new(proxy::sys::system_folder().join(program))
        .args(args)
        .stdin(Stdio::null())
        .output();
    match done {
        Ok(done) => {
            let text = [done.stdout, done.stderr].concat();
            let text = String::from_utf8_lossy(&text).trim().to_string();
            (done.status.success(), text)
        }
        Err(e) => (false, format!("{program}: {e}")),
    }
}

/// `sc query`: the number of the service's state (4: running), which has no language.
fn state() -> Option<u32> {
    let (_, text) = system("sc.exe", &["query", SERVICE]);
    let words: Vec<&str> = text.split_whitespace().collect();
    // `STATE : 4 RUNNING`, after `TYPE : 10 ...`: the second number that follows a colon.
    let mut numbers = words.windows(2).filter(|w| w[0] == ":");
    numbers.nth(1).and_then(|w| w[1].parse().ok())
}

fn rules(on: bool) -> (bool, String) {
    let enable = format!("enable={}", if on { "yes" } else { "no" });
    let name = |what: &str| format!("name={RULES}: {what}");
    let mut all = (true, String::new());
    for what in ["no QUIC", "no HTTPS over IPv6"] {
        let args = [
            "advfirewall",
            "firewall",
            "set",
            "rule",
            &name(what),
            "new",
            &enable,
        ];
        let (ok, text) = system("netsh.exe", &args);
        if !ok {
            all = (false, text);
        }
    }
    all
}

fn is_admin() -> bool {
    // Answers only an administrator.
    let ok = system("net.exe", &["session"]).0;
    if !ok {
        eprintln!("ai-dlp: run this in a terminal opened with \"Run as administrator\"");
    }
    ok
}

/// Waits until the service's state is `wanted`.
fn becomes(wanted: u32, limit: Duration) -> bool {
    let since = Instant::now();
    while state() != Some(wanted) {
        if since.elapsed() > limit {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    true
}

fn on() -> i32 {
    if !is_admin() {
        return 1;
    }
    let (ok, why) = system("sc.exe", &["config", SERVICE, "start=", "auto"]);
    if !ok {
        eprintln!("ai-dlp: {why}");
        return 1;
    }
    system("sc.exe", &["start", SERVICE]);
    // It says that it runs once the proxy listens and the packets are turned.
    if !becomes(SERVICE_RUNNING, Duration::from_secs(30)) {
        eprintln!("ai-dlp: the service does not start; see: ai-dlp log");
        println!("ai-dlp is NOT on: AI traffic goes out unscanned.");
        return 1;
    }
    let (ok, why) = rules(true);
    if !ok {
        eprintln!("ai-dlp: the firewall's rules are not on: {why}");
        println!("ai-dlp is on, but traffic over QUIC or IPv6 goes out unscanned.");
        return 1;
    }
    println!(
        "All HTTPS from your apps now goes through ai-dlp; only the listed domains are decrypted \
         and inspected.\nRestart your browser and AI apps."
    );
    0
}

fn off() -> i32 {
    if !is_admin() {
        return 1;
    }
    let (ruled, why) = rules(false);
    if !ruled {
        eprintln!("ai-dlp: {why}");
    }
    system("sc.exe", &["config", SERVICE, "start=", "disabled"]);
    system("sc.exe", &["stop", SERVICE]);
    if !becomes(SERVICE_STOPPED, Duration::from_secs(20)) {
        println!("ai-dlp may still be on: the service does not stop.");
        return 1;
    }
    println!("ai-dlp is off: AI traffic goes out unscanned.");
    i32::from(!ruled)
}

fn status() -> i32 {
    let running = state() == Some(SERVICE_RUNNING);
    println!(
        "{}",
        match running {
            true => "ai-dlp:   on",
            false => "ai-dlp:   OFF: AI traffic goes out unscanned (turn it on: ai-dlp on)",
        }
    );
    println!("version:  {VERSION}");
    println!("settings: {DEFAULT_CONFIG_DIR}");
    i32::from(!running)
}

fn log() -> i32 {
    let file = Path::new(DEFAULT_LOG_DIR).join("proxy.log");
    match std::fs::read(&file) {
        Ok(data) => {
            let text = String::from_utf8_lossy(&data);
            let lines: Vec<&str> = text.lines().collect();
            for line in &lines[lines.len().saturating_sub(200)..] {
                println!("{line}");
            }
            0
        }
        Err(e) => {
            eprintln!("ai-dlp: cannot read {}: {e}", file.display());
            1
        }
    }
}

// ---------------------------------------------------------------- the service

static HANDLE: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Tells Windows the service's state.
fn say(state: u32, exit: u32) {
    let handle: SERVICE_STATUS_HANDLE = HANDLE.load(Ordering::SeqCst);
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: match pending {
            true => 0,
            false => SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        },
        dwWin32ExitCode: exit,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: if pending { 30_000 } else { 0 },
    };
    // SAFETY: the handle is the one Windows gave for this service, the status a plain struct.
    unsafe {
        SetServiceStatus(handle, &status);
    }
}

unsafe extern "system" fn on_control(
    control: u32,
    _: u32,
    _: *mut core::ffi::c_void,
    _: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            say(SERVICE_STOP_PENDING, NO_ERROR);
            std::thread::spawn(|| {
                proxy::sys::run_stop_jobs();
                say(SERVICE_STOPPED, NO_ERROR);
                std::process::exit(0);
            });
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut PWSTR) {
    let name = wide(SERVICE);
    // SAFETY: the name ends with a NUL, and the handler is a function of this program.
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(on_control), std::ptr::null()) };
    if handle.is_null() {
        return;
    }
    HANDLE.store(handle, Ordering::SeqCst);
    say(SERVICE_START_PENDING, NO_ERROR);
    // Runs once the proxy answers: only then are packets turned to it.
    std::thread::spawn(|| {
        let at = (std::net::Ipv4Addr::LOCALHOST, proxy::origin::PORT).into();
        let since = Instant::now();
        while std::net::TcpStream::connect_timeout(&at, Duration::from_millis(500)).is_err() {
            if since.elapsed() > Duration::from_secs(20) {
                eprintln!("ai-dlp: the proxy does not answer");
                end(1);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        match proxy::origin::start() {
            Ok(()) => say(SERVICE_RUNNING, NO_ERROR),
            Err(why) => {
                eprintln!("ai-dlp: {why}");
                end(1);
            }
        }
    });
    let state = format!("--confdir={DEFAULT_STATE_DIR}");
    let code = commands::proxy::run(vec![state.into()]);
    end(code);
}

/// Ends without a word to Windows, which then takes it for a crash and starts it again.
fn end(code: i32) -> ! {
    std::process::exit(code.max(1))
}

/// `ai-dlp service`: only Windows' service manager runs it.
fn service() -> i32 {
    proxy::sys::log_to(&Path::new(DEFAULT_LOG_DIR).join("proxy.log"));
    let mut name = wide(SERVICE);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: the table ends with an empty entry and lives until the call returns.
    match unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
        0 => {
            eprintln!("ai-dlp: `service` is for Windows' service manager; see: ai-dlp on");
            1
        }
        _ => 0,
    }
}
