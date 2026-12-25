//! ai-dlp on Windows: the service `ai-dlp` (the proxy, and the turning of packets to it), and the
//! commands `on`, `off`, `status`, `log` and `doctor`. The others are the same as elsewhere
//! (../lib.rs); what they change in C:\ProgramData\ai-dlp, an administrator writes, whom Windows
//! asks for (elevate.rs).
//!
//! The service runs as SYSTEM, which the packet driver asks for. When it is stopped, or dies,
//! nothing turns the packets: AI traffic then goes out unscanned. Windows starts it again at
//! once. While ai-dlp is on, two rules of Windows' firewall refuse what would go past it: QUIC,
//! and HTTPS over IPv6 (apps then use IPv4).

#[path = "harvest.rs"]
pub mod harvest;

use crate::commands;
use crate::elevate;
use crate::paths::UserPaths;
use aidlp_scan::VERSION;
use proxy::config::{DEFAULT_CONFIG_DIR, DEFAULT_LOG_DIR, DEFAULT_STATE_DIR};
use rustls::pki_types::CertificateDer;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicPtr, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
use windows_sys::Win32::Security::Cryptography::{
    CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_LOCAL_MACHINE,
    CertCloseStore, CertEnumCertificatesInStore, CertOpenStore,
};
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
/// The scheduled task that scans for secret values (windows/install.ps1).
const HARVEST_TASK: &str = "ai-dlp harvest";

/// The commands that are Windows' own; None for one that is the same everywhere.
pub fn run(command: &str, rest: &[OsString]) -> Option<i32> {
    Some(match command {
        "elevated" => elevate::elevated(rest),
        "service" => service(),
        "harvest-task" => harvest_task(),
        "on" => as_admin("turn-on"),
        "off" => as_admin("firewall-down"),
        "status" => status(),
        "doctor" => doctor(),
        "log" => log(),
        "containers" => {
            eprintln!("ai-dlp: `containers` is for Linux");
            2
        }
        _ => return None,
    })
}

fn as_admin(helper: &str) -> i32 {
    let argv = elevate::admin_argv(helper, &[]);
    let argv: Vec<&OsStr> = argv.iter().map(OsString::as_os_str).collect();
    elevate::exit_code(elevate::elevate(&argv, None, elevate::Tty::Stdin))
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

/// `admin turn-on`
pub fn on() -> i32 {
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

/// `admin firewall-down`
pub fn off() -> i32 {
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

fn doctor() -> i32 {
    let paths = UserPaths::from_process_env();
    let parts = [
        status(),
        commands::config::check_config(&paths),
        commands::selftest::run(&paths, &[]),
    ];
    i32::from(parts.iter().any(|code| *code != 0))
}

// ---------------------------------------------------------------- for the shared commands

/// The states of the service, which is the proxy and the routing in one, in systemd's words; None
/// when ai-dlp is not installed.
pub fn states(_: &UserPaths) -> Option<[String; 2]> {
    let state = state()?;
    let word = |on: bool| if on { "active" } else { "inactive" }.to_string();
    let on = state == SERVICE_RUNNING;
    Some([word(on), word(on)])
}

/// The certificates of the machine's store of trusted roots.
pub fn trusted_roots() -> Vec<CertificateDer<'static>> {
    let mut found = Vec::new();
    let name = elevate::wide("ROOT");
    // SAFETY: the name ends with a NUL. Each certificate is read before the next one is asked
    // for, which frees it; the store is closed at the end.
    unsafe {
        let store = CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG,
            name.as_ptr().cast(),
        );
        if store.is_null() {
            return found;
        }
        let mut cert = CertEnumCertificatesInStore(store, std::ptr::null());
        while !cert.is_null() {
            let der =
                std::slice::from_raw_parts((*cert).pbCertEncoded, (*cert).cbCertEncoded as usize);
            found.push(CertificateDer::from(der.to_vec()));
            cert = CertEnumCertificatesInStore(store, cert);
        }
        CertCloseStore(store, 0);
    }
    found
}

pub fn ca_is_trusted(paths: &UserPaths) -> bool {
    let ours = std::fs::read(&paths.ca)
        .ok()
        .and_then(|pem| crate::ca::ours(&pem));
    ours.is_some_and(|ours| trusted_roots().contains(&ours))
}

/// The name of the program whose connection has the local port `port`.
pub fn program_at(port: u16) -> Option<String> {
    let program = proxy::program_at(port)?;
    Some(program.file_stem()?.to_string_lossy().into_owned())
}

/// `admin renew-ca`: install.ps1 makes the certificate and has Windows trust it.
pub fn renew_ca() -> i32 {
    let script = std::env::current_exe().map(|exe| exe.with_file_name("install.ps1"));
    let script = script.unwrap_or_default().to_string_lossy().into_owned();
    let args = [
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        &script,
        "-CertificateOnly",
    ];
    let (ok, said) = system(r"WindowsPowerShell\v1.0\powershell.exe", &args);
    println!("{said}");
    i32::from(!ok)
}

/// Lets the account `sid` read the stored requests, which are its own (windows/install.ps1 makes
/// the folder, for administrators alone).
pub fn share_requests_with(sid: &str) {
    let folder = Path::new(DEFAULT_LOG_DIR).join("requests");
    let grant = format!("*{sid}:(OI)(CI)RX");
    system("icacls.exe", &[&folder.to_string_lossy(), "/grant", &grant]);
}

/// The scan's own log: a scheduled task has nobody to tell.
fn harvest_log() -> PathBuf {
    Path::new(DEFAULT_LOG_DIR).join("harvest.log")
}

/// `admin harvest-now`: runs the scheduled task, which alone can start the scan as the user, and
/// prints what it says.
pub fn harvest_now() -> i32 {
    let log = harvest_log();
    let _ = std::fs::remove_file(&log);
    let (ok, why) = system("schtasks.exe", &["/run", "/tn", HARVEST_TASK]);
    if !ok {
        eprintln!("ai-dlp: the scan could not be started: {why}");
        return 1;
    }
    let since = Instant::now();
    while since.elapsed() < Duration::from_secs(15 * 60) {
        std::thread::sleep(Duration::from_millis(200));
        // It is written whole, at the end.
        if let Ok(said) = std::fs::read_to_string(&log) {
            print!("{said}");
            return i32::from(said.contains("ai-dlp:"));
        }
    }
    eprintln!("ai-dlp: the scan does not end");
    1
}

/// `ai-dlp harvest-task`, which the scheduled task runs: `admin harvest`, with its words kept.
pub fn harvest_task() -> i32 {
    let ran = std::env::current_exe().and_then(|exe| {
        let mut cmd = Command::new(exe);
        cmd.args(["admin", "harvest"]);
        crate::run::capture(&mut cmd, None, Duration::from_secs(16 * 60))
    });
    let (code, said) = match ran {
        Ok(ran) => (ran.code().unwrap_or(1), [ran.stderr, ran.stdout].concat()),
        Err(e) => (1, format!("ai-dlp: harvest: {e}\n").into_bytes()),
    };
    let tmp = harvest_log().with_extension("tmp");
    let _ = std::fs::write(&tmp, said).and_then(|()| std::fs::rename(&tmp, harvest_log()));
    code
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
    keep_requests();
    let state = format!("--confdir={DEFAULT_STATE_DIR}");
    let code = commands::proxy::run(vec![state.into()]);
    end(code);
}

/// Keeps the last requests of ai-dlp's user (redacted), for the desktop app to show: the account in
/// the file `owner`, which the first scan or the installer wrote.
fn keep_requests() {
    let owner = std::fs::read_to_string(Path::new(DEFAULT_CONFIG_DIR).join("owner"));
    let number = owner.ok().and_then(|sid| proxy::number_of_text(sid.trim()));
    if let Some(number) = number {
        // SAFETY: the threads that run by now do not read the environment.
        unsafe {
            std::env::set_var("AI_DLP_REQUESTS_UID", number.to_string());
            std::env::set_var("AI_DLP_KEEP_REQUESTS", "50");
        }
    }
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
