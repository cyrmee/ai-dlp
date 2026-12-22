//! `ai-dlp admin renew-ca`: 0.6.0's linux/renew-ca. Makes (or keeps) the CA for the domains
//! in /etc/ai-dlp/domains.txt, installs its certificate as /etc/ai-dlp/ca.pem and has the
//! system trust it. Prints `domains: ...` and `ca: kept` or `ca: new`. Arguments are ignored,
//! as in 0.6.0.
//!
//! /var/lib/ai-dlp belongs to the proxy's user, so the CA is made AS that user (`runuser`,
//! `ai-dlp make-ca`): root never creates, follows or reads files there, and never has the
//! private key. The certificate comes back on stdout, and nothing else of that answer is
//! used but whether the CA is new:
//! - it is checked here ([`ca::checked`]) against the domain list as root reads it, and
//!   refused (exit 1, nothing changed) unless it is exactly right;
//! - what is installed is that certificate written anew from its DER, so nothing around it
//!   reaches the trust-store tools.

use super::{ACCOUNT, AdminPaths, Owner, group_id, is_root, system_tool, user_id, write_atomic};
use crate::ca;
use crate::out::Out;
use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, fchown};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

/// How long making the CA may take: an RSA-3072 key takes seconds on a slow machine.
const MAKE_TIMEOUT: Duration = Duration::from_secs(300);

/// PATH for the programs run here: update-ca-trust and update-ca-certificates are scripts,
/// and must not find the caller's programs.
const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Why the helper stops: its exit code, after what is printed on stderr.
struct Stop(i32);

pub fn run() -> i32 {
    match renew(&AdminPaths::get()) {
        Ok(code) | Err(Stop(code)) => code,
    }
}

fn stop(line: impl std::fmt::Display) -> Stop {
    eprintln!("{line}");
    Stop(1)
}

fn failed(what: &str, e: &io::Error, path: &Path) -> Stop {
    stop(format!("ai-dlp: {what}: {}", super::error_text(e, path)))
}

fn renew(p: &AdminPaths) -> Result<i32, Stop> {
    own_state_dir(&p.state_dir)
        .map_err(|e| failed("cannot set up the folder", &e, &p.state_dir))?;
    let domains = ca::listed_domains(&p.domains).map_err(stop)?;
    if domains.is_empty() {
        return Err(stop(ca::no_domains(&p.domains)));
    }
    let answer = make_as_proxy_user(p)?;
    let cert = ca::checked(&answer, &domains).map_err(|problems| {
        for problem in problems {
            eprintln!("ai-dlp CA check failed: {problem}");
        }
        stop("Refusing to trust the certificate returned for the proxy (see above).")
    })?;
    let said = |line: &[u8]| answer.split(|&b| b == b'\n').any(|l| l == line);
    let new = said(b"ca: new");
    if !new && !said(b"ca: kept") {
        return Err(stop("ai-dlp: make-ca did not say whether the CA is new"));
    }
    let mut out = Out::stdout();
    out.line(format!("domains: {}", domains.join(" ")));
    out.line(if new { "ca: new" } else { "ca: kept" });

    // The certificate trusted until now, for the trust store to forget.
    let old = if new { fs::read(&p.ca).ok() } else { None };
    write_atomic(&p.ca, ca::to_pem(&cert).as_bytes(), 0o644, Owner::Root)
        .map_err(|e| failed("cannot write the CA certificate", &e, &p.ca))?;
    trust(p, old.filter(|pem| !pem.is_empty()))?;
    Ok(out.exit_code(0))
}

/// `install -dm700 -o ai-dlp -g ai-dlp DIR`. A link at `dir` is followed: /var/lib is
/// root's, so only root can have put it there.
fn own_state_dir(dir: &Path) -> io::Result<()> {
    let ids = (user_id(ACCOUNT)?, group_id(ACCOUNT)?);
    if !dir.is_dir() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let dir = File::open(dir)?;
    if is_root() {
        fchown(&dir, Some(ids.0), Some(ids.1))?;
    }
    dir.set_permissions(Permissions::from_mode(0o700))
}

/// What `ai-dlp make-ca DOMAINS STATE -` prints, run as the proxy's user. When it fails,
/// its messages, and its exit code.
fn make_as_proxy_user(p: &AdminPaths) -> Result<Vec<u8>, Stop> {
    let mut cmd = tool("runuser")?;
    cmd.args(["-u", ACCOUNT, "--"])
        .arg(&p.admin_exe)
        .arg("make-ca")
        .args([&p.domains, &p.state_dir])
        .arg("-");
    let ran = crate::run::capture(&mut cmd, None, MAKE_TIMEOUT)
        .map_err(|e| stop(format!("ai-dlp: cannot run runuser: {e}")))?;
    // From the proxy's user: no control characters on root's terminal.
    let said: String = String::from_utf8_lossy(&ran.stderr)
        .chars()
        .map(|c| if c.is_control() && c != '\n' { '?' } else { c })
        .collect();
    eprint!("{said}");
    match ran.status {
        Some(status) if status.success() => Ok(ran.stdout),
        Some(status) => Err(Stop(code(status))),
        None => Err(stop("ai-dlp: making the CA took too long")),
    }
}

/// Has the system trust ca.pem, and with p11-kit no longer `old`, with the tools and
/// arguments of 0.6.0.
fn trust(p: &AdminPaths, old: Option<Vec<u8>>) -> Result<(), Stop> {
    // p11-kit's trust store (Arch, Fedora), or update-ca-certificates (Debian, Ubuntu).
    if system_tool("update-ca-trust").is_some() && system_tool("trust").is_some() {
        if let Some(old) = old {
            // The tool reads it from a file; ca.pem is the new one by now.
            let file = p.config_dir.join(".ca.pem.old");
            write_atomic(&file, &old, 0o644, Owner::Root)
                .map_err(|e| failed("cannot write the old CA certificate", &e, &file))?;
            let removed = untrust(&file);
            let _ = fs::remove_file(&file);
            removed?;
        }
        untrust(&p.ca)?;
        let store: [&OsStr; 3] = ["anchor".as_ref(), "--store".as_ref(), p.ca.as_ref()];
        must(tool("trust")?.args(store))?;
        must(&mut tool("update-ca-trust")?)
    } else {
        let pem = fs::read(&p.ca).map_err(|e| failed("cannot read the CA", &e, &p.ca))?;
        let install = &p.ca_install;
        let folder = install.parent().unwrap_or(Path::new("/"));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(folder)
            .and_then(|()| write_atomic(install, &pem, 0o644, Owner::Root))
            .map_err(|e| failed("cannot install the CA certificate", &e, install))?;
        must(
            tool("update-ca-certificates")?
                .arg("--fresh")
                .stdout(Stdio::null()),
        )
    }
}

/// `trust anchor --remove FILE`, whatever comes of it: it fails when FILE is not trusted.
fn untrust(file: &Path) -> Result<(), Stop> {
    let remove: [&OsStr; 3] = ["anchor".as_ref(), "--remove".as_ref(), file.as_ref()];
    let _ = tool("trust")?.args(remove).stderr(Stdio::null()).status();
    Ok(())
}

/// The system program `name`, with no input and [`SAFE_PATH`]; exit 127 without it, as bash.
fn tool(name: &str) -> Result<Command, Stop> {
    let Some(path) = system_tool(name) else {
        eprintln!("ai-dlp: {name}: command not found");
        return Err(Stop(127));
    };
    let mut cmd = Command::new(path);
    cmd.env("PATH", SAFE_PATH).stdin(Stdio::null());
    Ok(cmd)
}

/// Runs `cmd`; its failure is the helper's, with its exit code.
fn must(cmd: &mut Command) -> Result<(), Stop> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    match cmd.status() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => {
            eprintln!("ai-dlp: {program} failed ({status}); the system may not trust the CA");
            Err(Stop(code(status)))
        }
        Err(e) => Err(stop(format!("ai-dlp: cannot run {program}: {e}"))),
    }
}

/// The exit code bash gives for `status`.
fn code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}
