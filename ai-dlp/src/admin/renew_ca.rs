//! `ai-dlp admin renew-ca`: 0.6.0's linux/renew-ca. Makes (or keeps) the CA for the domains
//! in /etc/ai-dlp/domains.txt, installs its certificate as /etc/ai-dlp/ca.pem and has the
//! system trust it. Prints `domains: ...` and `ca: kept` or `ca: new`. Arguments are ignored,
//! as in 0.6.0.
//!
//! /var/lib/ai-dlp belongs to the proxy's user, so the CA is made AS that user (`runuser`,
//! `ai-dlp make-ca`): root never creates, follows or reads files there, and never has the
//! private key. The certificate comes back on stdout, and nothing else of that answer is
//! used:
//! - it is checked here ([`ca::checked`]) against the domain list as root reads it, and
//!   refused (exit 1; ca.pem and the trust store stay as they are) unless it is exactly
//!   right. The signing CA in the state folder may be the new one by then, as in 0.6.0:
//!   until a renewal succeeds, listed sites can fail, and a domain just added is not
//!   inspected yet;
//! - what is installed is that certificate written anew from its DER, so nothing around it
//!   reaches the trust-store tools;
//! - it is new when it is not the one in ca.pem, whatever the account says.
//!
//! With p11-kit's trust store the old CA has to be removed by its certificate. It is kept
//! in /etc/ai-dlp/.ca.pem.old from before ca.pem is replaced until it is removed, so a run
//! that is killed in between is finished by the next one ([`finish_removal`]). The new CA is
//! stored before the old one goes: a CA that is kept is never untrusted on the way.

use super::{
    ACCOUNT, AdminPaths, Lock, Owner, group_id, is_root, status_code, system_tool, user_id,
    write_atomic,
};
use crate::ca;
use crate::out::Out;
use std::fs::{self, File, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// How long making the CA may take: an RSA-3072 key takes seconds on a slow machine. The
/// other helpers wait for the lock meanwhile, so the proxy's user must not hold it longer.
const MAKE_TIMEOUT: Duration = Duration::from_secs(60);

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
    // Everything that can be missing, before anything changes.
    let tools = Tools::find()?;
    // Held to the end, over make-ca and the trust tools too (ruling R-4.7): two renewals at
    // once would mix the signing CA of one with the ca.pem of the other. It cannot deadlock:
    // nothing run here takes the lock (make-ca, run as the proxy's user, could not even open
    // it) or inherits it, and make-ca is stopped at MAKE_TIMEOUT.
    let lock = &super::lock().map_err(Stop)?;
    let current = match File::open(&p.ca).and_then(|f| super::read_bounded(f, 1 << 20)) {
        Ok(pem) => pem,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(failed("cannot read the CA certificate", &e, &p.ca)),
    };
    if let Tools::P11 { .. } = tools {
        finish_removal(p, &tools, &current)?;
    }
    own_state_dir(&p.state_dir)
        .map_err(|e| failed("cannot set up the folder", &e, &p.state_dir))?;
    let domains = ca::listed_domains(&p.domains).map_err(stop)?;
    if domains.is_empty() {
        return Err(stop(ca::no_domains(&p.domains)));
    }
    let answer = make_as_proxy_user(p, &tools)?;
    let cert = ca::checked(&answer, &domains).map_err(|problems| {
        for problem in problems {
            eprintln!("ai-dlp CA check failed: {problem}");
        }
        stop("Refusing to trust the certificate returned for the proxy (see above).")
    })?;
    let pem = ca::to_pem(&cert);
    let old = ca::ours(&current);
    let new = old.as_ref() != Some(&cert);
    let mut out = Out::stdout();
    out.line(format!("domains: {}", domains.join(" ")));
    out.line(if new { "ca: new" } else { "ca: kept" });

    let mut remove_old = false;
    if new && let Tools::P11 { .. } = tools {
        match &old {
            Some(old) => {
                let file = old_ca(p);
                write_atomic(lock, &file, ca::to_pem(old).as_bytes(), 0o644, Owner::Root)
                    .map_err(|e| failed("cannot write the old CA certificate", &e, &file))?;
                remove_old = true;
            }
            None if !current.is_empty() => not_ours(&p.ca),
            None => {}
        }
    }
    write_atomic(lock, &p.ca, pem.as_bytes(), 0o644, Owner::Root)
        .map_err(|e| failed("cannot write the CA certificate", &e, &p.ca))?;
    tools.trust(lock, p, &pem)?;
    if remove_old {
        remove(p, &tools)?;
    }
    Ok(out.exit_code(0))
}

/// The old CA's certificate, while it is still to be removed from p11-kit's trust store.
fn old_ca(p: &AdminPaths) -> PathBuf {
    p.config_dir.join(".ca.pem.old")
}

/// Removes the old CA a run that was cut short left behind. When it is still the `current`
/// one (that run never replaced ca.pem) it is the one in use, and stays trusted: this run
/// removes it if it replaces it.
fn finish_removal(p: &AdminPaths, tools: &Tools, current: &[u8]) -> Result<(), Stop> {
    let file = old_ca(p);
    let left = match super::read_private(&file, 1 << 20) {
        Ok(pem) => ca::ours(&pem),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => None,
    };
    match left {
        Some(old) if Some(&old) != ca::ours(current).as_ref() => return remove(p, tools),
        Some(_) => {}
        None => not_ours(&file),
    }
    fs::remove_file(&file).map_err(|e| failed("cannot remove the file", &e, &file))
}

/// Has p11-kit forget the CA in [`old_ca`]; the file goes only once that is done.
fn remove(p: &AdminPaths, tools: &Tools) -> Result<(), Stop> {
    let file = old_ca(p);
    tools.untrust(&file)?;
    fs::remove_file(&file).map_err(|e| failed("cannot remove the file", &e, &file))
}

fn not_ours(file: &Path) {
    eprintln!(
        "ai-dlp: {} is not an ai-dlp CA; it is not removed from the system's trust store",
        file.display()
    );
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
fn make_as_proxy_user(p: &AdminPaths, tools: &Tools) -> Result<Vec<u8>, Stop> {
    let mut cmd = command(tools.runuser());
    cmd.args(["-u", ACCOUNT, "--"])
        .arg(&p.admin_exe)
        .arg("make-ca")
        .args([&p.domains, &p.state_dir])
        .arg("-");
    let ran = crate::run::capture_apart(&mut cmd, MAKE_TIMEOUT, crate::run::CAPTURE_LIMIT)
        .map_err(|e| stop(format!("ai-dlp: cannot run runuser: {e}")))?;
    // From the proxy's user: no control characters on root's terminal.
    let said: String = String::from_utf8_lossy(&ran.stderr)
        .chars()
        .map(|c| if c.is_control() && c != '\n' { '?' } else { c })
        .collect();
    eprint!("{said}");
    match ran.status {
        Some(status) if status.success() => Ok(ran.stdout),
        Some(status) => Err(Stop(status_code(status))),
        None if ran.truncated => Err(stop("ai-dlp: making the CA printed too much")),
        None => Err(stop("ai-dlp: making the CA took too long")),
    }
}

/// The system programs a renewal runs.
enum Tools {
    /// p11-kit's trust store (Arch, Fedora).
    P11 {
        runuser: PathBuf,
        trust: PathBuf,
        update: PathBuf,
    },
    /// update-ca-certificates (Debian, Ubuntu).
    Debian { runuser: PathBuf, update: PathBuf },
}

impl Tools {
    /// The programs, or exit 127 for one that is missing, as bash.
    fn find() -> Result<Tools, Stop> {
        let need = |name: &str| {
            system_tool(name).ok_or_else(|| {
                eprintln!("ai-dlp: {name}: command not found");
                Stop(127)
            })
        };
        let runuser = need("runuser")?;
        match (system_tool("trust"), system_tool("update-ca-trust")) {
            (Some(trust), Some(update)) => Ok(Tools::P11 {
                runuser,
                trust,
                update,
            }),
            _ => Ok(Tools::Debian {
                runuser,
                update: need("update-ca-certificates")?,
            }),
        }
    }

    fn runuser(&self) -> &Path {
        match self {
            Tools::P11 { runuser, .. } | Tools::Debian { runuser, .. } => runuser,
        }
    }

    /// Has the system trust the CA in ca.pem, whose text is `pem`. One that is trusted
    /// already stays so throughout (p11-kit takes it a second time without a second copy).
    fn trust(&self, lock: &Lock, p: &AdminPaths, pem: &str) -> Result<(), Stop> {
        match self {
            Tools::P11 { trust, update, .. } => {
                must(command(trust).args(["anchor", "--store"]).arg(&p.ca))?;
                must(&mut command(update))
            }
            Tools::Debian { update, .. } => {
                let install = &p.ca_install;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o755)
                    .create(install.parent().unwrap_or(Path::new("/")))
                    .and_then(|()| write_atomic(lock, install, pem.as_bytes(), 0o644, Owner::Root))
                    .map_err(|e| failed("cannot install the CA certificate", &e, install))?;
                must(command(update).arg("--fresh").stdout(Stdio::null()))
            }
        }
    }

    /// Has p11-kit no longer trust the certificate in `file`: that one alone, and no error
    /// when it is not there. (update-ca-certificates has one file, which `trust` replaces.)
    fn untrust(&self, file: &Path) -> Result<(), Stop> {
        let Tools::P11 { trust, update, .. } = self else {
            return Ok(());
        };
        must(command(trust).args(["anchor", "--remove"]).arg(file))?;
        must(&mut command(update))
    }
}

/// `program`, with no input and [`SAFE_PATH`].
fn command(program: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env("PATH", SAFE_PATH).stdin(Stdio::null());
    cmd
}

/// Runs `cmd`; its failure is the helper's, with its exit code.
fn must(cmd: &mut Command) -> Result<(), Stop> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    match cmd.status() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => {
            eprintln!(
                "ai-dlp: {program} failed ({status}); run it again: the system may not trust the CA yet"
            );
            Err(Stop(status_code(status)))
        }
        Err(e) => Err(stop(format!("ai-dlp: cannot run {program}: {e}"))),
    }
}
