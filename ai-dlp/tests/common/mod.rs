//! The one way an ai-dlp command test runs a command (as the proxy's R-3.10 helper): every
//! path it may read or write is the test's own scratch folder, never the host's /etc/ai-dlp,
//! /var/lib/ai-dlp, /var/log/ai-dlp, home folder or system programs.
//!
//! - [`Sandbox`] is a scratch folder (removed when dropped, however the test ends: R-3.15),
//!   with the environment a command runs in: [`Sandbox::env`], every variable of
//!   [`SET_VARS`] pointed at the folder, nothing inherited (the child's environment is
//!   cleared first).
//! - `drift_every_variable_is_set_by_the_sandbox` (tests/dispatch.rs) fails when the code
//!   reads a variable [`SET_VARS`] does not list.
//! - [`Sandbox::fake`] puts a program that records its arguments on the sandbox's PATH.
//! - The test root (`<sandbox>/sysroot`) holds only [`SYSROOT_LINKS`], into the sandbox,
//!   and `usr/bin/ai-dlp`, this build: the program the user commands elevate.
//! - [`run_on_pty`] runs a command with its stdin or stdout on a terminal (`openpty`).
//! - [`Sandbox::python`] runs this checkout's core/*.py (the 0.6.0 reference) with
//!   `/usr/bin/python3 -I` in the same environment.
#![allow(dead_code)]

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The Python 0.6.0's tools run with on this machine (`-I`: no user site, no PYTHON*).
pub const PYTHON: &str = "/usr/bin/python3";

/// Every variable the sandbox sets, and where it points (relative to the sandbox folder,
/// `=` for a fixed value). A child sees these and nothing else.
pub const SET_VARS: &[(&str, &str)] = &[
    // 0.6.0's paths (core/ai_dlp.py, proxy/src/config.rs).
    ("AI_DLP_CONFIG_DIR", "etc"),
    ("AI_DLP_STATE_DIR", "state"),
    ("AI_DLP_LOG_DIR", "log"),
    ("AI_DLP_DOMAINS", "etc/domains.txt"),
    ("AI_DLP_SECRETS", "etc/secrets.txt"),
    ("AI_DLP_HARVESTED", "etc/harvested.txt"),
    ("AI_DLP_ALLOW", "etc/allow.txt"),
    ("AI_DLP_OPTIONS", "etc/options.conf"),
    ("AI_DLP_GITLEAKS_CONFIG", "etc/gitleaks.toml"),
    // 0.6.0's team feature, which this version does not have: a folder that is not there,
    // so its Python never reads the host's.
    ("AI_DLP_POLICY_DIR", "no-policy"),
    ("AI_DLP_CA", "etc/ca.pem"),
    ("AI_DLP_EVENTS", "log/events.jsonl"),
    ("AI_DLP_REQUESTS_DIR", "log/requests"),
    ("AI_DLP_GITLEAKS", "bin/gitleaks"),
    // An empty folder: Python never loads the host's compiled scan engine.
    ("AI_DLP_LIB_DIR", "lib"),
    // 0.6.0's defaults, set so the host's values never reach a child.
    ("AI_DLP_MARKER_IDS", "=1"),
    ("AI_DLP_MAX_CONNECTIONS", "=4096"),
    ("AI_DLP_REQUESTS_UID", "=-1"),
    ("AI_DLP_KEEP_REQUESTS", "=0"),
    // The proxy's scan deadline (test harness builds), at 0.6.0's WORKER_TIMEOUT.
    ("AIDLP_TEST_WORKER_TIMEOUT", "=360"),
    // The proxy's socket tables (test harness builds): a folder with none, so no account.
    ("AIDLP_TEST_PROC_NET", "proc-net"),
    // Where a test harness build resolves the paths 0.6.0 hard-codes (/etc/ai-dlp/...,
    // /usr/bin/systemctl, ...).
    ("AIDLP_TEST_ROOT", "sysroot"),
    // The user's own folders.
    ("HOME", "home"),
    ("XDG_CONFIG_HOME", "home/.config"),
    ("XDG_CACHE_HOME", "home/.cache"),
    ("PASSWORD_STORE_DIR", "home/.password-store"),
    // A test harness build's report of the environment `ai-dlp admin` read: off.
    ("AIDLP_TEST_ENV_READS", "="),
    // Its state folder: not there either.
    ("STATE_DIRECTORY", "no-team-state"),
    // The commands' own HTTPS requests (src/net.rs) go to a closed port of this machine
    // until a test names its own proxy, and trust no CA but the test's. The same for
    // Python's urllib.
    ("https_proxy", "=http://127.0.0.1:1"),
    ("HTTPS_PROXY", "=http://127.0.0.1:1"),
    ("no_proxy", "="),
    ("NO_PROXY", "="),
    ("SSL_CERT_FILE", "etc/system-ca.pem"),
    ("SSL_CERT_DIR", "etc/system-ca"),
    // The unlisted site of `ai-dlp test` (test harness builds): the same closed port.
    ("AIDLP_TEST_PASSTHROUGH", "=127.0.0.1:1"),
    // The seconds its Claude Code check waits (test harness builds), at 0.6.0's.
    ("AIDLP_TEST_CLAUDE_TIMEOUT", "=120"),
    // `ai-dlp doctor` compares it with the CA's path: empty is as not set.
    ("NODE_EXTRA_CA_CERTS", "="),
    ("TMPDIR", "tmp"),
    // Only the fakes: no host program is ever found on PATH.
    ("PATH", "bin"),
    ("TZ", "=UTC"),
    // The C library's own default (ai-dlp admin removes TZDIR; the host's never reaches a
    // child).
    ("TZDIR", "=/usr/share/zoneinfo"),
    ("LC_ALL", "=C.UTF-8"),
];

/// The links in `<sandbox>/sysroot` (the test root) to the sandbox's folders, so the admin
/// helpers' fixed paths (/etc/ai-dlp, /var/lib/ai-dlp, ...) are the files the user commands
/// read through [`SET_VARS`].
pub const SYSROOT_LINKS: &[(&str, &str)] = &[
    ("etc/ai-dlp", "../../etc"),
    ("var/lib/ai-dlp", "../../../state"),
    ("var/log/ai-dlp", "../../../log"),
];

/// The names in [`SET_VARS`].
pub fn set_var_names() -> impl Iterator<Item = &'static str> {
    SET_VARS.iter().map(|(name, _)| *name)
}

/// What a command printed and how it ended.
#[derive(Debug)]
pub struct Ran {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Ran {
    pub fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// A test's scratch folder and the environment its commands run in.
pub struct Sandbox(tempfile::TempDir);

impl Sandbox {
    /// A new sandbox in this crate's target tmp folder (never /tmp), with every folder of
    /// [`SET_VARS`] made (the files are not).
    pub fn new(name: &str) -> Sandbox {
        let dir = tempfile::Builder::new()
            .prefix(&format!("{name}-"))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("make a sandbox folder");
        let sandbox = Sandbox(dir);
        for folder in [
            "etc",
            "state",
            "log",
            "lib",
            "proc-net",
            "sysroot/run",
            "home/.config",
            "home/.cache",
            "tmp",
            "bin",
            "fakes",
        ] {
            std::fs::create_dir_all(sandbox.root().join(folder)).expect("sandbox folder");
        }
        // The admin helpers' fixed paths (`aidlp_cli::admin::AdminPaths`) under the test
        // root: links to the sandbox's own folders (relative, so they stay inside it), and
        // the program the user commands elevate (`<root>/usr/bin/ai-dlp`, this build).
        for (link, to) in SYSROOT_LINKS {
            let link = sandbox.path(&format!("sysroot/{link}"));
            std::fs::create_dir_all(link.parent().expect("a parent")).expect("sysroot folder");
            std::os::unix::fs::symlink(to, &link).expect("sysroot link");
        }
        let exe = sandbox.path("sysroot/usr/bin/ai-dlp");
        std::fs::create_dir_all(exe.parent().expect("a parent")).expect("sysroot folder");
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_ai-dlp"), &exe).expect("sysroot ai-dlp");
        sandbox
    }

    pub fn root(&self) -> &Path {
        self.0.path()
    }

    /// `<sandbox>/<rel>`.
    pub fn path(&self, rel: &str) -> PathBuf {
        self.root().join(rel)
    }

    /// The config folder (`AI_DLP_CONFIG_DIR`).
    pub fn etc(&self) -> PathBuf {
        self.path("etc")
    }

    /// Writes `<sandbox>/<rel>`, making its folder.
    pub fn write(&self, rel: &str, data: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path(rel);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("make folder");
        std::fs::write(&path, data).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
        path
    }

    /// The environment of every command: [`SET_VARS`] under this sandbox.
    pub fn env(&self) -> Vec<(&'static str, OsString)> {
        SET_VARS
            .iter()
            .map(|(name, to)| {
                let value = match to.strip_prefix('=') {
                    Some(fixed) => OsString::from(fixed),
                    None => self.path(to).into_os_string(),
                };
                (*name, value)
            })
            .collect()
    }

    /// `program` with the sandbox's environment and nothing else, run in the sandbox.
    pub fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut cmd = Command::new(program);
        cmd.env_clear()
            .envs(self.env())
            .current_dir(self.root())
            .stdin(Stdio::null());
        cmd
    }

    /// `ai-dlp <args>` (this crate's binary) in the sandbox.
    pub fn ai_dlp(&self, args: &[&str]) -> Command {
        let mut cmd = self.command(env!("CARGO_BIN_EXE_ai-dlp"));
        cmd.args(args);
        cmd
    }

    /// Runs `ai-dlp <args>` with no input.
    pub fn run(&self, args: &[&str]) -> Ran {
        run(self.ai_dlp(args), None)
    }

    /// Runs `ai-dlp <args>` with `stdin` as its input.
    pub fn run_with_stdin(&self, args: &[&str], stdin: &[u8]) -> Ran {
        run(self.ai_dlp(args), Some(stdin))
    }

    /// `/usr/bin/python3 -I -B <checkout>/core/<script> <args>` in the sandbox (`-B`: no
    /// __pycache__ written into the checkout).
    pub fn python(&self, script: &str, args: &[&OsString]) -> Command {
        let mut cmd = self.command(PYTHON);
        cmd.args(["-I", "-B"])
            .arg(checkout().join("core").join(script))
            .args(args);
        cmd
    }

    /// Runs [`Sandbox::python`].
    pub fn run_python(&self, script: &str, args: &[&OsString]) -> Ran {
        run(self.python(script, args), None)
    }

    /// `/usr/bin/python3 -I -B -c <code> <args>` in the sandbox, with this checkout's core/
    /// first on `sys.path` (`import ai_dlp` is 0.6.0's module).
    pub fn python_code(&self, code: &str, args: &[&std::ffi::OsStr]) -> Command {
        let core = checkout().join("core");
        let code = format!(
            "import sys; sys.path.insert(0, {:?})\n{code}",
            core.display().to_string()
        );
        let mut cmd = self.command(PYTHON);
        cmd.args(["-I", "-B", "-c", &code]).args(args);
        cmd
    }

    /// A CA from 0.6.0's own maker (core/make_ca.py) for the domains.txt text `domains`,
    /// its certificate written to `out` (`name` keeps its scratch files apart).
    pub fn make_ca(&self, name: &str, domains: &str, out: &Path) {
        let list = self.write(&format!("ca-{name}/domains.txt"), domains);
        let state = self.path(&format!("ca-{name}/state"));
        std::fs::create_dir_all(&state).expect("CA state folder");
        let made = self.run_python(
            "make_ca.py",
            &[
                &list.into_os_string(),
                &state.into_os_string(),
                &out.as_os_str().to_os_string(),
            ],
        );
        assert_eq!(
            made.code,
            0,
            "make_ca.py: {}{}",
            made.stdout(),
            made.stderr()
        );
    }

    /// A program `name` on the sandbox's PATH that appends its arguments, one line per run
    /// (each argument followed by a NUL), to `<sandbox>/fakes/<name>.log`, then runs
    /// `script` (bash) with them.
    pub fn fake(&self, name: &str, script: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let log = self.path(&format!("fakes/{name}.log"));
        let body = format!(
            "#!/bin/bash\n{{ for a in \"$@\"; do printf '%s\\0' \"$a\"; done; echo; }} >> '{}'\n{script}\n",
            log.display()
        );
        let path = self.write(&format!("bin/{name}"), body);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        no_writer_left(&path);
        path
    }

    /// The argument lists `fake(name)` was run with, in order.
    pub fn fake_calls(&self, name: &str) -> Vec<Vec<String>> {
        let log = self.path(&format!("fakes/{name}.log"));
        let text = std::fs::read_to_string(log).unwrap_or_default();
        text.lines()
            .map(|line| {
                line.split('\0')
                    .filter(|a| !a.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .collect()
    }
}

/// Waits until no process has `path` open for writing. A program another test thread starts just
/// then holds a copy of this process's open files until its own exec, and a script that is open
/// for writing anywhere cannot be run (ETXTBSY). A read lease is given only without writers.
fn no_writer_left(path: &Path) {
    use std::os::fd::AsRawFd;
    let file = std::fs::File::open(path).expect("open the fake");
    for _ in 0..500 {
        // SAFETY: the descriptor is open for the call; F_SETLEASE takes an integer.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, libc::F_RDLCK) } == 0 {
            // Closing the file gives the lease back.
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("{} stays open for writing", path.display());
}

/// The variable that makes a test harness build's `ai-dlp admin` report, as its last line
/// on stderr, every environment variable it read through `env::var`.
pub const ENV_READS_VAR: &str = "AIDLP_TEST_ENV_READS";

/// How that report line starts; the names follow, sorted, separated by spaces.
pub const ENV_READS_PREFIX: &str = "ai-dlp test harness: environment read:";

/// Every variable a root helper may read: the test root (a harness build's only path
/// source) and TZ (only to drop one that names a file). Nothing else, ever.
pub const ADMIN_ENV_READS: &[&str] = &["AIDLP_TEST_ROOT", "TZ"];

/// Runs `cmd` (an `ai-dlp admin ...` of a test harness build) with the report of
/// environment reads on; returns what it printed, without the report line, and the names
/// it read.
pub fn run_admin_reporting_env(mut cmd: Command, stdin: Option<&[u8]>) -> (Ran, Vec<String>) {
    cmd.env(ENV_READS_VAR, "1");
    let mut ran = run(cmd, stdin);
    let err = ran.stderr();
    let (rest, report) = match err.trim_end_matches('\n').rsplit_once('\n') {
        Some((rest, last)) => (format!("{rest}\n"), last.to_string()),
        None => (String::new(), err.trim_end_matches('\n').to_string()),
    };
    let names = report
        .strip_prefix(ENV_READS_PREFIX)
        .unwrap_or_else(|| panic!("no report of environment reads on stderr: {err}"))
        .split_whitespace()
        .map(str::to_string)
        .collect();
    ran.stderr = rest.into_bytes();
    (ran, names)
}

/// [`run_admin_reporting_env`], checking that the helper read exactly [`ADMIN_ENV_READS`]:
/// one line in a helper's test pins that it takes nothing else from the environment.
pub fn run_admin_checking_env(cmd: Command, stdin: Option<&[u8]>) -> Ran {
    let (ran, names) = run_admin_reporting_env(cmd, stdin);
    assert_eq!(
        names,
        ADMIN_ENV_READS,
        "the helper read other variables (stderr: {})",
        ran.stderr()
    );
    ran
}

/// Which stream of a command [`run_on_pty`] puts on a terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnPty {
    Stdin,
    Stdout,
}

/// Runs `cmd` with its stdin or its stdout on a new pseudo-terminal (`openpty`), and
/// collects what it printed. The other streams are pipes; stdin gets no input either way.
/// What the command writes to a terminal stdout is read from the master side, with the
/// terminal's `\r\n` line ends turned back into `\n`.
pub fn run_on_pty(mut cmd: Command, on: OnPty) -> Ran {
    use std::io::Read;
    use std::os::fd::{FromRawFd, OwnedFd};
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty writes the two descriptors it opens into `master` and `slave`; the
    // name, termios and window size arguments may be null.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
    // SAFETY: both descriptors were just opened by openpty and are owned by nothing else.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    match on {
        OnPty::Stdin => cmd.stdin(Stdio::from(slave)).stdout(Stdio::piped()),
        OnPty::Stdout => cmd.stdin(Stdio::null()).stdout(Stdio::from(slave)),
    };
    cmd.stderr(Stdio::piped());
    let child = cmd.spawn().unwrap_or_else(|e| panic!("run {cmd:?}: {e}"));
    // The parent's copy of the terminal side goes with `cmd`: once the command ends, a read
    // of the master side ends (EIO) instead of waiting for more.
    drop(cmd);
    let reader = (on == OnPty::Stdout).then(|| {
        let mut master = std::fs::File::from(master.try_clone().expect("dup the master"));
        std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = master.read(&mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            got
        })
    });
    let out = child.wait_with_output().expect("command output");
    let stdout = match reader {
        Some(reader) => {
            let raw = reader.join().expect("the terminal reader");
            let mut out = Vec::with_capacity(raw.len());
            for (i, &b) in raw.iter().enumerate() {
                if !(b == b'\r' && raw.get(i + 1) == Some(&b'\n')) {
                    out.push(b);
                }
            }
            out
        }
        None => out.stdout,
    };
    drop(master);
    Ran {
        code: out.status.code().unwrap_or(-1),
        stdout,
        stderr: out.stderr,
    }
}

/// Gives the program `cmd` starts at most `bytes` of address space (`RLIMIT_AS`).
pub fn limit_address_space(cmd: &mut Command, bytes: libc::rlim_t) {
    use std::os::unix::process::CommandExt;
    let limit = libc::rlimit {
        rlim_cur: bytes,
        rlim_max: bytes,
    };
    // SAFETY: the closure runs in the child between fork and exec and calls only setrlimit,
    // which is async-signal-safe, with a value it owns.
    unsafe {
        cmd.pre_exec(move || match libc::setrlimit(libc::RLIMIT_AS, &limit) {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        });
    }
}

/// The checkout this crate is in.
pub fn checkout() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("checkout")
        .to_path_buf()
}

/// Runs `cmd`, feeding it `stdin`, and collects what it printed.
pub fn run(mut cmd: Command, stdin: Option<&[u8]>) -> Ran {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap_or_else(|e| panic!("run {cmd:?}: {e}"));
    let writer = stdin.map(|data| {
        let mut input = child.stdin.take().expect("stdin");
        let data = data.to_vec();
        std::thread::spawn(move || {
            let _ = input.write_all(&data);
        })
    });
    let out = child.wait_with_output().expect("command output");
    if let Some(writer) = writer {
        let _ = writer.join();
    }
    Ran {
        code: out.status.code().unwrap_or(-1),
        stdout: out.stdout,
        stderr: out.stderr,
    }
}
