//! The `ai-dlp` command-line subcommands that need no root, run against a world.
//!
//! [`Cli`] runs `$AIDLP_E2E_RUST_BIN <subcommand>` (a test harness build) with the world's
//! environment, `AIDLP_TEST_ROOT=<world>/sysroot` (every path 0.6.0 hard-codes resolves there,
//! never on the host; it holds only the links of [`SYSROOT_LINKS`] into the world), a PATH of
//! its own, HOME, TZ and LC_ALL.
//!
//! Subcommands that need root or systemd (`on`, `off`, `log`, `add-secrets`, `harvest`,
//! `reveal`, `workers`, `engine`, ...) and `test` (a live request
//! through the system proxy) are not here; the full tier covers them.
//!
//! Goldens (see [`compare_golden`]) live in `tests/e2e/golden/<name>.txt`: what 0.6.0 printed.

use crate::world::World;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// What a command printed and how it ended.
#[derive(Clone, Debug)]
pub struct CmdOut {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// What `<world>/sysroot` (`AIDLP_TEST_ROOT`) holds: links, relative and
/// inside the world, from the root helpers' fixed folders (ai-dlp's `admin::AdminPaths`) to
/// the world's own, so `admin allow-values` writes the world's allow.txt with its
/// marker.key.
pub const SYSROOT_LINKS: &[(&str, &str)] = &[
    ("etc/ai-dlp", "../../etc"),
    ("var/lib/ai-dlp", "../../../state"),
    ("var/log/ai-dlp", "../../../log"),
];

/// Makes `<root>/sysroot` with [`SYSROOT_LINKS`] (once per world), and checks that every
/// link in it resolves inside the world (`root`, canonical): nothing there may lead to the
/// host's own /etc/ai-dlp or /var/lib/ai-dlp.
fn sysroot(root: &Path) -> PathBuf {
    let sysroot = root.join("sysroot");
    // Where the root helpers keep their lock.
    std::fs::create_dir_all(sysroot.join("run")).expect("sysroot folder");
    for (link, to) in SYSROOT_LINKS {
        let link = sysroot.join(link);
        std::fs::create_dir_all(link.parent().expect("a parent")).expect("sysroot folder");
        if std::fs::symlink_metadata(&link).is_err() {
            std::os::unix::fs::symlink(to, &link).expect("sysroot link");
        }
    }
    let mut todo = vec![sysroot.clone()];
    while let Some(dir) = todo.pop() {
        for entry in std::fs::read_dir(&dir).expect("read the sysroot") {
            let path = entry.expect("sysroot entry").path();
            let meta = std::fs::symlink_metadata(&path).expect("sysroot entry");
            if meta.file_type().is_symlink() {
                let to = path.canonicalize().expect("a sysroot link resolves");
                assert!(
                    to.starts_with(root),
                    "{} leads out of the world, to {}",
                    path.display(),
                    to.display()
                );
            } else if meta.is_dir() {
                todo.push(path);
            }
        }
    }
    sysroot
}

/// Runs the `ai-dlp` subcommands against one world.
pub struct Cli {
    tool: PathBuf,
    root: PathBuf,
    harvest: PathBuf,
    env: Vec<(String, String)>,
}

impl Cli {
    pub fn new(world: &World) -> Cli {
        let paths = world.paths();
        let root = paths
            .etc
            .parent()
            .expect("world folder")
            .canonicalize()
            .expect("world folder");
        // A PATH with nothing on it but gitleaks: the tool finds no systemctl, docker, podman or
        // OCR program, so those lines do not depend on this machine's programs and units (the
        // unprivileged tier has no units). Not host-independent: the tool still reads
        // /etc/environment, the system CA bundles and (for gitleaks) the host's systemd
        // drop-in, which win over this PATH and the world's AI_DLP_GITLEAKS. The doctor test
        // leaves those lines out of its golden.
        let bin = root.join("cli-bin");
        std::fs::create_dir_all(&bin).expect("cli-bin");
        let gitleaks = world
            .env()
            .iter()
            .find(|(k, _)| k == "AI_DLP_GITLEAKS")
            .map(|(_, v)| PathBuf::from(v))
            .expect("AI_DLP_GITLEAKS");
        let link = bin.join("gitleaks");
        if !link.exists() {
            std::os::unix::fs::symlink(&gitleaks, &link).expect("gitleaks link");
        }
        let home = root.join("home");
        let mut env: Vec<(String, String)> = world.env().to_vec();
        env.retain(|(k, _)| k != "HOME");
        env.extend([
            ("PATH".into(), bin.display().to_string()),
            ("HOME".into(), home.display().to_string()),
            ("TZ".into(), "UTC".into()),
            ("LC_ALL".into(), "C.UTF-8".into()),
        ]);
        // Every path 0.6.0 hard-codes resolves in this folder, which holds only the links of
        // SYSROOT_LINKS into the world.
        let sysroot = sysroot(&root);
        env.push(("AIDLP_TEST_ROOT".into(), sysroot.display().to_string()));
        // Panics unless it is a test harness build: a packaged one ignores AIDLP_TEST_ROOT and
        // would read the host's paths.
        let tool = crate::world::rust_bin();
        Cli {
            tool,
            harvest: home.join(".config/ai-dlp/harvest.conf"),
            root,
            env,
        }
    }

    /// The world folder (`<temp>/aidlp-e2e-...`), which the output may name.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The harvest list the tool is told to read (`~/.config/ai-dlp/harvest.conf` of the
    /// world's home). It does not exist until a test writes it.
    pub fn harvest_conf(&self) -> &Path {
        &self.harvest
    }

    /// Runs `ai-dlp <args>` with no input.
    pub fn run(&self, args: &[&str]) -> CmdOut {
        self.run_with_stdin(args, "")
    }

    /// Runs `ai-dlp <args>` with `stdin` as its input.
    ///
    /// Supported: `domains`, `doctor`, `stats [--days N]`, `check-config`,
    /// `pii`, and `allow` in the tool's own form
    /// (values on stdin, `--fp HEX` arguments), written to the world's allow.txt.
    /// `doctor` is run with `--no-live`: the live test needs the system proxy and routing.
    pub fn run_with_stdin(&self, args: &[&str], stdin: &str) -> CmdOut {
        let argv: Vec<String> = match args {
            ["domains"] | ["stats", ..] | ["check-config"] | ["pii"] => {
                args.iter().map(|a| a.to_string()).collect()
            }
            ["doctor", rest @ ..] => ["doctor", "--no-live"]
                .iter()
                .chain(rest)
                .map(|a| a.to_string())
                .collect(),
            ["allow", rest @ ..] => ["admin", "allow-values"]
                .iter()
                .chain(rest)
                .map(|a| a.to_string())
                .collect(),
            _ => panic!(
                "Cli: `ai-dlp {}` is not an unprivileged command",
                args.join(" ")
            ),
        };
        let mut cmd = Command::new(&self.tool);
        cmd.args(&argv);
        self.spawn(cmd, stdin, "ai-dlp")
    }

    /// Runs `cmd` with the world's environment (and nothing else) in the world folder.
    fn spawn(&self, mut cmd: Command, stdin: &str, what: &str) -> CmdOut {
        let mut child = cmd
            .env_clear()
            .envs(self.env.iter().cloned())
            .current_dir(&self.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("run {what}: {e}"));
        let mut input = child.stdin.take().expect("stdin");
        let data = stdin.as_bytes().to_vec();
        let writer = std::thread::spawn(move || {
            let _ = input.write_all(&data);
        });
        let out = child.wait_with_output().expect("tool output");
        let _ = writer.join();
        CmdOut {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }
}

// ---- normalising and goldens ----

/// Lines about the scan engine and workers: the design drops them in the Rust version
/// (including any "left to Python" lines). Each prefix is copied from the 0.6.0 text
/// (aidlp_tool.py: scan_engine_line, doctor_checks, cmd_stats). The per-kind count lines of
/// stats ("  <n>  failed    an engine error" and the like) start with a varying count and
/// appear only after Rust-engine fallbacks, which no test here causes; the golden has none.
pub const ENGINE_LINES: &[&str] = &[
    "  PASS  scans run in",
    "  WARN  scans run in",
    "  PASS  the Rust engine declined ",
    "  WARN  the Rust engine left requests to Python",
    "  WARN  the Rust engine stopped answering",
    "Scanned by the Python engine instead of the Rust engine:",
];

/// Lines only the Rust version prints: the requests its engine alone did not scan (declined,
/// the last resort, the crash guard) and the ones the proxy refused, which both `stats` and
/// `doctor` say count once in 10 minutes; and what only this doctor looks at. Each prefix is copied from ai-dlp/src/commands
/// (`stats` and `doctor`).
pub const RUST_ONLY_LINES: &[&str] = &[
    "Not scanned by the engine alone (see the proxy's log):",
    "  declined     ",
    "  last resort  ",
    "  crash guard  ",
    "  requests refused        ",
    "  WARN  the last resort handled ",
    "  WARN  requests refused by ai-dlp in the last day: ",
    "  WARN  cannot read a file: ",
    "  FAIL  the live test's scan was incomplete (",
    "  WARN  the live test's scan could not be confirmed: ",
    "  WARN  the last harvest was not complete (",
    "  WARN  the harvested list is full: ",
    "  FAIL  container networks NOT inspected: ",
];

/// 0.6.0's team feature, which the Rust version does not have.
pub const TEAM_LINES: &[&str] = &["  SKIP  no team policy or reports configured"];

/// Lines that name the platform the commands run on: the doctor's first line, which on 0.6.0
/// is `  PASS  ai-dlp <AIDLP-VERSION> on linux, Python <VER>` (aidlp_tool.py doctor_checks). The
/// Rust version has no Python to name, so the line may differ there; on python it must match.
pub const PLATFORM_LINES: &[&str] = &["  PASS  ai-dlp "];

/// Replaces what changes from run to run or machine to machine with fixed words: the world's
/// folder (`<WORLD>`), dates, times, ports, process ids, durations, days left, the ai-dlp
/// version (`<AIDLP-VERSION>`: 0.6.0 today, the Rust version's own later), the Python version
/// and the gitleaks version and path. Tests that pin 0.6.0 check its version themselves.
pub fn normalize(text: &str, root: &Path) -> String {
    let mut text = text.to_string();
    // The temp folder may be named with or without symlinks resolved.
    let mut roots = vec![root.display().to_string()];
    if let Ok(c) = root.canonicalize() {
        roots.push(c.display().to_string());
    }
    roots.sort_by_key(|r| std::cmp::Reverse(r.len()));
    for r in roots {
        text = text.replace(&r, "<WORLD>");
    }
    text.lines()
        .map(normalize_line)
        .collect::<Vec<_>>()
        .join("\n")
        + if text.ends_with('\n') { "\n" } else { "" }
}

fn normalize_line(line: &str) -> String {
    let mut line = line.to_string();
    line = mask(&line, "<DATE>", |b, i| {
        // YYYY-MM-DD
        let pat = b"dddd-dd-dd";
        shape(b, i, pat)
    });
    line = mask(&line, "<TIME>", |b, i| shape(b, i, b"dd:dd"));
    line = mask_number_after(&line, "127.0.0.1:", "<PORT>");
    line = mask_number_after(&line, "pid ", "<PID>");
    line = mask_number_after(&line, "valid for ", "<N>");
    line = mask_number_after(&line, "Python ", "<VER>");
    // `ai-dlp 0.6.0 on linux` (doctor) and `version:  0.6.0` (status).
    line = mask_number_after(&line, "ai-dlp ", "<AIDLP-VERSION>");
    if line.starts_with("version:") {
        line = mask_number_after(&line, " ", "<AIDLP-VERSION>");
    }
    line = mask_duration(&line);
    // `gitleaks <version> (<path>)`: the version and where the program lives vary by machine.
    if let Some(at) = line.find("gitleaks ") {
        if line.ends_with(')') && line[at..].contains(" (") {
            line = format!(
                "{}gitleaks <GITLEAKS-VERSION> (<GITLEAKS-PATH>)",
                &line[..at]
            );
        }
    }
    line
}

/// Whether `b[i..]` starts with the shape `pat` (`d` stands for a digit, anything else
/// for itself).
fn shape(b: &[u8], i: usize, pat: &[u8]) -> Option<usize> {
    if i + pat.len() > b.len() {
        return None;
    }
    for (k, p) in pat.iter().enumerate() {
        let c = b[i + k];
        if (*p == b'd' && !c.is_ascii_digit()) || (*p != b'd' && c != *p) {
            return None;
        }
    }
    Some(pat.len())
}

fn mask(line: &str, with: &str, find: impl Fn(&[u8], usize) -> Option<usize>) -> String {
    let b = line.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        match find(b, i) {
            Some(n) => {
                out.push_str(with);
                i += n;
            }
            None => {
                let ch = line[i..].chars().next().expect("char");
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

/// Replaces the run of digits and dots right after `prefix` with `with`.
fn mask_number_after(line: &str, prefix: &str, with: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(at) = rest.find(prefix) {
        let (head, tail) = rest.split_at(at + prefix.len());
        let n = tail
            .bytes()
            .take_while(|c| c.is_ascii_digit() || *c == b'.')
            .count();
        out.push_str(head);
        if n > 0 && tail.as_bytes()[0].is_ascii_digit() {
            out.push_str(with);
            rest = &tail[n..];
        } else {
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

/// `12ms`, `1.5s`, `2m`: a number then a unit of time, at word end.
fn mask_duration(line: &str) -> String {
    let b = line.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit()
            && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'.'))
        {
            let mut j = i;
            while j < b.len() && (b[j].is_ascii_digit() || b[j] == b'.') {
                j += 1;
            }
            let unit = ["ms", "s", "m", "h"].into_iter().find(|u| {
                line[j..].starts_with(u)
                    && !b
                        .get(j + u.len())
                        .is_some_and(|c| c.is_ascii_alphanumeric())
            });
            if let Some(u) = unit {
                out.push_str("<DURATION>");
                i = j + u.len();
                continue;
            }
        }
        let ch = line[i..].chars().next().expect("char");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Compares `got` (already normalised) with `tests/e2e/golden/<name>.txt`.
///
/// A golden line that starts with one of `allowed_diffs` may differ or be missing, and a line
/// of `got` that starts with one may be extra; all others must match.
pub fn compare_golden(name: &str, got: &str, allowed_diffs: &[&str]) {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("golden")
        .join(format!("{name}.txt"));
    let want =
        std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
    assert!(
        same_lines(&want, got, allowed_diffs),
        "golden {name} differs\n--- golden\n{want}--- got\n{got}"
    );
}

fn same_lines(want: &str, got: &str, may_differ: &[&str]) -> bool {
    let kept = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|l| !may_differ.iter().any(|p| l.starts_with(p)))
            .map(str::to_string)
            .collect()
    };
    kept(want) == kept(got)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> String {
        normalize(s, Path::new("/tmp/aidlp-e2e-AbC123"))
    }

    #[test]
    fn world_path_dates_times() {
        assert_eq!(
            n("  CA /tmp/aidlp-e2e-AbC123/etc/ca.pem, since 2026-12-18 09:41\n"),
            "  CA <WORLD>/etc/ca.pem, since <DATE> <TIME>\n"
        );
    }

    #[test]
    fn ports_pids_days_python() {
        assert_eq!(
            n("on 127.0.0.1:41234 pid 99"),
            "on 127.0.0.1:<PORT> pid <PID>"
        );
        assert_eq!(n("valid for 3649 more day(s)"), "valid for <N> more day(s)");
        assert_eq!(n("on linux, Python 3.14.2"), "on linux, Python <VER>");
    }

    #[test]
    fn aidlp_version() {
        assert_eq!(
            n("  PASS  ai-dlp 0.6.0 on linux, Python 3.12.3"),
            "  PASS  ai-dlp <AIDLP-VERSION> on linux, Python <VER>"
        );
        assert_eq!(n("version:  0.6.0"), "version:  <AIDLP-VERSION>");
        // Only a number right after "ai-dlp ", and "version:" only at the start of a line.
        assert_eq!(
            n("ai-dlp secret list now holds 1 value(s)."),
            "ai-dlp secret list now holds 1 value(s)."
        );
        assert_eq!(n("the version: 0.6.0"), "the version: 0.6.0");
    }

    #[test]
    fn durations_only_with_units() {
        assert_eq!(n("took 12ms and 1.5s"), "took <DURATION> and <DURATION>");
        assert_eq!(n("3 requests, 100 more"), "3 requests, 100 more");
        assert_eq!(n("v0.6.0 rule x2s"), "v0.6.0 rule x2s");
    }

    #[test]
    fn gitleaks_line() {
        assert_eq!(
            n("  PASS  gitleaks 8.30.1 (/usr/bin/gitleaks)"),
            "  PASS  gitleaks <GITLEAKS-VERSION> (<GITLEAKS-PATH>)"
        );
        assert_eq!(
            n("  PASS  gitleaks (this build does not report its version) (/tmp/aidlp-e2e-AbC123/cli-bin/gitleaks)"),
            "  PASS  gitleaks <GITLEAKS-VERSION> (<GITLEAKS-PATH>)"
        );
    }

    #[test]
    fn only_allowed_lines_may_differ() {
        let want = "a\nscans run one\nb\n";
        assert!(same_lines(want, "a\nb\nscans run two\n", &["scans run"]));
        assert!(!same_lines(want, "a\nc\n", &["scans run"]));
        assert!(!same_lines(want, "a\nb\n", &[]));
    }
}
