//! Running a root helper from a user command, as 0.6.0's wrapper does (linux/ai-dlp:
//! `elevate() { if [[ -t 0 ]] && command -v sudo >/dev/null; then sudo "$@"; else pkexec "$@"; fi; }`).
//!
//! - Root runs it as it is.
//! - `sudo` (found on PATH) when the stream [`Tty`] names is a terminal, so it can ask for
//!   the password there; else `pkexec` (found on PATH), which asks in a window.
//! - The program runs in this process's process group, in the foreground, with this
//!   process's terminal, stdout and stderr: never through [`crate::run::capture`], which
//!   puts its program in a group of its own (sudo could not prompt from there).
//! - A helper is `ADMIN_EXE admin <name> ...` ([`admin_argv`]): `/usr/bin/ai-dlp`, under the
//!   test root in a test harness build. Other programs (`systemctl ...`) are elevated by the
//!   argv 0.6.0 gives.

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};

/// The stream whose being a terminal picks sudo: stdin for the wrapper's commands, stdout
/// for linux/ai-dlp-secrets (`add-secrets`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tty {
    Stdin,
    Stdout,
}

/// `[ADMIN_EXE, "admin", name, rest...]`.
pub fn admin_argv(name: &str, rest: &[OsString]) -> Vec<OsString> {
    let mut argv = vec![
        crate::admin::AdminPaths::get().admin_exe.into_os_string(),
        OsString::from("admin"),
        OsString::from(name),
    ];
    argv.extend(rest.iter().cloned());
    argv
}

/// Runs `args` (a program and its arguments) as root through sudo or pkexec, and waits for
/// it. With `input`, the program's stdin is a pipe that gets it; without, it reads this
/// process's stdin.
pub fn elevate(args: &[&OsStr], input: Option<&[u8]>, sudo_if: Tty) -> io::Result<ExitStatus> {
    let fd = match sudo_if {
        Tty::Stdin => 0,
        Tty::Stdout => 1,
    };
    // SAFETY: isatty only looks at the descriptor.
    let tty = unsafe { libc::isatty(fd) } == 1;
    #[cfg(target_os = "macos")]
    if !tty && !crate::admin::is_root() {
        // A sudo that asks nothing now (the password was typed a moment ago, or none is wanted)
        // needs no window.
        let mut asks_nothing = Command::new("/usr/bin/sudo");
        asks_nothing.args(["-n", "true"]).stdin(Stdio::null());
        asks_nothing.stdout(Stdio::null()).stderr(Stdio::null());
        if !asks_nothing.status().is_ok_and(|status| status.success()) {
            return crate::macos_password::elevate(args, input);
        }
    }
    // Root asks nobody: a script, or a machine without a desktop, has no one to answer pkexec.
    if crate::admin::is_root()
        && let Some((program, rest)) = args.split_first()
    {
        return run_elevated(std::path::Path::new(program), rest, input);
    }
    let program = elevator(tty, crate::env::var("PATH"))?;
    run_elevated(&program, args, input)
}

/// Runs `program args`, in the foreground, feeding it `input` when there is one.
fn run_elevated(
    program: &std::path::Path,
    args: &[&OsStr],
    input: Option<&[u8]>,
) -> io::Result<ExitStatus> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    let Some(input) = input else {
        return cmd.status();
    };
    let mut child = cmd.stdin(Stdio::piped()).spawn()?;
    let mut pipe = child.stdin.take().expect("stdin is piped");
    let input = input.to_vec();
    // A thread, so a program that waits (for a password) before it reads cannot block us.
    // It is not joined: once the program has ended, a write still blocked (a grandchild
    // holds the pipe and does not read) must not hold us up; the thread ends with the
    // process. A program that ends without reading everything gives EPIPE, and its
    // status says why.
    std::thread::spawn(move || {
        let _ = pipe.write_all(&input);
    });
    child.wait()
}

/// The program that elevates: sudo when `tty` and sudo is on `path`, else pkexec (an error
/// when it is not on `path` either).
fn elevator(tty: bool, path: Option<OsString>) -> io::Result<PathBuf> {
    // macOS has sudo alone, always there.
    if cfg!(target_os = "macos") {
        return Ok(PathBuf::from("/usr/bin/sudo"));
    }
    if tty && let Some(sudo) = crate::run::which("sudo", path.clone()) {
        return Ok(sudo);
    }
    crate::run::which("pkexec", path)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "pkexec: command not found"))
}

/// The exit code a user command ends with after [`elevate`]: the program's own; 128 plus
/// the signal that ended it; or, when it could not be run, 127 (not found, as bash) or 126,
/// after one line on stderr.
pub fn exit_code(result: io::Result<ExitStatus>) -> i32 {
    match result {
        Ok(status) => status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
        Err(e) => {
            eprintln!("ai-dlp: cannot elevate: {e}");
            if e.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn program(dir: &std::path::Path, name: &str) {
        let path = dir.join(name);
        std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn sudo_only_with_a_terminal_and_sudo_on_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = Some(dir.path().as_os_str().to_os_string());
        assert_eq!(
            elevator(true, path.clone()).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        program(dir.path(), "pkexec");
        assert_eq!(
            elevator(true, path.clone()).unwrap(),
            dir.path().join("pkexec")
        );
        program(dir.path(), "sudo");
        assert_eq!(
            elevator(true, path.clone()).unwrap(),
            dir.path().join("sudo")
        );
        assert_eq!(elevator(false, path).unwrap(), dir.path().join("pkexec"));
    }

    /// A program that leaves a grandchild holding its stdin (without reading it) does not
    /// hold `elevate` up: it returns at the program's exit, with input still unwritten.
    #[test]
    fn a_grandchild_holding_stdin_does_not_hang_elevate() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("grandchild.pid");
        let script = dir.path().join("prog");
        std::fs::write(
            &script,
            format!(
                "#!/bin/bash\nsleep 20 <&0 >/dev/null 2>&1 &\necho $! > '{}'\nexit 3\n",
                pid_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let input = vec![b'v'; 4 << 20];
        let start = std::time::Instant::now();
        let status = run_elevated(&script, &[], Some(&input));
        let took = start.elapsed();
        if let Ok(pid) = std::fs::read_to_string(&pid_file) {
            let pid: libc::pid_t = pid.trim().parse().unwrap();
            // SAFETY: kill only sends a signal to the sleep this test started.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        assert_eq!(status.unwrap().code(), Some(3));
        assert!(took < std::time::Duration::from_secs(5), "took {took:?}");
    }

    #[test]
    fn exit_codes_as_bash_gives_them() {
        assert_eq!(exit_code(Ok(ExitStatus::from_raw(3 << 8))), 3);
        assert_eq!(exit_code(Ok(ExitStatus::from_raw(libc::SIGTERM))), 143);
        assert_eq!(
            exit_code(Err(io::Error::new(io::ErrorKind::NotFound, "x"))),
            127
        );
        assert_eq!(exit_code(Err(io::Error::other("x"))), 126);
    }

    #[test]
    fn helpers_are_the_fixed_program() {
        let argv = admin_argv("allow-values", &[OsString::from("--fp")]);
        assert_eq!(argv[1..], ["admin", "allow-values", "--fp"]);
        assert!(argv[0].to_string_lossy().ends_with(crate::admin::ADMIN_EXE));
    }
}
