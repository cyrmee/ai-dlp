//! `ai-dlp allow [--fp HEX]...` (linux/ai-dlp): marks the values piped in (one per line) as
//! not secret, through the root helper `admin allow-values`.
//!
//! - stdin is a terminal: `Pipe the values in, one per line: ... | ai-dlp allow` on stderr,
//!   exit 2.
//! - An argument the helper refuses is refused here with the helper's text and exit 2,
//!   before anything is elevated.
//! - Otherwise `<ADMIN_EXE> admin allow-values ARGS` runs through sudo or pkexec (pkexec:
//!   stdin is not a terminal), reading this command's stdin; its exit code is ours.

use crate::admin::allow_values;
use crate::elevate::{self, Tty};
use std::ffi::{OsStr, OsString};
use std::io::Write;

pub fn run(args: &[OsString]) -> i32 {
    // SAFETY: isatty only looks at descriptor 0.
    if unsafe { libc::isatty(0) } == 1 {
        eprintln!("Pipe the values in, one per line: ... | ai-dlp allow");
        return 2;
    }
    if let Err(line) = allow_values::parse_args(args) {
        let _ = std::io::stderr().write_all(&line);
        return 2;
    }
    let argv = elevate::admin_argv("allow-values", args);
    let argv: Vec<&OsStr> = argv.iter().map(OsString::as_os_str).collect();
    elevate::exit_code(elevate::elevate(&argv, None, Tty::Stdin))
}
