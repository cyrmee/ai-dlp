//! `ai-dlp configure`: hands the changes on its stdin to the root helper `admin configure`
//! (admin/configure.rs has their form), for the desktop app (app/). Not in the usage text.

use crate::elevate::{self, Tty};
use std::ffi::{OsStr, OsString};

pub fn run() -> i32 {
    let input = crate::admin::read_bounded(std::io::stdin().lock(), crate::admin::INPUT_LIMIT);
    let input = match input {
        Ok(input) => input,
        Err(e) => {
            eprintln!("ai-dlp: cannot read the changes: {e}");
            return 1;
        }
    };
    let argv = elevate::admin_argv("configure", &[]);
    let argv: Vec<&OsStr> = argv.iter().map(OsString::as_os_str).collect();
    elevate::exit_code(elevate::elevate(&argv, Some(&input), Tty::Stdout))
}
