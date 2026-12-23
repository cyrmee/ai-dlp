//! Fakes of the system's programs, and what they were given.
#![allow(dead_code)]

use crate::common::{self, Ran, Sandbox};
use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::Command;

/// A recording fake ([`Sandbox::fake`]) that is on PATH and is also the system program
/// `name` of the test root (`<root>/usr/bin/<name>`), where the root helpers look.
pub fn system_fake(sandbox: &Sandbox, name: &str, script: &str) -> PathBuf {
    let fake = sandbox.fake(name, script);
    let link = sandbox.path(&format!("sysroot/usr/bin/{name}"));
    if std::fs::symlink_metadata(&link).is_err() {
        std::os::unix::fs::symlink(&fake, &link).expect("system fake");
    }
    fake
}

/// The arguments of each run of the fake `name` so far, empty ones included
/// ([`Sandbox::fake_calls`] leaves them out), and forgets them.
pub fn take_calls(sandbox: &Sandbox, name: &str) -> Vec<Vec<String>> {
    let log = sandbox.path(&format!("fakes/{name}.log"));
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_file(&log);
    text.lines()
        .map(|line| {
            let mut args: Vec<String> = line.split('\0').map(str::to_string).collect();
            args.pop();
            args
        })
        .collect()
}

/// `cmd` with `args`, run with `stdin` as its input (None: /dev/null).
pub fn run_args<S: AsRef<OsStr>>(mut cmd: Command, args: &[S], stdin: Option<&[u8]>) -> Ran {
    cmd.args(args);
    common::run(cmd, stdin)
}
