//! Running 0.6.0's shell scripts (linux/*) from this checkout as a test's reference: a
//! patched copy in the sandbox, its paths rewritten to the sandbox's.
//!
//! PATH holds the sandbox's fakes and links to the few programs the scripts use
//! ([`TOOLS`]), nothing else: a script that calls sudo, pkexec, systemctl or nft without a
//! fake finds none, and never the host's.
#![allow(dead_code)]

use crate::common::{self, Ran, Sandbox};
use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::Command;

/// What the scripts run besides bash's own commands.
const TOOLS: &[&str] = &[
    "awk", "cat", "chmod", "grep", "head", "mktemp", "mv", "rm", "sed", "sort", "tail", "touch",
    "tr", "wc",
];

/// A copy of the checkout's linux/`script` in the sandbox, each `from` of `patches` (which
/// must be there) replaced by `to`.
pub fn patched(sandbox: &Sandbox, script: &str, patches: &[(&str, &str)]) -> PathBuf {
    let mut text = std::fs::read_to_string(common::checkout().join("linux").join(script))
        .expect("read the 0.6.0 script");
    for (from, to) in patches {
        assert!(text.contains(from), "{script} has no {from}");
        text = text.replace(from, to);
    }
    sandbox.write(&format!("reference/{script}"), text)
}

/// The bash script `script`, [`patched`], ready to run with the sandbox's environment.
pub fn reference(sandbox: &Sandbox, script: &str, patches: &[(&str, &str)]) -> Command {
    let copy = patched(sandbox, script, patches);
    let tools = sandbox.path("reference/bin");
    if !tools.exists() {
        std::fs::create_dir_all(&tools).expect("reference bin");
        for tool in TOOLS {
            std::os::unix::fs::symlink(format!("/usr/bin/{tool}"), tools.join(tool))
                .expect("link a tool");
        }
    }
    let mut path = sandbox.path("bin").into_os_string();
    path.push(":");
    path.push(&tools);
    let mut cmd = sandbox.command("/bin/bash");
    cmd.arg(copy).env("PATH", path);
    cmd
}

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
