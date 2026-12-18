//! A run killed mid-test (Ctrl-C, a CI or tool timeout) leaves no proxy running, and the
//! next run removes the folder it left (it holds the CA key and the marker key).

use aidlp_e2e::target::{skip, TargetKind};
use aidlp_e2e::target_or_skip;
use aidlp_e2e::world::{World, WorldConfig};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const HELPER_ENV: &str = "AIDLP_E2E_INTERRUPT_HELPER";

#[test]
fn interrupted_run_leaves_no_proxy_and_no_keys() {
    let kind = target_or_skip!();
    if kind == TargetKind::Rust {
        // `proxies_for` finds the proxy by mitmdump's `confdir=<state>` argument; the Rust
        // proxy's command line will not have it.
        skip("phase 2: proxy detection by confdir");
        return;
    }
    // This same test binary, running only the helper below: it starts a world and waits.
    let mut child = Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            "helper_world_then_wait",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(HELPER_ENV, "1")
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the helper");
    let mut root = None;
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        // libtest prints "test helper_world_then_wait ... " just before it, on the same line.
        let line = line.expect("helper output");
        if let Some(at) = line.find("WORLD ") {
            root = Some(PathBuf::from(&line[at + "WORLD ".len()..]));
            break;
        }
    }
    let Some(root) = root else {
        let status = child.wait();
        panic!("the helper ended without starting a world ({status:?})");
    };
    let state = root.join("state");
    assert!(
        !proxies_for(&state).is_empty(),
        "the helper's proxy is not running"
    );

    // SAFETY: kill(2) on our own child's pid; no memory is involved.
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    let status = child.wait().expect("helper exit");
    assert!(!status.success(), "the helper should have been interrupted");

    let deadline = Instant::now() + Duration::from_secs(5);
    while !proxies_for(&state).is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    let left = proxies_for(&state);
    for pid in &left {
        // SAFETY: as above; leave nothing running even when the test fails.
        unsafe { libc::kill(*pid, libc::SIGKILL) };
    }
    assert!(
        left.is_empty(),
        "the proxy outlived the interrupted test process: pids {left:?}"
    );

    // The folder outlived the run (no Drop ran); the next world removes it.
    assert!(
        root.exists(),
        "expected the interrupted world's folder to be left behind"
    );
    drop(World::start(kind, WorldConfig::default()));
    assert!(
        !root.exists(),
        "the next world did not remove the stale folder {}",
        root.display()
    );
}

#[test]
#[ignore = "helper for interrupted_run_leaves_no_proxy_and_no_keys; does nothing on its own"]
fn helper_world_then_wait() {
    if std::env::var_os(HELPER_ENV).is_none() {
        return;
    }
    let kind = target_or_skip!();
    let world = World::start(kind, WorldConfig::default());
    let root = world
        .paths()
        .state
        .parent()
        .expect("world folder")
        .to_path_buf();
    println!("WORLD {}", root.display());
    std::io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(120));
    drop(world);
}

/// Pids of processes whose command line names `state` as mitmproxy's confdir.
fn proxies_for(state: &Path) -> Vec<i32> {
    let needle = format!("confdir={}", state.display());
    let mut pids = Vec::new();
    for entry in std::fs::read_dir("/proc").expect("/proc").flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if cmdline
            .split(|b| *b == 0)
            .any(|arg| arg == needle.as_bytes())
        {
            pids.push(pid);
        }
    }
    pids
}
