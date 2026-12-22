//! The root helpers that read a file, change it and write it back (`allow-values`,
//! `set-option`, `merge-secrets`) do it one at a time, under one lock, so runs at the same
//! moment lose nothing and the file is whole at every moment.
#![cfg(feature = "test-harness")]

mod common;

use common::{Ran, Sandbox};
use std::collections::HashSet;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const LOCK: &str = "sysroot/run/ai-dlp-admin.lock";

const HELPERS: [(&[&str], &str); 3] = [
    (&["admin", "allow-values"], "etc/allow.txt"),
    (&["admin", "set-option", "reveal", "on"], "etc/options.conf"),
    (&["admin", "merge-secrets"], "etc/secrets.txt"),
];

fn sandbox(name: &str) -> Sandbox {
    let sandbox = Sandbox::new(name);
    sandbox.write("state/marker.key", [7u8; 32]);
    sandbox.write("sysroot/etc/group", "ai-dlp:x:961:\n");
    sandbox
}

/// Runs `ai-dlp ARGS` with STDIN for each of `runs`, all at once.
fn at_once(sandbox: &Sandbox, runs: &[(Vec<String>, String)]) -> Vec<Ran> {
    std::thread::scope(|scope| {
        let started: Vec<_> = runs
            .iter()
            .map(|(args, stdin)| {
                scope.spawn(move || {
                    let args: Vec<&str> = args.iter().map(String::as_str).collect();
                    sandbox.run_with_stdin(&args, stdin.as_bytes())
                })
            })
            .collect();
        started.into_iter().map(|t| t.join().unwrap()).collect()
    })
}

/// Sets its flag when dropped.
struct End<'a>(&'a AtomicBool);

impl Drop for End<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// The temp files in etc/.
fn temps(sandbox: &Sandbox) -> Vec<PathBuf> {
    let listing = std::fs::read_dir(sandbox.etc()).unwrap();
    let paths = listing.map(|entry| entry.unwrap().path());
    paths
        .filter(|path| path.extension().is_some_and(|e| e == "tmp"))
        .collect()
}

#[test]
fn runs_at_the_same_moment_lose_nothing() {
    let sandbox = sandbox("lock-race");
    let old: Vec<String> = (0..500).map(|n| format!("old-value-{n}")).collect();
    let secrets = sandbox.write("etc/secrets.txt", old.join("\n") + "\n");
    // A reader, as the proxy: the list never lacks what it had.
    let done = AtomicBool::new(false);
    let args = |list: &[&str]| list.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                let text = std::fs::read_to_string(&secrets).expect("the list is there");
                assert!(text.starts_with(&old.join("\n")), "the list was cut");
            }
        });
        // Ends the reader, however this block ends.
        let _end = End(&done);
        for round in 0..5 {
            let runs: Vec<_> = (0..10)
                .map(|n| (args(HELPERS[2].0), format!("new-value-{round}-{n}\n")))
                .collect();
            for ran in at_once(&sandbox, &runs) {
                assert_eq!((ran.code, ran.stderr().as_str()), (0, ""));
            }
        }
    });
    let text = std::fs::read_to_string(&secrets).unwrap();
    let held: HashSet<&str> = text.lines().collect();
    assert_eq!(held.len(), 550);

    let keys = ["phone", "email", "card", "iban", "tin", "passport", "names"];
    for value in ["on", "off", "on"] {
        let runs: Vec<_> = keys
            .iter()
            .map(|key| {
                let key = format!("pii-{key}");
                (args(&["admin", "set-option", &key, value]), String::new())
            })
            .collect();
        assert!(at_once(&sandbox, &runs).iter().all(|ran| ran.code == 0));
        let text = std::fs::read_to_string(sandbox.path("etc/options.conf")).unwrap();
        for key in keys {
            assert!(text.contains(&format!("pii-{key} = {value}\n")), "{text}");
        }
    }

    let runs: Vec<_> = (0..12)
        .map(|n| (args(HELPERS[0].0), format!("allowed-{n}\n")))
        .collect();
    assert!(at_once(&sandbox, &runs).iter().all(|ran| ran.code == 0));
    let allowed = std::fs::read_to_string(sandbox.path("etc/allow.txt")).unwrap();
    assert_eq!(allowed.lines().count(), 12);

    assert_eq!(temps(&sandbox), Vec::<PathBuf>::new());
    let mode = std::fs::metadata(sandbox.path(LOCK)).unwrap().permissions();
    assert_eq!(mode.mode() & 0o7777, 0o600);
}

/// A lock that cannot be had in time: one line, exit 1, nothing written.
#[test]
fn a_held_lock_is_waited_for_then_named() {
    let sandbox = sandbox("lock-held");
    let lock = std::fs::File::create(sandbox.path(LOCK)).unwrap();
    // SAFETY: flock on a descriptor we own.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    let start = Instant::now();
    std::thread::scope(|scope| {
        for (args, file) in HELPERS {
            let sandbox = &sandbox;
            scope.spawn(move || {
                let got = sandbox.run_with_stdin(args, b"some-value\n");
                assert_eq!((got.code, got.stdout().as_str()), (1, ""));
                assert_eq!(
                    got.stderr(),
                    "ai-dlp: another ai-dlp command is still changing the settings; nothing was \
                     written, try again\n"
                );
                assert!(!sandbox.path(file).exists());
            });
        }
    });
    let took = start.elapsed();
    assert!(
        took > Duration::from_secs(8) && took < Duration::from_secs(25),
        "{took:?}"
    );
    // Let go while a helper waits: it goes on.
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| sandbox.run_with_stdin(HELPERS[2].0, b"some-value\n"));
        std::thread::sleep(Duration::from_millis(300));
        drop(lock);
        assert_eq!(waiting.join().unwrap().code, 0);
    });
}

/// A lock file that is a link is not followed, and stops the helper.
#[test]
fn a_lock_that_is_a_link_is_refused() {
    let sandbox = sandbox("lock-link");
    let outside = sandbox.write("outside.txt", "untouched\n");
    symlink(&outside, sandbox.path(LOCK)).unwrap();
    for (args, file) in HELPERS {
        let got = sandbox.run_with_stdin(args, b"some-value\n");
        assert_eq!((got.code, got.stdout().as_str()), (1, ""), "{args:?}");
        let err = got.stderr();
        assert!(
            err.starts_with("ai-dlp: cannot lock the settings: [Errno ")
                && err.lines().count() == 1,
            "{err}"
        );
        assert!(!sandbox.path(file).exists());
    }
    assert_eq!(std::fs::read(&outside).unwrap(), b"untouched\n");
}

/// What killed runs left goes at the next write of the same file; other files stay.
#[test]
fn leftover_temp_files_go() {
    let sandbox = sandbox("lock-leftovers");
    for (args, file) in HELPERS {
        let name = file.strip_prefix("etc/").unwrap();
        let outside = sandbox.write("outside.txt", "untouched\n");
        for old in [
            format!(".{name}.tmp"),
            format!(".{name}.0123456789abcdef.tmp"),
        ] {
            sandbox.write(&format!("etc/{old}"), "a killed run's\n");
        }
        symlink(
            &outside,
            sandbox.path(&format!("etc/.{name}.fedcba9876543210.tmp")),
        )
        .unwrap();
        let kept = [format!("etc/.{name}.mine.tmp"), format!("etc/x{name}.tmp")];
        for keep in &kept {
            sandbox.write(keep, "x");
        }
        assert_eq!(sandbox.run_with_stdin(args, b"some-value\n").code, 0);
        assert_eq!(temps(&sandbox).len(), 2, "{:?}", temps(&sandbox));
        for keep in &kept {
            std::fs::remove_file(sandbox.path(keep)).unwrap();
        }
        assert_eq!(std::fs::read(&outside).unwrap(), b"untouched\n");
    }
}
