//! `ai-dlp admin allow-values` (0.6.0's root helper linux/allow-values, which runs
//! `aidlp_tool.py allow /etc/ai-dlp/allow.txt /var/lib/ai-dlp/marker.key "$@"`) and the user
//! command `ai-dlp allow`, which elevates it.
//!
//! The helper's paths are `AdminPaths` constants under the test root: the sandbox links
//! `sysroot/etc/ai-dlp` and `sysroot/var/lib/ai-dlp` to its own `etc` and `state`
//! (tests/common/mod.rs, `SYSROOT_LINKS`), so 0.6.0's tool is run on the same files.
//! pkexec and sudo are recording fakes; the real ones are never run.
//!
//! Most tests need a test harness build (the helper runs as this user only under a test
//! root); a packaged build's tests are the root refusal and the user command's checks.
#![cfg_attr(not(feature = "test-harness"), allow(dead_code))]

mod common;

use common::{OnPty, Ran, Sandbox};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// What `ai-dlp allow` says when stdin is a terminal (linux/ai-dlp).
const PIPE_HINT: &str = "Pipe the values in, one per line: ... | ai-dlp allow\n";

/// 32 random bytes, as the installer makes marker.key.
fn random_key() -> Vec<u8> {
    use std::io::Read;
    let mut key = vec![0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut key))
        .expect("read /dev/urandom");
    key
}

/// A sandbox with a fresh marker key (0600) in its state folder.
fn sandbox(name: &str) -> Sandbox {
    let sandbox = Sandbox::new(name);
    let key = sandbox.write("state/marker.key", random_key());
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    sandbox
}

fn allow_txt(sandbox: &Sandbox) -> PathBuf {
    sandbox.path("etc/allow.txt")
}

/// allow.txt's bytes and mode, or None when there is none.
type AllowState = Option<(Vec<u8>, u32)>;

fn allow_state(sandbox: &Sandbox) -> AllowState {
    let path = allow_txt(sandbox);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    Some((
        std::fs::read(&path).unwrap(),
        meta.permissions().mode() & 0o7777,
    ))
}

/// Puts allow.txt back to `state` (None: no file).
fn set_allow(sandbox: &Sandbox, state: &AllowState) {
    let path = allow_txt(sandbox);
    let _ = std::fs::remove_file(&path);
    if let Some((bytes, mode)) = state {
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(*mode)).unwrap();
    }
}

/// 0.6.0's helper: `aidlp_tool.py allow <etc>/allow.txt <state>/marker.key ARGS`.
fn python_allow(sandbox: &Sandbox, args: &[&OsStr], stdin: &[u8]) -> Ran {
    let mut all: Vec<OsString> = vec![
        "allow".into(),
        allow_txt(sandbox).into(),
        sandbox.path("state/marker.key").into(),
    ];
    all.extend(args.iter().map(|a| a.to_os_string()));
    let refs: Vec<&OsString> = all.iter().collect();
    common::run(sandbox.python("aidlp_tool.py", &refs), Some(stdin))
}

/// `ai-dlp admin allow-values ARGS`.
fn admin_allow(sandbox: &Sandbox, args: &[&OsStr], stdin: &[u8]) -> Ran {
    let mut cmd = sandbox.ai_dlp(&["admin", "allow-values"]);
    cmd.args(args);
    run_within(cmd, Some(stdin), Duration::from_secs(60))
}

/// Runs `cmd` like `common::run`, but fails the test (killing the command) when it has not
/// ended within `limit`: a helper that blocks on a planted FIFO must not hang the suite.
fn run_within(mut cmd: Command, stdin: Option<&[u8]>, limit: Duration) -> Ran {
    use std::io::{Read, Write};
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = cmd.spawn().unwrap_or_else(|e| panic!("run {cmd:?}: {e}"));
    let writer = stdin.map(|data| {
        let mut input = child.stdin.take().expect("stdin");
        let data = data.to_vec();
        std::thread::spawn(move || {
            let _ = input.write_all(&data);
        })
    });
    let readers: Vec<_> = [
        Box::new(child.stdout.take().expect("stdout")) as Box<dyn Read + Send>,
        Box::new(child.stderr.take().expect("stderr")),
    ]
    .into_iter()
    .map(|mut pipe| {
        std::thread::spawn(move || {
            let mut got = Vec::new();
            let _ = pipe.read_to_end(&mut got);
            got
        })
    })
    .collect();
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{cmd:?} did not end within {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut outs = readers.into_iter().map(|r| r.join().expect("reader"));
    let (stdout, stderr) = (outs.next().unwrap(), outs.next().unwrap());
    if let Some(writer) = writer {
        let _ = writer.join();
    }
    Ran {
        code: status.code().unwrap_or(-1),
        stdout,
        stderr,
    }
}

/// The fingerprint 0.6.0 writes for `value` with the sandbox's key (Python's `hmac`).
fn python_fingerprint(sandbox: &Sandbox, value: &[u8]) -> String {
    let code = "import hmac, hashlib, sys, os\n\
                key = open(sys.argv[1], 'rb').read()\n\
                print(hmac.new(key, os.fsencode(sys.argv[2]), hashlib.sha256).hexdigest())";
    let key = sandbox.path("state/marker.key");
    let out = common::run(
        sandbox.python_code(code, &[key.as_os_str(), OsStr::from_bytes(value)]),
        None,
    );
    assert_eq!(out.code, 0, "{}", out.stderr());
    out.stdout().trim().to_string()
}

/// One run of the helper: its arguments and stdin.
struct Call {
    args: Vec<OsString>,
    stdin: Vec<u8>,
}

fn call(args: &[&[u8]], stdin: &[u8]) -> Call {
    Call {
        args: args
            .iter()
            .map(|a| OsStr::from_bytes(a).to_os_string())
            .collect(),
        stdin: stdin.to_vec(),
    }
}

/// Days since the epoch, in UTC (the sandbox's TZ): the date allow.txt lines carry.
fn utc_day() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
        / 86_400
}

/// Each call run with 0.6.0's helper from `start` (what it printed, and allow.txt after
/// it), then each with `ai-dlp admin allow-values` from `start` (the same, and whether a
/// temp file was left).
#[allow(clippy::type_complexity)]
fn run_both(
    sandbox: &Sandbox,
    start: &AllowState,
    calls: &[Call],
) -> (Vec<(Ran, AllowState)>, Vec<(Ran, AllowState, bool)>) {
    let mut want = Vec::new();
    set_allow(sandbox, start);
    for c in calls {
        let args: Vec<&OsStr> = c.args.iter().map(|a| a.as_os_str()).collect();
        let ran = python_allow(sandbox, &args, &c.stdin);
        want.push((ran, allow_state(sandbox)));
    }
    let mut got = Vec::new();
    set_allow(sandbox, start);
    for c in calls {
        let args: Vec<&OsStr> = c.args.iter().map(|a| a.as_os_str()).collect();
        let ran = admin_allow(sandbox, &args, &c.stdin);
        let tmp_left = sandbox.path("etc/.allow.txt.tmp").exists();
        got.push((ran, allow_state(sandbox), tmp_left));
    }
    (want, got)
}

/// Runs `calls` in turn with 0.6.0's helper, then from the same start with
/// `ai-dlp admin allow-values` ([`run_both`]; again when the day changed meanwhile), and
/// checks each call prints the same, ends the same and
/// leaves the same allow.txt (bytes, and the mode of a file that was there before).
/// Returns what each call printed on stdout.
fn same_as_0_6_0(sandbox: &Sandbox, case: &str, start: AllowState, calls: &[Call]) -> Vec<String> {
    // allow.txt gets today's date: when the day changed between the two runs, run them
    // again (once), both on the new day.
    let day = utc_day();
    let (mut want, mut got) = run_both(sandbox, &start, calls);
    if utc_day() != day {
        (want, got) = run_both(sandbox, &start, calls);
    }
    let mut printed = Vec::new();
    let mut existed = start.is_some();
    for (i, ((want, want_file), (got, got_file, tmp_left))) in want.iter().zip(&got).enumerate() {
        let what = format!("{case}, call {i}");
        assert_eq!(got.code, want.code, "{what}: {}", got.stderr());
        assert_eq!(got.stdout(), want.stdout(), "{what}");
        if want.code == 1 && want.stderr().contains("Traceback") {
            // 0.6.0's traceback is one line in Rust.
            let err = got.stderr();
            assert!(
                err.starts_with("ai-dlp: ") && err.lines().count() == 1,
                "{what}: {err}"
            );
        } else {
            assert_eq!(got.stderr(), want.stderr(), "{what}");
        }
        match (got_file, want_file) {
            (Some((got_bytes, got_mode)), Some((want_bytes, want_mode))) => {
                assert_eq!(
                    String::from_utf8_lossy(got_bytes),
                    String::from_utf8_lossy(want_bytes),
                    "{what}"
                );
                assert_eq!(got_bytes, want_bytes, "{what}");
                if existed {
                    assert_eq!(
                        got_mode, want_mode,
                        "{what}: an existing file keeps its mode"
                    );
                } else {
                    assert_eq!(*got_mode, 0o644, "{what}: a new allow.txt is 0644");
                }
            }
            (None, None) => {}
            _ => panic!("{what}: allow.txt {got_file:?}, 0.6.0 {want_file:?}"),
        }
        existed |= got_file.is_some();
        assert!(!tmp_left, "{what}: the temp file is left");
        printed.push(got.stdout());
    }
    printed
}

#[cfg(feature = "test-harness")]
#[test]
fn allow_values_matches_0_6_0() {
    let sandbox = sandbox("allow-parity");
    let known = python_fingerprint(&sandbox, b"known-value");
    let upper = known.to_uppercase();
    let hand_edited = format!(
        "# values the team agreed on\r\n\r\n   \n{known}  # 2020-01-01\nnot-a-fingerprint here\n\u{a0}nbsp-first\nlast-line-without-end"
    );
    let cases: Vec<(&str, AllowState, Vec<Call>)> = vec![
        (
            "values, no allow.txt",
            None,
            vec![call(&[], b"alpha-value\nbeta-value\n\n")],
        ),
        ("nothing at all", None, vec![call(&[], b"")]),
        (
            "Python's line ends",
            None,
            vec![call(
                &[],
                b"one1\r\ntwo2\rthree\x0bfour\x0cfive\x1csix\x1dseven\x1eeight\xc2\x85nine\xe2\x80\xa8ten\xe2\x80\xa9eleven",
            )],
        ),
        (
            "bytes that are not UTF-8",
            None,
            vec![call(&[], b"caf\xe9\nok\xff\xfe\n\xed\xa0\x80x\n\xe2\x82\n")],
        ),
        (
            "duplicates, a known value, --fp in upper case",
            None,
            vec![
                call(&[], b"known-value\n"),
                call(
                    &[b"--fp", upper.as_bytes(), b"--fp", known.as_bytes()],
                    b"known-value\nnew-value\nnew-value\n",
                ),
                call(&[b"--fp", upper.as_bytes()], b""),
            ],
        ),
        (
            "a hand-edited allow.txt",
            Some((hand_edited.clone().into_bytes(), 0o644)),
            vec![call(&[], b"known-value\nanother-value\n")],
        ),
        (
            "an existing allow.txt keeps its mode",
            Some((format!("{known}  # 2020-01-01\n").into_bytes(), 0o600)),
            vec![call(&[], b"third-value\n")],
        ),
        (
            "allow.txt that is not UTF-8",
            Some((b"caf\xe9\n".to_vec(), 0o644)),
            vec![call(&[], b"some-value\n")],
        ),
        (
            "bad arguments",
            Some((format!("{known}  # 2020-01-01\n").into_bytes(), 0o644)),
            vec![
                call(&[b"--fp"], b"v-1-value\n"),
                call(&[b"--fp", b"abc"], b"v-1-value\n"),
                call(&[b"-x"], b""),
                call(&[b"--fp", &known.as_bytes()[..63]], b""),
                call(&[b"--fp", format!("{known}0").as_bytes()], b""),
                call(&[b"--fp", known.as_bytes(), b"an-argument-longer-than-twenty"], b""),
                call(&[format!("--fp={known}").as_bytes()], b""),
                // Full-width digits are not [0-9a-fA-F].
                call(
                    &[b"--fp", "\u{ff11}".repeat(64).as_bytes()],
                    b"",
                ),
                call(&[b"x\xff\xc3\xa9yz-and-more-than-twenty"], b""),
                call(&["\u{e9}".repeat(25).as_bytes()], b""),
                call(&[b""], b""),
            ],
        ),
    ];
    let marked = |n: usize| format!("Marked {n} value(s) as not secret.\n");
    let expected: Vec<Vec<String>> = vec![
        vec![marked(2)],
        vec![marked(0)],
        vec![marked(11)],
        vec![marked(4)],
        vec![marked(1), marked(1), marked(0)],
        vec![marked(1)],
        vec![marked(1)],
        vec![String::new()],
        vec![String::new(); 11],
    ];
    for ((case, start, calls), expected) in cases.iter().zip(expected) {
        let printed = same_as_0_6_0(&sandbox, case, start.clone(), calls);
        assert_eq!(printed, expected, "{case}");
    }
}

/// A marker.key the proxy's user could have replaced: a link, a FIFO, a second hard link,
/// a folder or a file over 4 KiB. Each is refused without following, blocking or reading
/// it: one line on stderr, exit 1, and allow.txt as it was.
#[cfg(feature = "test-harness")]
#[test]
fn marker_key_link_fifo_and_hardlink_are_refused() {
    let sandbox = sandbox("allow-key");
    let key = sandbox.path("state/marker.key");
    let real = sandbox.write("state/real.key", random_key());
    let before =
        b"0000000000000000000000000000000000000000000000000000000000000000  # 2020-01-01\n";
    type Plant<'a> = (&'a str, Box<dyn Fn() + 'a>);
    let plant: Vec<Plant> = vec![
        (
            "a symlink",
            Box::new(|| std::os::unix::fs::symlink(&real, &key).unwrap()),
        ),
        (
            "a FIFO",
            Box::new(|| {
                let c = std::ffi::CString::new(key.as_os_str().as_bytes()).unwrap();
                // SAFETY: mkfifo reads the NUL-terminated path only.
                assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            }),
        ),
        (
            "a hard link",
            Box::new(|| std::fs::hard_link(&real, &key).unwrap()),
        ),
        ("a folder", Box::new(|| std::fs::create_dir(&key).unwrap())),
        (
            "a file over 4 KiB",
            Box::new(|| std::fs::write(&key, vec![7u8; 4097]).unwrap()),
        ),
    ];
    for (what, plant) in plant {
        let _ = std::fs::remove_file(&key);
        let _ = std::fs::remove_dir(&key);
        plant();
        std::fs::write(allow_txt(&sandbox), before).unwrap();
        let got = admin_allow(&sandbox, &[], b"some-value\n");
        assert_eq!(got.code, 1, "{what}: {}{}", got.stdout(), got.stderr());
        assert_eq!(got.stdout(), "", "{what}");
        let err = got.stderr();
        assert!(
            err.starts_with("ai-dlp: ") && err.lines().count() == 1 && err.ends_with('\n'),
            "{what}: {err}"
        );
        assert!(err.contains("marker"), "{what}: {err}");
        assert_eq!(
            std::fs::read(allow_txt(&sandbox)).unwrap(),
            before,
            "{what}"
        );
        assert!(!sandbox.path("etc/.allow.txt.tmp").exists(), "{what}");
    }
    // A key of 4 KiB exactly is read.
    let _ = std::fs::remove_file(&key);
    std::fs::write(&key, vec![7u8; 4096]).unwrap();
    let got = admin_allow(&sandbox, &[], b"some-value\n");
    assert_eq!(got.code, 0, "{}", got.stderr());
}

/// A link planted at the temp name (`.allow.txt.tmp`) is removed, not written through; a
/// link at allow.txt itself is refused (0.6.0 read through it).
#[cfg(feature = "test-harness")]
#[test]
fn temp_name_link_is_not_followed() {
    let sandbox = sandbox("allow-tmp");
    let outside = sandbox.write("outside.txt", "untouched\n");
    let tmp = sandbox.path("etc/.allow.txt.tmp");
    std::os::unix::fs::symlink(&outside, &tmp).unwrap();
    let got = admin_allow(&sandbox, &[], b"some-value\n");
    assert_eq!(got.code, 0, "{}", got.stderr());
    assert_eq!(got.stdout(), "Marked 1 value(s) as not secret.\n");
    assert_eq!(std::fs::read(&outside).unwrap(), b"untouched\n");
    assert!(std::fs::symlink_metadata(&tmp).is_err(), "the link is gone");
    let meta = std::fs::symlink_metadata(allow_txt(&sandbox)).unwrap();
    assert!(meta.file_type().is_file());
    assert_eq!(
        std::fs::read_to_string(allow_txt(&sandbox))
            .unwrap()
            .lines()
            .count(),
        1
    );

    // A stale temp file (a regular one) is replaced too.
    std::fs::write(&tmp, "stale\n").unwrap();
    let got = admin_allow(&sandbox, &[], b"other-value\n");
    assert_eq!(got.code, 0, "{}", got.stderr());
    assert!(!tmp.exists());
    assert_eq!(
        std::fs::read_to_string(allow_txt(&sandbox))
            .unwrap()
            .lines()
            .count(),
        2
    );

    // allow.txt itself a link: refused, the target as it was.
    std::fs::remove_file(allow_txt(&sandbox)).unwrap();
    std::os::unix::fs::symlink(&outside, allow_txt(&sandbox)).unwrap();
    let got = admin_allow(&sandbox, &[], b"third-value\n");
    assert_eq!(got.code, 1, "{}", got.stdout());
    assert!(got.stderr().starts_with("ai-dlp: "), "{}", got.stderr());
    assert_eq!(std::fs::read(&outside).unwrap(), b"untouched\n");
    assert!(
        std::fs::symlink_metadata(allow_txt(&sandbox))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

/// ai-dlp built as a package builds it (no features), in a target folder of its own under
/// this crate's tests' tmp folder (`ai-dlp-packaged` is kept by no_leftovers.sh).
fn packaged_binary() -> PathBuf {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ai-dlp-packaged");
    let status = Command::new(env!("CARGO"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", "--locked", "--target-dir"])
        .arg(&target)
        .status()
        .expect("run cargo build");
    assert!(status.success(), "cargo build failed: {status}");
    target.join("debug/ai-dlp")
}

fn is_root() -> bool {
    // SAFETY: geteuid has no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// Every file under `dir` with its bytes (links as their targets), to see nothing changed.
fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                out.push((
                    path.clone(),
                    std::fs::read_link(&path)
                        .unwrap()
                        .into_os_string()
                        .into_vec(),
                ));
            } else if meta.is_dir() {
                todo.push(path);
            } else {
                out.push((path.clone(), std::fs::read(&path).unwrap_or_default()));
            }
        }
    }
    out.sort();
    out
}

use std::os::unix::ffi::OsStringExt;

/// A packaged build's root check ignores `AIDLP_TEST_ROOT` (and `AI_DLP_CONFIG_DIR`): every
/// helper refuses a non-root caller with `Run as root`, exit 1, and the scratch those
/// variables name is left as it was. Its `allow` elevates the fixed `/usr/bin/ai-dlp`.
/// (That the helpers' paths never come from the environment is pinned by the unit test
/// `paths::tests::a_packaged_build_never_reads_the_test_root` and the source check
/// `admin_reads_no_environment` in tests/dispatch.rs.)
#[test]
fn packaged_admin_root_check_ignores_the_env_and_allow_elevates_the_fixed_program() {
    if is_root() {
        eprintln!("skipped: run as root, the root check passes");
        return;
    }
    let bin = packaged_binary();
    let sandbox = sandbox("allow-packaged");
    sandbox.write("etc/allow.txt", "");
    let before = snapshot(sandbox.root());
    for args in [
        &["admin", "allow-values"][..],
        &["admin", "allow-values", "--fp", "abc"][..],
        &["admin", "set-option", "reveal", "on"][..],
        &["admin", "bogus"][..],
        &["admin"][..],
    ] {
        let mut cmd = sandbox.command(&bin);
        cmd.args(args);
        let got = run_within(cmd, Some(b"some-value\n"), Duration::from_secs(60));
        assert_eq!(got.code, 1, "{args:?}: {}{}", got.stdout(), got.stderr());
        assert_eq!(got.stdout(), "", "{args:?}");
        assert_eq!(got.stderr(), "Run as root\n", "{args:?}");
    }
    assert_eq!(snapshot(sandbox.root()), before, "the sandbox changed");

    sandbox.fake("pkexec", "exit 0");
    let mut cmd = sandbox.command(&bin);
    cmd.args(["allow", "--fp"]).arg("a".repeat(64));
    let got = run_within(cmd, Some(b""), Duration::from_secs(60));
    assert_eq!(got.code, 0, "{}", got.stderr());
    assert_eq!(
        sandbox.fake_calls("pkexec"),
        [vec![
            "/usr/bin/ai-dlp".to_string(),
            "admin".into(),
            "allow-values".into(),
            "--fp".into(),
            "a".repeat(64),
        ]]
    );
}

/// A test harness build without a test root is a packaged one for the root check.
#[cfg(feature = "test-harness")]
#[test]
fn harness_admin_without_test_root_refuses_non_root() {
    if is_root() {
        eprintln!("skipped: run as root, the root check passes");
        return;
    }
    let sandbox = sandbox("allow-noroot");
    let before = snapshot(sandbox.root());
    for root in [None, Some("")] {
        let mut cmd = sandbox.ai_dlp(&["admin", "allow-values"]);
        match root {
            None => cmd.env_remove("AIDLP_TEST_ROOT"),
            Some(root) => cmd.env("AIDLP_TEST_ROOT", root),
        };
        let got = run_within(cmd, Some(b"some-value\n"), Duration::from_secs(60));
        assert_eq!(got.code, 1, "root {root:?}: {}", got.stderr());
        assert_eq!(got.stderr(), "Run as root\n", "root {root:?}");
        assert_eq!(got.stdout(), "");
    }
    assert_eq!(snapshot(sandbox.root()), before, "the sandbox changed");
}

/// `ai-dlp allow` with a terminal for stdin asks for the values to be piped (exit 2) and
/// elevates nothing.
#[test]
fn allow_with_terminal_stdin_refuses() {
    let sandbox = sandbox("allow-tty");
    sandbox.fake("pkexec", "exit 0");
    sandbox.fake("sudo", "exit 0");
    let got = common::run_on_pty(sandbox.ai_dlp(&["allow"]), OnPty::Stdin);
    assert_eq!(got.code, 2, "{}", got.stderr());
    assert_eq!(got.stderr(), PIPE_HINT);
    assert_eq!(got.stdout(), "");
    assert!(sandbox.fake_calls("pkexec").is_empty());
    assert!(sandbox.fake_calls("sudo").is_empty());
}

/// `ai-dlp allow --fp HEX` elevates `<root>/usr/bin/ai-dlp admin allow-values --fp HEX` with
/// pkexec (stdin is not a terminal, so not sudo), which reads the same stdin; the output is
/// the helper's.
#[cfg(feature = "test-harness")]
#[test]
fn allow_elevates_the_helper() {
    let sandbox = sandbox("allow-elevate");
    sandbox.fake("pkexec", "exec \"$@\"");
    sandbox.fake("sudo", "exit 99");
    let hex = "ab".repeat(32);
    let mut cmd = sandbox.ai_dlp(&["allow", "--fp", &hex]);
    cmd.current_dir(sandbox.root());
    let got = run_within(
        cmd,
        Some(b"first-value\n\nsecond-value\n"),
        Duration::from_secs(60),
    );
    assert_eq!(got.code, 0, "{}", got.stderr());
    assert_eq!(got.stdout(), "Marked 3 value(s) as not secret.\n");
    assert_eq!(got.stderr(), "");
    let exe = sandbox.path("sysroot/usr/bin/ai-dlp").display().to_string();
    assert_eq!(
        sandbox.fake_calls("pkexec"),
        [vec![
            exe,
            "admin".into(),
            "allow-values".into(),
            "--fp".into(),
            hex.clone()
        ]]
    );
    assert!(sandbox.fake_calls("sudo").is_empty());
    let file = std::fs::read_to_string(allow_txt(&sandbox)).unwrap();
    let fps: Vec<&str> = file
        .lines()
        .map(|l| l.split("  # ").next().unwrap())
        .collect();
    assert_eq!(
        fps,
        [
            hex.as_str(),
            &python_fingerprint(&sandbox, b"first-value"),
            &python_fingerprint(&sandbox, b"second-value")
        ]
    );

    // The helper's own exit code comes back.
    let got = run_within(
        sandbox.ai_dlp(&["allow"]),
        Some(b"x\n"),
        Duration::from_secs(60),
    );
    assert_eq!(got.code, 0, "{}", got.stderr());
    std::fs::rename(
        sandbox.path("state/marker.key"),
        sandbox.path("state/away.key"),
    )
    .unwrap();
    let got = run_within(
        sandbox.ai_dlp(&["allow"]),
        Some(b"x\n"),
        Duration::from_secs(60),
    );
    assert_eq!(got.code, 1, "{}", got.stderr());
}

/// A bad argument is refused with the helper's text and exit 2 before anything is elevated.
#[test]
fn allow_bad_argument_never_elevates() {
    let sandbox = sandbox("allow-badarg");
    sandbox.fake("pkexec", "exit 0");
    sandbox.fake("sudo", "exit 0");
    let cases: [(&[&[u8]], &str); 4] = [
        (&[b"--fp", b"abc"], "bad argument: --fp\n"),
        (&[b"--fp"], "bad argument: --fp\n"),
        (
            &[b"an-argument-longer-than-twenty"],
            "bad argument: an-argument-longer-t\n",
        ),
        (&[b"x\xffy"], "bad argument: x\\udcffy\n"),
    ];
    for (args, want) in cases {
        let mut cmd = sandbox.ai_dlp(&["allow"]);
        cmd.args(args.iter().map(|a| OsStr::from_bytes(a)));
        let got = run_within(cmd, Some(b"some-value\n"), Duration::from_secs(60));
        assert_eq!(got.code, 2, "{args:?}: {}", got.stderr());
        assert_eq!(got.stderr(), want, "{args:?}");
        assert_eq!(got.stdout(), "");
    }
    assert!(sandbox.fake_calls("pkexec").is_empty());
    assert!(sandbox.fake_calls("sudo").is_empty());
    assert!(!allow_txt(&sandbox).exists());
}

/// More than 64 MiB on stdin is refused (exit 1, one line) and nothing is written.
#[cfg(feature = "test-harness")]
#[test]
fn stdin_over_64_mib_is_refused_and_nothing_written() {
    let sandbox = sandbox("allow-big");
    let before =
        b"0000000000000000000000000000000000000000000000000000000000000000  # 2020-01-01\n";
    std::fs::write(allow_txt(&sandbox), before).unwrap();
    let mut big = Vec::with_capacity((64 << 20) + 100);
    while big.len() <= 64 << 20 {
        big.extend_from_slice(b"a-value-of-some-length-that-repeats\n");
    }
    let got = admin_allow(&sandbox, &[], &big);
    assert_eq!(got.code, 1, "{}", got.stdout());
    assert_eq!(got.stdout(), "");
    let err = got.stderr();
    assert!(
        err.starts_with("ai-dlp: ") && err.lines().count() == 1,
        "{err}"
    );
    assert_eq!(std::fs::read(allow_txt(&sandbox)).unwrap(), before);
    assert!(!sandbox.path("etc/.allow.txt.tmp").exists());
}

/// The helpers' dispatch: a name that is not a helper gets the usage line, exit 2.
#[cfg(feature = "test-harness")]
#[test]
fn admin_names_its_helpers() {
    let sandbox = sandbox("admin-usage");
    for args in [&["admin"][..], &["admin", "bogus"][..], &["admin", ""][..]] {
        let got = sandbox.run(args);
        assert_eq!(got.code, 2, "{args:?}");
        assert_eq!(got.stdout(), "");
        assert_eq!(
            got.stderr(),
            "usage: ai-dlp admin allow-values|set-option|team-set|merge-secrets|renew-ca|harvest|team-sync|firewall-up|firewall-down|turn-on ...\n",
            "{args:?}"
        );
    }
}

/// Values that are short on stdin but long in allow.txt (each new value is a 79-byte line):
/// once the list would pass 64 MiB, nothing is written (exit 1, one line).
#[cfg(feature = "test-harness")]
#[test]
fn a_list_past_64_mib_is_refused_and_nothing_written() {
    let sandbox = sandbox("allow-expand");
    let before =
        b"0000000000000000000000000000000000000000000000000000000000000000  # 2020-01-01\n";
    std::fs::write(allow_txt(&sandbox), before).unwrap();
    // 900,000 distinct values of at most 5 characters: under 5.5 MiB of input, about
    // 68 MiB of fingerprint lines.
    let digits = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut input = Vec::with_capacity(6 * 900_000);
    for mut n in 0..900_000usize {
        let mut value = Vec::new();
        loop {
            value.push(digits[n % 36]);
            n /= 36;
            if n == 0 {
                break;
            }
        }
        input.extend_from_slice(&value);
        input.push(b'\n');
    }
    assert!(input.len() < 6 << 20);
    let got = admin_allow(&sandbox, &[], &input);
    assert_eq!(got.code, 1, "{}", got.stdout());
    assert_eq!(got.stdout(), "");
    let err = got.stderr();
    assert!(
        err.starts_with("ai-dlp: cannot write the allow list: ")
            && err.contains("would be larger than 64 MiB")
            && err.lines().count() == 1,
        "{err}"
    );
    assert_eq!(std::fs::read(allow_txt(&sandbox)).unwrap(), before);
    assert!(!sandbox.path("etc/.allow.txt.tmp").exists());
}

/// A `TZ` that names a file (here a FIFO, which would block an open) is dropped before
/// anything reads the time: the helper ends at once and writes the date in the system's
/// zone.
#[cfg(feature = "test-harness")]
#[test]
fn a_time_zone_naming_a_file_is_dropped() {
    let sandbox = sandbox("allow-tz");
    let fifo = sandbox.path("tz-fifo");
    let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: mkfifo reads the NUL-terminated path only.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    for tz in [format!(":{}", fifo.display()), fifo.display().to_string()] {
        let mut cmd = sandbox.ai_dlp(&["admin", "allow-values"]);
        cmd.env("TZ", &tz);
        let got = run_within(cmd, Some(b"tz-value\n"), Duration::from_secs(10));
        assert_eq!(got.code, 0, "TZ={tz}: {}", got.stderr());
        assert_eq!(got.stdout(), "Marked 1 value(s) as not secret.\n");
        let _ = std::fs::remove_file(allow_txt(&sandbox));
    }
    // A relative TZ is looked up under TZDIR: TZDIR is always dropped.
    let zones = sandbox.path("zones");
    std::fs::create_dir(&zones).unwrap();
    let evil = std::ffi::CString::new(zones.join("Evil").as_os_str().as_bytes()).unwrap();
    // SAFETY: mkfifo reads the NUL-terminated path only.
    assert_eq!(unsafe { libc::mkfifo(evil.as_ptr(), 0o600) }, 0);
    let mut cmd = sandbox.ai_dlp(&["admin", "allow-values"]);
    cmd.env("TZ", "Evil").env("TZDIR", &zones);
    let got = run_within(cmd, Some(b"tz-value\n"), Duration::from_secs(10));
    assert_eq!(got.code, 0, "TZ=Evil TZDIR=<fifo dir>: {}", got.stderr());
    assert_eq!(got.stdout(), "Marked 1 value(s) as not secret.\n");
}

/// The environment a helper reads, at run time (the test harness build's record of every
/// `env::var` call, `common::run_admin_checking_env`): a full `admin allow-values` run, with
/// a key, an allow.txt, values on stdin and an argument, reads the test root and TZ only.
#[cfg(feature = "test-harness")]
#[test]
fn allow_values_reads_only_the_test_root_and_tz() {
    let sandbox = sandbox("allow-env");
    std::fs::write(
        allow_txt(&sandbox),
        "0000000000000000000000000000000000000000000000000000000000000000  # 2020-01-01\n",
    )
    .unwrap();
    let hex = "cd".repeat(32);
    let got = common::run_admin_checking_env(
        sandbox.ai_dlp(&["admin", "allow-values", "--fp", &hex]),
        Some(b"env-value-one\nenv-value-two\n"),
    );
    assert_eq!(got.code, 0, "{}", got.stderr());
    assert_eq!(got.stdout(), "Marked 3 value(s) as not secret.\n");
    assert_eq!(got.stderr(), "");
}

/// The variables that make the C library read a file, or look a name up elsewhere, are
/// gone before a helper does anything (glibc drops them itself only for setuid programs).
#[cfg(feature = "test-harness")]
#[test]
fn a_helper_drops_the_c_librarys_variables() {
    let sandbox = sandbox("allow-libc-env");
    let mut cmd = sandbox.ai_dlp(&["admin", "allow-values"]);
    for name in [
        "GCONV_PATH",
        "GETCONF_DIR",
        "HOSTALIASES",
        "LOCALDOMAIN",
        "LOCPATH",
        "NIS_PATH",
        "NLSPATH",
        "RESOLV_ADD_TRIM_DOMAINS",
        "RESOLV_HOST_CONF",
        "RESOLV_MULTI",
        "RESOLV_OVERRIDE_TRIM_DOMAINS",
        "RESOLV_REORDER",
        "RES_OPTIONS",
        "TMPDIR",
        "TZDIR",
    ] {
        cmd.env(name, "x");
    }
    cmd.env("TZ", "UTC").env(common::ENV_READS_VAR, "left");
    let got = run_within(cmd, Some(b"env-value\n"), Duration::from_secs(10));
    assert_eq!(got.code, 0, "{}", got.stderr());
    // What the sandbox sets and nothing of the above, at the helper's end.
    let mut want: Vec<&str> = common::set_var_names()
        .filter(|name| !["TMPDIR", "TZDIR"].contains(name))
        .collect();
    want.sort_unstable();
    let line = got.stderr();
    let left = line
        .trim_end()
        .strip_prefix("ai-dlp test harness: environment left: ")
        .expect(&line);
    assert_eq!(left.split(' ').collect::<Vec<_>>(), want);
}
