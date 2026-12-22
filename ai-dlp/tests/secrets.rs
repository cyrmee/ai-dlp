//! `ai-dlp add-secrets` (0.6.0's linux/ai-dlp-secrets) and the root helper it elevates,
//! `ai-dlp admin merge-secrets` (linux/merge-secrets).
//!
//! The reference is this checkout's own script, patched to the sandbox's paths
//! (tests/common/shell.rs). HOME, the pass store and .pgpass are the sandbox's; pass, sudo
//! and pkexec are recording fakes. The user's own are never read or run.
#![cfg_attr(not(feature = "test-harness"), allow(dead_code, unused_imports))]

mod common;
#[path = "common/shell.rs"]
mod shell;

use common::{OnPty, Ran, Sandbox};
use shell::{patched, reference, run_args, take_calls};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Command;

fn display(sandbox: &Sandbox, rel: &str) -> String {
    sandbox.path(rel).display().to_string()
}

/// A random value, made at run time.
fn random_value(name: &str) -> String {
    use std::io::Read;
    let mut raw = [0u8; 12];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut raw))
        .expect("read /dev/urandom");
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    format!("{name}-{hex}")
}

/// 0.6.0's ai-dlp-secrets, elevating `/HELPERS/merge-secrets`.
fn old_add_secrets(sandbox: &Sandbox) -> Command {
    let script = patched(
        sandbox,
        "ai-dlp-secrets",
        &[("/usr/local/lib/ai-dlp/", "/HELPERS/")],
    );
    let mut cmd = sandbox.command(common::PYTHON);
    cmd.args(["-I", "-B"]).arg(script);
    cmd
}

fn new_add_secrets(sandbox: &Sandbox) -> Command {
    sandbox.ai_dlp(&["add-secrets"])
}

/// pkexec and sudo, each keeping what it was fed in `<sandbox>/fakes/<name>.stdin`.
fn fake_elevators(sandbox: &Sandbox, script: &str) {
    for name in ["pkexec", "sudo"] {
        let to = display(sandbox, &format!("fakes/{name}.stdin"));
        sandbox.fake(name, &format!("/usr/bin/cat > '{to}'\n{script}"));
    }
}

/// A fake's runs, each its argument list.
type Calls = Vec<Vec<String>>;

/// The argument lists elevator `name` was run with, and what it was fed; forgotten.
fn take_elevated(sandbox: &Sandbox, name: &str) -> (Calls, Option<Vec<u8>>) {
    let file = sandbox.path(&format!("fakes/{name}.stdin"));
    let fed = std::fs::read(&file).ok();
    let _ = std::fs::remove_file(&file);
    (take_calls(sandbox, name), fed)
}

/// A pass store under the sandbox's HOME, and a fake `pass`: entries whose name holds
/// `locked` fail, `empty` prints nothing, `blank` an empty first line, anything else its
/// value and a second line.
fn pass_store(sandbox: &Sandbox, entries: &[&[u8]]) {
    let store = sandbox.path("home/.password-store");
    for entry in entries {
        let file = store.join(OsStr::from_bytes(entry));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, "").unwrap();
    }
    sandbox.fake(
        "pass",
        "case $2 in\n\
         *locked*) echo 'gpg: no key' >&2; exit 2 ;;\n\
         *empty*) ;;\n\
         *blank*) printf '\\nsecond\\n' ;;\n\
         *$'\\xff'*) echo 'value of a name in bytes' ;;\n\
         *crlf*) printf 'value of crlf\\r\\nsecond\\r\\n' ;;\n\
         *) printf 'value of %s\\nuser: someone\\n' \"$2\" ;;\n\
         esac",
    );
}

/// Runs both on the same files and checks they print, end and elevate the same, with the
/// same bytes for the helper. Where 0.6.0 stops with a traceback, one `ai-dlp: ` line.
fn same_as_0_6_0(
    sandbox: &Sandbox,
    args: &[&[u8]],
    stdin: Option<&[u8]>,
) -> (Ran, Option<Vec<u8>>) {
    let args: Vec<&OsStr> = args.iter().map(|a| OsStr::from_bytes(a)).collect();
    let what = format!("{args:?}");
    let want = run_args(old_add_secrets(sandbox), &args, stdin);
    let (mut want_calls, want_fed) = take_elevated(sandbox, "pkexec");
    let want_pass = take_calls(sandbox, "pass");
    let got = run_args(new_add_secrets(sandbox), &args, stdin);
    assert_eq!(got.stdout(), want.stdout(), "{what}: {}", got.stderr());
    if want.stderr().contains("Traceback") {
        let err = got.stderr();
        assert!(
            err.starts_with("ai-dlp: ") && err.lines().count() == 1,
            "{what}: {err}"
        );
        // Python's last line is `<class>: <text>`; the text is kept.
        let last = want.stderr();
        let last = last.trim_end().lines().last().unwrap();
        if last.contains("[Errno ") || last.contains("home directory") {
            let text = last.split_once(": ").unwrap().1;
            assert!(err.trim_end().ends_with(text), "{what}: {err} / {last}");
        }
    } else {
        assert_eq!(got.stderr(), want.stderr(), "{what}");
    }
    assert_eq!(got.code, want.code, "{what}");
    let (calls, fed) = take_elevated(sandbox, "pkexec");
    for call in &mut want_calls {
        assert_eq!(call.as_slice(), ["/HELPERS/merge-secrets"], "{what}");
        *call = vec![
            display(sandbox, "sysroot/usr/bin/ai-dlp"),
            "admin".into(),
            "merge-secrets".into(),
        ];
    }
    assert_eq!(calls, want_calls, "{what}");
    assert_eq!(fed, want_fed, "{what}");
    assert_eq!(take_calls(sandbox, "pass"), want_pass, "{what}");
    assert!(take_calls(sandbox, "sudo").is_empty(), "{what}");
    (got, fed)
}

#[cfg(feature = "test-harness")]
#[test]
fn add_secrets_matches_0_6_0() {
    let sandbox = Sandbox::new("add-secrets");
    fake_elevators(&sandbox, "echo the helper; echo its error >&2");

    // Values on stdin; each kind of line end.
    let (ran, fed) = same_as_0_6_0(
        &sandbox,
        &[],
        Some(b"value-b\nabc\r\nvalue-a\rvalue-b\n\n  spaces kept  \nx\x0bvalue-c\xc2\x85value-d"),
    );
    assert_eq!(
        ran.stdout(),
        "the helper\nAdded 5 value(s) to the ai-dlp secret list (2 shorter than 4 chars skipped).\n"
    );
    assert_eq!(
        fed.as_deref(),
        Some(&b"  spaces kept  \nvalue-a\nvalue-b\nvalue-c\nvalue-d\n"[..])
    );
    let (ran, _) = same_as_0_6_0(&sandbox, &[], Some(b"only-value\n"));
    assert_eq!(
        ran.stdout(),
        "the helper\nAdded 1 value(s) to the ai-dlp secret list.\n"
    );
    // Nothing long enough, and nothing at all.
    for stdin in [&b"abc\n"[..], b"", b"\n\n"] {
        let (ran, fed) = same_as_0_6_0(&sandbox, &[], Some(stdin));
        assert_eq!(
            ran.stdout(),
            "No values of 4+ characters found; nothing to add.\n"
        );
        assert_eq!((ran.code, fed), (0, None));
    }

    // KEY=VALUE files.
    sandbox.write(
        "a.env",
        "# comment=not-this\n\nA=plain-value\nexport B=exported-value\nexport  C = spaced-value \n\
         D=\"double quoted\"\nE='single quoted'\nF=\"mismatched'\nG=with=equals=\nH=\n\
         no equals sign\n  I  =  \"  inner kept  \"  \nJ=\"\nK=''\nL=\"\"\"\"\"\"\n#M=x\nexport=N-value\n\
         O=value # comment kept\r\nP=\u{a0}nbsp-stripped\u{3000}\nQ=\"it's\"\nR=abc\n",
    );
    sandbox.write(
        "home/b.env",
        b"X=from-home\nY=caf\xe9-\xff\nZ=\x1cunit-sep\x1f\n",
    );
    let a = display(&sandbox, "a.env");
    let (ran, fed) = same_as_0_6_0(&sandbox, &[a.as_bytes(), b"~/b.env"], Some(b""));
    let fed = String::from_utf8_lossy(&fed.unwrap()).into_owned();
    assert!(
        fed.contains("\nwith=equals=\n") && fed.contains("\nfrom-home\n"),
        "{fed}"
    );
    assert!(ran.stdout().contains("shorter than 4 chars skipped"));
    same_as_0_6_0(&sandbox, &[b"a.env", b".//a.env", b"./~/../a.env"], None);

    // Files that cannot be read.
    for arg in [
        &b"missing.env"[..],
        b"",
        b"home",
        b"--bogus",
        b"it's missing",
        b"~no_such_account_q9/x",
        b"a.env/x",
    ] {
        let (ran, fed) = same_as_0_6_0(&sandbox, &[b"a.env", arg], Some(b"piped-value\n"));
        assert_eq!((ran.code, fed), (1, None), "{arg:?}");
    }

    // ~/.pgpass: none, then one.
    let (ran, _) = same_as_0_6_0(&sandbox, &[b"--pgpass"], None);
    assert_eq!(ran.code, 0);
    sandbox.write(
        "home/.pgpass",
        b"# host:1:db:user:not-this\n\nh:1:d:u:plain-pw\nh:1:d:u:esc\\:colon\\\\slash\n\
          h\\:x:1:d:u:host-escaped\nh:1:d:u:more:colons:here\nh:1:d:only-four\nh:1:d:u:\n\
          h:1:d:u:ends-in-backslash\\\n  h:1:d:u: spaces kept \r\nh:1:d:u:caf\xe9-pw\n",
    );
    let (_, fed) = same_as_0_6_0(&sandbox, &[b"--pgpass"], None);
    assert!(fed.unwrap().windows(16).any(|w| w == b"\nesc:colon\\slash"));

    // The pass store, in the order of its paths' parts.
    pass_store(
        &sandbox,
        &[
            b"b.gpg",
            b"a.gpg",
            b"a/z.gpg",
            b"a-b.gpg",
            b"a/locked.gpg",
            b"empty.gpg",
            b"blank.gpg",
            b"crlf.gpg",
            b".hidden/x.gpg",
            b".gpg",
            b"dir.gpg/inner.gpg",
            b"not-an-entry.txt",
            b"UPPER.GPG",
            b".gpg-id",
            b"with space.gpg",
            b"locked-caf\xe9.gpg",
            "\u{e9}.gpg".as_bytes(),
            "\u{10348}.gpg".as_bytes(),
            "\u{fb01}.gpg".as_bytes(),
            b"\xff.gpg",
        ],
    );
    let store = sandbox.path("home/.password-store");
    std::fs::create_dir(sandbox.path("elsewhere")).unwrap();
    std::fs::write(sandbox.path("elsewhere/linked.gpg"), "").unwrap();
    symlink(sandbox.path("elsewhere"), store.join("link")).unwrap();
    symlink(
        sandbox.path("elsewhere/linked.gpg"),
        store.join("to-file.gpg"),
    )
    .unwrap();
    symlink("nowhere", store.join("dangling.gpg")).unwrap();
    let (ran, fed) = same_as_0_6_0(&sandbox, &[b"--pass"], None);
    assert!(
        ran.stderr()
            .contains("  skipped pass entry (could not decrypt): a/locked\n"),
        "{}",
        ran.stderr()
    );
    assert!(String::from_utf8_lossy(&fed.unwrap()).contains("\nvalue of a/z\n"));
    // Everything at once, and options twice.
    same_as_0_6_0(
        &sandbox,
        &[b"--pass", b"a.env", b"--pgpass", b"--pgpass"],
        Some(b"piped-value\nplain-value\n"),
    );

    // The help, wherever it is asked for: before anything is read.
    for args in [
        &[&b"--help"[..]][..],
        &[b"-h"],
        &[b"missing.env", b"--pass", b"-h"],
    ] {
        let (ran, fed) = same_as_0_6_0(&sandbox, args, Some(b"piped-value\n"));
        assert_eq!((ran.code, fed), (0, None));
        assert!(ran.stdout().starts_with("Collect secret values and add"));
    }
}

/// PASSWORD_STORE_DIR elsewhere, missing or empty (the current folder), and no `pass`.
#[cfg(feature = "test-harness")]
#[test]
fn the_pass_store_is_found_as_0_6_0_finds_it() {
    let sandbox = Sandbox::new("pass-store");
    fake_elevators(&sandbox, "");
    pass_store(&sandbox, &[b"one.gpg"]);
    let run_both = |dir: Option<&OsString>| {
        let [old, new] = [old_add_secrets(&sandbox), new_add_secrets(&sandbox)].map(|mut cmd| {
            match dir {
                Some(dir) => cmd.env("PASSWORD_STORE_DIR", dir),
                None => cmd.env_remove("PASSWORD_STORE_DIR"),
            };
            let ran = run_args(cmd, &["--pass"], None);
            (
                ran,
                take_elevated(&sandbox, "pkexec").1,
                take_calls(&sandbox, "pass"),
            )
        });
        assert_eq!(new.0.stdout(), old.0.stdout(), "{dir:?}");
        assert_eq!(new.0.code, old.0.code, "{dir:?}");
        assert_eq!((&new.1, &new.2), (&old.1, &old.2), "{dir:?}");
        new
    };
    assert_eq!(run_both(None).1.as_deref(), Some(&b"value of one\n"[..]));
    let missing = sandbox.path("no-store").into_os_string();
    assert_eq!(run_both(Some(&missing)).1, None);
    // Empty: the current folder (the sandbox itself).
    let here = run_both(Some(&OsString::new()));
    assert_eq!(here.2, [["show", "home/.password-store/one"]]);
    // A value that is not UTF-8 is kept as it is (0.6.0 stops with a traceback).
    sandbox.fake("pass", "printf 'caf\\xe9-value\\nmore\\n'");
    let ran = run_args(new_add_secrets(&sandbox), &["--pass"], None);
    assert_eq!((ran.code, ran.stderr().as_str()), (0, ""));
    let (_, fed) = take_elevated(&sandbox, "pkexec");
    assert_eq!(fed.as_deref(), Some(&b"caf\xe9-value\n"[..]));
    take_calls(&sandbox, "pass");
    // No pass on PATH: 0.6.0 stops with a traceback.
    std::fs::remove_file(sandbox.path("bin/pass")).unwrap();
    let ran = run_both(None).0;
    assert_eq!(ran.code, 1);
    assert_eq!(
        ran.stderr(),
        "ai-dlp: cannot read the values: [Errno 2] No such file or directory: 'pass'\n"
    );
}

/// No source at all (stdin is a terminal): the help, exit 2. --pgpass without the file is
/// no source either; --pass is one even when the store is empty.
#[cfg(feature = "test-harness")]
#[test]
fn no_source_prints_the_help() {
    let sandbox = Sandbox::new("add-secrets-none");
    fake_elevators(&sandbox, "");
    for args in [&[][..], &["--pgpass"], &["--pass"]] {
        let [want, got] = [old_add_secrets(&sandbox), new_add_secrets(&sandbox)].map(|mut cmd| {
            cmd.args(args);
            common::run_on_pty(cmd, OnPty::Stdin)
        });
        assert_eq!(got.stdout(), want.stdout(), "{args:?}");
        assert_eq!(got.stderr(), want.stderr(), "{args:?}");
        assert_eq!(got.code, want.code, "{args:?}");
        assert_eq!(got.code, if args == ["--pass"] { 0 } else { 2 });
    }
}

/// sudo when stdout is a terminal (stdin is not one here), so it can ask there.
#[cfg(feature = "test-harness")]
#[test]
fn a_terminal_stdout_elevates_with_sudo() {
    let sandbox = Sandbox::new("add-secrets-tty");
    fake_elevators(&sandbox, "");
    sandbox.write("a.env", "A=file-value\n");
    let mut cmd = new_add_secrets(&sandbox);
    cmd.arg("a.env");
    let got = common::run_on_pty(cmd, OnPty::Stdout);
    assert_eq!(
        got.stdout(),
        "Added 1 value(s) to the ai-dlp secret list.\n"
    );
    let (calls, fed) = take_elevated(&sandbox, "sudo");
    assert_eq!(calls.len(), 1);
    assert_eq!(fed.as_deref(), Some(&b"file-value\n"[..]));
    assert!(take_calls(&sandbox, "pkexec").is_empty());
}

/// A helper that fails, or cannot be run: one line, exit 1 (0.6.0: a traceback, exit 1).
#[cfg(feature = "test-harness")]
#[test]
fn a_failed_helper_is_one_line_and_exit_1() {
    let sandbox = Sandbox::new("add-secrets-fail");
    for (script, why) in [
        ("exit 126", "the root helper ended with exit code 126"),
        ("kill -TERM $$", "the root helper was ended by signal 15"),
    ] {
        fake_elevators(&sandbox, script);
        let (ran, _) = same_as_0_6_0(&sandbox, &[], Some(b"some-value\n"));
        assert_eq!(ran.code, 1);
        assert_eq!(
            ran.stderr(),
            format!("ai-dlp: cannot add the values: {why}\n")
        );
        assert_eq!(ran.stdout(), "");
    }
    std::fs::remove_file(sandbox.path("bin/pkexec")).unwrap();
    let got = run_args(
        new_add_secrets(&sandbox),
        &[] as &[&str],
        Some(b"some-value\n"),
    );
    assert_eq!(got.code, 1);
    assert_eq!(
        got.stderr(),
        "ai-dlp: cannot add the values: pkexec: command not found\n"
    );
}

/// The sandbox's group file, with an ai-dlp group.
fn group_file(sandbox: &Sandbox) {
    sandbox.write("sysroot/etc/group", "root:x:0:\nai-dlp:x:961:\n");
}

/// 0.6.0's merge-secrets on the sandbox's secrets.txt, without its chown.
fn old_merge(sandbox: &Sandbox) -> Command {
    reference(
        sandbox,
        "merge-secrets",
        &[
            ("/etc/ai-dlp/", &format!("{}/", display(sandbox, "etc"))),
            ("chown root:ai-dlp \"$tmp\"\n", ""),
        ],
    )
}

fn new_merge(sandbox: &Sandbox) -> Command {
    sandbox.ai_dlp(&["admin", "merge-secrets"])
}

fn set_secrets(sandbox: &Sandbox, text: Option<&[u8]>) {
    let path = sandbox.path("etc/secrets.txt");
    let _ = std::fs::remove_file(&path);
    if let Some(text) = text {
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// secrets.txt's bytes and mode, or None when there is none.
fn secrets_state(sandbox: &Sandbox) -> Option<(Vec<u8>, u32)> {
    let path = sandbox.path("etc/secrets.txt");
    let meta = std::fs::symlink_metadata(&path).ok()?;
    Some((
        std::fs::read(&path).unwrap(),
        meta.permissions().mode() & 0o7777,
    ))
}

#[cfg(feature = "test-harness")]
#[test]
fn merge_secrets_matches_0_6_0() {
    let sandbox = Sandbox::new("merge-secrets");
    group_file(&sandbox);
    type Case<'a> = (&'a str, Option<&'a [u8]>, &'a [u8]);
    let cases: &[Case] = &[
        ("no list yet", None, b"value-b\nvalue-a\nvalue-b\n"),
        ("nothing new", Some(b"value-a\n"), b""),
        ("nothing at all", None, b""),
        ("an empty list", Some(b""), b"value-a"),
        (
            "the list's order, then the new ones",
            Some(b"zzzz\naaaa\nzzzz\n"),
            b"mmmm\naaaa\nbbbb\n",
        ),
        (
            "short and blank lines go, comments stay",
            Some(b"# a comment\n\nabc\n    \nabcd\n"),
            b"xyz\n\nwxyz\n",
        ),
        (
            "only \\n ends a line",
            Some(b"one\rtwo\r\n"),
            b"a\x0bb\x0cc\nl1\xe2\x80\xa8l2\nabc\r\nabcd\r\nabcd\n",
        ),
        (
            "characters, not bytes",
            Some("\u{65e5}\u{672c}\u{8a9e}\n\u{65e5}\u{672c}\u{8a9e}\u{5b57}\n".as_bytes()),
            "\u{e9}\u{e9}\u{e9}\n\u{e9}\u{e9}\u{e9}\u{e9}\n\u{1f511}\u{1f511}\n".as_bytes(),
        ),
        (
            "bytes that are not UTF-8",
            Some(b"caf\xe9\nab\xff\n"),
            b"\xff\xfe\xfd\n\xff\xfe\xfd\xfc\nab\xff\xfe\n\xed\xa0\x80x\n",
        ),
    ];
    for (what, list, stdin) in cases {
        set_secrets(&sandbox, *list);
        let want = common::run(old_merge(&sandbox), Some(stdin));
        assert_eq!(want.code, 0, "{what}: {}", want.stderr());
        let want_file = secrets_state(&sandbox);
        set_secrets(&sandbox, *list);
        let got = common::run(new_merge(&sandbox), Some(stdin));
        assert_eq!((got.code, got.stderr().as_str()), (0, ""), "{what}");
        assert_eq!(got.stdout(), want.stdout(), "{what}");
        assert_eq!(secrets_state(&sandbox), want_file, "{what}");
        assert_eq!(want_file.unwrap().1, 0o640, "{what}");
        assert!(!sandbox.path("etc/.secrets.txt.tmp").exists(), "{what}");
    }
    // A list whose last line has no newline: 0.6.0 glued the first new value to it.
    set_secrets(&sandbox, Some(b"value-a"));
    let got = common::run(new_merge(&sandbox), Some(b"value-b\n"));
    assert_eq!(got.stdout(), "ai-dlp secret list now holds 2 value(s).\n");
    assert_eq!(secrets_state(&sandbox).unwrap().0, b"value-a\nvalue-b\n");
}

/// Values that are not ASCII, or not UTF-8, through both programs: counted by character,
/// sorted by code point (a stray byte is U+DC80..U+DCFF), and kept byte for byte.
#[cfg(feature = "test-harness")]
#[test]
fn non_ascii_and_invalid_utf8_values_sort_and_count_like_python() {
    let sandbox = Sandbox::new("secrets-bytes");
    group_file(&sandbox);
    let values: &[&[u8]] = &[
        "\u{65e5}\u{672c}\u{8a9e}".as_bytes(), // 3 characters, 9 bytes
        "\u{65e5}\u{672c}\u{8a9e}\u{5b57}".as_bytes(),
        "\u{ffff}wide".as_bytes(),
        "\u{e000}private".as_bytes(),
        "\u{10348}astral".as_bytes(),
        "\u{d7ff}below".as_bytes(),
        b"\xffbyte",
        b"\x80byte",
        b"\xed\xa0\x80x", // a surrogate's bytes: three characters and one
        b"\xed\xa0\x80",
        b"ab\xff",
        b"ab\xff\xfe",
        b"\xe2\x82cut",
        b"zzzz",
        "e\u{301}e\u{301}".as_bytes(),
    ];
    let mut stdin = values.join(&b'\n');
    stdin.push(b'\n');
    fake_elevators(&sandbox, "");
    let (ran, fed) = same_as_0_6_0(&sandbox, &[], Some(&stdin));
    assert_eq!(
        ran.stdout(),
        "Added 12 value(s) to the ai-dlp secret list (3 shorter than 4 chars skipped).\n"
    );
    let order: Vec<Vec<u8>> = fed
        .as_deref()
        .unwrap()
        .split(|&b| b == b'\n')
        .map(<[u8]>::to_vec)
        .collect();
    let at = |v: &[u8]| order.iter().position(|o| o == v).unwrap();
    assert!(at("\u{d7ff}below".as_bytes()) < at(b"\x80byte"));
    assert!(at(b"\x80byte") < at(b"\xffbyte"));
    assert!(at(b"\xffbyte") < at("\u{e000}private".as_bytes()));
    assert!(at("\u{ffff}wide".as_bytes()) < at("\u{10348}astral".as_bytes()));

    // The helper keeps the same ones, in the order they come.
    let got = common::run(new_merge(&sandbox), fed.as_deref());
    assert_eq!(got.stdout(), "ai-dlp secret list now holds 12 value(s).\n");
    assert_eq!(secrets_state(&sandbox).unwrap().0, fed.unwrap());
    let got = common::run(new_merge(&sandbox), Some(&stdin));
    assert_eq!(got.stdout(), "ai-dlp secret list now holds 12 value(s).\n");
}

/// secrets.txt is 0640 for the ai-dlp group, which must exist; the environment is not read.
#[cfg(feature = "test-harness")]
#[test]
fn secrets_mode_and_group() {
    let sandbox = Sandbox::new("secrets-mode");
    // No such group: nothing is written.
    sandbox.write("sysroot/etc/group", "root:x:0:\nai-dlp-x:x:7:\n");
    set_secrets(&sandbox, Some(b"value-a\n"));
    let got = common::run_admin_checking_env(new_merge(&sandbox), Some(b"value-b\n"));
    assert_eq!((got.code, got.stdout().as_str()), (1, ""));
    let err = got.stderr();
    assert!(
        err.starts_with("ai-dlp: cannot write the secret list: no group ai-dlp in ")
            && err.lines().count() == 1,
        "{err}"
    );
    assert_eq!(
        secrets_state(&sandbox),
        Some((b"value-a\n".to_vec(), 0o600))
    );
    // With it: 0640, whatever the mode was; a stale temp name that is a link is not
    // written through.
    group_file(&sandbox);
    let outside = sandbox.write("outside.txt", "untouched\n");
    symlink(&outside, sandbox.path("etc/.secrets.txt.tmp")).unwrap();
    let got = common::run_admin_checking_env(new_merge(&sandbox), Some(b"value-b\n"));
    assert_eq!((got.code, got.stderr().as_str()), (0, ""));
    assert_eq!(
        secrets_state(&sandbox),
        Some((b"value-a\nvalue-b\n".to_vec(), 0o640))
    );
    assert_eq!(std::fs::read(&outside).unwrap(), b"untouched\n");
}

/// More than 64 MiB on stdin, or in the list the values would make: refused, and the list
/// stays as it was.
#[cfg(feature = "test-harness")]
#[test]
fn stdin_over_64_mib_is_refused_and_nothing_written() {
    let sandbox = Sandbox::new("secrets-big");
    group_file(&sandbox);
    set_secrets(&sandbox, Some(b"value-a\n"));
    let refused = |stdin: &[u8], start: &str| {
        let got = common::run(new_merge(&sandbox), Some(stdin));
        assert_eq!((got.code, got.stdout().as_str()), (1, ""), "{start}");
        let err = got.stderr();
        assert!(err.starts_with(start) && err.lines().count() == 1, "{err}");
        assert_eq!(
            secrets_state(&sandbox),
            Some((b"value-a\n".to_vec(), 0o600))
        );
        assert!(!sandbox.path("etc/.secrets.txt.tmp").exists());
    };
    let mut big = vec![b'x'; (64 << 20) + 1];
    refused(
        &big,
        "ai-dlp: cannot read the values: the input is larger than 64 MiB",
    );
    big.pop();
    refused(&big, "ai-dlp: cannot write the secret list: ");
}

/// No value reaches any output, whatever fails, nor any program's arguments.
#[cfg(feature = "test-harness")]
#[test]
fn values_never_printed() {
    let sandbox = Sandbox::new("secrets-quiet");
    let [env, pg, pass, piped, listed] = ["env", "pg", "pass", "piped", "listed"].map(random_value);
    let all = [&env, &pg, &pass, &piped, &listed];
    sandbox.write("a.env", format!("A={env}\n{env}-no-equals\n"));
    sandbox.write("home/.pgpass", format!("h:1:d:u:{pg}\n"));
    pass_store(&sandbox, &[b"one.gpg", b"two-locked.gpg"]);
    // A pass that says the value on stderr as well, and fails for one entry.
    sandbox.fake(
        "pass",
        &format!("echo '{pass}'; echo '{pass}' >&2; [[ $2 == one ]]"),
    );
    let quiet = |what: &str, ran: &Ran| {
        for value in all {
            for (stream, text) in [("stdout", ran.stdout()), ("stderr", ran.stderr())] {
                assert!(
                    !text.contains(value.as_str()),
                    "{what}: a value on {stream}"
                );
            }
        }
    };
    let stdin = format!("{piped}\n");
    let add = |what: &str, args: &[&str], code: i32| {
        let ran = run_args(new_add_secrets(&sandbox), args, Some(stdin.as_bytes()));
        assert_eq!(ran.code, code, "{what}: {}", ran.stderr());
        quiet(what, &ran);
        for name in ["pkexec", "sudo", "pass"] {
            for arg in take_calls(&sandbox, name).concat() {
                assert!(
                    !all.iter().any(|v| arg.contains(v.as_str())),
                    "{what}: {name}"
                );
            }
        }
        ran
    };
    let sources = ["a.env", "--pgpass", "--pass"];
    // The real helper behind a pkexec that only runs it.
    group_file(&sandbox);
    set_secrets(&sandbox, Some(format!("{listed}\n").as_bytes()));
    sandbox.fake("pkexec", "exec \"$@\"");
    let ran = add("added", &sources, 0);
    assert_eq!(
        ran.stdout(),
        "ai-dlp secret list now holds 5 value(s).\nAdded 4 value(s) to the ai-dlp secret list.\n"
    );
    let list = String::from_utf8(secrets_state(&sandbox).unwrap().0).unwrap();
    assert!(all.iter().all(|v| list.contains(v.as_str())));
    // The helper fails: no group, a list that is a link, a folder.
    std::fs::remove_file(sandbox.path("sysroot/etc/group")).unwrap();
    add("no group", &sources, 1);
    group_file(&sandbox);
    let secrets = sandbox.path("etc/secrets.txt");
    std::fs::rename(&secrets, sandbox.path("moved.txt")).unwrap();
    symlink(sandbox.path("moved.txt"), &secrets).unwrap();
    add("a link", &sources, 1);
    std::fs::remove_file(&secrets).unwrap();
    std::fs::create_dir(&secrets).unwrap();
    add("a folder", &sources, 1);
    // The elevation fails, and a source does.
    sandbox.fake("pkexec", "exit 127");
    add("refused", &sources, 1);
    add("a missing file", &["a.env", "missing.env"], 1);
    std::fs::remove_file(sandbox.path("bin/pkexec")).unwrap();
    add("no pkexec", &sources, 1);
}
