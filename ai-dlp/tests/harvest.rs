//! `ai-dlp harvest-values`, `ai-dlp admin harvest` and `ai-dlp harvest`, against 0.6.0's
//! core/aidlp_tool.py (`harvest_text`, `harvest-values`, `write-list`), linux/harvest and
//! linux/ai-dlp's `cmd_harvest`.
//!
//! Every secret is made at run time, and compared as the SHA-256 of its bytes: no value is
//! ever printed, by a failing assertion either ([`digest`], [`digests`]). Every folder is
//! the sandbox's, HOME included. runuser, pkexec and journalctl are recording fakes.
#![cfg_attr(not(feature = "test-harness"), allow(dead_code, unused_imports))]

mod common;

use common::{OnPty, Ran, Sandbox};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// The SHA-256 of `bytes`, in hex.
fn digest(bytes: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn digests<'a>(values: impl IntoIterator<Item = &'a Vec<u8>>) -> BTreeSet<String> {
    values.into_iter().map(|v| digest(v)).collect()
}

/// The digests of the lines of `bytes`.
fn line_digests(bytes: &[u8]) -> Vec<String> {
    let mut lines: Vec<&[u8]> = bytes.split(|&b| b == b'\n').collect();
    assert_eq!(lines.pop(), Some(&b""[..]), "ends with a newline");
    lines.into_iter().map(digest).collect()
}

/// A small generator of test data, seeded from /dev/urandom or fixed.
struct Random(u64);

impl Random {
    fn fresh() -> Random {
        use std::io::Read;
        let mut seed = [0u8; 8];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut seed))
            .expect("read /dev/urandom");
        Random(u64::from_le_bytes(seed) | 1)
    }

    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 11) % n as u64) as usize
    }

    fn pick<'a, T: ?Sized>(&mut self, from: &[&'a T]) -> &'a T {
        from[self.below(from.len())]
    }

    /// A value the harvest keeps: letters and digits, with a digit in it.
    fn secret(&mut self) -> String {
        let letters = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
        let mut s: String = (0..15)
            .map(|_| letters[self.below(letters.len())] as char)
            .collect();
        s.insert(7, '7');
        s
    }
}

/// `template` with each `@` a fresh secret.
fn filled(random: &mut Random, template: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in template {
        match b {
            b'@' => out.extend(random.secret().bytes()),
            b => out.push(b),
        }
    }
    out
}

/// What 0.6.0's `harvest_text` finds in each (name, content), as digests.
fn python_harvest_text(sandbox: &Sandbox, cases: &[(String, Vec<u8>)]) -> Vec<BTreeSet<String>> {
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let input: String = cases
        .iter()
        .map(|(name, text)| format!("{} {}\n", hex(name.as_bytes()), hex(text)))
        .collect();
    let input = sandbox.write("tmp/cases", input);
    let code = r#"
import hashlib, aidlp_tool
for line in open(sys.argv[1]):
    name, text = (bytes.fromhex(h) for h in line.rstrip("\n").split(" "))
    # Path.read_text(encoding="utf-8", errors="surrogateescape")
    text = text.decode("utf-8", "surrogateescape").replace("\r\n", "\n").replace("\r", "\n")
    found = aidlp_tool.harvest_text(name.decode(), text)
    print(",".join(hashlib.sha256(v.encode("utf-8", "surrogateescape")).hexdigest() for v in found))
"#;
    let ran = common::run(sandbox.python_code(code, &[input.as_os_str()]), None);
    assert_eq!(ran.code, 0, "python: {}", ran.stderr());
    let out: Vec<BTreeSet<String>> = ran
        .stdout()
        .lines()
        .map(|l| {
            l.split(',')
                .filter(|d| !d.is_empty())
                .map(str::to_string)
                .collect()
        })
        .collect();
    assert_eq!(out.len(), cases.len());
    out
}

fn same_harvest_text(sandbox: &Sandbox, cases: &[(String, Vec<u8>)]) -> usize {
    let theirs = python_harvest_text(sandbox, cases);
    let mut total = 0;
    for (n, ((name, text), theirs)) in cases.iter().zip(&theirs).enumerate() {
        let ours = digests(&aidlp_cli::harvest::harvest_text(name.as_bytes(), text));
        assert_eq!(&ours, theirs, "case {n}, a file named {name}");
        total += ours.len();
    }
    total
}

/// The files of the corpus: (name, template, how many values it holds).
const CORPUS: &[(&str, &[u8], usize)] = &[
    (
        ".env",
        b"# API_KEY=@\n; SECRET=@\n// TOKEN=@\nexport DB_PASSWORD=@\nAPI_KEY='@'  # note\n\
          TOKEN=\"@\";\nCLIENT_SECRET = @ # trailing\nCLIENT_SECRET2=@\t#x\nAUTH_TOKEN=@,\n\
          PUBLIC_KEY=@\nTOKEN_URL=@\nDB_PASSWORD=postgres\nDB_PASSWORD=${OTHER}\nNAME=@\n\
          MASTER_KEY=\"a\\\"@\"\nSALT='@' trailing\nDSN=two words @\nPWD=ab1\nPIN_SECRET=12345\n\
          SECRET_B=12345678\nSECRET_C=1.2.3-rc1\nSECRET_D=com.example.app\nSECRET_E=http://h/x\n\
          SECRET_F=$(cat x)\nSECRET_G={{ x.y }}\nSECRET_H=%(x)s\nSECRET_I=xxxx\nSECRET_J=***\n\
          SECRET_K=<fill me>\nSECRET_L=your-api-key\nSECRET_M=&anchor1x\nSECRET_N=|\nSECRET_O=[@]\n",
        8,
    ),
    (
        "application.yml",
        b"api:\n  key: @\n  other: @\n  value: '@'\nspring:\n  datasource:\n    password: @\n\
          \x20   url: jdbc:postgresql://user:@@db.local/x\npublic:\n  key: @\ntoken:\n    key: @\n\
          \x20 value: @\n- secret: @\n  - password: \"@\"\napp.api.key: @\nurl: https://u:@@h/p\n\
          list:\n\tkey: @\n",
        7,
    ),
    (
        "config.toml",
        b"[server]\nkey = \"@\"\n[server.api]\nkey = \"@\"  # c\n[[token]]\nvalue = '@'\n\
          [ secret ] # c\nkey=@\n[public.key]\nvalue = @\n[plain]\nvalue = @\npassword = @\n",
        4,
    ),
    // A [section] ends the mappings above it.
    ("config.toml", b"api:\n[plain]\n  key = '@'\n", 0),
    (
        "config.json",
        br#"{"password":"@","api":{"key":"@","list":[{"value":"@"},["x",{"key":"@"}]]},
            "note":"https://u:@@h","key":"@","secret":"two @","n":1,"token":null,"dup":1,
            "token":"@","token":"@","client_secret":"\u00e9\ud83d\ude00@","id":{"password":"@"}}"#,
        5,
    ),
    (
        "SECRETS.JSON",
        b"{\n  // not JSON\n  \"password\": \"@\",\n  \"api\": {\n    \"key\": \"@\"\n  },\n}\n",
        1,
    ),
    ("config.json", b"\xef\xbb\xbf{\"password\": \"@\"}", 0),
    ("config.json", b"{\"password\": \"@\", \"n\": NaN, \"m\": -0}", 1),
    ("config.json", b"{\"password\":\"@\"} x", 0),
    ("config.json", b"{\0\"\0", 0),
    (
        ".pgpass",
        b"#h:1:d:u:@\nh:5432:d:u:@\nh:1:d:u\\:x:@:y\nh:1:d:u:a\\:@\\\\\nh:1:d:u\nh:1:d:u:postgres\n\n",
        3,
    ),
    (
        ".netrc",
        b"machine h login u password @\nmachine h2\n  password\t@\nxpassword @\npassword\n@\n",
        3,
    ),
    (
        "secrets.properties",
        b"password=\xff\xfe@\r\ntoken=caf\xe9@\rapi_key=\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e\n\
          secret=\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e\xe5\xad\x97\nsalt=\xed\xa0\x80@\x0cpwd=@\n\
          \xc2\xa0pwd\xe2\x80\x83=\xe2\x80\x83@\xc2\x85token=@\xe2\x80\xa8dsn=@\n",
        8,
    ),
    // The Kelvin sign and the long s match k and s with (?i).
    ("x.env", "TO\u{212a}EN=@\n\u{17f}ecret=@\n".as_bytes(), 0),
];

#[test]
fn harvest_text_matches_0_6_0() {
    let sandbox = Sandbox::new("harvest-text");
    let mut random = Random::fresh();
    let mut cases: Vec<(String, Vec<u8>)> = CORPUS
        .iter()
        .map(|(name, template, _)| (name.to_string(), filled(&mut random, template)))
        .collect();
    // Redaction markers are placeholders (built here, never typed out).
    let marker = format!("TOKEN={}aws-key:ab12]\n", aidlp_scan::marker::PREFIX);
    cases.push((".env".into(), marker.into_bytes()));
    same_harvest_text(&sandbox, &cases);
    // The corpus exercises what it says: the number of values in each file.
    for ((name, text), (_, _, want)) in cases.iter().zip(CORPUS) {
        let found = aidlp_cli::harvest::harvest_text(name.as_bytes(), text);
        assert_eq!(
            found.len(),
            *want,
            "values in the {name} of {} bytes",
            text.len()
        );
    }
}

/// The same on 4,000 files put together at random from the pieces the patterns look at.
#[test]
fn harvest_text_matches_0_6_0_on_random_files() {
    const PIECES: &[&str] = &[
        "\n",
        "\n",
        "\n",
        "\n",
        "\r\n",
        "\u{85}",
        "\t",
        " ",
        "  ",
        "    ",
        "=",
        "=",
        ":",
        ": ",
        "\"",
        "'",
        "\\",
        "\\\"",
        "#",
        " #",
        "\t#",
        ";",
        "//",
        ",",
        "-",
        "- ",
        "[",
        "]",
        "[[",
        "]]",
        "{",
        "}",
        "{\"",
        "\":",
        "\":\"",
        "\",\"",
        "\"}",
        "[{\"",
        "export ",
        "key",
        "value",
        "KEY",
        "api",
        "api:\n  ",
        "[api]\n",
        "token",
        "password",
        "secret",
        "Secret_Id",
        "public",
        "user_name",
        "client-secret",
        "auth.key",
        "salt",
        "dsn",
        "url",
        "x",
        "https://",
        "u:",
        "@",
        "@",
        "@",
        "~",
        "~h/",
        "postgres",
        "true",
        "${A}",
        "$(x)",
        "{{a}}",
        "%(a)s",
        "<a>",
        "12345",
        "1234567",
        "1.2.3",
        "a.b.c",
        "...",
        "***",
        "xxx",
        "\u{e9}",
        "\u{65e5}\u{672c}",
        "\u{a0}",
        "null",
        "machine ",
        "password ",
        "h:1:d:u:",
        "token=@",
        "key: @",
        "\npassword: '@'",
        "\"secret\":\"@\"",
        "\u{2028}",
        "|",
        ">",
        "&",
        "*",
    ];
    let sandbox = Sandbox::new("harvest-random");
    let mut random = Random::fresh();
    eprintln!("seed {}", random.0);
    let names = [
        ".env",
        "config.yml",
        "config.json",
        ".pgpass",
        ".netrc",
        "a.toml",
    ];
    let cases: Vec<(String, Vec<u8>)> = (0..4000)
        .map(|_| {
            let name = random.pick(&names).to_string();
            let mut text = Vec::new();
            for _ in 0..random.below(60) {
                match random.pick(PIECES) {
                    "@" => text.extend(random.secret().bytes()),
                    "~" => text.push(b'@'),
                    "~h/" => text.extend(b"@h/"),
                    piece => text.extend(filled(&mut random, piece.as_bytes())),
                }
                if random.below(60) == 0 {
                    text.push(0x80 + random.below(0x80) as u8);
                }
            }
            (name, text)
        })
        .collect();
    let found = same_harvest_text(&sandbox, &cases);
    assert!(found > 1000, "only {found} values: the files are too poor");
}

/// The value's own bytes come out, whether or not they are UTF-8.
#[test]
fn harvested_values_keep_raw_bytes() {
    let mut random = Random::fresh();
    let mut want = Vec::new();
    let mut text = Vec::new();
    for tail in [
        &b"\xff\x80"[..],
        b"\xed\xb2\x80",
        b"\xc3",
        "\u{65e5}".as_bytes(),
    ] {
        let value = [random.secret().as_bytes(), tail].concat();
        text.extend([b"token=", &value[..], b"\n"].concat());
        want.push(value);
    }
    let found = aidlp_cli::harvest::harvest_text(b".env", &text);
    assert_eq!(digests(&found), digests(&want));
}

/// `ai-dlp harvest-values <conf>` and 0.6.0's `aidlp_tool.py harvest-values <conf>` give the
/// same bytes and the same count. Returns ours.
fn same_harvest_values(sandbox: &Sandbox, conf: &Path) -> Ran {
    let theirs = sandbox.run_python(
        "aidlp_tool.py",
        &[&"harvest-values".into(), &conf.as_os_str().to_os_string()],
    );
    let mut cmd = sandbox.ai_dlp(&["harvest-values"]);
    cmd.arg(conf);
    let ours = common::run(cmd, None);
    assert_eq!(ours.stderr(), theirs.stderr());
    assert_eq!(ours.code, theirs.code);
    assert_eq!(line_digests(&ours.stdout), line_digests(&theirs.stdout));
    ours
}

/// `KEY=value` with a fresh secret.
fn env_line(random: &mut Random) -> String {
    format!("API_TOKEN={}\n", random.secret())
}

/// A project tree with everything the walk picks or passes over; how many files it reads.
fn project(sandbox: &Sandbox, random: &mut Random, top: &str) -> usize {
    use std::os::unix::fs::symlink;
    let mut put = |rel: &str| sandbox.write(&format!("{top}/{rel}"), env_line(random));
    let read = [
        ".env",
        ".env.local",
        "prod.env",
        "a/docker-compose.dev.yml",
        "a/secrets.ini",
        "a/values.yaml",
        "a/credentials",
        "a/b/application-dev.yml",
        "a/b/x.tfvars",
        "1/2/3/4/5/6/7/8/.env",
    ];
    let skipped = [
        "1/2/3/4/5/6/7/8/9/.env",
        ".env.example",
        "secrets.template.yml",
        "defaults.env",
        "notes.txt",
        "Config.json",
        "node_modules/x/.env",
        ".git/config.json",
        ".hidden/.env",
        "a/target/.env",
    ];
    for rel in read.iter().chain(&skipped) {
        put(rel);
    }
    // Just at the size limit, and one byte past it.
    let line = env_line(random);
    let pad = |n: usize| format!("{line}#{}", "x".repeat(n - line.len() - 1));
    sandbox.write(&format!("{top}/full.env"), pad(256 << 10));
    sandbox.write(&format!("{top}/big.env"), pad((256 << 10) + 1));
    // Links, to a folder and to a file outside the tree, and a dead one.
    let outside = sandbox.write(&format!("{top}-outside/.env"), env_line(random));
    let at = |rel: &str| sandbox.path(&format!("{top}/{rel}"));
    symlink(outside.parent().unwrap(), at("linked")).unwrap();
    symlink(&outside, at("linked.env")).unwrap();
    symlink("/nonexistent/x", at("dead.env")).unwrap();
    std::fs::create_dir(at("folder.env")).unwrap();
    read.len() + 1
}

#[cfg(feature = "test-harness")]
#[test]
fn walk_matches_0_6_0() {
    let sandbox = Sandbox::new("harvest-walk");
    let mut random = Random::fresh();
    let count = project(&sandbox, &mut random, "home/source")
        + project(&sandbox, &mut random, "work place/x");
    sandbox.write("home/.pgpass", format!("h:1:d:u:{}\n", random.secret()));
    sandbox.write(
        "home/.netrc",
        format!("machine h password {}\n", random.secret()),
    );
    std::os::unix::fs::symlink("source", sandbox.path("home/link")).unwrap();
    let conf = sandbox.write(
        "conf",
        format!(
            "# folders\n\n  ~/source  # mine\n{}/./work place//x/\n/no/such/folder\n{}\n",
            sandbox.root().display(),
            sandbox.path("home/.pgpass").display()
        ),
    );
    let got = same_harvest_values(&sandbox, &conf);
    assert_eq!(got.code, 0);
    let n = count + 2;
    assert_eq!(
        got.stderr(),
        format!("harvest: {n} value(s) from {n} file(s)\n")
    );
    // A folder listed twice is read twice; a listed link is followed.
    std::fs::write(&conf, "~/source\n~/source\n~/link\n").unwrap();
    same_harvest_values(&sandbox, &conf);
    // No list (or a folder in its place): the two files of the home folder.
    let got = same_harvest_values(&sandbox, &sandbox.path("missing"));
    assert_eq!(got.stderr(), "harvest: 2 value(s) from 2 file(s)\n");
    same_harvest_values(&sandbox, sandbox.root());
    // A link in place of ~/.pgpass is not read.
    let (pgpass, real) = (sandbox.path("home/.pgpass"), sandbox.path("home/real"));
    std::fs::rename(&pgpass, &real).unwrap();
    std::os::unix::fs::symlink(&real, &pgpass).unwrap();
    let got = same_harvest_values(&sandbox, &sandbox.path("missing"));
    assert_eq!(got.stderr(), "harvest: 1 value(s) from 1 file(s)\n");
}

fn fifo(path: &Path) {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: mkfifo reads the NUL-terminated path only.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
}

/// A FIFO, a socket or a file that cannot be read, wherever a file is looked for, never
/// blocks or stops the scan (0.6.0 waits for a FIFO's writer for ever).
#[cfg(feature = "test-harness")]
#[test]
fn fifos_and_sockets_are_passed_over() {
    let sandbox = Sandbox::new("harvest-fifo");
    let mut random = Random::fresh();
    sandbox.write("home/p/.env", env_line(&mut random));
    let locked = sandbox.write("home/p/locked.env", env_line(&mut random));
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    fifo(&sandbox.path("home/p/a.env"));
    fifo(&sandbox.path("home/.netrc"));
    let here = std::env::current_dir().unwrap();
    let socket = sandbox.path("home/p/s.env");
    // A socket's path is at most 108 bytes: bound relative to this process's folder.
    let short = socket.strip_prefix(&here).unwrap_or(&socket);
    let _socket = std::os::unix::net::UnixListener::bind(short);
    let conf = sandbox.write("conf", "~/p\n");
    let mut cmd = sandbox.ai_dlp(&["harvest-values"]);
    cmd.arg(&conf);
    let got = within(cmd, 20);
    // root reads the locked file too.
    let n = if unsafe { libc::geteuid() } == 0 {
        2
    } else {
        1
    };
    assert_eq!(
        got.stderr(),
        format!("harvest: {n} value(s) from {n} file(s)\n")
    );
    // The list itself a FIFO: not a list.
    let list = sandbox.path("fifo-conf");
    fifo(&list);
    let mut cmd = sandbox.ai_dlp(&["harvest-values"]);
    cmd.arg(&list);
    assert_eq!(
        within(cmd, 20).stderr(),
        "harvest: 0 value(s) from 0 file(s)\n"
    );
}

/// Runs `cmd`, killing it (and failing) after `seconds`.
fn within(mut cmd: std::process::Command, seconds: u64) -> Ran {
    let got = aidlp_cli::run::capture(&mut cmd, None, std::time::Duration::from_secs(seconds))
        .expect("run ai-dlp");
    assert!(!got.timed_out(), "still running after {seconds} s");
    Ran {
        code: got.code().unwrap_or(-1),
        stdout: got.stdout,
        stderr: got.stderr,
    }
}

#[cfg(feature = "test-harness")]
#[test]
fn harvest_values_refuses_a_terminal() {
    let sandbox = Sandbox::new("harvest-tty");
    let mut random = Random::fresh();
    sandbox.write("home/.pgpass", format!("h:1:d:u:{}\n", random.secret()));
    let conf = sandbox.write("conf", "");
    let mut cmd = sandbox.ai_dlp(&["harvest-values"]);
    cmd.arg(&conf);
    let got = common::run_on_pty(cmd, OnPty::Stdout);
    assert_eq!(got.code, 2);
    assert!(got.stdout.is_empty(), "something was printed");
    assert_eq!(
        got.stderr(),
        "Refusing to print secret values to a terminal; pipe into write-list.\n"
    );
    // Wrong arguments: a usage line, exit 2.
    for args in [&["harvest-values"][..], &["harvest-values", "a", "b"][..]] {
        let got = sandbox.run(args);
        assert_eq!((got.code, got.stdout().as_str()), (2, ""));
        assert_eq!(got.stderr(), "usage: ai-dlp harvest-values FILE\n");
    }
}

/// Where 0.6.0 stops with a traceback, one line and exit 1, and no value.
#[cfg(feature = "test-harness")]
#[test]
fn a_list_that_cannot_be_read_is_one_line() {
    let sandbox = Sandbox::new("harvest-conf");
    let mut random = Random::fresh();
    sandbox.write("home/.pgpass", format!("h:1:d:u:{}\n", random.secret()));
    for text in [&b"/tmp/\xff\n"[..], b"~no_such_account_q9/x\n"] {
        let conf = sandbox.write("conf", text);
        let mut cmd = sandbox.ai_dlp(&["harvest-values"]);
        cmd.arg(&conf);
        let got = common::run(cmd, None);
        assert_eq!(got.code, 1);
        assert!(got.stdout.is_empty(), "something was printed");
        let err = got.stderr();
        assert!(
            err.starts_with("ai-dlp: cannot read the folder list: ") && err.lines().count() == 1,
            "{err}"
        );
    }
}

// ---- admin harvest ----

/// The sandbox's account for the root helper: its home folder is `<sandbox>/home`.
const OWNER: &str = "dev-user_1";

const OWNER_CONF: &str = "home/.config/ai-dlp/harvest.conf";

/// A sandbox with an owner, an account database, and a fake runuser that records its
/// arguments and environment, then does `script` ("$@" is what to run as the owner).
fn admin_sandbox(name: &str, script: &str) -> Sandbox {
    let sandbox = Sandbox::new(name);
    let home = sandbox.path("home");
    sandbox.write("etc/owner", format!("{OWNER}\n"));
    sandbox.write(
        "sysroot/etc/passwd",
        format!(
            "root:x:0:0::/root:/bin/sh\n{OWNER}x:x:1002:1002::/no:/bin/sh\n\
             {OWNER}:x:1001:1001:A B,,:{}:/bin/bash\n",
            home.display()
        ),
    );
    sandbox.write("sysroot/etc/group", "root:x:0:\nai-dlp:x:961:\n");
    let root = sandbox.root().display().to_string();
    let body = format!(
        "compgen -e > '{root}/fakes/runuser.env'\npwd > '{root}/fakes/runuser.pwd'\nshift 3\n{script}"
    );
    let runuser = sandbox.fake("runuser", &body);
    std::os::unix::fs::symlink(runuser, sandbox.path("sysroot/usr/bin/runuser")).unwrap();
    std::os::unix::fs::symlink("/usr/bin/env", sandbox.path("sysroot/usr/bin/env")).unwrap();
    sandbox
}

const AS_OWNER: &str = "exec \"$@\"";

fn harvested(sandbox: &Sandbox) -> PathBuf {
    sandbox.path("etc/harvested.txt")
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

/// `ai-dlp admin harvest`, with the caller's environment full of what it must not use.
fn admin_harvest(sandbox: &Sandbox) -> Ran {
    let mut cmd = sandbox.ai_dlp(&["admin", "harvest"]);
    cmd.env("LD_LIBRARY_PATH", "/nonexistent-lib")
        .env("SECRET_IN_ENV", "x");
    common::run_admin_checking_env(cmd, None)
}

/// linux/harvest itself, its fixed paths the sandbox's, with the same fake runuser.
fn python_admin_harvest(sandbox: &Sandbox) -> Ran {
    let text = std::fs::read_to_string(common::checkout().join("linux/harvest")).unwrap();
    let core = common::checkout().join("core/aidlp_tool.py");
    let text = text
        .replace(
            "/etc/ai-dlp/aidlp_tool.py",
            &format!("'{}'", core.display()),
        )
        .replace("/etc/ai-dlp/", &format!("{}/", sandbox.etc().display()))
        .replace("python3 -I", "python3 -I -B")
        .replace("cat ", "/usr/bin/cat ")
        .replace("cut ", "/usr/bin/cut ")
        .replace("-- env ", "-- /usr/bin/env ");
    let script = sandbox.write("tmp/harvest", text);
    let passwd = sandbox.path("sysroot/etc/passwd");
    sandbox.fake(
        "getent",
        &format!("/usr/bin/grep \"^$2:\" '{}'", passwd.display()),
    );
    let mut cmd = sandbox.command("/bin/bash");
    cmd.arg(script);
    common::run(cmd, None)
}

#[cfg(feature = "test-harness")]
#[test]
fn admin_harvest_flow() {
    let sandbox = admin_sandbox("harvest-admin", AS_OWNER);
    let mut random = Random::fresh();
    let count = project(&sandbox, &mut random, "home/source") + CORPUS.len() - 1;
    for (n, (name, template, _)) in CORPUS.iter().enumerate() {
        // Names the walk takes, so every file of the corpus is read.
        let name = if *name == "SECRETS.JSON" {
            "secrets.json"
        } else {
            name
        };
        let text = filled(&mut random, template);
        if name == ".pgpass" {
            sandbox.write("home/.pgpass", &text);
        }
        sandbox.write(&format!("home/source/corpus{n}/{name}"), text);
    }
    let conf = sandbox.write(OWNER_CONF, "~/source\n");
    let list = harvested(&sandbox);

    // 0.6.0's own list. (It makes a missing file root's; an existing one is kept.)
    std::fs::write(&list, "before\n").unwrap();
    std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o600)).unwrap();
    let theirs = python_admin_harvest(&sandbox);
    assert_eq!(theirs.code, 0, "{}", theirs.stderr());
    let want = line_digests(&std::fs::read(&list).unwrap());
    assert!(want.len() > 50);

    // Ours, over an existing list: its mode is kept.
    std::fs::write(&list, "before\n").unwrap();
    let ours = admin_harvest(&sandbox);
    assert_eq!(ours.code, 0, "{}", ours.stderr());
    assert_eq!(ours.stdout(), theirs.stdout());
    assert_eq!(ours.stderr(), theirs.stderr());
    assert!(
        ours.stderr()
            .ends_with(&format!(" from {} file(s)\n", count + 2)),
        "{}",
        ours.stderr()
    );
    assert_eq!(line_digests(&std::fs::read(&list).unwrap()), want);
    assert_eq!(mode(&list), 0o600);

    // A missing list: made 0640 for the proxy's group.
    std::fs::remove_file(&list).unwrap();
    let ours = admin_harvest(&sandbox);
    assert_eq!(ours.code, 0, "{}", ours.stderr());
    assert_eq!(line_digests(&std::fs::read(&list).unwrap()), want);
    assert_eq!(mode(&list), 0o640);

    // Without that group no new list is made; one that is there needs no group.
    let group = sandbox.path("sysroot/etc/group");
    std::fs::write(&group, "root:x:0:\n").unwrap();
    assert_eq!(admin_harvest(&sandbox).code, 0);
    std::fs::remove_file(&list).unwrap();
    let got = admin_harvest(&sandbox);
    assert_eq!(got.code, 1);
    assert!(
        got.stderr()
            .contains("ai-dlp: harvest: cannot write the list: ")
    );
    assert!(!list.exists());

    // The child: as the owner, from `/`, with an environment of its own.
    let path = |rel: &str| sandbox.path(rel).display().to_string();
    let call = sandbox.fake_calls("runuser").pop().unwrap();
    assert_eq!(
        call,
        [
            "-u".to_string(),
            OWNER.into(),
            "--".into(),
            path("sysroot/usr/bin/env"),
            "-i".into(),
            format!("HOME={}", path("home")),
            format!("AIDLP_TEST_ROOT={}", path("sysroot")),
            path("sysroot/usr/bin/ai-dlp"),
            "harvest-values".into(),
            "--need-list".into(),
            conf.display().to_string(),
        ]
    );
    let env = std::fs::read_to_string(sandbox.path("fakes/runuser.env")).unwrap();
    for name in env.lines() {
        assert!(
            ["PWD", "SHLVL", "_", "OLDPWD"].contains(&name),
            "runuser got {name}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(sandbox.path("fakes/runuser.pwd")).unwrap(),
        "/\n"
    );
}

/// Nothing recorded, or nothing listed: 0.6.0's lines, exit 0, and the list as it was.
#[cfg(feature = "test-harness")]
#[test]
fn admin_harvest_with_nothing_to_do() {
    let sandbox = admin_sandbox("harvest-none", AS_OWNER);
    std::fs::write(harvested(&sandbox), "before\n").unwrap();
    let same = |case: &str, want: &str| {
        let theirs = python_admin_harvest(&sandbox);
        let ours = admin_harvest(&sandbox);
        assert_eq!(ours.stdout(), want, "{case}");
        assert_eq!(ours.stdout(), theirs.stdout(), "{case}");
        assert_eq!(ours.stderr(), "", "{case}");
        assert_eq!((ours.code, theirs.code), (0, 0), "{case}");
        assert_eq!(
            std::fs::read(harvested(&sandbox)).unwrap(),
            b"before\n",
            "{case}"
        );
    };
    let none = format!(
        "harvest: {} not found; nothing to do\n",
        sandbox.path(OWNER_CONF).display()
    );
    same("no harvest.conf", &none);
    std::fs::create_dir_all(sandbox.path(OWNER_CONF)).unwrap();
    same("a folder in its place", &none);
    let no_owner = "harvest: no owner recorded (re-run the installer)\n";
    sandbox.write("etc/owner", "\n");
    same("an empty owner file", no_owner);
    std::fs::remove_file(sandbox.path("etc/owner")).unwrap();
    same("no owner file", no_owner);
}

/// What the owner file may name: an account, never an option or a path, nor root.
#[cfg(feature = "test-harness")]
#[test]
fn admin_harvest_refuses_other_owners() {
    let sandbox = admin_sandbox("harvest-owner", AS_OWNER);
    sandbox.write(OWNER_CONF, "");
    std::fs::write(harvested(&sandbox), "before\n").unwrap();
    let long = "a".repeat(33);
    for (owner, code) in [
        ("-c", 1),
        ("../x", 1),
        ("Dev", 1),
        ("a b", 1),
        ("dev\nroot", 1),
        ("d\u{e9}v", 1),
        (long.as_str(), 1),
        ("root", 1),
        ("nobody-here", 2),
    ] {
        sandbox.write("etc/owner", format!("{owner}\n"));
        let got = admin_harvest(&sandbox);
        assert_eq!(got.code, code, "{owner:?}: {}", got.stderr());
        let err = got.stderr();
        assert!(
            err.starts_with("ai-dlp: harvest: ") && err.lines().count() == 1,
            "{err}"
        );
        assert_eq!(got.stdout(), "");
    }
    // A link or a FIFO in the owner file's place.
    let owner = sandbox.path("etc/owner");
    std::fs::remove_file(&owner).unwrap();
    std::os::unix::fs::symlink("elsewhere", &owner).unwrap();
    assert_eq!(admin_harvest(&sandbox).code, 1);
    std::fs::remove_file(&owner).unwrap();
    fifo(&owner);
    assert_eq!(admin_harvest(&sandbox).code, 1);
    // An argument is refused.
    let got = sandbox.run(&["admin", "harvest", "/etc/shadow"]);
    assert_eq!((got.code, got.stdout().as_str()), (2, ""));
    assert!(
        sandbox.fake_calls("runuser").is_empty(),
        "something was run"
    );
    assert_eq!(std::fs::read(harvested(&sandbox)).unwrap(), b"before\n");
}

/// Root looks at nothing in the owner's home: the folder is only there while the owner's
/// child runs, and the run is as good as with it there throughout.
#[cfg(feature = "test-harness")]
#[test]
fn root_never_looks_in_the_owners_home() {
    let sandbox = admin_sandbox(
        "harvest-apart",
        "cd /; /usr/bin/mv \"$OWNER_AWAY\" \"$OWNER_HOME\"\n\"$@\"; c=$?\n\
         /usr/bin/mv \"$OWNER_HOME\" \"$OWNER_AWAY\"; exit $c",
    );
    let runuser = sandbox.path("bin/runuser");
    let script = std::fs::read_to_string(&runuser)
        .unwrap()
        .replace("$OWNER_AWAY", &sandbox.path("away").display().to_string())
        .replace("$OWNER_HOME", &sandbox.path("home").display().to_string());
    std::fs::write(&runuser, script).unwrap();
    let mut random = Random::fresh();
    let value = random.secret();
    sandbox.write("home/p/.env", format!("TOKEN={value}\n"));
    sandbox.write(OWNER_CONF, "~/p\n");
    std::fs::rename(sandbox.path("home"), sandbox.path("away")).unwrap();
    let got = admin_harvest(&sandbox);
    assert_eq!(got.code, 0, "{}", got.stderr());
    assert_eq!(got.stdout(), "harvested list now holds 1 value(s)\n");
    assert_eq!(
        line_digests(&std::fs::read(harvested(&sandbox)).unwrap()),
        [digest(value.as_bytes())]
    );
}

/// The owner controls what the child prints and how it ends: nothing of it is shown, an
/// unusable answer changes nothing, and memory stays bounded.
#[cfg(feature = "test-harness")]
#[test]
fn a_hostile_child_gives_nothing_away() {
    let mut random = Random::fresh();
    let value = random.secret();
    let run = |script: &str, code: i32, err: &str| {
        let sandbox = admin_sandbox("harvest-hostile", script);
        std::fs::write(harvested(&sandbox), "before\n").unwrap();
        let mut cmd = sandbox.ai_dlp(&["admin", "harvest"]);
        common::limit_address_space(&mut cmd, 1 << 30);
        let got = common::run_admin_checking_env(cmd, None);
        let shown = got.stdout() + &got.stderr();
        assert!(!shown.contains(&value), "a value was printed");
        assert_eq!(got.code, code, "{shown}");
        assert!(got.stderr().contains(err), "{shown}");
        std::fs::read(harvested(&sandbox)).unwrap()
    };
    // It fails, after some output.
    let failed = run(
        &format!("echo '{value}'; echo 'runuser: {value}' >&2; exit 7"),
        7,
        "the scan as dev-user_1 failed (exit 7)",
    );
    assert_eq!(failed, b"before\n");
    let killed = run(&format!("echo '{value}'; kill -9 $$"), 137, "signal 9");
    assert_eq!(killed, b"before\n");
    // Too much of it.
    let much = run("/usr/bin/head -c 67108865 /dev/zero", 1, "more than 64 MiB");
    assert_eq!(much, b"before\n");
    // Just under: millions of short lines, or of empty ones.
    let many = run("/usr/bin/seq 100000 7000000", 0, "");
    assert_eq!(many.iter().filter(|&&b| b == b'\n').count(), 20_000);
    assert!(many.starts_with(b"100000\n1000000\n1000001\n"));
    let empty = run(
        "/usr/bin/head -c 67108864 /dev/zero | /usr/bin/tr '\\0' '\\r'",
        0,
        "",
    );
    assert_eq!(empty, b"");
    // Its messages: only the count line passes, whole and by itself.
    let sandbox = admin_sandbox(
        "harvest-messages",
        &format!(
            "echo '{value}'\necho 'harvest: 1 value(s) from {value} file(s)' >&2\n\
             echo '{value}harvest: 1 value(s) from 2 file(s)' >&2\n\
             echo 'harvest: 1 value(s) from 2 file(s)' >&2"
        ),
    );
    let got = admin_harvest(&sandbox);
    assert_eq!(got.code, 0);
    assert_eq!(
        digest(&got.stderr),
        digest(b"harvest: 1 value(s) from 2 file(s)\n")
    );
}

/// The list: each value once, four characters or more, in Python's order, at most 20,000;
/// the same as 0.6.0's `write-list` makes of the same input.
#[cfg(feature = "test-harness")]
#[test]
fn write_list_mode_and_cap() {
    let mut random = Random::fresh();
    let mut input = Vec::new();
    for tail in [
        &b"\xff"[..],
        b"\xee\x80\x80",
        b"\xf0\x9f\x98\x80",
        b"\xed\x9f\xbf",
        b"\x80",
        b"z",
        b"",
        b"\x0bab",
        b"\x0b",
        b"\xc2\x85abcd",
        b"\xe2\x80\xa8abcde",
        b"\xe1\x80\xc2\x85abcdef",
        b"\r\nabcdefg",
        b"\x1cabcdefgh",
        b"\x1dq1w2",
    ] {
        input.extend([b"same", tail, b"\n"].concat());
    }
    input.extend(
        "\u{65e5}\u{672c}\u{8a9e}\n\u{65e5}\u{672c}\u{8a9e}\u{5b57}\nabc\nsame\n\n".bytes(),
    );
    for _ in 0..21_000 {
        input.extend(random.secret().bytes());
        input.push(b'\n');
    }
    input.extend(b"no-newline-1");
    let sandbox = admin_sandbox("harvest-list", "/usr/bin/cat \"$0.input\"");
    sandbox.write("bin/runuser.input", &input);
    let runuser = sandbox.path("bin/runuser");
    let script = std::fs::read_to_string(&runuser).unwrap().replace(
        "$0.input",
        &sandbox.path("bin/runuser.input").display().to_string(),
    );
    std::fs::write(&runuser, script).unwrap();

    let theirs_list = sandbox.path("tmp/list.txt");
    let theirs = common::run(
        sandbox.python(
            "aidlp_tool.py",
            &[&"write-list".into(), &theirs_list.clone().into()],
        ),
        Some(&input),
    );
    let got = admin_harvest(&sandbox);
    assert_eq!(got.code, 0, "{}", got.stderr());
    assert_eq!(got.stdout(), theirs.stdout());
    assert_eq!(got.stdout(), "harvested list now holds 20000 value(s)\n");
    let list = harvested(&sandbox);
    assert_eq!(mode(&list), 0o640);
    assert_eq!(
        digest(&std::fs::read(&list).unwrap()),
        digest(&std::fs::read(&theirs_list).unwrap())
    );
    // A link in its place is refused, and what it names is untouched.
    let target = sandbox.write("tmp/target", "kept\n");
    std::fs::remove_file(&list).unwrap();
    std::os::unix::fs::symlink(&target, &list).unwrap();
    let got = admin_harvest(&sandbox);
    assert_eq!(got.code, 1);
    assert_eq!(std::fs::read(&target).unwrap(), b"kept\n");
}

// ---- ai-dlp harvest ----

/// The programs linux/ai-dlp's `cmd_harvest` uses, beside the fakes.
const WRAPPER_TOOLS: &[&str] = &["dirname", "mkdir", "grep", "sed", "mv", "readlink", "cat"];

struct User {
    sandbox: Sandbox,
}

impl User {
    fn new(name: &str) -> User {
        let sandbox = Sandbox::new(name);
        std::fs::create_dir(sandbox.path("tools")).unwrap();
        for tool in WRAPPER_TOOLS {
            let link = sandbox.path(&format!("tools/{tool}"));
            std::os::unix::fs::symlink(format!("/usr/bin/{tool}"), link).unwrap();
        }
        sandbox.fake("pkexec", "exit 0");
        User { sandbox }
    }

    fn conf(&self) -> PathBuf {
        self.sandbox.path(OWNER_CONF)
    }

    fn set_conf(&self, state: Option<&[u8]>) {
        let _ = std::fs::remove_dir_all(self.conf().parent().unwrap());
        if let Some(bytes) = state {
            self.sandbox.write(OWNER_CONF, bytes);
        }
    }

    fn forget_calls(&self) {
        for name in ["pkexec", "journalctl"] {
            let _ = std::fs::remove_file(self.sandbox.path(&format!("fakes/{name}.log")));
        }
    }

    /// Runs one `harvest ARGS` both ways from the same harvest.conf: the output, the exit
    /// code, the file and the programs run are the same. Returns ours and the file.
    fn same(&self, case: &str, conf: Option<&[u8]>, args: &[&str]) -> (Ran, Vec<u8>) {
        let mut both = Vec::new();
        for ours in [false, true] {
            self.set_conf(conf);
            self.forget_calls();
            let mut cmd = if ours {
                self.sandbox.ai_dlp(&[])
            } else {
                let mut cmd = self.sandbox.command("/bin/bash");
                cmd.arg(common::checkout().join("linux/ai-dlp"));
                cmd.env(
                    "PATH",
                    format!(
                        "{}:{}",
                        self.sandbox.path("bin").display(),
                        self.sandbox.path("tools").display()
                    ),
                );
                cmd
            };
            cmd.arg("harvest").args(args);
            let ran = common::run(cmd, None);
            let file = std::fs::read(self.conf()).unwrap_or_default();
            let calls = (
                self.sandbox.fake_calls("pkexec"),
                self.sandbox.fake_calls("journalctl"),
            );
            both.push((ran, file, calls));
        }
        let (ours, theirs) = (both.pop().unwrap(), both.pop().unwrap());
        assert_eq!(ours.0.stdout(), theirs.0.stdout(), "{case}");
        assert_eq!(ours.0.stderr(), theirs.0.stderr(), "{case}");
        assert_eq!(ours.0.code, theirs.0.code, "{case}");
        assert_eq!(
            String::from_utf8_lossy(&ours.1),
            String::from_utf8_lossy(&theirs.1),
            "{case}: harvest.conf"
        );
        assert_eq!(ours.2, theirs.2, "{case}: the programs run");
        (ours.0, ours.1)
    }
}

#[cfg(feature = "test-harness")]
#[test]
fn user_harvest_matches_the_wrapper() {
    let user = User::new("harvest-user");
    let root = user.sandbox.root().canonicalize().unwrap();
    std::fs::create_dir_all(user.sandbox.path("src/one two")).unwrap();
    std::os::unix::fs::symlink("src", user.sandbox.path("link")).unwrap();
    let one = format!("{}/src/one two", root.display());
    let kept = format!("# mine\n{one}\n\n/gone/x\n");
    let some_journal = "echo 'harvest: 3 value(s) from 2 file(s)'; echo Started; echo 'the list'";
    for (journal, found) in [
        (some_journal, true),
        ("echo Started", false),
        ("echo 'the list'; echo oops >&2; exit 5", true),
        ("exit 5", false),
    ] {
        user.sandbox.fake("journalctl", journal);
        let (got, conf) = user.same(journal, None, &[]);
        assert!(
            got.stdout()
                .contains("  (none: ai-dlp harvest add ~/source)\n")
        );
        assert!(conf.starts_with(b"# Folders ai-dlp scans"));
        assert_eq!(got.stdout().contains("\n  the list\n"), found);
        user.same(journal, Some(kept.as_bytes()), &[""]);
        user.same(journal, Some(b" \t# x\n\n"), &[]);
        user.same(journal, Some(b"/a\n\t/b # c"), &[]);
        user.same(journal, None, &["now"]);
        let (_, conf) = user.same(journal, None, &["add", "link/one two/"]);
        assert!(conf.ends_with(format!("\n{one}\n").as_bytes()));
        user.same(journal, Some(kept.as_bytes()), &["add", &one]);
    }
    assert_eq!(
        user.sandbox.fake_calls("pkexec"),
        [["systemctl", "start", "ai-dlp-harvest.service"]]
    );
    for args in [
        &["add"][..],
        &["add", ""],
        &["add", "/no/such"],
        &["add", "bin/pkexec"],
    ] {
        let (got, _) = user.same("not a folder", Some(kept.as_bytes()), args);
        assert_eq!(got.code, 2);
    }
    user.same("add nothing", None, &["add"]);
    for args in [
        &["remove", one.as_str()][..],
        &["remove", "link/one two"],
        &["remove", "/gone/x"],
        &["remove", "src/missing"],
        &["remove"],
        &["remove", "not/there/x"],
        &["remove", "src/not/../there"],
    ] {
        let (got, _) = user.same(&format!("{args:?}"), Some(kept.as_bytes()), args);
        assert_eq!(got.code, 0);
    }
    user.same(
        "no final newline",
        Some(b"/a\n/gone\n/b"),
        &["remove", "/gone"],
    );
    for args in [&["bogus"][..], &["Add", "x"]] {
        let theirs_usage = {
            user.set_conf(None);
            let mut cmd = user.sandbox.ai_dlp(&["harvest"]);
            cmd.args(args);
            common::run(cmd, None)
        };
        assert_eq!(theirs_usage.code, 2);
        assert_eq!(theirs_usage.stdout(), aidlp_cli::USAGE);
    }
}

/// Where the command is better than the wrapper (tests/e2e/README.md, "Differences").
#[cfg(feature = "test-harness")]
#[test]
fn user_harvest_differences() {
    let user = User::new("harvest-diff");
    user.sandbox.fake("journalctl", "echo 'the list'");
    let root = user.sandbox.root().canonicalize().unwrap();
    let at = |rel: &str| format!("{}/{rel}", root.display());
    std::fs::create_dir(user.sandbox.path("src")).unwrap();
    // The last line is not glued to a line without a final newline.
    user.set_conf(Some(b"/a"));
    assert_eq!(user.sandbox.run(&["harvest", "add", "src"]).code, 0);
    assert_eq!(
        std::fs::read_to_string(user.conf()).unwrap(),
        format!("/a\n{}\n", at("src"))
    );
    // Removing the only line empties the file.
    user.set_conf(Some(b"/gone\n"));
    assert_eq!(user.sandbox.run(&["harvest", "remove", "/gone"]).code, 0);
    assert_eq!(std::fs::read(user.conf()).unwrap(), b"");
    // A folder the list cannot name is refused, not listed under another name.
    user.set_conf(Some(b"/a\n"));
    user.forget_calls();
    for name in [&b"c#"[..], b"two\nlines", b"end ", b"\xff"] {
        let dir = user.sandbox.root().join(OsStr::from_bytes(name));
        std::fs::create_dir(&dir).unwrap();
        let mut cmd = user.sandbox.ai_dlp(&["harvest", "add"]);
        cmd.arg(&dir);
        let got = common::run(cmd, None);
        assert_eq!(got.code, 2, "{name:?}");
        assert_eq!(got.stdout(), "");
        assert!(
            got.stderr().starts_with("ai-dlp: cannot list this folder"),
            "{}",
            got.stderr()
        );
    }
    assert_eq!(std::fs::read(user.conf()).unwrap(), b"/a\n");
    assert!(user.sandbox.fake_calls("pkexec").is_empty());
}
