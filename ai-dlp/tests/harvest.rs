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

/// How the line about a scan that is not complete starts; the reasons follow.
const NOT_COMPLETE: &str = "harvest: the scan is not complete (";

/// `ai-dlp harvest-values <conf>` and 0.6.0's `aidlp_tool.py harvest-values <conf>` give the
/// same bytes and the same count. Returns ours.
fn same_harvest_values(sandbox: &Sandbox, conf: &Path) -> Ran {
    let theirs = sandbox.run_python(
        "aidlp_tool.py",
        &[&"harvest-values".into(), &conf.as_os_str().to_os_string()],
    );
    let mut cmd = sandbox.ai_dlp(&["harvest-values"]);
    cmd.arg(conf);
    let mut ours = common::run(cmd, None);
    // 0.6.0 prints the count alone: what comes before it is what the scan missed.
    let err = ours.stderr();
    let count = err.lines().last().unwrap_or_default();
    ours.stderr = if err.contains(NOT_COMPLETE) {
        format!("{count}\n").into()
    } else {
        err.into()
    };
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
    let _socket = std::os::unix::net::UnixListener::bind(short).expect("bind the socket");
    let conf = sandbox.write("conf", "~/p\n");
    let mut cmd = sandbox.ai_dlp(&["harvest-values"]);
    cmd.arg(&conf);
    let got = within(cmd, 20);
    // root reads the locked file too.
    let want = match is_root() {
        true => "harvest: 2 value(s) from 2 file(s)\n".to_string(),
        false => {
            format!(
                "harvest: a file cannot be read: '{}'\n\
                 {NOT_COMPLETE}a file cannot be read)\nharvest: 1 value(s) from 1 file(s)\n",
                locked.display()
            )
        }
    };
    assert_eq!(got.stderr(), want);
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

fn is_root() -> bool {
    // SAFETY: geteuid has no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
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
    // Over the size limit: the scan would not be complete.
    std::fs::remove_file(sandbox.path("home/source/big.env")).unwrap();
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
    let long = "a".repeat(256);
    for (owner, code) in [
        ("-c", 1),
        ("../x", 1),
        ("1a", 1),
        ("@a", 1),
        ("a b", 1),
        ("a:b", 1),
        ("dev\nroot", 1),
        ("d\u{e9}v", 1),
        (long.as_str(), 1),
        ("root", 1),
        ("nobody-here", 2),
        ("First.Last@Example", 2),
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

/// Root looks at nothing in the owner's home: every path root's own process gives the C
/// library to open, stat, list or read a link of is recorded, by a library loaded into it
/// alone (its child's environment is made from nothing).
#[cfg(feature = "test-harness")]
#[test]
fn root_never_looks_in_the_owners_home() {
    const RECORDER: &str = r#"
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static void note(const char *path) {
    if (!path) return;
    int fd = syscall(SYS_openat, AT_FDCWD, LOG, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) return;
    syscall(SYS_write, fd, path, strlen(path));
    syscall(SYS_write, fd, "\n", 1);
    syscall(SYS_close, fd);
}
#define NEXT(name) ((__typeof__(&name))dlsym(RTLD_NEXT, #name))
#define MODE va_list a; va_start(a, flags); mode_t mode = va_arg(a, mode_t); va_end(a)
int open(const char *p, int flags, ...) { MODE; note(p); return NEXT(open)(p, flags, mode); }
int open64(const char *p, int flags, ...) { MODE; note(p); return NEXT(open64)(p, flags, mode); }
int openat(int d, const char *p, int flags, ...) { MODE; note(p); return NEXT(openat)(d, p, flags, mode); }
int openat64(int d, const char *p, int flags, ...) { MODE; note(p); return NEXT(openat64)(d, p, flags, mode); }
int stat(const char *p, struct stat *s) { note(p); return NEXT(stat)(p, s); }
int stat64(const char *p, struct stat64 *s) { note(p); return NEXT(stat64)(p, s); }
int lstat(const char *p, struct stat *s) { note(p); return NEXT(lstat)(p, s); }
int lstat64(const char *p, struct stat64 *s) { note(p); return NEXT(lstat64)(p, s); }
int fstatat64(int d, const char *p, struct stat64 *s, int f) { note(p); return NEXT(fstatat64)(d, p, s, f); }
int statx(int d, const char *p, int f, unsigned m, struct statx *s) { note(p); return NEXT(statx)(d, p, f, m, s); }
int access(const char *p, int m) { note(p); return NEXT(access)(p, m); }
int faccessat(int d, const char *p, int m, int f) { note(p); return NEXT(faccessat)(d, p, m, f); }
ssize_t readlink(const char *p, char *b, size_t n) { note(p); return NEXT(readlink)(p, b, n); }
char *realpath(const char *p, char *b) { note(p); return NEXT(realpath)(p, b); }
DIR *opendir(const char *p) { note(p); return NEXT(opendir)(p); }
"#;
    let sandbox = admin_sandbox("harvest-apart", AS_OWNER);
    let mut random = Random::fresh();
    let line = env_line(&mut random);
    let value = line.trim_end().split_once('=').unwrap().1;
    sandbox.write("home/p/.env", &line);
    sandbox.write(OWNER_CONF, "~/p\n");
    let source = sandbox.write("tmp/recorder.c", RECORDER);
    let (library, log) = (sandbox.path("tmp/recorder.so"), sandbox.path("tmp/paths"));
    let built = std::process::Command::new("/usr/bin/cc")
        .args(["-shared", "-fPIC", "-w", "-O1", "-U_FORTIFY_SOURCE", "-o"])
        .arg(&library)
        .arg(format!("-DLOG=\"{}\"", log.display()))
        .arg(&source)
        .env("TMPDIR", sandbox.path("tmp"))
        .status()
        .expect("run cc (the C compiler)");
    assert!(built.success());
    let mut cmd = sandbox.ai_dlp(&["admin", "harvest"]);
    cmd.env("LD_PRELOAD", &library);
    let got = common::run_admin_checking_env(cmd, None);
    assert_eq!(got.code, 0, "{}", got.stderr());
    assert_eq!(got.stdout(), "harvested list now holds 1 value(s)\n");
    assert_eq!(listed(&sandbox), [digest(value.as_bytes())]);
    let paths = std::fs::read_to_string(&log).unwrap();
    for seen in [
        "/etc/ai-dlp/owner",
        "/etc/passwd",
        "/etc/ai-dlp/harvested.txt",
        "/usr/bin/runuser",
    ] {
        assert!(
            paths.lines().any(|p| p.ends_with(seen)),
            "the recorder missed {seen}"
        );
    }
    let home = sandbox.path("home").display().to_string();
    let looked: Vec<_> = paths.lines().filter(|p| p.starts_with(&home)).collect();
    assert!(looked.is_empty(), "root looked at {looked:?}");
    // The recorder sees what the child does, which looks there.
    std::fs::remove_file(&log).unwrap();
    let mut cmd = sandbox.ai_dlp(&["harvest-values"]);
    cmd.arg(sandbox.path(OWNER_CONF))
        .env("LD_PRELOAD", &library);
    assert_eq!(common::run(cmd, None).code, 0);
    let paths = std::fs::read_to_string(&log).unwrap();
    for seen in [OWNER_CONF, "home/p", "home/p/.env"] {
        let path = sandbox.path(seen).display().to_string();
        assert!(
            paths.lines().any(|p| p == path),
            "the recorder missed {seen}"
        );
    }
}

/// The digests of harvested.txt's lines.
fn listed(sandbox: &Sandbox) -> Vec<String> {
    line_digests(&std::fs::read(harvested(sandbox)).unwrap())
}

/// What a scan that came to its end prints last, as a line of a fake child's script.
const DONE: &str = "\nprintf '\\0harvest done: 1 1\\n'";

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
        std::fs::write(sandbox.path("sysroot/harvest-seconds"), "60").unwrap();
        let mut cmd = sandbox.ai_dlp(&["admin", "harvest"]);
        common::limit_address_space(&mut cmd, 1 << 30);
        let started = std::time::Instant::now();
        let got = common::run_admin_checking_env(cmd, None);
        assert!(started.elapsed().as_secs() < 50, "only the time stopped it");
        let shown = got.stdout() + &got.stderr();
        assert!(!shown.contains(&value), "a value was printed");
        assert_eq!(got.code, code, "{shown}");
        assert!(got.stderr().contains(err), "{shown}");
        std::fs::read(harvested(&sandbox)).unwrap()
    };
    let same = |script: &str, code: i32, err: &str| {
        assert!(run(script, code, err) == b"before\n", "the list changed");
    };
    // It fails after some output, its result line included.
    let failed = format!("echo '{value}'; echo 'runuser: {value}' >&2{DONE}; exit 7");
    same(&failed, 7, "the scan as dev-user_1 failed (exit 7)");
    same(
        &format!("echo '{value}'{DONE}; kill -9 $$"),
        137,
        "signal 9",
    );
    // It ends well, but without the scan's own word that it is done.
    let cut = "did not come to its end; the list is unchanged";
    same("exit 0", 1, cut);
    same("exec >&-; exit 0", 1, cut);
    same(&format!("echo '{value}'"), 1, cut);
    same(
        &format!("printf '\\0harvest done: 1 1\\n'; echo '{value}'"),
        1,
        cut,
    );
    same("printf '\\0harvest done:q 1 1\\n'", 1, cut);
    // Too much of it, once or for ever, on either stream.
    let much = "gave more than 64 MiB; the list is unchanged";
    same("/usr/bin/head -c 67108865 /dev/zero", 1, much);
    same("while :; do /usr/bin/cat /bin/bash; done", 1, much);
    same("while :; do /usr/bin/cat /bin/bash >&2; done", 1, much);
    // Just under: millions of short lines, or of empty ones, or one long one.
    let full = "harvest: the list is full: new values were left out\n";
    let many = run(&format!("/usr/bin/seq 100000 7000000{DONE}"), 0, full);
    assert_eq!(many.iter().filter(|&&b| b == b'\n').count(), 20_000);
    assert!(many.starts_with(b"100000\n100001\n") && many.ends_with(b"\n119999\n"));
    let zeros = "/usr/bin/head -c 67000000 /dev/zero";
    let ends = format!("{zeros} | /usr/bin/tr '\\0' '\\r'; echo{DONE}");
    assert!(run(&ends, 0, "").is_empty());
    assert!(run(&format!("{zeros}; echo{DONE}"), 0, full).is_empty());
    // Its messages: only the count line passes, whole and by itself.
    let sandbox = admin_sandbox(
        "harvest-messages",
        &format!(
            "echo '{value}'\necho 'harvest: 1 value(s) from {value} file(s)' >&2\n\
             echo '{value}harvest: 1 value(s) from 2 file(s)' >&2\n\
             echo 'harvest: 1 value(s) from 2 file(s)' >&2{DONE}"
        ),
    );
    let got = admin_harvest(&sandbox);
    assert_eq!(got.code, 0);
    assert_eq!(
        digest(&got.stderr),
        digest(b"harvest: 1 value(s) from 2 file(s)\n")
    );
}

/// A child that does not end, and one that leaves a daemon holding its output, are stopped
/// at the time limit; the list stays.
#[cfg(feature = "test-harness")]
#[test]
fn a_child_past_the_time_limit_is_stopped() {
    for script in [
        "echo line-1; exec /usr/bin/sleep 60".to_string(),
        format!("/usr/bin/setsid /usr/bin/sleep 8 &\necho line-1{DONE}"),
    ] {
        let sandbox = admin_sandbox("harvest-slow", &script);
        std::fs::write(harvested(&sandbox), "before\n").unwrap();
        std::fs::write(sandbox.path("sysroot/harvest-seconds"), "2").unwrap();
        let started = std::time::Instant::now();
        let got = admin_harvest(&sandbox);
        assert!(started.elapsed().as_secs() < 7, "not stopped in time");
        assert_eq!(got.code, 1);
        let why = "took over 15 minutes; the list is unchanged";
        assert!(got.stderr().contains(why), "{}", got.stderr());
        assert_eq!(std::fs::read(harvested(&sandbox)).unwrap(), b"before\n");
    }
}

/// The child has no descriptor of the caller's but its three streams.
#[cfg(feature = "test-harness")]
#[test]
fn the_child_gets_no_descriptor_of_the_callers() {
    use std::os::unix::process::CommandExt;
    let script = format!("[ -e /proc/self/fd/9 ] && echo leaked-1{DONE}");
    let sandbox = admin_sandbox("harvest-fds", &script);
    let mut cmd = sandbox.ai_dlp(&["admin", "harvest"]);
    // SAFETY: dup2 is async-signal-safe; it gives the command a descriptor 9.
    unsafe {
        cmd.pre_exec(|| match libc::dup2(0, 9) {
            9 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        });
    }
    let got = common::run_admin_checking_env(cmd, None);
    assert_eq!(got.code, 0, "{}", got.stderr());
    assert_eq!(std::fs::read(harvested(&sandbox)).unwrap(), b"");
}

/// The helpers' lock is free while the child runs, and held from the read of the old list
/// to the write: what another helper wrote meanwhile is in the union; while another holds
/// the lock, nothing is written.
#[cfg(feature = "test-harness")]
#[test]
fn the_lock_is_taken_after_the_scan() {
    let sandbox = admin_sandbox(
        "harvest-lock",
        "/usr/bin/flock -n LOCK /usr/bin/true || exit 9\n\
         echo during-1 >> LIST; echo found-1; printf '\\0harvest done:d 1 1\\n'",
    );
    let lock = sandbox.path("sysroot/run/ai-dlp-admin.lock");
    let list = harvested(&sandbox);
    set_script(&sandbox, "LOCK", &lock.display().to_string());
    set_script(&sandbox, "LIST", &list.display().to_string());
    std::fs::write(&list, "before-1\n").unwrap();
    let got = admin_harvest(&sandbox);
    assert_eq!(got.code, 0, "{}", got.stderr());
    let want = b"before-1\nduring-1\nfound-1\n";
    assert_eq!(std::fs::read(&list).unwrap(), want);

    set_script(&sandbox, "echo during-1", "exec 3>&-; : echo during-1");
    set_script(&sandbox, "/usr/bin/flock -n", ": flock -n");
    let mut holder = std::process::Command::new("/usr/bin/flock")
        .arg(&lock)
        .args(["/bin/sh", "-c", "echo held; exec /usr/bin/sleep 60"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut held = [0u8; 5];
    std::io::Read::read_exact(holder.stdout.as_mut().unwrap(), &mut held).unwrap();
    let got = admin_harvest(&sandbox);
    // The sleep has the lock's descriptor and is its own process: ended by its parent's id.
    let id = holder.id().to_string();
    let _ = std::process::Command::new("/usr/bin/pkill")
        .args(["-P", &id])
        .status();
    holder.wait().unwrap();
    assert_eq!(got.code, 1);
    let err = got.stderr();
    assert!(
        err.contains("another ai-dlp command") && err.lines().count() == 1,
        "{err}"
    );
    assert_eq!(std::fs::read(&list).unwrap(), want);
}

/// The list: each value once, four characters or more, in Python's order; the same as
/// 0.6.0's `write-list` makes of the same input.
#[cfg(feature = "test-harness")]
#[test]
fn the_list_is_write_lists() {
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
    let cjk = "\u{65e5}\u{672c}\u{8a9e}\n\u{65e5}\u{672c}\u{8a9e}\u{5b57}\nabc\nsame\n\n";
    input.extend(cjk.bytes());
    for _ in 0..3000 {
        input.extend(random.secret().bytes());
        input.push(b'\n');
    }
    let sandbox = admin_sandbox("harvest-list", &format!("/usr/bin/cat INPUT{DONE}"));
    let file = sandbox.write("tmp/input", &input);
    set_script(&sandbox, "INPUT", &file.display().to_string());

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
    assert_eq!(got.stderr(), "");
    assert_eq!(got.stdout(), theirs.stdout());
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
    assert_eq!(admin_harvest(&sandbox).code, 1);
    assert_eq!(std::fs::read(&target).unwrap(), b"kept\n");
}

/// Replaces `from` in the fake runuser's script.
fn set_script(sandbox: &Sandbox, from: &str, to: &str) {
    let runuser = sandbox.path("bin/runuser");
    let script = std::fs::read_to_string(&runuser).unwrap().replace(from, to);
    std::fs::write(&runuser, script).unwrap();
}

/// A scan that is not complete only adds to the list, and says why; a complete one takes
/// off what is no longer there.
#[cfg(feature = "test-harness")]
#[test]
fn an_incomplete_scan_only_adds() {
    let set = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let folder = "a folder is missing or cannot be read";
    let file = "a file cannot be read";
    let many = format!("a file has over {} values", 1000);
    let mut random = Random::fresh();
    for (case, reason) in [
        ("complete", ""),
        ("missing", folder),
        ("locked", folder),
        ("below", folder),
        ("file", file),
        ("pgpass", file),
        ("big", "a settings file is over 256 KiB"),
        ("many", many.as_str()),
        ("long", "a value is over 16 KiB"),
    ] {
        if is_root() && ["locked", "below", "file", "pgpass"].contains(&case) {
            continue;
        }
        let sandbox = admin_sandbox("harvest-gap", AS_OWNER);
        let old = random.secret();
        std::fs::write(harvested(&sandbox), format!("{old}\n")).unwrap();
        let line = env_line(&mut random);
        let new = digest(line.trim_end().split_once('=').unwrap().1.as_bytes());
        let old = digest(old.as_bytes());
        sandbox.write("home/p/.env", &line);
        let other = sandbox.path("home/other");
        std::fs::create_dir_all(other.join("below")).unwrap();
        sandbox.write(OWNER_CONF, "~/p\n~/other\n");
        let mut shut = None;
        match case {
            "missing" => std::fs::remove_dir_all(&other).unwrap(),
            "locked" => shut = Some(other.clone()),
            "below" => shut = Some(other.join("below")),
            "file" => shut = Some(sandbox.write("home/other/.env", "")),
            "pgpass" => shut = Some(sandbox.write("home/.pgpass", "")),
            "big" => drop(sandbox.write("home/other/.env", vec![b'#'; (256 << 10) + 1])),
            "many" => {
                let lines: String = (0..1001).map(|_| env_line(&mut random)).collect();
                sandbox.write("home/other/.env", lines);
            }
            "long" => {
                let line = ["TOKEN=", &"7x".repeat(8193), "\n"].concat();
                sandbox.write("home/other/.env", line);
            }
            _ => {}
        }
        if let Some(path) = &shut {
            set(path, 0o000);
        }
        let got = admin_harvest(&sandbox);
        if let Some(path) = &shut {
            set(path, 0o755);
        }
        assert_eq!(got.code, 0, "{case}: {}", got.stderr());
        let list = listed(&sandbox);
        assert!(list.contains(&new), "{case}: the new value");
        assert_eq!(list.contains(&old), case != "complete", "{case}");
        let more = if case == "many" { 1000 } else { 0 };
        let kept = usize::from(case != "complete");
        assert_eq!(list.len(), 1 + kept + more, "{case}");
        let warning = format!("{NOT_COMPLETE}{reason}): no value was taken off the list\n");
        match case {
            "complete" => assert!(!got.stderr().contains("not complete")),
            _ => assert!(got.stderr().ends_with(&warning), "{case}: {}", got.stderr()),
        }
        // The folder no longer listed: the scan is complete, and the old value goes.
        sandbox.write(OWNER_CONF, "~/p\n");
        assert_eq!(admin_harvest(&sandbox).code, 0);
        assert_eq!(listed(&sandbox), [new], "{case}");
    }
}

/// A harvest.conf that is there and cannot be read: an error, and the list as it was.
#[cfg(feature = "test-harness")]
#[test]
fn an_unreadable_conf_changes_nothing() {
    let sandbox = admin_sandbox("harvest-shut", AS_OWNER);
    std::fs::write(harvested(&sandbox), "before\n").unwrap();
    let conf = sandbox.write(OWNER_CONF, b"/tmp/\xff\n");
    assert_eq!(admin_harvest(&sandbox).code, 1);
    std::fs::write(&conf, "").unwrap();
    if !is_root() {
        for path in [conf.as_path(), conf.parent().unwrap()] {
            let mode = std::fs::metadata(path).unwrap().permissions();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
            let got = admin_harvest(&sandbox);
            std::fs::set_permissions(path, mode).unwrap();
            assert_eq!(got.code, 1, "{}{}", got.stdout(), got.stderr());
            let why = "failed (exit 1); the list is unchanged";
            assert!(got.stderr().contains(why), "{}", got.stderr());
        }
    }
    assert_eq!(std::fs::read(harvested(&sandbox)).unwrap(), b"before\n");
}

/// One file full of values that sort first cannot take the place of the others, and a full
/// list keeps what was on it.
#[cfg(feature = "test-harness")]
#[test]
fn a_flood_of_values_pushes_none_off_the_list() {
    let mut random = Random::fresh();
    let sandbox = admin_sandbox("harvest-flood", AS_OWNER);
    let line = env_line(&mut random);
    let secret = digest(line.trim_end().split_once('=').unwrap().1.as_bytes());
    sandbox.write("home/z/.env", &line);
    let flood = |values: &mut dyn Iterator<Item = String>| -> String {
        values.map(|v| ["pwd=", &v, "\n"].concat()).collect()
    };
    let one = flood(&mut (0..22_000).map(|n| format!("!{n:05}")));
    sandbox.write("home/a/x.env", one);
    sandbox.write(OWNER_CONF, "~/a\n~/z\n");
    let got = admin_harvest(&sandbox);
    assert!(got.stderr().contains(NOT_COMPLETE), "{}", got.stderr());
    let list = std::fs::read(harvested(&sandbox)).unwrap();
    assert!(line_digests(&list).contains(&secret));
    // The file's first values, not the ones that sort first.
    assert!(list.starts_with(b"!00000\n"));
    assert!(list.split(|&b| b == b'\n').any(|l| l == b"!00999"));
    assert_eq!(list.iter().filter(|&&b| b == b'\n').count(), 1001);
    // Many such files, read before the secret's: the list is full before it comes.
    for n in 1..25 {
        let some = flood(&mut (0..1000).map(|i| format!("!{n:02}{i:03}")));
        sandbox.write(&format!("home/a/{n}/x.env"), some);
    }
    std::fs::write(sandbox.path("home/a/x.env"), "").unwrap();
    let got = admin_harvest(&sandbox);
    assert_eq!(got.stdout(), "harvested list now holds 20000 value(s)\n");
    let full = "harvest: the list is full: new values were left out\n";
    assert!(got.stderr().ends_with(full), "{}", got.stderr());
    assert!(
        listed(&sandbox).contains(&secret),
        "the secret was pushed off"
    );
    let said = sandbox.run(&["doctor", "--no-live"]).stdout();
    let line = "  WARN  the harvested list is full: ";
    assert!(said.contains(line), "{said}");
}

/// Values made to nest around two real tokens with a long shared beginning (the reviewer's
/// case: two tokens of one issuer) do not push them off either.
#[cfg(feature = "test-harness")]
#[test]
fn values_made_around_a_token_do_not_push_it_off() {
    let mut random = Random::fresh();
    let sandbox = admin_sandbox("harvest-nest", AS_OWNER);
    let shared: String = (0..12).map(|_| random.secret()).collect();
    let tokens = [0, 1].map(|_| [shared.as_str(), &random.secret()].concat());
    let file = tokens.iter().map(|t| ["token=", t, "\n"].concat());
    sandbox.write("home/z/.env", file.collect::<String>());
    std::fs::create_dir_all(sandbox.path("home/a/x")).unwrap();
    sandbox.write(OWNER_CONF, "~/a\n~/z\n");
    assert_eq!(admin_harvest(&sandbox).code, 0);
    assert_eq!(listed(&sandbox).len(), 2);
    let crafted = (4..shared.len()).flat_map(|n| {
        let start = &shared[..n];
        [
            ["pwd=", start, "\n"].concat(),
            ["pwd=", start, "!1\n"].concat(),
        ]
    });
    sandbox.write("home/a/x.env", crafted.collect::<String>());
    for _ in 0..2 {
        let got = admin_harvest(&sandbox);
        assert_eq!(got.code, 0, "{}", got.stderr());
        let list = listed(&sandbox);
        for token in &tokens {
            assert!(
                list.contains(&digest(token.as_bytes())),
                "a token was pushed off"
            );
        }
        let full = "harvest: the list is full: new values were left out\n";
        assert!(got.stderr().ends_with(full), "{}", got.stderr());
    }
}

/// A disk that is not mounted: its folder is there and empty, or holds something else. The
/// values from it stay, and the doctor says so, until it is back or no longer listed.
#[cfg(feature = "test-harness")]
#[test]
fn an_unmounted_folder_takes_nothing_off() {
    let mut random = Random::fresh();
    let sandbox = admin_sandbox("harvest-mount", AS_OWNER);
    sandbox.write("home/p/.env", env_line(&mut random));
    let disk = env_line(&mut random);
    let empty = "a listed folder is empty";
    let gave = "a listed folder that gave values gives none now";
    let doctor = |sandbox: &Sandbox| sandbox.run(&["doctor", "--no-live"]).stdout();
    let status = sandbox.path("etc/harvest-status");
    for (rest, reason) in [("", empty), ("notes.txt", gave)] {
        sandbox.write("home/disk/.env", &disk);
        sandbox.write(OWNER_CONF, "~/p\n~/disk\n");
        let got = admin_harvest(&sandbox);
        assert!(!got.stderr().contains("not complete"), "{}", got.stderr());
        assert_eq!(listed(&sandbox).len(), 2);
        assert!(!doctor(&sandbox).contains("the last harvest"));
        assert_eq!(mode(&status), 0o644);
        std::fs::remove_file(sandbox.path("home/disk/.env")).unwrap();
        if !rest.is_empty() {
            sandbox.write(&format!("home/disk/{rest}"), "");
        }
        for _ in 0..2 {
            let got = admin_harvest(&sandbox);
            assert_eq!(got.code, 0);
            let warning = format!("{NOT_COMPLETE}{reason}): no value was taken off the list\n");
            assert!(got.stderr().ends_with(&warning), "{}", got.stderr());
            assert_eq!(listed(&sandbox).len(), 2, "{reason}");
            let said = doctor(&sandbox);
            let line = format!("  WARN  the last harvest was not complete ({reason})");
            assert!(said.contains(&line), "{said}");
            // `harvest-values` cannot know which folder gave values before; the way out can
            // be told.
            let guess = reason == gave;
            assert_eq!(said.contains("ai-dlp harvest-values"), !guess, "{said}");
            let way = "if its secrets are really gone, take the folder out of harvest.conf";
            assert_eq!(said.contains(way), guess, "{said}");
        }
        // Back again; then no longer listed.
        let _ = std::fs::remove_file(sandbox.path("home/disk/notes.txt"));
        sandbox.write("home/disk/.env", &disk);
        assert!(!admin_harvest(&sandbox).stderr().contains("not complete"));
        std::fs::remove_file(sandbox.path("home/disk/.env")).unwrap();
        sandbox.write(OWNER_CONF, "~/p\n");
        assert!(!admin_harvest(&sandbox).stderr().contains("not complete"));
        assert_eq!(listed(&sandbox).len(), 1);
    }
    // The status holds no path and no value.
    let text = std::fs::read_to_string(&status).unwrap();
    assert!(text.len() < 40 && !text.contains('/'), "{text:?}");
}

/// With nothing to do any more (no harvest.conf, or no owner), what the last scan missed is
/// no longer said, and the list stays. Where there was no status, none is made.
#[cfg(feature = "test-harness")]
#[test]
fn nothing_to_do_ends_the_warning() {
    let sandbox = admin_sandbox("harvest-stale", AS_OWNER);
    let status = sandbox.path("etc/harvest-status");
    let doctor = || sandbox.run(&["doctor", "--no-live"]).stdout();
    assert_eq!(admin_harvest(&sandbox).code, 0);
    assert!(!status.exists());
    for file in [OWNER_CONF, "etc/owner"] {
        sandbox.write("etc/owner", format!("{OWNER}\n"));
        std::fs::write(harvested(&sandbox), "before\n").unwrap();
        sandbox.write(OWNER_CONF, "~/gone\n");
        assert!(admin_harvest(&sandbox).stderr().contains(NOT_COMPLETE));
        let text = std::fs::read_to_string(&status).unwrap() + "full\nfolders 1 2\n";
        std::fs::write(&status, text).unwrap();
        assert!(doctor().contains("the last harvest was not complete"));
        assert!(doctor().contains("the harvested list is full"));
        std::fs::remove_file(sandbox.path(file)).unwrap();
        let got = admin_harvest(&sandbox);
        assert_eq!((got.code, got.stderr().as_str()), (0, ""), "{file}");
        let said = doctor();
        assert!(
            !said.contains("the last harvest was not complete"),
            "{file}: {said}"
        );
        assert!(
            !said.contains("the harvested list is full"),
            "{file}: {said}"
        );
        // What the folders gave is still known when they are listed again.
        let text = std::fs::read_to_string(&status).unwrap();
        assert!(text.ends_with("folders 1 2\n"), "{text:?}");
        assert_eq!(std::fs::read(harvested(&sandbox)).unwrap(), b"before\n");
    }
}

/// A child that says more folders gave values than are listed has not told how it went: the
/// scan failed. A status that says so is passed over, so it cannot hold every later scan back.
#[cfg(feature = "test-harness")]
#[test]
fn impossible_folder_numbers_are_refused() {
    let sandbox = admin_sandbox(
        "harvest-numbers",
        "printf 'line-1\\n\\0harvest done: 9 0\\n'",
    );
    std::fs::write(harvested(&sandbox), "before\n").unwrap();
    let got = admin_harvest(&sandbox);
    assert_eq!(got.code, 1);
    assert!(
        got.stderr().contains("did not come to its end"),
        "{}",
        got.stderr()
    );
    assert_eq!(std::fs::read(harvested(&sandbox)).unwrap(), b"before\n");
    assert!(!sandbox.path("etc/harvest-status").exists());

    let sandbox = admin_sandbox("harvest-numbers", AS_OWNER);
    sandbox.write(OWNER_CONF, "");
    sandbox.write("etc/harvest-status", "gaps \nfolders 9 0\n");
    let got = admin_harvest(&sandbox);
    assert!(!got.stderr().contains("not complete"), "{}", got.stderr());
}

/// Run by hand, the scan names what it could not look at; as the root helper's child, never.
#[cfg(feature = "test-harness")]
#[test]
fn harvest_values_names_what_it_missed() {
    let sandbox = Sandbox::new("harvest-names");
    let mut random = Random::fresh();
    sandbox.write("home/p/below/x.txt", "");
    std::fs::create_dir(sandbox.path("home/bare")).unwrap();
    sandbox.write("home/p/big.env", vec![b'#'; (256 << 10) + 1]);
    let many: String = (0..1001).map(|_| env_line(&mut random)).collect();
    sandbox.write("home/p/many.env", many);
    let conf = sandbox.write("conf", "~/p\n~/gone\n~/bare\n");
    let shut = sandbox.path("home/p/below");
    let run = |flag: &[&str]| {
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mut cmd = sandbox.ai_dlp(&["harvest-values"]);
        cmd.args(flag).arg(&conf);
        let got = common::run(cmd, None);
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o755)).unwrap();
        got.stderr()
    };
    let err = run(&[]);
    for (rel, why) in [
        ("p/below", "a folder is missing or cannot be read"),
        ("gone", "a folder is missing or cannot be read"),
        ("bare", "a listed folder is empty"),
        ("p/big.env", "a settings file is over 256 KiB"),
        ("p/many.env", "a file has over"),
    ] {
        if rel == "p/below" && is_root() {
            continue;
        }
        let path = sandbox.path(&format!("home/{rel}")).display().to_string();
        assert!(
            err.lines()
                .any(|l| l.contains(why) && l.ends_with(&format!(": '{path}'"))),
            "{rel}: {err}"
        );
    }
    assert!(!run(&["--need-list"]).contains('/'));
}

/// Random values of `len` characters, together over what the list may hold.
fn heavy(random: &mut Random, len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < 8 << 20 && out.len() / (len + 1) < 21_000 {
        let mut value = String::new();
        while value.len() < len {
            value += &random.secret();
        }
        out.extend(&value.as_bytes()[..len]);
        out.push(b'\n');
    }
    out
}

/// The heaviest lists `admin harvest` writes, beside a secrets.txt that takes most of what
/// is left for it: the engine takes every request, and finds the values. Run with
/// --nocapture (and --release) for the times.
#[cfg(feature = "test-harness")]
#[test]
fn the_engine_takes_a_full_list() {
    use aidlp_scan::listed::{HARVESTED_MAX_WEIGHT, weight};
    use aidlp_scan::{Engine, EngineConfig, ScanInput};
    let mut random = Random::fresh();
    let me = std::env::current_exe().unwrap();
    let engine = Engine::new(EngineConfig {
        marker_key: vec![7; 32],
        // Not gitleaks: it fails, and the built-in rules are used.
        gitleaks_cmd: vec![me.display().to_string()],
        max_threads: 1,
        memory_budget: 512 << 20,
        ..EngineConfig::default()
    });
    let engine = engine.unwrap_or_else(|e| panic!("the engine: {}", e.message()));
    // `n` characters of `unit` over and over, for n from 4, each with `end`.
    let steps = |unit: &[u8], end: &[u8]| -> Vec<u8> {
        (4..3000)
            .flat_map(|n| [&unit.repeat(n)[..n], end, b"\n"].concat())
            .collect()
    };
    let quote = |b: u8| if (b'a'..b'n').contains(&b) { b'"' } else { b };
    let quoted = heavy(&mut random, 60).into_iter().map(quote).collect();
    for (name, input) in [
        ("16 characters", heavy(&mut random, 16)),
        ("100 characters", heavy(&mut random, 100)),
        ("16 KiB", heavy(&mut random, 16 << 10)),
        ("escaped in JSON and URLs", quoted),
        ("each the beginning of the next", steps(b"7a", b"")),
        ("parting one by one", steps(b"7b", b"!")),
    ] {
        let sandbox = admin_sandbox("harvest-engine", &format!("/usr/bin/cat INPUT{DONE}"));
        let file = sandbox.write("tmp/input", &input);
        set_script(&sandbox, "INPUT", &file.display().to_string());
        let got = admin_harvest(&sandbox);
        assert_eq!(got.code, 0, "{name}: {}", got.stderr());
        assert!(
            got.stderr().ends_with("new values were left out\n"),
            "{name}"
        );
        let list = std::fs::read(harvested(&sandbox)).unwrap();
        let mut known: Vec<Vec<u8>> = list
            .split(|&b| b == b'\n')
            .filter(|v| !v.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
        let harvested = known.len();
        assert!(harvested > 50, "{name}: only {harvested} values");
        let last = known[harvested - 1].clone();
        // secrets.txt: ordinary values, in four fifths of the quarter left.
        let mut room = HARVESTED_MAX_WEIGHT / 3 / 5 * 4;
        while room > 1 << 16 {
            let value = random.secret().into_bytes();
            room -= weight(&value);
            known.push(value);
        }
        let total = known.len();
        known.sort_by_key(|v| std::cmp::Reverse(v.len()));
        let mut times = Vec::new();
        for turn in 0..3 {
            let words = format!("turn {turn} the quick brown fox jumps over the lazy dog. ");
            let body = json_body(&words.repeat(200_000 / words.len()), &last);
            let started = std::time::Instant::now();
            let done = engine.redact(&ScanInput {
                body: &body,
                content_type: b"application/json",
                known: &known,
                learned: &[],
                allow: &Default::default(),
                pii_enabled: &[],
                email_allow: &[],
                media_text: &[],
                gitleaks_config: None,
                config_stamp: "",
                labels: &[],
                ocr_notes: &[],
            });
            times.push(started.elapsed().as_millis());
            let done = done.unwrap_or_else(|e| panic!("{name}: refused: {}", e.message()));
            let found = done.counts.get("known-secret").copied().unwrap_or(0);
            assert!(found > 0, "{name}: the value was not found");
        }
        eprintln!("{name}: {harvested} harvested of {total}, 200 KB requests in {times:?} ms");
    }
}

/// A JSON body with `text` and then `value` (ASCII) in a string.
fn json_body(text: &str, value: &[u8]) -> Vec<u8> {
    let value = String::from_utf8(value.to_vec()).unwrap();
    let value = value.replace('"', "\\\"");
    let start = "{\"messages\":[{\"role\":\"user\",\"content\":\"";
    [start, text, &value, "\"}]}"].concat().into_bytes()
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
        let (mut ours, mut theirs) = (both.pop().unwrap(), both.pop().unwrap());
        // What 0.6.0 does not say: a listed folder that is not there.
        let told = "ai-dlp: cannot scan a folder, so no value is taken off the list: ";
        let err = ours.0.stderr();
        let err = err
            .split_inclusive('\n')
            .filter(|line| !line.starts_with(told));
        ours.0.stderr = err.collect::<String>().into_bytes();
        // The rest of 0.6.0's words, and of its journal's lines, are kept.
        let said = theirs.0.stdout();
        let said = said.replace("at the next scan)", "at the next complete scan)");
        assert_eq!(ours.0.stdout(), said, "{case}");
        assert_eq!(ours.0.stderr(), theirs.0.stderr(), "{case}");
        assert_eq!(ours.0.code, theirs.0.code, "{case}");
        assert_eq!(
            String::from_utf8_lossy(&ours.1),
            String::from_utf8_lossy(&theirs.1),
            "{case}: harvest.conf"
        );
        for call in &mut theirs.2.1 {
            // 0.6.0 reads 4 or 6 lines, fewer than one scan can print.
            *call.last_mut().unwrap() = "10".into();
        }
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
    let kept = format!("# mine\n{one}\n\n/gone/x\n{}/src/missing\n", root.display());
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
        &["remove", "src/missing"],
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
    // Every line that names the folder goes, however it is written, and only those.
    std::os::unix::fs::symlink("src", user.sandbox.path("link")).unwrap();
    for arg in ["src".to_string(), at("src/"), at("link")] {
        let conf = format!(
            "# {0}\n{0}\n{0}/ # mine\n  {0}/./\n~/../src\n{0}2\n{1}\n\n",
            at("src"),
            at("link"),
        );
        user.set_conf(Some(conf.as_bytes()));
        let got = user.sandbox.run(&["harvest", "remove", &arg]);
        assert_eq!(got.code, 0, "{}", got.stderr());
        let want = format!("# {0}\n{0}2\n\n", at("src"));
        assert_eq!(std::fs::read_to_string(user.conf()).unwrap(), want, "{arg}");
    }
    // Its parent gone too, and named as it is listed.
    user.set_conf(Some(b"/gone/x/y\n/a\n"));
    let got = user.sandbox.run(&["harvest", "remove", "/gone/x/y"]);
    assert_eq!(got.code, 0);
    assert!(got.stdout().starts_with("removed /gone/x/y ("));
    // Nothing matched: said so, and nothing written.
    user.set_conf(Some(b"/a\n\n/b"));
    for (arg, shown) in [
        ("src", at("src")),
        ("/no/x/y", "/no/x/y".into()),
        ("", String::new()),
    ] {
        let got = user.sandbox.run(&["harvest", "remove", arg]);
        assert_eq!((got.code, got.stdout().as_str()), (1, ""));
        assert_eq!(got.stderr(), format!("not in the list: {shown}\n"));
        assert_eq!(std::fs::read(user.conf()).unwrap(), b"/a\n\n/b");
    }
    // A linked harvest.conf stays a link: its target is written, and keeps its mode.
    let target = user.sandbox.write("dotfiles/harvest.conf", "/gone\n/a\n");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(user.conf()).unwrap();
    std::os::unix::fs::symlink(&target, user.conf()).unwrap();
    assert_eq!(user.sandbox.run(&["harvest", "remove", "/gone"]).code, 0);
    let meta = std::fs::symlink_metadata(user.conf()).unwrap();
    assert!(meta.is_symlink());
    assert_eq!(std::fs::read(&target).unwrap(), b"/a\n");
    assert_eq!(mode(&target), 0o600);
    // The listing names the folders that hold a scan back.
    let got = user.sandbox.run(&["harvest"]);
    assert_eq!(
        got.stderr(),
        "ai-dlp: cannot scan a folder, so no value is taken off the list: \
         [Errno 2] No such file or directory: '/a'\n"
    );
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
