//! `ai-dlp test` against 0.6.0's `aidlp_tool.py selftest`, with local servers in place of
//! the real sites: `https_proxy` is a CONNECT proxy of the test's own, and the unlisted site
//! is a TLS server on 127.0.0.1 (`AIDLP_TEST_PASSTHROUGH`; in Python, `socket.create_connection`
//! replaced). Nothing here connects to another machine: see `common/local.rs`.
#![cfg(feature = "test-harness")]

mod common;
#[path = "common/local.rs"]
mod local;

use aidlp_scan::marker::PREFIX;
use common::{Ran, Sandbox, checkout};
use local::{CLOSED, Front, Route, TestCa, answer, https};
use rcgen::{DnType, DnValue};
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// 0.6.0's `cmd_selftest`, its unlisted site at the address of the first argument; any
/// connection to another machine fails. The Claude Code check waits as long as
/// `AIDLP_TEST_CLAUDE_TIMEOUT` says, as the harness build does.
const DRIVER: &str = r#"
import os, socket, subprocess
import aidlp_tool
real_connect, real_run = socket.create_connection, subprocess.run
def connect(address, *args, **kwargs):
    if address == ("example.com", 443):
        host, port = sys.argv[1].rsplit(":", 1)
        address = (host, int(port))
    assert address[0] == "127.0.0.1", address
    return real_connect(address, *args, **kwargs)
def run(*args, **kwargs):
    kwargs["timeout"] = int(os.environ["AIDLP_TEST_CLAUDE_TIMEOUT"])
    return real_run(*args, **kwargs)
socket.create_connection, subprocess.run = connect, run
sys.exit(aidlp_tool.cmd_selftest(sys.argv[2:]))
"#;

/// Runs `ai-dlp test <args>` and 0.6.0's in `sandbox`, whose CA is `etc/ca.pem`, through the
/// proxy `proxy`, with the unlisted site at `site`: (ours, 0.6.0's).
fn both(sandbox: &Sandbox, proxy: &str, site: &str, args: &[&str], secs: &str) -> (Ran, Ran) {
    let ca = sandbox.path("etc/ca.pem");
    let set = |cmd: &mut Command| {
        cmd.env("https_proxy", proxy)
            .env("AIDLP_TEST_PASSTHROUGH", site)
            .env("AIDLP_TEST_CLAUDE_TIMEOUT", secs);
    };
    let mut ours = sandbox.ai_dlp(&[&["test"], args].concat());
    set(&mut ours);
    let mut theirs = sandbox.python_code(DRIVER, &[site.as_ref(), ca.as_os_str()]);
    theirs.args(args);
    set(&mut theirs);
    (common::run(ours, None), common::run(theirs, None))
}

fn name(kind: DnType, value: &str) -> (DnType, DnValue) {
    (kind, value.into())
}

/// The CA of ai-dlp in these tests, in the shape of core/make_ca.py's.
fn ai_dlp_ca() -> TestCa {
    let cn = name(DnType::CommonName, "ai-dlp test CA");
    TestCa::new(&[cn], &["anthropic.com"], true)
}

/// A TLS server for example.com whose certificate `ca` signed.
fn unlisted_site(ca: &TestCa) -> String {
    https(ca.server(&["example.com"]), |_, _| {})
        .addr
        .to_string()
}

/// `text` with the id of every marker (its last four hex digits) masked.
fn mask_ids(text: &str) -> String {
    let mut pieces = text.split(PREFIX);
    let mut out = pieces.next().unwrap_or_default().to_string();
    for piece in pieces {
        out.push_str(PREFIX);
        let (body, rest) = piece.split_once(']').expect("a whole marker");
        let (rule, id) = body.rsplit_once(':').expect("a marker with an id");
        assert!(id.len() == 4 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        out.push_str(&format!("{rule}:ID]{rest}"));
    }
    out
}

/// This build's proxy, as a child on a port the system chose; killed when dropped.
struct ProxyChild {
    child: Child,
    addr: SocketAddr,
}

impl ProxyChild {
    /// Starts it with `ca` as its CA. It looks no listed name up: no test asks a name
    /// server for one.
    fn start(sandbox: &Sandbox, ca: &TestCa) -> ProxyChild {
        const LISTENING: &str = "ai-dlp: CONNECT proxy (test harness) listening at ";
        sandbox.write("etc/domains.txt", "anthropic.com\n");
        sandbox.write("etc/ca.pem", &ca.cert_pem);
        let both = format!("{}{}", ca.key_pem, ca.cert_pem);
        sandbox.write("state/mitmproxy-ca.pem", both);
        let rules = std::fs::read(checkout().join("core/gitleaks.toml")).unwrap();
        sandbox.write("etc/gitleaks.toml", rules);
        let confdir = format!("--confdir={}", sandbox.path("state").display());
        let mut child = sandbox
            .ai_dlp(&[
                "proxy",
                &confdir,
                "--connect-listen=127.0.0.1:0",
                "--no-address-lookup",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut log = BufReader::new(child.stderr.take().unwrap());
        let mut seen = String::new();
        let addr = loop {
            let mut line = String::new();
            if log.read_line(&mut line).unwrap() == 0 {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the proxy did not start: {seen}");
            }
            if let Some(addr) = line.strip_prefix(LISTENING) {
                break addr.trim().parse().unwrap();
            }
            seen.push_str(&line);
        };
        // Reads the rest, so the proxy is never blocked on a full pipe.
        std::thread::spawn(move || std::io::copy(&mut log, &mut std::io::sink()));
        ProxyChild { child, addr }
    }
}

impl Drop for ProxyChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const WHAT: [&str; 6] = [
    "AWS access key",
    "GitHub token",
    "Anthropic key",
    "GitLab token",
    "DB URL password",
    "password assignment",
];

/// The whole self-test through a real proxy (this build's): the output is 0.6.0's, but for
/// the markers' ids.
#[test]
fn selftest_redaction_matches_0_6_0() {
    let sandbox = Sandbox::new("selftest-real");
    let proxy = ProxyChild::start(&sandbox, &ai_dlp_ca());
    let front = Front::new(Route::Through(proxy.addr));
    let site = unlisted_site(&TestCa::named("A public CA"));
    let (got, want) = both(&sandbox, &front.url(), &site, &[], "120");
    let shown = format!("{}{}", got.stdout(), got.stderr());
    assert_eq!(mask_ids(&got.stdout()), mask_ids(&want.stdout()), "{shown}");
    assert_eq!((got.code, want.code), (0, 0), "{shown}{}", want.stderr());
    assert_eq!(got.stderr(), "");
    for (line, what) in got.stdout().lines().zip(WHAT) {
        assert_eq!(line, format!("  PASS  {what} redacted"));
    }
    assert_eq!(front.hosts(), ["api.anthropic.com:443"; 2]);
}

/// A server that returns the body as it came: every value has leaked, and the other checks
/// do not run.
#[test]
fn selftest_reports_a_leak() {
    let sandbox = Sandbox::new("selftest-leak");
    let ca = ai_dlp_ca();
    sandbox.write("etc/ca.pem", &ca.cert_pem);
    sandbox.fake("claude", "echo OK");
    let server = https(ca.server(&["api.anthropic.com"]), |got, to| {
        let _ = to.write_all(&answer("200 OK", "", &got.body));
    });
    let front = Front::new(Route::To(server.addr));
    let (got, want) = both(&sandbox, &front.url(), CLOSED, &["--claude"], "120");
    let mut lines: Vec<String> = WHAT
        .iter()
        .map(|what| format!("  FAIL (leaked)  {what} redacted"))
        .collect();
    lines.push("        rules that fired: ".into());
    lines.push("Self-test FAILED.\n".into());
    assert_eq!(got.stdout(), lines.join("\n"));
    assert_eq!(got.stdout(), want.stdout());
    assert_eq!((got.code, want.code), (1, 1));
    assert_eq!(sandbox.fake_calls("claude").len(), 0);

    // The two requests: the same shape, with other values.
    let requests = server.got.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    let shape = |body: &[u8]| -> String {
        String::from_utf8_lossy(body)
            .split_inclusive(|c: char| !c.is_ascii_alphanumeric() && !"_-!".contains(c))
            .map(|word| match word.len() {
                0..=11 => word.to_string(),
                n => format!("{}<{n}>", &word[..2]),
            })
            .collect()
    };
    // `-` and `_` may be in the Anthropic key at random, but never split it.
    let (ours, theirs) = (shape(&requests[0].body), shape(&requests[1].body));
    let known = |s: &str| s.contains("AK<") && s.contains("gh<") && s.contains("sk<");
    assert!(known(&ours) && known(&theirs), "unexpected request shapes");
    let same_shape = {
        let blank = |s: &str| -> String {
            let mut out = String::new();
            for word in s.split_inclusive('>') {
                match word.rfind('<') {
                    // The first two characters of a random password vary.
                    Some(at) => out.push_str(&format!("{}{}", &word[..at - 2], &word[at..])),
                    None => out.push_str(word),
                }
            }
            out
        };
        blank(&ours) == blank(&theirs)
    };
    assert!(same_shape, "the two requests differ in shape");
    for request in &requests {
        assert!(request.head.starts_with("POST /v1/messages HTTP/1.1\r\n"));
        for (name, value) in [
            ("host", "api.anthropic.com"),
            ("x-ai-dlp-echo", "1"),
            ("content-type", "application/json"),
            ("accept-encoding", "identity"),
            ("connection", "close"),
        ] {
            assert_eq!(local::header(&request.head, name), Some(value), "{name}");
        }
    }
    assert_ne!(requests[0].body, requests[1].body);
}

/// An answer that is not the echo: its first 200 characters are shown; an HTTP error is a
/// proxy that could not be reached.
#[test]
fn selftest_other_answers() {
    let sandbox = Sandbox::new("selftest-other");
    let ca = ai_dlp_ca();
    sandbox.write("etc/ca.pem", &ca.cert_pem);
    let long = [
        "no \u{e9}cho\n".as_bytes(),
        b"\xff\xfe",
        "\u{1f600}".repeat(300).as_bytes(),
    ]
    .concat();
    for (status, body) in [
        ("200 OK", &long[..]),
        ("201 Created", b"short"),
        ("204 No Content", b""),
        ("404 Not Found", b"\"role\""),
        ("502 Bad Gateway", b"\"role\""),
        ("307 Temporary Redirect", b"\"role\""),
    ] {
        let reply = answer(status, "location: https://127.0.0.1:1/\r\n", body);
        let server = https(ca.server(&["api.anthropic.com"]), move |_, to| {
            let _ = to.write_all(&reply);
        });
        let front = Front::new(Route::To(server.addr));
        let (got, want) = both(&sandbox, &front.url(), CLOSED, &[], "120");
        assert_eq!(got.stdout(), want.stdout(), "{status}");
        assert_eq!((got.code, want.code), (1, 1), "{status}: {}", got.stderr());
        assert_eq!(got.stderr(), "", "{status}");
    }
}

/// The lines before `keep` parts of `text`: up to each line's `cut`, where the message of
/// the parser or the system starts (README, "Differences from 0.6.0").
fn cut_after(text: &str, cut: &str) -> String {
    text.lines()
        .map(|line| match line.find(cut) {
            Some(at) => format!("{}\n", &line[..at + cut.len()]),
            None => format!("{line}\n"),
        })
        .collect()
}

/// A proxy that is off, one that refuses the tunnel, and a server whose certificate the CA
/// did not sign (the real site's): the line that says so and the hint.
#[test]
fn selftest_unreachable() {
    let sandbox = Sandbox::new("selftest-off");
    let ca = ai_dlp_ca();
    sandbox.write("etc/ca.pem", &ca.cert_pem);
    let public = TestCa::named("A public CA").server(&["api.anthropic.com"]);
    let real = https(public, |_, _| {});
    let real = Front::new(Route::To(real.addr));
    let refusing = Front::new(Route::Answer(b"HTTP/1.1 403 Forbidden\r\n\r\n".to_vec()));
    let broken = Front::new(Route::Answer(b"what?\r\n\r\n".to_vec()));
    const REACH: &str = "  FAIL  could not reach the proxy: ";
    for (proxy, why) in [
        (format!("http://{CLOSED}"), "[Errno 111] Connection refused"),
        (real.url(), "invalid peer certificate: UnknownIssuer"),
        (refusing.url(), "Tunnel connection failed: 403 Forbidden"),
        (broken.url(), "the proxy did not answer CONNECT with HTTP"),
    ] {
        let (got, want) = both(&sandbox, &proxy, CLOSED, &[], "120");
        assert_eq!(
            got.stdout(),
            format!(
                "{REACH}{why}\n        (is it on? a real Anthropic certificate is not trusted \
                 by this test)\nSelf-test FAILED.\n"
            )
        );
        // Python shows a broken answer with its line end, so its message is two lines.
        let theirs = want
            .stdout()
            .replace(": \r\n", ": ")
            .replace("\r\n\n", "\n");
        assert_eq!(
            cut_after(&got.stdout(), REACH),
            cut_after(&theirs, REACH),
            "{}",
            want.stderr()
        );
        assert_eq!((got.code, want.code), (1, 1));
        assert_eq!(got.stderr(), "");
    }
    assert!(real.hosts().iter().all(|h| h == "api.anthropic.com:443"));
}

/// With no CA certificate to trust, 0.6.0 stops with a traceback: one line, exit 1.
#[test]
fn selftest_without_a_ca() {
    let sandbox = Sandbox::new("selftest-no-ca");
    let ca = sandbox.path("etc/ca.pem").display().to_string();
    for (pem, why) in [
        (None, format!("[Errno 2] No such file or directory: '{ca}'")),
        (Some(""), format!("no certificate in {ca}")),
        (Some("not PEM\n"), format!("no certificate in {ca}")),
    ] {
        if let Some(pem) = pem {
            sandbox.write("etc/ca.pem", pem);
        }
        let (got, want) = both(&sandbox, &format!("http://{CLOSED}"), CLOSED, &[], "120");
        assert_eq!(
            (got.stdout(), want.stdout()),
            (String::new(), String::new())
        );
        assert_eq!((got.code, want.code), (1, 1), "{}", want.stderr());
        assert_eq!(
            got.stderr(),
            format!("ai-dlp: cannot read the CA certificate: {why}\n")
        );
    }
}

/// A proxy and an API that work, for the checks that come after: `https_proxy`'s value.
fn working_api(sandbox: &Sandbox) -> String {
    let ca = ai_dlp_ca();
    sandbox.write("etc/ca.pem", &ca.cert_pem);
    let server = https(ca.server(&["api.anthropic.com"]), |_, to| {
        let _ = to.write_all(&answer("200 OK", "", b"{\"role\": \"\"}"));
    });
    Front::new(Route::To(server.addr)).url()
}

/// The unlisted site's issuer as `cryptography` prints it: several attributes, with every
/// character it escapes; one that names ai-dlp is an interception; a site that cannot be
/// reached is skipped.
#[test]
fn passthrough_issuer_line() {
    let sandbox = Sandbox::new("selftest-site");
    let api = working_api(&sandbox);
    let odd = TestCa::new(
        &[
            name(DnType::CountryName, "ET"),
            name(DnType::StateOrProvinceName, " Addis, Ababa "),
            name(DnType::LocalityName, "#1 \"Bole\" + <Kirkos>; x\\y"),
            name(DnType::OrganizationName, "Caf\u{e9} \u{1f600} = \0"),
            name(DnType::OrganizationalUnitName, " "),
            name(
                DnType::CustomDnType(vec![1, 2, 840, 113549, 1, 9, 1]),
                "ca@example.test",
            ),
            (
                DnType::CommonName,
                DnValue::BmpString("B\u{e9}te \u{4e2d}".try_into().unwrap()),
            ),
        ],
        &[],
        false,
    );
    for (ca, code, start) in [
        (
            odd,
            0,
            "  PASS  unlisted sites pass through untouched (example.com issuer: CN=B\u{e9}te",
        ),
        (
            TestCa::named("ai-dlp local inspection CA"),
            1,
            "  FAIL  example.com was intercepted: CN=ai-dlp local",
        ),
    ] {
        let site = unlisted_site(&ca);
        let (got, want) = both(&sandbox, &api, &site, &[], "120");
        assert_eq!(got.stdout(), want.stdout(), "{}", want.stderr());
        assert_eq!((got.code, want.code), (code, code), "{}", got.stderr());
        assert!(got.stdout().contains(start), "{}", got.stdout());
    }
    const SKIP: &str = "  SKIP  passthrough check (example.com unreachable: ";
    let not_tls = local::serve(|mut conn| {
        let _ = conn.write_all(b"hello, not TLS\r\n");
    })
    .to_string();
    for (site, why) in [
        (CLOSED, Some("[Errno 111] Connection refused)\n")),
        (not_tls.as_str(), None),
    ] {
        let (got, want) = both(&sandbox, &api, site, &[], "120");
        let out = got.stdout();
        assert_eq!(cut_after(&out, SKIP), cut_after(&want.stdout(), SKIP));
        assert_eq!((got.code, want.code), (0, 0));
        assert!(out.contains(SKIP), "{out}");
        assert!(why.is_none_or(|why| out.contains(why)), "{out}");
    }
}

/// The names `cryptography` makes and prints, against [`aidlp_cli::x509name::rfc4514`]:
/// each string type, parts of several attributes, each short name and an OID without one.
#[test]
fn issuer_names_match_cryptography() {
    const NAMES: &str = r##"
import warnings
warnings.simplefilter("ignore")
from cryptography import x509
from cryptography.x509.name import _ASN1Type as T
from cryptography.x509.oid import NameOID as N, ObjectIdentifier
A, R = x509.NameAttribute, x509.RelativeDistinguishedName
texts = ["", " ", "  ", " a ", "#", "#a", "a#", "a b", "\\", "\"+,;<>=", "\0", "\n", "é", "\U0001f600", "a, b+c", "\\ "]
names = [[R([A(N.ORGANIZATION_NAME, t)])] for t in texts]
names += [[R([A(N.ORGANIZATION_NAME, t, k)])] for t in ("Ab 1", "é中") for k in
          (T.UTF8String, T.NumericString, T.PrintableString, T.T61String, T.IA5String, T.VisibleString)]
names += [[R([A(N.ORGANIZATION_NAME, t, k)])] for t in ("Ab", "é中", " #") for k in (T.BMPString, T.UniversalString)]
names += [[R([A(N.ORGANIZATION_NAME, "\U0001f600", T.UniversalString)])]]
names += [[R([A(N.X500_UNIQUE_IDENTIFIER, b, T.BitString)])] for b in (b"", b"\x00", b"\x01\xff")]
oids = [getattr(N, n) for n in dir(N) if n.isupper() and n != "X500_UNIQUE_IDENTIFIER"]
names += [[R([A(o, "ET")])] for o in oids + [ObjectIdentifier(i) for i in
          ("1.2.3.4.5", "0.0", "0.39.1", "1.0", "1.39.7", "2.0", "2.39", "2.40.1", "2.47.128", "2.48.1", "2.100.3",
           "2.999.1", "2.16383.16384.2097152", "2.25.329800735698586629295641978511506172918")]]
names += [[R([A(N.COUNTRY_NAME, "ET")]), R([A(N.COMMON_NAME, "z"), A(N.USER_ID, "a"), A(N.LOCALITY_NAME, "m")]),
           R([A(N.ORGANIZATION_NAME, "o,o")])], []]
out = sys.stdout.buffer
for rdns in names:
    der = x509.Name(rdns).public_bytes() if rdns else b"\x30\x00"
    try:
        shown = x509.Name.from_bytes(der).rfc4514_string().encode().hex()
    except ValueError:
        shown = "refused"
    out.write(f"{der.hex()} {shown}\n".encode())
"##;
    let unhex = |hex: &str| -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    };
    let sandbox = Sandbox::new("selftest-names");
    let made = common::run(sandbox.python_code(NAMES, &[]), None);
    assert_eq!(made.code, 0, "{}", made.stderr());
    let (mut same, mut refused) = (0, 0);
    for line in made.stdout().lines() {
        let (der, want) = line.split_once(' ').unwrap();
        let der = unhex(der);
        let (_, name) =
            <x509_parser::x509::X509Name as x509_parser::prelude::FromDer<_>>::from_der(&der)
                .unwrap();
        let got = aidlp_cli::x509name::rfc4514(&name);
        if want == "refused" {
            refused += 1;
        } else {
            assert_eq!(got, String::from_utf8(unhex(want)).unwrap(), "{line}");
            same += 1;
        }
    }
    assert!(
        same > 60 && refused < 5,
        "{same} compared, {refused} refused"
    );
}

/// `--claude`, with a fake `claude`: it answers, fails, answers something else, hangs, or is
/// not there.
#[test]
fn claude_check() {
    let sandbox = Sandbox::new("selftest-claude");
    let api = working_api(&sandbox);
    let site = unlisted_site(&TestCa::named("A public CA"));
    // Without `--claude` it is not run; without a `claude` the check is skipped.
    let (got, want) = both(&sandbox, &api, &site, &["--claude"], "120");
    assert!(got.stdout().contains("  SKIP  claude not found in PATH\n"));
    assert_eq!((got.stdout(), got.code), (want.stdout(), want.code));
    assert_eq!(got.code, 0);
    sandbox.fake("claude", "echo OK");
    let (got, want) = both(&sandbox, &api, &site, &["-claude", "claude"], "120");
    assert_eq!((got.stdout(), got.code), (want.stdout(), want.code));
    assert_eq!(sandbox.fake_calls("claude").len(), 0);

    for (script, secs, code, line) in [
        (
            "echo 'OK.'",
            "120",
            0,
            "  PASS  a new Claude Code session reached Anthropic",
        ),
        (
            "echo OK; echo no >&2; exit 3",
            "120",
            1,
            "        OK\n        no\n",
        ),
        (
            "printf 'one\\r\\ntwo\\rthree\\n\\n'; printf ' four \\n\\n' >&2",
            "120",
            1,
            "  FAIL  Claude Code could not connect:\n        three\n        \n         four\n",
        ),
        (
            "exit 1",
            "120",
            1,
            "  FAIL  Claude Code could not connect:\nSelf-test FAILED.\n",
        ),
        (
            "echo OK; exec /usr/bin/sleep 30",
            "1",
            1,
            "  FAIL  Claude Code timed out\n",
        ),
    ] {
        sandbox.fake("claude", script);
        let start = Instant::now();
        let (got, want) = both(&sandbox, &api, &site, &["x", "--claude"], secs);
        assert_eq!(got.stdout(), want.stdout(), "{script}: {}", want.stderr());
        assert_eq!((got.code, want.code), (code, code), "{script}");
        assert!(got.stdout().contains(line), "{script}: {}", got.stdout());
        assert_eq!(got.stderr(), "", "{script}");
        assert!(start.elapsed() < Duration::from_secs(20), "{script}");
    }
    let calls = sandbox.fake_calls("claude");
    assert_eq!(calls.len(), 10);
    assert!(calls.iter().all(|c| *c == ["-p", "Reply with exactly: OK"]));
}

/// A harness build without its overrides does not go to the real sites: it refuses before
/// any name is looked up.
#[test]
fn a_harness_build_never_leaves_this_machine() {
    const REFUSED: &str = "a test harness build connects only to this machine";
    let sandbox = Sandbox::new("selftest-direct");
    let api = working_api(&sandbox);
    let mut cmd = sandbox.ai_dlp(&["test"]);
    cmd.env("https_proxy", "");
    let got = common::run(cmd, None);
    assert!(
        got.stdout()
            .starts_with(&format!("  FAIL  could not reach the proxy: {REFUSED}\n")),
        "{}",
        got.stdout()
    );
    let mut cmd = sandbox.ai_dlp(&["test"]);
    cmd.env("https_proxy", api)
        .env_remove("AIDLP_TEST_PASSTHROUGH");
    let got = common::run(cmd, None);
    assert!(
        got.stdout().contains(&format!(
            "  SKIP  passthrough check (example.com unreachable: {REFUSED})\n"
        )),
        "{}",
        got.stdout()
    );
}

/// The verifier that accepts any certificate is made in one function of selftest.rs, whose
/// body declares it, and the crate has no other custom verifier.
#[test]
fn the_accept_any_verifier_is_only_here() {
    let mut sources = Vec::new();
    let mut folders = vec![checkout().join("ai-dlp/src")];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            match path.is_dir() {
                true => folders.push(path),
                false => sources.push((path.clone(), std::fs::read_to_string(&path).unwrap())),
            }
        }
    }
    assert!(sources.len() > 20);
    for word in [
        "dangerous()",
        "with_custom_certificate_verifier",
        "ServerCertVerifier for",
        "ServerCertVerified::assertion",
        "struct AcceptAny",
        "peer_certificate(host, ",
    ] {
        let uses: Vec<_> = sources
            .iter()
            .flat_map(|(path, text)| text.match_indices(word).map(move |(at, _)| (path, at)))
            .collect();
        assert_eq!(uses.len(), 1, "{word}: {uses:?}");
        assert!(uses[0].0.ends_with("commands/selftest.rs"), "{word}");
    }
    let (_, text) = sources
        .iter()
        .find(|(path, _)| path.ends_with("commands/selftest.rs"))
        .unwrap();
    // From the function's first line to the `}` that ends it.
    let body = text.split("\nfn peer_certificate(").nth(1).unwrap();
    let body = body.split("\n}\n").next().unwrap();
    assert!(body.contains("    struct AcceptAny(") && body.contains("AcceptAny(provider)"));
    let caller = text.split("\npub fn check_passthrough").nth(1).unwrap();
    assert!(
        caller
            .split("\n}\n")
            .next()
            .unwrap()
            .contains("peer_certificate(host, ")
    );
}
