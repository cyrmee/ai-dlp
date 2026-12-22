//! `ai-dlp make-ca` (0.6.0's core/make_ca.py) and `ai-dlp admin renew-ca` (linux/renew-ca).
//!
//! The CA files must be interchangeable with 0.6.0's both ways, so each is checked with this
//! checkout's make_ca.py as well. runuser and the trust-store tools are recording fakes in
//! the sandbox's sysroot: no test touches this machine's trust store.
#![cfg_attr(not(feature = "test-harness"), allow(dead_code))]

mod common;

use common::{Ran, Sandbox};
use std::ffi::OsString;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

const KEY: &str = "mitmproxy-ca.pem";
const CERT: &str = "mitmproxy-ca-cert.pem";
const DOMAINS: &str = "# listed\nanthropic.com\nOpenAI.com.\nrelay relay.test\nanthropic.com\n";
const DOMAINS_LINE: &str = "domains: anthropic.com openai.com relay.test\n";

fn os(paths: &[&Path]) -> Vec<OsString> {
    paths.iter().map(|p| p.as_os_str().to_owned()).collect()
}

/// Checks that nothing `ran` printed is a private key.
fn no_key(ran: Ran) -> Ran {
    for text in [ran.stdout(), ran.stderr()] {
        assert!(!text.contains("PRIVATE"), "a private key was printed");
    }
    ran
}

/// `ai-dlp make-ca ARGS`.
fn rust(sandbox: &Sandbox, args: &[&Path]) -> Ran {
    let mut cmd = sandbox.ai_dlp(&["make-ca"]);
    cmd.args(args);
    no_key(common::run(cmd, None))
}

/// 0.6.0's `make_ca.py ARGS`.
fn python(sandbox: &Sandbox, args: &[&Path]) -> Ran {
    let args = os(args);
    no_key(sandbox.run_python("make_ca.py", &args.iter().collect::<Vec<_>>()))
}

/// A sandbox with domains.txt (as `etc/domains.txt`), and the paths make-ca is given.
fn sandbox(name: &str) -> (Sandbox, PathBuf, PathBuf, PathBuf) {
    let sandbox = Sandbox::new(name);
    let list = sandbox.write("etc/domains.txt", DOMAINS);
    let (state, out) = (sandbox.path("state"), sandbox.path("out/ca.pem"));
    (sandbox, list, state, out)
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Runs Python code with `cryptography`, `x509` and the like imported; its stdout.
fn crypto(sandbox: &Sandbox, code: &str, args: &[&Path]) -> String {
    let code = format!(
        "import datetime as dt, ipaddress\nfrom pathlib import Path\nfrom cryptography import x509\n\
         from cryptography.hazmat.primitives import hashes, serialization\n\
         from cryptography.hazmat.primitives.asymmetric import ec\n\
         from cryptography.x509.oid import NameOID\n{code}"
    );
    let args: Vec<_> = args.iter().map(|p| p.as_os_str()).collect();
    let ran = common::run(sandbox.python_code(&code, &args), None);
    assert_eq!(ran.code, 0, "{}", ran.stderr());
    ran.stdout()
}

#[test]
fn rust_ca_is_kept_by_0_6_0() {
    let (sandbox, list, state, out) = sandbox("ca-to-python");
    let made = rust(&sandbox, &[&list, &state, &out]);
    assert_eq!(made.code, 0, "{}", made.stderr());
    assert_eq!(made.stdout(), format!("{DOMAINS_LINE}ca: new\n"));
    assert_eq!(made.stderr(), "");
    assert_eq!(names(&state), [CERT, KEY]);
    assert_eq!(read(&out), read(&state.join(CERT)));
    let (key, cert) = (read(&state.join(KEY)), read(&state.join(CERT)));
    assert!(key.ends_with(&cert));

    for run in [python, rust] {
        let kept = run(&sandbox, &[&list, &state, Path::new("-")]);
        assert_eq!(kept.code, 0, "{}", kept.stderr());
        let want = format!("{DOMAINS_LINE}ca: kept\n{}", String::from_utf8_lossy(&cert));
        assert_eq!(kept.stdout(), want);
    }
    assert_eq!(read(&state.join(KEY)), key);
    assert_eq!(read(&state.join(CERT)), cert);
}

#[test]
fn python_ca_is_kept_by_rust() {
    let (sandbox, list, state, out) = sandbox("ca-from-python");
    assert_eq!(python(&sandbox, &[&list, &state, &out]).code, 0);
    let before = (read(&state.join(KEY)), read(&state.join(CERT)));
    let kept = rust(&sandbox, &[&list, &state, &out]);
    assert_eq!(kept.code, 0, "{}", kept.stderr());
    assert_eq!(kept.stdout(), format!("{DOMAINS_LINE}ca: kept\n"));
    assert_eq!((read(&state.join(KEY)), read(&state.join(CERT))), before);
    assert_eq!(read(&out), before.1);

    // The same names in another order: kept. One more, or one fewer: a new CA.
    std::fs::write(&list, "relay.test\nopenai.com\nanthropic.com\n").unwrap();
    let kept = rust(&sandbox, &[&list, &state, &out]);
    assert_eq!(
        kept.stdout(),
        "domains: relay.test openai.com anthropic.com\nca: kept\n"
    );
    for text in ["anthropic.com\nopenai.com\n", DOMAINS] {
        std::fs::write(&list, text).unwrap();
        let made = rust(&sandbox, &[&list, &state, &out]);
        assert!(made.stdout().ends_with("ca: new\n"), "{}", made.stdout());
        assert_eq!(
            python(&sandbox, &[Path::new("--verify"), &out, &list]).code,
            0
        );
    }
}

/// A certificate whose key file has another key, or another certificate, is not kept.
#[test]
fn a_ca_whose_files_disagree_is_made_again() {
    let (sandbox, list, state, out) = sandbox("ca-mismatch");
    let other = sandbox.path("other");
    assert_eq!(rust(&sandbox, &[&list, &state, &out]).code, 0);
    assert_eq!(rust(&sandbox, &[&list, &other, &out]).code, 0);
    std::fs::copy(other.join(KEY), state.join(KEY)).unwrap();
    let made = rust(&sandbox, &[&list, &state, &out]);
    assert_eq!(made.stdout(), format!("{DOMAINS_LINE}ca: new\n"));
    std::fs::write(state.join(KEY), "not a key").unwrap();
    let made = rust(&sandbox, &[&list, &state, &out]);
    assert_eq!(made.stdout(), format!("{DOMAINS_LINE}ca: new\n"));
    std::fs::remove_file(state.join(CERT)).unwrap();
    let made = rust(&sandbox, &[&list, &state, &out]);
    assert_eq!(made.stdout(), format!("{DOMAINS_LINE}ca: new\n"));
}

/// Python: `make(file, ...)`, which writes a CA (see the file).
const CERT_MAKER: &str = include_str!("certs.py");

const BAD_CERTS: &str = r#"
make("good")
make("good-upper", names=(nc([x509.DNSName("B.test"), A]), True))
# Both refuse these, with the same words.
make("same-two", twice=True)
make("same-no-names", names=None)
make("same-not-critical", names=(nc([A, B]), False))
make("same-ip", names=(nc([A, B, x509.IPAddress(ipaddress.ip_network("10.0.0.0/8"))]), True))
make("same-excluded", names=(nc([A, B], [x509.DNSName("c.test")]), True))
make("same-pathlen", bc=(x509.BasicConstraints(True, 1), True))
make("same-no-pathlen", bc=(x509.BasicConstraints(True, None), True))
make("same-not-ca", bc=(x509.BasicConstraints(False, None), True))
make("same-bc-not-critical", bc=(x509.BasicConstraints(True, 0), False))
make("same-no-bc", bc=None)
make("same-no-keycertsign", usage=(ku(False), True))
make("same-no-usage", usage=None)
make("same-fewer", names=(nc([A]), True))
make("same-more", names=(nc([A, B, x509.DNSName("c.test")]), True))
make("same-dot", names=(nc([A, x509.DNSName(".b.test")]), True))
make("same-everything", bc=None, usage=None, names=(nc([x509.DNSName("z.test")], [A]), False))
# Refused whatever 0.6.0 does with them. First, odd encodings.
make("odd-empty", names=raw(NC, "3000"))
make("odd-garbage", names=raw(NC, "ffff"))
two = "a014" + "3008" + "8206" + b"a.test".hex() + "3008" + "8206" + b"b.test".hex()
make("good-raw", names=raw(NC, "3016" + two))
make("odd-trailing", names=raw(NC, "3016" + two + "0500"))
make("odd-extra-field", names=raw(NC, "3018" + two + "0500"))
make("odd-maximum", names=raw(NC, "3019" + "a017" + "300b" + "8206" + b"a.test".hex() + "820100" + two[24:]))
make("odd-twice", extra=(x509.UnrecognizedExtension(x509.ObjectIdentifier("2.5.29.99"), b"\x30\x00"), True),
     edit=(b"\x55\x1d\x63", b"\x55\x1d\x1e"))
make("odd-version-1", edit=(b"\xa0\x03\x02\x01\x02", b"\xa0\x03\x02\x01\x00"))
(out / "odd-no-certificate").write_text("hello\n")
# Then what neither version ever makes (a clone of another CA, a weak key, ...).
make("odd-subject", subject="Some Root CA", issuer="Some Root CA")
make("odd-issuer", issuer="Some Root CA")
make("odd-key-2048", key=new_rsa(2048))
make("odd-key-exponent", key=new_rsa(3072, 3))
make("odd-key-ec", key=ec.generate_private_key(ec.SECP256R1()))
make("odd-signature", signer=new_rsa())
make("odd-hash", hash=hashes.SHA384())
make("odd-expired", days=(-100, -1))
make("odd-early", days=(1, 100))
make("odd-long", days=(-2, 3650))
make("odd-extension", extra=(x509.UnrecognizedExtension(OTHER, b"\x05\x00"), True))
make("odd-extension-not-critical", extra=(x509.UnrecognizedExtension(OTHER, b"\x05\x00"), False))
make("odd-ski", ski=ski_of(new_rsa()))
make("odd-ski-critical", ski=(ski_of(key)[0], True))
make("odd-ski-missing", ski=None)
make("odd-usage", usage=(ku(True, digital=True), True))
make("odd-usage-no-crl", usage=(ku(True, crl=False), True))
make("odd-usage-not-critical", usage=(ku(True), False))
make("odd-der-zero-serial", rebuild=part(1, lambda _: b"\2\1\0"))
make("odd-der-negative-serial", rebuild=part(1, lambda _: b"\2\1\x85"))
make("odd-der-long-serial", rebuild=part(1, lambda _: tlv(2, b"\1" * 21)))
make("odd-der-order", rebuild=part(7, lambda e: tlv(0xa3, join(0x30, split(split(e)[0])[::-1]))))
make("good-serial", rebuild=part(1, lambda _: b"\2\2\0\x85"))
make_unreadable()
"#;

/// Runs [`CERT_MAKER`] and `code`, which write into `dir`.
fn make_certs(sandbox: &Sandbox, dir: &Path, code: &str) {
    std::fs::create_dir_all(dir).unwrap();
    crypto(sandbox, &format!("{CERT_MAKER}\n{code}"), &[dir]);
}

#[test]
fn verify_rejects_like_python() {
    let (sandbox, ..) = sandbox("ca-verify");
    let list = sandbox.write("list", "a.test\nrelay b.test\n");
    let certs = sandbox.path("certs");
    make_certs(&sandbox, &certs, BAD_CERTS);
    let mut counts = [0; 3];
    for name in names(&certs) {
        let args = [Path::new("--verify"), &certs.join(&name), &list];
        let got = rust(&sandbox, &args);
        assert_eq!(got.stdout(), "", "{name}");
        if name.starts_with("odd-") {
            counts[2] += 1;
            assert_eq!(got.code, 1, "{name}");
            let err = got.stderr();
            let why = match name.as_str() {
                "odd-empty" => "permitted names [] differ from the domain list",
                "odd-garbage" => "name constraints cannot be read",
                "odd-twice" => "an extension is there twice",
                "odd-version-1" => "not an X.509 version 3 certificate",
                "odd-no-certificate" => "not a PEM certificate: no certificate found",
                "odd-trailing" | "odd-extra-field" | "odd-maximum" => {
                    "name constraints hold more than the names"
                }
                "odd-subject" | "odd-issuer" => "the subject or issuer is not ai-dlp's",
                "odd-key-2048" | "odd-key-exponent" => "the key is not RSA-3072",
                "odd-key-ec" => "the key is not RSA-3072",
                "odd-signature" => "it is not signed with its own key",
                "odd-hash" => "it is not signed with RSA and SHA-256",
                "odd-expired" | "odd-early" => "it is not valid now",
                "odd-long" => "it is valid for more than 3651 days",
                "odd-extension" | "odd-extension-not-critical" => "an unexpected extension",
                "odd-ski" | "odd-ski-critical" | "odd-ski-missing" => {
                    "the subject key identifier is not the key's"
                }
                "odd-usage" | "odd-usage-no-crl" | "odd-usage-not-critical" => {
                    "keyUsage must be critical, keyCertSign and cRLSign alone"
                }
                name if name.starts_with("odd-der-") => "it is not encoded as ai-dlp encodes a CA",
                name => panic!("{name}: no message listed"),
            };
            // An EC key is also signed with ECDSA: its first line.
            let first = err.lines().next().unwrap_or_default();
            assert_eq!(first, format!("ai-dlp CA check failed: {why}"), "{name}");
            assert!(
                name == "odd-key-ec" || err.lines().count() == 1,
                "{name}: {err}"
            );
            continue;
        }
        let want = python(&sandbox, &args);
        assert_eq!(got.stderr(), want.stderr(), "{name}");
        assert_eq!(got.code, want.code, "{name}");
        let good = name.starts_with("good");
        assert_eq!(got.code, i32::from(!good), "{name}: {}", got.stderr());
        counts[usize::from(good)] += 1;
    }
    assert_eq!(counts, [16, 4, 37]);

    // No listed domain: nothing can be a CA for that, least of all one with an empty
    // constraint.
    let none = sandbox.write("none", "# nothing\n");
    for name in ["odd-empty", "good"] {
        let got = rust(&sandbox, &[Path::new("--verify"), &certs.join(name), &none]);
        assert_eq!(got.code, 1, "{name}");
    }
}

#[test]
fn python_verify_accepts_rust_ca() {
    let (sandbox, list, state, out) = sandbox("ca-py-verify");
    assert_eq!(rust(&sandbox, &[&list, &state, &out]).code, 0);
    let args = [Path::new("--verify"), &out, &list];
    for run in [python, rust] {
        let ran = run(&sandbox, &args);
        assert_eq!((ran.code, ran.stderr()), (0, String::new()));
    }
}

/// A CA that is not valid now, or not for another 30 days, is made again.
#[test]
fn a_ca_out_of_date_is_made_again() {
    let (sandbox, list, state, out) = sandbox("ca-dates");
    std::fs::write(&list, "a.test\nb.test\n").unwrap();
    for (days, ca) in [
        ("(-1, 3650)", "kept"),
        ("(-3000, 31)", "kept"),
        ("(-3000, 29)", "new"),
        ("(-3000, -1)", "new"),
        ("(365, 4015)", "new"),
    ] {
        make_certs(
            &sandbox,
            &state,
            &format!("make(\"mitmproxy-ca.pem\", days={days}, state=True)"),
        );
        let ran = rust(&sandbox, &[&list, &state, &out]);
        assert_eq!(ran.code, 0, "{}", ran.stderr());
        assert_eq!(
            ran.stdout(),
            format!("domains: a.test b.test\nca: {ca}\n"),
            "{days}"
        );
    }
}

/// Everything in the certificate and the key but the key itself, the serial, the dates and
/// the signature, as `cryptography` reads it.
const SHAPE: &str = r#"
text = Path(sys.argv[1]).read_bytes()
cert = x509.load_pem_x509_certificate(text)
key = serialization.load_pem_private_key(text, password=None)
print(cert.version, cert.subject.public_bytes().hex(), cert.issuer.public_bytes().hex())
print(cert.signature_algorithm_oid, cert.signature_algorithm_parameters.__class__.__name__)
print(key.key_size, key.public_key().public_numbers().e, text.split(b"\n")[0], len(text.split(b"\n")[1]))
# cryptography 41 (Ubuntu 24.04's) has no not_valid_*_utc.
def when(name):
    if hasattr(cert, name + "_utc"):
        return getattr(cert, name + "_utc")
    return getattr(cert, name).replace(tzinfo=dt.timezone.utc)
before = when("not_valid_before")
print(when("not_valid_after") - before)
print(dt.timedelta(days=1) <= dt.datetime.now(dt.timezone.utc) - before < dt.timedelta(days=1, minutes=10))
print(0 < cert.serial_number < 2**159, cert.serial_number > 2**100)
cert.verify_directly_issued_by(cert)
print(key.public_key() == cert.public_key())
ski = x509.SubjectKeyIdentifier.from_public_key(cert.public_key())
for ext in sorted(cert.extensions, key=lambda e: e.oid.dotted_string):
    same = ext.value == ski
    print(ext.oid.dotted_string, ext.critical, "SHA-1 of the key" if same else ext.value.public_bytes().hex())
"#;

#[test]
fn extensions_match_python() {
    let (sandbox, list, state, out) = sandbox("ca-shape");
    let theirs = sandbox.path("theirs");
    assert_eq!(rust(&sandbox, &[&list, &state, &out]).code, 0);
    assert_eq!(python(&sandbox, &[&list, &theirs, &out]).code, 0);
    let got = crypto(&sandbox, SHAPE, &[&state.join(KEY)]);
    assert_eq!(got, crypto(&sandbox, SHAPE, &[&theirs.join(KEY)]));
    assert!(got.contains("2.5.29.30 True ") && got.contains("2.5.29.14 False SHA-1"));
    assert!(got.contains("BEGIN PRIVATE") && !got.contains("False False"));
}

#[test]
fn planted_symlink_is_replaced_not_followed() {
    let (sandbox, list, state, out) = sandbox("ca-links");
    let victim = sandbox.write("victim", "untouched");
    std::fs::create_dir_all(out.parent().unwrap()).unwrap();
    let planted = [
        state.join(KEY),
        state.join(CERT),
        state.join(format!(".{KEY}.tmp")),
        state.join(format!(".{CERT}.tmp")),
        out.clone(),
        sandbox.path("out/.ca.pem.tmp"),
    ];
    for link in &planted {
        symlink(&victim, link).unwrap();
    }
    let made = rust(&sandbox, &[&list, &state, &out]);
    assert_eq!(made.code, 0, "{}", made.stderr());
    assert_eq!(read(&victim), b"untouched");
    assert_eq!(names(&state), [CERT, KEY]);
    assert_eq!(names(out.parent().unwrap()), ["ca.pem"]);
    for file in [&state.join(KEY), &state.join(CERT), &out] {
        assert!(std::fs::symlink_metadata(file).unwrap().is_file());
    }
}

#[test]
fn stale_mitmproxy_files_removed_on_new() {
    let (sandbox, list, state, out) = sandbox("ca-stale");
    sandbox.write("state/marker.key", "kept");
    sandbox.write("state/mitmproxy-ca.p12", "old");
    let victim = sandbox.write("victim", "untouched");
    symlink(&victim, state.join("mitmproxy-dhparam.pem")).unwrap();
    assert_eq!(rust(&sandbox, &[&list, &state, &out]).code, 0);
    assert_eq!(names(&state), ["marker.key", CERT, KEY]);
    assert_eq!(read(&victim), b"untouched");
    // A CA that is kept keeps them.
    sandbox.write("state/mitmproxy-ca.p12", "current");
    assert_eq!(rust(&sandbox, &[&list, &state, &out]).code, 0);
    assert_eq!(names(&state).len(), 4);
}

#[test]
fn modes_0600_0644() {
    for umask in ["000", "077"] {
        let (sandbox, list, state, out) = sandbox("ca-modes");
        let mut cmd = sandbox.command("/bin/sh");
        cmd.args(["-c", "umask $1; shift; exec \"$@\"", "sh", umask])
            .arg(env!("CARGO_BIN_EXE_ai-dlp"))
            .arg("make-ca")
            .args([&list, &state, &out]);
        let ran = common::run(cmd, None);
        assert_eq!(ran.code, 0, "{}", ran.stderr());
        assert_eq!(mode(&state.join(KEY)), 0o600, "umask {umask}");
        assert_eq!(mode(&state.join(CERT)), 0o644, "umask {umask}");
        assert_eq!(mode(&out), 0o644, "umask {umask}");
    }
}

/// Whatever stops a new CA from being written, the old one is still there, whole.
#[test]
fn a_failure_leaves_the_old_ca() {
    let (sandbox, list, state, out) = sandbox("ca-failure");
    assert_eq!(rust(&sandbox, &[&list, &state, &out]).code, 0);
    let before = (read(&state.join(KEY)), read(&state.join(CERT)));
    let fails = |what: &str| {
        let ran = rust(&sandbox, &[&list, &state, &out]);
        assert_eq!(ran.code, 1, "{what}");
        assert_eq!(ran.stdout(), "", "{what}");
        assert_eq!(ran.stderr().lines().count(), 1, "{what}: {}", ran.stderr());
        let now = (read(&state.join(KEY)), read(&state.join(CERT)));
        assert!(now == before, "{what}: the CA changed");
        assert!(
            !names(&state).iter().any(|n| n.starts_with('.')),
            "{what}: a temp file is left"
        );
        ran.stderr()
    };
    // No listed domain: refused, in 0.6.0's words.
    std::fs::write(&list, "# none\nnot_a_domain\n").unwrap();
    let err = fails("no domains");
    assert_eq!(err, format!("No valid domains in {}\n", list.display()));
    assert_eq!(python(&sandbox, &[&list, &state, &out]).stderr(), err);
    // New domains, and a stale entry that cannot be removed.
    std::fs::write(&list, "other.test\n").unwrap();
    sandbox.write("state/mitmproxy-old/file", "x");
    fails("a folder in the way");
    std::fs::remove_dir_all(state.join("mitmproxy-old")).unwrap();
    // domains.txt cannot be read.
    std::fs::remove_file(&list).unwrap();
    fails("no domains.txt");
    // A key that cannot be read may be a good one: an error, not a new CA. (Root reads it.)
    std::fs::write(&list, "other.test\n").unwrap();
    let key = state.join(KEY);
    std::fs::set_permissions(&key, PermissionsExt::from_mode(0o000)).unwrap();
    let readable = std::fs::read(&key).is_ok();
    let ran = rust(&sandbox, &[&list, &state, &out]);
    std::fs::set_permissions(&key, PermissionsExt::from_mode(0o600)).unwrap();
    if !readable {
        assert_eq!(ran.code, 1);
        assert!(ran.stderr().contains("[Errno 13]"), "{}", ran.stderr());
        assert!((read(&key), read(&state.join(CERT))) == before);
    }
}

#[test]
fn wrong_arguments_print_the_usage() {
    let (sandbox, list, state, _) = sandbox("ca-usage");
    let verify = Path::new("--verify");
    for args in [
        &[][..],
        &[&*list, &*state][..],
        &[verify, &list, &list, &list],
    ] {
        let got = rust(&sandbox, args);
        assert_eq!(got.code, 2);
        assert_eq!(got.code, python(&sandbox, args).code);
        assert_eq!(got.stdout(), "");
        assert!(got.stderr().starts_with("usage: ai-dlp make-ca "));
    }
    assert!(names(&state).is_empty());
}

#[test]
fn proxy_loads_a_rust_ca() {
    let (sandbox, list, state, out) = sandbox("ca-proxy");
    assert_eq!(rust(&sandbox, &[&list, &state, &out]).code, 0);
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let ca = proxy::ca::Ca::load(&state, provider).expect("the proxy reads the CA");
    assert_eq!(
        ca.permitted().unwrap(),
        ["anthropic.com", "openai.com", "relay.test"]
    );
    ca.leaf("api.anthropic.com", None).expect("a leaf");
}

/// `ai-dlp admin renew-ca`, with fakes for every program it runs.
#[cfg(feature = "test-harness")]
mod renew {
    use super::*;

    const REFUSAL: &str = "Refusing to trust the certificate returned for the proxy (see above).\n";

    /// A recording fake `name` in the sysroot's /usr/bin; `order` gets a line per run.
    fn tool(sandbox: &Sandbox, name: &str, script: &str) {
        let order = sandbox.path("fakes/order");
        sandbox.fake(
            name,
            &format!("echo '{name}' \"$*\" >> '{}'\n{script}", order.display()),
        );
        let link = sandbox.path(&format!("sysroot/usr/bin/{name}"));
        let _ = std::fs::remove_file(&link);
        symlink(format!("../../../bin/{name}"), link).unwrap();
    }

    /// The trust-store runs so far, in order, with the sandbox's paths shortened.
    fn trust_runs(sandbox: &Sandbox) -> Vec<String> {
        let root = sandbox.path("sysroot").display().to_string();
        std::fs::read_to_string(sandbox.path("fakes/order"))
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.starts_with("runuser "))
            .map(|l| l.replace(&root, ""))
            .collect()
    }

    const RUNUSER: &str = "shift 3; \"$@\" || exit";
    /// `trust anchor` as p11-kit's: the store is a folder with a file per certificate; to
    /// store one again, or remove one that is not there, is fine.
    const TRUST: &str = "file=\"$STORE/$(cksum < \"$3\" | tr ' ' -)\"\n\
        case $2 in --store) cp \"$3\" \"$file\";; --remove) rm -f \"$file\";; *) exit 9;; esac";

    fn trust_script(sandbox: &Sandbox, then: &str) -> String {
        let store = sandbox.path("fakes/store");
        std::fs::create_dir_all(&store).unwrap();
        format!("STORE='{}'\n{TRUST}\n{then}", store.display())
    }

    const BUNDLE: &str = "sysroot/etc/ca-certificates/extracted/tls-ca-bundle.pem";

    /// `update-ca-trust`: writes the bundle from the fake store, then runs `then`.
    fn update(sandbox: &Sandbox, then: &str) {
        let store = sandbox.path("fakes/store").display().to_string();
        let bundle = sandbox.path(BUNDLE);
        std::fs::create_dir_all(bundle.parent().unwrap()).unwrap();
        let bundle = bundle.display();
        tool(
            sandbox,
            "update-ca-trust",
            &format!("cat '{store}'/* > '{bundle}'\n{then}"),
        );
    }

    /// The certificates the fake p11-kit trusts.
    fn trusted(sandbox: &Sandbox) -> Vec<Vec<u8>> {
        let store = sandbox.path("fakes/store");
        names(&store).iter().map(|n| read(&store.join(n))).collect()
    }

    /// `p11`: with p11-kit's tools (Arch, Fedora), else update-ca-certificates (Debian).
    fn renewal(name: &str, p11: bool) -> Sandbox {
        let (sandbox, ..) = super::sandbox(name);
        sandbox.write(
            "sysroot/etc/passwd",
            "root:x:0:0::/:\nai-dlp:x:961:962::/:\n",
        );
        sandbox.write("sysroot/etc/group", "root:x:0:\nai-dlp:x:962:\n");
        tool(&sandbox, "runuser", RUNUSER);
        if p11 {
            tool(&sandbox, "trust", &trust_script(&sandbox, ""));
            update(&sandbox, "");
        } else {
            let ca = sandbox.path("sysroot/usr/local/share/ca-certificates/ai-dlp.crt");
            let bundle = sandbox.path("sysroot/etc/ssl/certs/ca-certificates.crt");
            std::fs::create_dir_all(bundle.parent().unwrap()).unwrap();
            let script = format!(
                "echo noise; cat '{}' > '{}'",
                ca.display(),
                bundle.display()
            );
            tool(&sandbox, "update-ca-certificates", &script);
        }
        sandbox
    }

    fn renew(sandbox: &Sandbox) -> Ran {
        no_key(common::run_admin_checking_env(
            sandbox.ai_dlp(&["admin", "renew-ca"]),
            None,
        ))
    }

    fn ok(sandbox: &Sandbox, ca: &str) {
        let ran = renew(sandbox);
        assert_eq!(ran.code, 0, "{}", ran.stderr());
        assert_eq!(ran.stdout(), format!("{DOMAINS_LINE}ca: {ca}\n"));
        assert_eq!(ran.stderr(), "");
        let ca = sandbox.path("etc/ca.pem");
        assert_eq!(read(&ca), read(&sandbox.path("state").join(CERT)));
        assert_eq!(mode(&ca), 0o644);
        assert_eq!(mode(&sandbox.path("state")), 0o700);
        assert_eq!(names(&sandbox.etc()), ["ca.pem", "domains.txt", "policy"]);
    }

    #[test]
    fn renew_ca_p11_argv() {
        let sandbox = renewal("renew-p11", true);
        let trust = [
            "trust anchor --store /etc/ai-dlp/ca.pem",
            "update-ca-trust ",
        ];
        ok(&sandbox, "new");
        assert_eq!(trust_runs(&sandbox), trust);
        // Kept: stored again, never removed first.
        ok(&sandbox, "kept");
        assert_eq!(trust_runs(&sandbox), [trust, trust].concat());
        let root = sandbox.path("sysroot").display().to_string();
        let calls = sandbox.fake_calls("runuser");
        assert_eq!(calls.len(), 2);
        let argv: Vec<String> = calls[0].iter().map(|a| a.replace(&root, "")).collect();
        assert_eq!(
            argv,
            [
                "-u",
                "ai-dlp",
                "--",
                "/usr/bin/ai-dlp",
                "make-ca",
                "/etc/ai-dlp/domains.txt",
                "/var/lib/ai-dlp",
                "-"
            ]
        );
    }

    #[test]
    fn renew_ca_debian_argv() {
        let sandbox = renewal("renew-debian", false);
        // `trust` without update-ca-trust, as Debian's p11-kit has it.
        tool(&sandbox, "trust", "");
        let installed = sandbox.path("sysroot/usr/local/share/ca-certificates/ai-dlp.crt");
        ok(&sandbox, "new");
        assert_eq!(read(&installed), read(&sandbox.path("etc/ca.pem")));
        assert_eq!(mode(&installed), 0o644);
        std::fs::write(sandbox.path("etc/domains.txt"), "other.test\n").unwrap();
        assert_eq!(renew(&sandbox).code, 0);
        assert_eq!(read(&installed), read(&sandbox.path("etc/ca.pem")));
        assert_eq!(
            trust_runs(&sandbox),
            [
                "update-ca-certificates --fresh",
                "update-ca-certificates --fresh"
            ]
        );
    }

    #[test]
    fn renew_ca_untrusts_old_on_new() {
        let sandbox = renewal("renew-untrust", true);
        ok(&sandbox, "new");
        let old = read(&sandbox.path("etc/ca.pem"));
        std::fs::write(sandbox.path("etc/domains.txt"), "other.test\n").unwrap();
        std::fs::remove_file(sandbox.path("fakes/order")).unwrap();
        let ran = renew(&sandbox);
        assert_eq!(ran.code, 0, "{}", ran.stderr());
        assert_eq!(ran.stdout(), "domains: other.test\nca: new\n");
        let new = read(&sandbox.path("etc/ca.pem"));
        assert_ne!(new, old);
        assert_eq!(
            trust_runs(&sandbox),
            [
                "trust anchor --store /etc/ai-dlp/ca.pem",
                "update-ca-trust ",
                "trust anchor --remove /etc/ai-dlp/.ca.pem.old",
                "update-ca-trust ",
            ]
        );
        assert!(trusted(&sandbox) == [new]);
        assert_eq!(names(&sandbox.etc()), ["ca.pem", "domains.txt", "policy"]);
    }

    /// The helper is killed right after each program it runs, or in the middle of writing:
    /// the next run leaves the current CA trusted, and no other.
    #[test]
    fn a_kill_anywhere_is_repaired_by_the_next_run() {
        const KILL: &str = "kill -9 $PPID";
        for at in ["runuser", "store", "update 1", "remove", "update 2"] {
            let sandbox = renewal("renew-kill", true);
            ok(&sandbox, "new");
            std::fs::write(sandbox.path("etc/domains.txt"), "other.test\n").unwrap();
            let trust = |then: &str| tool(&sandbox, "trust", &trust_script(&sandbox, then));
            match at {
                "runuser" => tool(&sandbox, "runuser", &format!("{RUNUSER}; {KILL}")),
                "store" => trust(&format!("[[ $2 != --store ]] || {KILL}")),
                "remove" => trust(&format!("[[ $2 != --remove ]] || {KILL}")),
                nth => {
                    let count = sandbox.path("fakes/updates").display().to_string();
                    let script = format!(
                        "echo >> '{count}'; [[ $(wc -l < '{count}') != {} ]] || {KILL}",
                        &nth[7..]
                    );
                    update(&sandbox, &script);
                }
            }
            let killed = common::run(sandbox.ai_dlp(&["admin", "renew-ca"]), None);
            assert_eq!(killed.code, -1, "{at}: {}", killed.stderr());
            tool(&sandbox, "runuser", RUNUSER);
            trust("");
            update(&sandbox, "");
            let ran = renew(&sandbox);
            assert_eq!(ran.code, 0, "{at}: {}", ran.stderr());
            let current = read(&sandbox.path("etc/ca.pem"));
            assert_eq!(current, read(&sandbox.path("state").join(CERT)), "{at}");
            assert!(trusted(&sandbox) == [current], "{at}");
            assert_eq!(
                names(&sandbox.etc()),
                ["ca.pem", "domains.txt", "policy"],
                "{at}"
            );
        }
    }

    /// Killed between the writes of .ca.pem.old and of ca.pem: both are the old CA, which is
    /// still the trusted one, so it is not removed until the new one is stored.
    #[test]
    fn a_leftover_that_is_still_current_is_not_untrusted() {
        let sandbox = renewal("renew-leftover", true);
        ok(&sandbox, "new");
        let current = sandbox.path("etc/ca.pem");
        let leftover = sandbox.path("etc/.ca.pem.old");
        std::fs::copy(&current, &leftover).unwrap();
        std::fs::remove_file(sandbox.path("fakes/order")).unwrap();
        ok(&sandbox, "kept");
        assert_eq!(
            trust_runs(&sandbox),
            [
                "trust anchor --store /etc/ai-dlp/ca.pem",
                "update-ca-trust "
            ]
        );
        assert!(trusted(&sandbox) == [read(&current)]);
    }

    /// A leftover, or an old ca.pem, that is not an ai-dlp CA is never given to a trust tool.
    #[test]
    fn only_an_ai_dlp_ca_is_untrusted() {
        let sandbox = renewal("renew-foreign", true);
        ok(&sandbox, "new");
        let certs = sandbox.path("certs");
        make_certs(
            &sandbox,
            &certs,
            "make(\"foreign\", subject=\"Some Root CA\", issuer=\"Some Root CA\")",
        );
        for (file, text) in [
            ("etc/.ca.pem.old", read(&certs.join("foreign"))),
            ("etc/.ca.pem.old", b"junk".to_vec()),
            ("etc/ca.pem", read(&certs.join("foreign"))),
        ] {
            sandbox.write(file, &text);
            std::fs::remove_file(sandbox.path("fakes/order")).unwrap();
            let ran = renew(&sandbox);
            assert_eq!(ran.code, 0, "{}", ran.stderr());
            assert!(
                ran.stderr().contains("not an ai-dlp CA"),
                "{}",
                ran.stderr()
            );
            assert!(!trust_runs(&sandbox).iter().any(|r| r.contains("--remove")));
            assert_eq!(names(&sandbox.etc()), ["ca.pem", "domains.txt", "policy"]);
        }
    }

    /// Root goes by the certificates, not by the account's word: one that returns another
    /// proper CA each time, always as `ca: kept`, leaves only the last one trusted.
    #[test]
    fn renewals_never_pile_up() {
        let sandbox = renewal("renew-pile", true);
        ok(&sandbox, "new");
        tool(
            &sandbox,
            "runuser",
            &format!(
                "rm -f \"${{7:?}}\"/mitmproxy-*\nout=$({RUNUSER})\necho \"${{out/ca: new/ca: kept}}\""
            ),
        );
        for _ in 0..3 {
            let before = read(&sandbox.path("etc/ca.pem"));
            let ran = renew(&sandbox);
            assert_eq!(ran.code, 0, "{}", ran.stderr());
            assert_eq!(ran.stdout(), format!("{DOMAINS_LINE}ca: new\n"));
            let now = read(&sandbox.path("etc/ca.pem"));
            assert_ne!(now, before);
            assert!(trusted(&sandbox) == [now]);
        }
    }

    /// A failed removal is reported, and tried again at the next run.
    #[test]
    fn a_failed_removal_is_tried_again() {
        let sandbox = renewal("renew-remove-fails", true);
        ok(&sandbox, "new");
        std::fs::write(sandbox.path("etc/domains.txt"), "other.test\n").unwrap();
        let script = trust_script(&sandbox, "");
        tool(
            &sandbox,
            "trust",
            &format!("[[ $2 != --remove ]] || exit 4\n{script}"),
        );
        assert_eq!(renew(&sandbox).code, 4);
        assert_eq!(trusted(&sandbox).len(), 2);
        tool(&sandbox, "trust", &script);
        assert_eq!(renew(&sandbox).code, 0);
        assert!(trusted(&sandbox) == [read(&sandbox.path("etc/ca.pem"))]);
    }

    /// A run was killed after it replaced ca.pem and before it stored the new CA, and the old
    /// one cannot be removed: the CA in use is stored all the same.
    #[test]
    fn the_current_ca_is_stored_before_a_leftover_is_removed() {
        let sandbox = renewal("renew-stuck", true);
        ok(&sandbox, "new");
        let current = read(&sandbox.path("etc/ca.pem"));
        let (list, old) = (
            sandbox.path("etc/domains.txt"),
            sandbox.path("etc/.ca.pem.old"),
        );
        assert_eq!(
            rust(&sandbox, &[&list, &sandbox.path("other"), &old]).code,
            0
        );
        let store = sandbox.path("fakes/store");
        std::fs::remove_dir_all(&store).unwrap();
        let script = trust_script(&sandbox, "");
        std::fs::copy(&old, store.join("old")).unwrap();
        tool(
            &sandbox,
            "trust",
            &format!("[[ $2 != --remove ]] || exit 4\n{script}"),
        );
        let ran = renew(&sandbox);
        assert_eq!(ran.code, 4);
        assert!(trusted(&sandbox).contains(&current));
        assert!(
            ran.stderr().ends_with(
                "; the CA in use is trusted, but the system still trusts the old one too: the \
                 next renewal tries again\n"
            ),
            "{}",
            ran.stderr()
        );
    }

    /// A line of the signature in `pem`, which no other certificate has. (The first lines hold
    /// the names and dates, the same in two CAs made within a second.)
    fn signature_line(pem: &[u8]) -> String {
        let text = String::from_utf8_lossy(pem);
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len() - 3].to_string()
    }

    /// `openssl`, which reads the bundle ($4) if `test` holds.
    fn openssl(sandbox: &Sandbox, test: &str) {
        tool(sandbox, "openssl", test);
    }

    /// The bundle does not load, or does not have the new CA, once that is stored: all is as
    /// it was before the run.
    #[test]
    fn a_new_ca_that_breaks_the_bundle_is_taken_out_again() {
        for (what, p11) in [("breaks", true), ("missing", true), ("breaks", false)] {
            let sandbox = renewal("renew-bundle", p11);
            ok(&sandbox, "new");
            let bundle = sandbox.path(match p11 {
                true => BUNDLE,
                false => "sysroot/etc/ssl/certs/ca-certificates.crt",
            });
            let (old, before) = (read(&sandbox.path("etc/ca.pem")), read(&bundle));
            let line = signature_line(&old);
            if what == "breaks" {
                // It reads a bundle that is the old CA and nothing else.
                let test =
                    format!("[[ $(grep -c BEGIN \"$4\") == 1 ]] && grep -qF '{line}' \"$4\"");
                openssl(&sandbox, &test);
            } else {
                tool(&sandbox, "update-ca-trust", "");
            }
            std::fs::write(sandbox.path("etc/domains.txt"), "other.test\n").unwrap();
            let ran = renew(&sandbox);
            assert_eq!(ran.code, 1, "{what}, p11 {p11}: {}", ran.stderr());
            let err = ran.stderr();
            assert!(
                err.contains("everything is as it was before"),
                "{what}: {err}"
            );
            assert!(read(&sandbox.path("etc/ca.pem")) == old, "{what}");
            assert!(read(&bundle) == before, "{what}");
            assert_eq!(names(&sandbox.etc()), ["ca.pem", "domains.txt", "policy"]);
            if p11 {
                assert!(trusted(&sandbox) == [old], "{what}");
            } else {
                let installed = "sysroot/usr/local/share/ca-certificates/ai-dlp.crt";
                assert!(read(&sandbox.path(installed)) == old);
            }
        }
    }

    /// The first CA of a machine, taken out again: no ca.pem is left.
    #[test]
    fn a_first_ca_that_breaks_the_bundle_leaves_nothing() {
        let sandbox = renewal("renew-bundle-first", true);
        let public = sandbox.path("public.pem");
        let list = sandbox.path("etc/domains.txt");
        assert_eq!(
            rust(&sandbox, &[&list, &sandbox.path("public"), &public]).code,
            0
        );
        std::fs::copy(&public, sandbox.path("fakes/store/public")).unwrap();
        std::fs::copy(&public, sandbox.path(BUNDLE)).unwrap();
        openssl(&sandbox, "[[ $(grep -c BEGIN \"$4\") == 1 ]]");
        let ran = renew(&sandbox);
        assert_eq!(ran.code, 1);
        assert_eq!(names(&sandbox.etc()), ["domains.txt", "policy"]);
        assert!(trusted(&sandbox) == [read(&public)]);
    }

    /// A bundle nothing could read before the run is not this run's doing: it says so, and
    /// leaves the CA the proxy signs with as the one that is trusted.
    #[test]
    fn a_bundle_that_was_broken_before_is_reported() {
        let sandbox = renewal("renew-bundle-broken", true);
        ok(&sandbox, "new");
        openssl(&sandbox, "exit 1");
        std::fs::write(sandbox.path("etc/domains.txt"), "other.test\n").unwrap();
        let ran = renew(&sandbox);
        assert_eq!(ran.code, 1);
        assert!(
            ran.stderr().contains("already so before this run"),
            "{}",
            ran.stderr()
        );
        let ca = read(&sandbox.path("etc/ca.pem"));
        assert!(ca == read(&sandbox.path("state").join(CERT)));
        assert!(trusted(&sandbox) == [ca]);
    }

    /// The old CA is what broke the bundle (0.6.0 took such a one): the renewal repairs it.
    #[test]
    fn an_old_ca_that_broke_the_bundle_is_replaced() {
        let sandbox = renewal("renew-bundle-repair", true);
        ok(&sandbox, "new");
        let line = signature_line(&read(&sandbox.path("etc/ca.pem")));
        openssl(&sandbox, &format!("! grep -qF '{line}' \"$4\""));
        std::fs::write(sandbox.path("etc/domains.txt"), "other.test\n").unwrap();
        let ran = renew(&sandbox);
        assert_eq!((ran.code, ran.stderr()), (0, String::new()));
        assert!(trusted(&sandbox) == [read(&sandbox.path("etc/ca.pem"))]);
    }

    /// Renewals at once take turns: what is left is one CA, the same in the state folder, in
    /// ca.pem and in the trust store. On a busy machine one may give up waiting for its turn:
    /// it says so, and has done nothing.
    #[test]
    fn renewals_at_once_do_not_mix() {
        let sandbox = renewal("renew-at-once", true);
        let make_new = format!("rm -f \"${{7:?}}\"/mitmproxy-*\n{RUNUSER}\nsleep 0.2");
        tool(&sandbox, "runuser", &make_new);
        let mut renewed = 0;
        std::thread::scope(|s| {
            let runs: Vec<_> = (0..3).map(|_| s.spawn(|| renew(&sandbox))).collect();
            for run in runs {
                let ran = run.join().unwrap();
                if ran.code == 0 {
                    renewed += 1;
                } else {
                    assert_eq!((ran.code, ran.stdout()), (1, String::new()));
                    let err = ran.stderr();
                    assert!(err.starts_with("ai-dlp: another ai-dlp command"), "{err}");
                    assert_eq!(err.lines().count(), 1, "{err}");
                }
            }
        });
        // One that gave up ran nothing.
        assert!(renewed > 0);
        assert_eq!(sandbox.fake_calls("runuser").len(), renewed);
        let ca = read(&sandbox.path("etc/ca.pem"));
        assert!(ca == read(&sandbox.path("state").join(CERT)));
        assert!(trusted(&sandbox) == [ca]);
    }

    /// OpenSSL that cannot say whether it reads the bundle: not taken as a yes.
    #[test]
    fn an_openssl_that_cannot_run_is_no_yes() {
        let sandbox = renewal("renew-openssl", true);
        ok(&sandbox, "new");
        let openssl = sandbox.path("sysroot/usr/bin/openssl");
        std::fs::write(&openssl, "#!/no/such/interpreter\n").unwrap();
        std::fs::set_permissions(&openssl, PermissionsExt::from_mode(0o755)).unwrap();
        let ran = renew(&sandbox);
        assert_eq!(ran.code, 1);
        assert!(ran.stderr().contains("cannot be read"), "{}", ran.stderr());
    }

    /// While another helper holds the lock, nothing is run or changed.
    #[test]
    fn a_held_lock_stops_the_renewal() {
        let sandbox = renewal("renew-locked", true);
        let file = sandbox.path("sysroot/run/ai-dlp-admin.lock");
        let _held = aidlp_cli::admin::Lock::at(&file, std::time::Duration::ZERO)
            .unwrap()
            .expect("free");
        let ran = renew(&sandbox);
        assert_eq!(ran.code, 1);
        assert!(
            ran.stderr().contains("another ai-dlp command"),
            "{}",
            ran.stderr()
        );
        assert!(!sandbox.path("fakes/order").exists());
        assert!(names(&sandbox.path("state")).is_empty());
    }

    /// make-ca, which runs as the proxy's user, is in a session of its own: it has no
    /// terminal to push input into.
    #[test]
    fn make_ca_runs_in_its_own_session() {
        let sandbox = renewal("renew-session", true);
        let seen = sandbox.path("fakes/session");
        tool(
            &sandbox,
            "runuser",
            &format!(
                "echo $$ $(ps -o sid= -p $$) > '{}'\n{RUNUSER}",
                seen.display()
            ),
        );
        ok(&sandbox, "new");
        let text = String::from_utf8(read(&seen)).unwrap();
        let (pid, sid) = text.trim().split_once(' ').unwrap();
        assert_eq!(pid, sid);
    }

    /// make-ca is stopped once it prints more than a certificate ever could.
    #[test]
    fn endless_output_is_stopped() {
        let sandbox = renewal("renew-endless", true);
        tool(&sandbox, "runuser", "exec cat /dev/zero");
        let err = refused(&sandbox, "endless output");
        assert_eq!(err, "ai-dlp: making the CA printed too much\n");
    }

    /// Checks that a renewal is refused: exit 1, ca.pem as it was, no trust tool run. (The
    /// signing CA in the state folder may be a new one by then: make-ca runs first.)
    fn refused(sandbox: &Sandbox, what: &str) -> String {
        let ca = sandbox.path("etc/ca.pem");
        let _ = std::fs::remove_file(sandbox.path("fakes/order"));
        let before = std::fs::read(&ca).ok();
        let ran = renew(sandbox);
        assert_eq!(ran.code, 1, "{what}: {}", ran.stderr());
        assert_eq!(ran.stdout(), "", "{what}");
        assert_eq!(std::fs::read(&ca).ok(), before, "{what}");
        assert_eq!(trust_runs(sandbox), Vec::<String>::new(), "{what}");
        ran.stderr()
    }

    #[test]
    fn renew_ca_refuses_a_bad_returned_cert() {
        let sandbox = renewal("renew-bad", true);
        ok(&sandbox, "new");
        let list = sandbox.write("evil-domains", "evil.test\n");
        let evil = sandbox.path("evil.pem");
        assert_eq!(
            rust(&sandbox, &[&list, &sandbox.path("evil"), &evil]).code,
            0
        );
        let answer = |body: &str| {
            let good = sandbox.path("etc/ca.pem");
            let script = body
                .replace("EVIL", &format!("echo \"$(<'{}')\"", evil.display()))
                .replace("GOOD", &format!("echo \"$(<'{}')\"", good.display()));
            tool(&sandbox, "runuser", &script);
        };
        answer("echo 'domains: anthropic.com'; echo 'ca: new'; EVIL");
        assert_eq!(
            refused(&sandbox, "other names"),
            format!(
                "ai-dlp CA check failed: permitted names ['evil.test'] differ from the domain list\n{REFUSAL}"
            )
        );
        answer("echo 'ca: new'; GOOD; EVIL");
        assert_eq!(
            refused(&sandbox, "two certificates"),
            format!("ai-dlp CA check failed: expected exactly one certificate, found 2\n{REFUSAL}")
        );
        answer("echo 'ca: new'");
        assert!(refused(&sandbox, "no certificate").ends_with(REFUSAL));
        // make-ca failed: its message, nothing else done. Control characters do not reach
        // root's terminal.
        answer("printf 'no \\033[31mluck\\n' >&2; GOOD; echo 'ca: new'; exit 1");
        assert_eq!(refused(&sandbox, "make-ca failed"), "no ?[31mluck\n");
    }

    /// What is installed is the certificate that was checked and nothing more: any other
    /// text or PEM block around it (another parser may trust it) is left out.
    #[test]
    fn renew_ca_installs_only_the_checked_certificate() {
        let sandbox = renewal("renew-only", true);
        ok(&sandbox, "new");
        let good = read(&sandbox.path("etc/ca.pem"));
        let script = format!(
            "echo 'ca: kept'; echo 'domains: x'; pem=$(<'{}')\n\
             echo \"${{pem//CERTIFICATE/TRUSTED CERTIFICATE}}\"; echo \"$pem\"; echo tail",
            sandbox.path("etc/ca.pem").display()
        );
        tool(&sandbox, "runuser", &script);
        ok(&sandbox, "kept");
        assert_eq!(read(&sandbox.path("etc/ca.pem")), good);
    }

    #[test]
    fn a_maker_that_prints_without_end_is_stopped() {
        let sandbox = renewal("renew-flood", true);
        tool(&sandbox, "runuser", "exec /usr/bin/cat /dev/zero");
        let started = std::time::Instant::now();
        let got = renew(&sandbox);
        assert_eq!(got.code, 1);
        let err = got.stderr();
        assert!(
            err.contains("ai-dlp: making the CA printed too much"),
            "{} bytes",
            err.len()
        );
        assert!(started.elapsed().as_secs() < 30, "only the time stopped it");
        assert!(!sandbox.path("etc/ca.pem").exists());
        assert_eq!(trust_runs(&sandbox), Vec::<String>::new());
    }

    #[test]
    fn renew_ca_reports_what_fails() {
        let sandbox = renewal("renew-fails", true);
        // No listed domains.
        std::fs::write(sandbox.path("etc/domains.txt"), "\n").unwrap();
        let err = refused(&sandbox, "no domains");
        assert!(err.starts_with("No valid domains in "), "{err}");
        std::fs::write(sandbox.path("etc/domains.txt"), DOMAINS).unwrap();
        // A trust tool's failure is the helper's.
        tool(&sandbox, "update-ca-trust", "exit 5");
        assert_eq!(renew(&sandbox).code, 5);
        // No such account.
        std::fs::write(sandbox.path("sysroot/etc/passwd"), "root:x:0:0::/:\n").unwrap();
        let _ = std::fs::remove_file(sandbox.path("fakes/order"));
        assert_eq!(renew(&sandbox).code, 1);
        assert!(!sandbox.path("fakes/order").exists());
    }

    /// Every program is looked up before anything changes.
    #[test]
    fn renew_ca_without_its_programs_changes_nothing() {
        for (p11, missing) in [(false, "update-ca-certificates"), (true, "runuser")] {
            let sandbox = renewal("renew-none", p11);
            std::fs::remove_file(sandbox.path("sysroot/usr/bin").join(missing)).unwrap();
            let ran = renew(&sandbox);
            assert_eq!(ran.code, 127);
            assert_eq!(
                ran.stderr(),
                format!("ai-dlp: {missing}: command not found\n")
            );
            assert!(names(&sandbox.path("state")).is_empty(), "{missing}");
            assert_eq!(names(&sandbox.etc()), ["domains.txt", "policy"]);
        }
    }
}
