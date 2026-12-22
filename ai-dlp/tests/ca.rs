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

/// Certificates that are not a proper ai-dlp CA for a.test and b.test, in the folder given.
const BAD_CERTS: &str = r#"
out = Path(sys.argv[1])
key = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
now = dt.datetime.now(dt.timezone.utc)
A, B = x509.DNSName("a.test"), x509.DNSName("b.test")
NC = x509.ObjectIdentifier("2.5.29.30")
def nc(permitted, excluded=None):
    return x509.NameConstraints(permitted_subtrees=permitted, excluded_subtrees=excluded)
def ku(sign):
    return x509.KeyUsage(False, False, False, False, False, sign, True, False, False)
def make(file, bc=(x509.BasicConstraints(True, 0), True), usage=(ku(True), True),
         names=(nc([A, B]), True), extra=None, edit=None, twice=False):
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now)
         .not_valid_after(now + dt.timedelta(days=9)))
    for ext in (bc, usage, names, extra):
        if ext:
            b = b.add_extension(ext[0], critical=ext[1])
    der = b.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    if edit:
        assert der.count(edit[0]) == 1
        der = der.replace(*edit)
    import base64
    pem = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"
    (out / file).write_bytes(pem * (2 if twice else 1))
def raw(hexed):
    return (x509.UnrecognizedExtension(NC, bytes.fromhex(hexed)), True)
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
# What only a hand-made certificate has: refused whatever 0.6.0 does with it.
make("odd-empty", names=raw("3000"))
make("odd-garbage", names=raw("ffff"))
two = "a014" + "3008" + "8206" + b"a.test".hex() + "3008" + "8206" + b"b.test".hex()
make("good-raw", names=raw("3016" + two))
make("odd-trailing", names=raw("3016" + two + "0500"))
make("odd-extra-field", names=raw("3018" + two + "0500"))
make("odd-maximum", names=raw("3019" + "a017" + "300b" + "8206" + b"a.test".hex() + "820100" + two[24:]))
make("odd-twice", extra=(x509.UnrecognizedExtension(x509.ObjectIdentifier("2.5.29.99"), b"\x30\x00"), True),
     edit=(b"\x55\x1d\x63", b"\x55\x1d\x1e"))
make("odd-version-1", edit=(b"\xa0\x03\x02\x01\x02", b"\xa0\x03\x02\x01\x00"))
(out / "odd-no-certificate").write_text("hello\n")
"#;

#[test]
fn verify_rejects_like_python() {
    let (sandbox, ..) = sandbox("ca-verify");
    let list = sandbox.write("list", "a.test\nrelay b.test\n");
    let certs = sandbox.path("certs");
    std::fs::create_dir_all(&certs).unwrap();
    crypto(&sandbox, BAD_CERTS, &[&certs]);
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
                _ => "name constraints hold more than the names",
            };
            assert_eq!(err, format!("ai-dlp CA check failed: {why}\n"), "{name}");
            continue;
        }
        let want = python(&sandbox, &args);
        assert_eq!(got.stderr(), want.stderr(), "{name}");
        assert_eq!(got.code, want.code, "{name}");
        let good = name.starts_with("good");
        assert_eq!(got.code, i32::from(!good), "{name}: {}", got.stderr());
        counts[usize::from(good)] += 1;
    }
    assert_eq!(counts, [16, 3, 8]);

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
    // A key that cannot be read may be a good one: an error, not a new CA. (Root reads it.)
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
    // domains.txt cannot be read.
    std::fs::remove_file(&list).unwrap();
    fails("no domains.txt");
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

    /// `p11`: with p11-kit's tools (Arch, Fedora), else update-ca-certificates (Debian).
    fn renewal(name: &str, p11: bool) -> Sandbox {
        let (sandbox, ..) = super::sandbox(name);
        sandbox.write(
            "sysroot/etc/passwd",
            "root:x:0:0::/:\nai-dlp:x:961:962::/:\n",
        );
        sandbox.write("sysroot/etc/group", "root:x:0:\nai-dlp:x:962:\n");
        tool(&sandbox, "runuser", "shift 3; exec \"$@\"");
        if p11 {
            // Keeps what each removal was given: the file is gone afterwards.
            let removed = sandbox.path("fakes/removed");
            let keep = format!(
                "[[ $2 == --remove ]] && echo \"$(<\"$3\")\" >> '{}'\n[[ $2 != --remove ]]",
                removed.display()
            );
            tool(&sandbox, "trust", &keep);
            tool(&sandbox, "update-ca-trust", "");
        } else {
            tool(&sandbox, "update-ca-certificates", "echo noise");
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
            "trust anchor --remove /etc/ai-dlp/ca.pem",
            "trust anchor --store /etc/ai-dlp/ca.pem",
            "update-ca-trust ",
        ];
        ok(&sandbox, "new");
        assert_eq!(trust_runs(&sandbox), trust);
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
        std::fs::remove_file(sandbox.path("fakes/removed")).unwrap();
        let ran = renew(&sandbox);
        assert_eq!(ran.code, 0, "{}", ran.stderr());
        assert_eq!(ran.stdout(), "domains: other.test\nca: new\n");
        let new = read(&sandbox.path("etc/ca.pem"));
        assert_ne!(new, old);
        assert_eq!(
            trust_runs(&sandbox),
            [
                "trust anchor --remove /etc/ai-dlp/.ca.pem.old",
                "trust anchor --remove /etc/ai-dlp/ca.pem",
                "trust anchor --store /etc/ai-dlp/ca.pem",
                "update-ca-trust ",
            ]
        );
        assert_eq!(read(&sandbox.path("fakes/removed")), [old, new].concat());
        assert_eq!(names(&sandbox.etc()), ["ca.pem", "domains.txt", "policy"]);
    }

    /// Checks that a renewal is refused: exit 1, ca.pem as it was, no trust tool run.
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
        // The right certificate, but no word on whether it is new.
        answer("GOOD");
        refused(&sandbox, "no ca: line");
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

    #[test]
    fn renew_ca_without_a_trust_tool() {
        let sandbox = renewal("renew-none", false);
        std::fs::remove_file(sandbox.path("sysroot/usr/bin/update-ca-certificates")).unwrap();
        assert_eq!(renew(&sandbox).code, 127);
    }
}
