//! `ai-dlp test [--claude]` (0.6.0: linux/ai-dlp runs `aidlp_tool.py selftest
//! /etc/ai-dlp/ca.pem`, aidlp_tool.py `cmd_selftest`):
//! 1. fake secrets sent to the Anthropic API come back redacted: the proxy answers the
//!    request itself (the echo header) and never forwards it;
//! 2. an unlisted site keeps its own certificate;
//! 3. with `--claude`, a new Claude Code session can connect.
//!
//! Each check runs only when the one before passed.

use crate::net::{self, Client, Environment, Error, Roots};
use crate::out::Out;
use crate::paths::UserPaths;
use crate::{py, x509name};
use aidlp_scan::{marker, pypatterns::ECHO_HEADER};
use proxy::pytext::{py_splitlines_str, py_strip};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const TEST_URL: &str = "https://api.anthropic.com/v1/messages";

/// The site no domain list has.
const UNLISTED: &str = "example.com";

/// The most of the answer read: the request is under 1 KiB, and its markers are short.
const ANSWER_LIMIT: usize = 1 << 20;

/// `ai-dlp test ARGS...`: exit 0 when every check passed, else 1.
pub fn run(paths: &UserPaths, args: &[OsString]) -> i32 {
    let mut out = Out::stdout();
    let claude = args.iter().any(|a| a == "--claude");
    let passed = check_redaction(&paths.ca, &mut out).and_then(|ok| {
        Ok(ok
            && check_passthrough(UNLISTED, 443, &mut out)?
            && (!claude || check_claude(&mut out)?))
    });
    match passed {
        Ok(true) => {
            out.line("All checks passed.");
            out.exit_code(0)
        }
        Ok(false) => {
            out.line("Self-test FAILED.");
            out.exit_code(1)
        }
        // 0.6.0: a traceback, exit 1.
        Err(why) => {
            eprintln!("ai-dlp: {why}");
            1
        }
    }
}

/// A random value in the format of a real one; never a real credential. No `Debug`: a value
/// is only ever sent to the proxy.
struct Fake {
    what: &'static str,
    value: String,
}

/// Letters and digits.
const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// The characters of an AWS key id: base32's.
const BASE32: &str = "234567ABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// `n` random characters of `alphabet` (ASCII, at most 256), each equally likely.
fn random(n: usize, alphabet: &str) -> Result<String, String> {
    let alphabet = alphabet.as_bytes();
    let even = 256 - 256 % alphabet.len();
    let mut out = String::with_capacity(n);
    let mut bytes = [0u8; 64];
    while out.len() < n {
        aws_lc_rs::rand::fill(&mut bytes).map_err(|_| "no random numbers".to_string())?;
        for b in bytes.iter().map(|&b| usize::from(b)) {
            if b < even && out.len() < n {
                out.push(char::from(alphabet[b % alphabet.len()]));
            }
        }
    }
    Ok(out)
}

/// Shannon entropy, in bits per character.
fn entropy(text: &str) -> f64 {
    let n = text.len() as f64;
    let mut counts = [0u32; 256];
    text.bytes().for_each(|b| counts[usize::from(b)] += 1);
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| f64::from(c) / n)
        .map(|p| -p * p.log2())
        .sum()
}

/// An AWS-shaped key id. gitleaks ignores one with too little variety (entropy under 3.0),
/// about one random key in a few thousand: the self-test must not fail on it.
fn fake_aws() -> Result<String, String> {
    loop {
        let key = ["AK", "IA", &random(16, BASE32)?].concat();
        if entropy(&key) >= 3.3 {
            return Ok(key);
        }
    }
}

/// Random values in formats the rules recognise, in 0.6.0's order.
fn fake_secrets() -> Result<Vec<Fake>, String> {
    let fake = |what, value| Fake { what, value };
    Ok(vec![
        fake("AWS access key", fake_aws()?),
        fake("GitHub token", ["gh", "p_", &random(36, ALNUM)?].concat()),
        fake(
            "Anthropic key",
            [
                "sk-",
                "ant-api03-",
                &random(93, &[ALNUM, "_-"].concat())?,
                "AA",
            ]
            .concat(),
        ),
        fake("GitLab token", ["gl", "pat-", &random(20, ALNUM)?].concat()),
        fake("DB URL password", random(14, ALNUM)? + "9x"),
        fake("password assignment", random(14, ALNUM)? + "7!"),
    ])
}

/// The request's body: a message that holds every value of `fakes` where one is found. No
/// value has a character JSON escapes.
fn request_body(fakes: &[Fake]) -> String {
    let lines = [
        ("aws ", ""),
        ("gh ", ""),
        ("key ", ""),
        ("gitlab ", ""),
        ("url postgres://app:", "@db.internal:5432/app"),
        ("DB_PASSWORD=", ""),
    ];
    let text: Vec<String> = lines
        .iter()
        .zip(fakes)
        .map(|((before, after), fake)| [before, fake.value.as_str(), after].concat())
        .collect();
    [
        r#"{"messages": [{"role": "user", "content": ""#,
        &text.join("\\n"),
        r#""}]}"#,
    ]
    .concat()
}

/// The CA certificates in the PEM file `ca`.
fn read_ca(ca: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let cannot = |why: String| format!("cannot read the CA certificate: {why}");
    let pem = std::fs::read(ca).map_err(|e| cannot(py::os_error(&e, ca)))?;
    match CertificateDer::pem_slice_iter(&pem).collect::<Result<Vec<_>, _>>() {
        Ok(certs) if !certs.is_empty() => Ok(certs),
        Ok(_) => Err(cannot(format!("no certificate in {}", py::path(ca)))),
        Err(e) => Err(cannot(format!("{}: {e}", py::path(ca)))),
    }
}

/// Sends the fake secrets to the Anthropic API, trusting only the certificates in `ca` (so
/// only the proxy can answer), and checks that none comes back. Err where 0.6.0 stops with
/// a traceback: `ca` cannot be used.
pub fn check_redaction<W: Write>(ca: &Path, out: &mut Out<W>) -> Result<bool, String> {
    let client = Client::new(
        Roots::Only(read_ca(ca)?),
        Environment::of_process(),
        Duration::from_secs(30),
    )
    .map_err(|e| format!("cannot use the CA certificate {}: {e}", py::path(ca)))?;
    let fakes = fake_secrets()?;
    let answer = client.post(
        TEST_URL,
        &[(ECHO_HEADER, "1"), ("content-type", "application/json")],
        request_body(&fakes).as_bytes(),
        ANSWER_LIMIT,
    );
    let answer = match answer {
        Ok(answer) => String::from_utf8_lossy(&answer).into_owned(),
        Err(e) => {
            out.line(format!("  FAIL  could not reach the proxy: {e}"));
            out.line(
                "        (is it on? a real Anthropic certificate is not trusted by this test)",
            );
            return Ok(false);
        }
    };
    if !answer.contains("\"role\"") {
        let start: String = answer.chars().take(200).collect();
        out.line(format!(
            "  FAIL  the proxy did not answer the test request: {start}"
        ));
        return Ok(false);
    }
    let mut ok = true;
    for Fake { what, value } in &fakes {
        let leaked = answer.contains(value.as_str());
        let verdict = if leaked { "FAIL (leaked)" } else { "PASS" };
        out.line(format!("  {verdict}  {what} redacted"));
        ok &= !leaked;
    }
    let fired: Vec<&str> = markers(&answer).into_iter().collect();
    out.line(format!("        rules that fired: {}", fired.join(", ")));
    Ok(ok)
}

/// The markers in `text`, sorted, each once: what 0.6.0's pattern finds, [`marker::PREFIX`],
/// then one or more characters that are not `]`, then `]`.
fn markers(text: &str) -> BTreeSet<&str> {
    let mut found = BTreeSet::new();
    let mut at = 0;
    while let Some(start) = text[at..].find(marker::PREFIX).map(|n| at + n) {
        let body = start + marker::PREFIX.len();
        match text[body..].find(']') {
            None => break,
            Some(0) => at = body,
            Some(n) => {
                at = body + n + 1;
                found.insert(&text[start..at]);
            }
        }
    }
    found
}

/// An unlisted site must keep its real certificate (never decrypted): completes a TLS
/// handshake with `host` and shows who issued its certificate. A site that cannot be reached
/// is skipped. Err where 0.6.0 stops with a traceback: a certificate that cannot be read.
pub fn check_passthrough<W: Write>(
    host: &str,
    port: u16,
    out: &mut Out<W>,
) -> Result<bool, String> {
    let (address, port) = passthrough_address(host, port);
    let der = match peer_certificate(host, &address, port) {
        Ok(der) => der,
        Err(e) => {
            out.line(format!(
                "  SKIP  passthrough check ({host} unreachable: {e})"
            ));
            return Ok(true);
        }
    };
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .map_err(|e| format!("cannot read the certificate of {host}: {e}"))?;
    let issuer = x509name::rfc4514(cert.issuer());
    if issuer.contains("ai-dlp") {
        out.line(format!("  FAIL  {host} was intercepted: {issuer}"));
        return Ok(false);
    }
    out.line(format!(
        "  PASS  unlisted sites pass through untouched ({host} issuer: {issuer})"
    ));
    Ok(true)
}

/// Where [`check_passthrough`] connects: the site itself.
#[cfg(not(feature = "test-harness"))]
fn passthrough_address(host: &str, port: u16) -> (String, u16) {
    (host.to_string(), port)
}

/// Where [`check_passthrough`] connects: a test harness build goes to `host:port` of
/// `AIDLP_TEST_PASSTHROUGH` instead (without it, `net::tcp` refuses the real site).
#[cfg(feature = "test-harness")]
fn passthrough_address(host: &str, port: u16) -> (String, u16) {
    crate::env::var("AIDLP_TEST_PASSTHROUGH")
        .and_then(|v| {
            let (host, port) = v.to_str()?.rsplit_once(':')?;
            Some((host.to_string(), port.parse().ok()?))
        })
        .unwrap_or((host.to_string(), port))
}

/// The certificate `address` shows for `host`, whoever issued it. Nothing is sent but the
/// handshake, and the connection is closed as soon as it is done.
///
/// The verifier that accepts any certificate is declared in this function's body, so no
/// other code can name or make one; a test (`the_accept_any_verifier_is_only_here`,
/// tests/selftest.rs) checks that the crate has no other custom verifier.
fn peer_certificate(
    host: &str,
    address: &str,
    port: u16,
) -> Result<CertificateDer<'static>, Error> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
    use rustls::pki_types::UnixTime;
    use rustls::{DigitallySignedStruct, SignatureScheme};

    /// Accepts any certificate, as Python's `CERT_NONE`; the server must still prove it
    /// holds the certificate's key.
    #[derive(Debug)]
    struct AcceptAny(Arc<CryptoProvider>);

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    let failed = |e: &dyn std::fmt::Display| Error::Other(e.to_string());
    let provider = proxy::ca::provider();
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| failed(&e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|e| failed(&e))?;
    net::within(Duration::from_secs(15), |deadline| async move {
        let conn = net::tcp(address, port, deadline).await?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, conn)
            .await
            .map_err(|e| failed(&e))?;
        let (_, session) = tls.get_ref();
        session
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|cert| cert.clone().into_owned())
            .ok_or_else(|| failed(&"no certificate"))
    })
}

/// How long a Claude Code session may take.
#[cfg(not(feature = "test-harness"))]
fn claude_timeout() -> Duration {
    Duration::from_secs(120)
}

/// How long a Claude Code session may take; a test harness build reads
/// `AIDLP_TEST_CLAUDE_TIMEOUT` (whole seconds) when it is set to a number.
#[cfg(feature = "test-harness")]
fn claude_timeout() -> Duration {
    let secs = crate::env::var("AIDLP_TEST_CLAUDE_TIMEOUT").and_then(|v| v.to_str()?.parse().ok());
    Duration::from_secs(secs.unwrap_or(120))
}

/// Asks a new Claude Code session (`claude` on PATH) for one word. Err where 0.6.0 stops
/// with a traceback: the program cannot be run.
pub fn check_claude<W: Write>(out: &mut Out<W>) -> Result<bool, String> {
    let Some(claude) = crate::run::which_on_path("claude") else {
        out.line("  SKIP  claude not found in PATH");
        return Ok(true);
    };
    let ran = crate::run::capture_args(
        &claude,
        &["-p".as_ref(), "Reply with exactly: OK".as_ref()],
        None,
        claude_timeout(),
    )
    .map_err(|e| format!("cannot run claude: {}", py::os_error(&e, &claude)))?;
    if ran.timed_out() {
        out.line("  FAIL  Claude Code timed out");
        return Ok(false);
    }
    // `text=True`: `\r\n` and a lone `\r` are line ends.
    let text = |bytes: &[u8]| {
        String::from_utf8_lossy(bytes)
            .replace("\r\n", "\n")
            .replace('\r', "\n")
    };
    let stdout = text(&ran.stdout);
    if ran.code() == Some(0) && stdout.contains("OK") {
        out.line("  PASS  a new Claude Code session reached Anthropic through the proxy");
        return Ok(true);
    }
    out.line("  FAIL  Claude Code could not connect:");
    let all = stdout + &text(&ran.stderr);
    let lines = py_splitlines_str(py_strip(&all));
    for line in &lines[lines.len().saturating_sub(3)..] {
        out.line(format!("        {line}"));
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0.6.0's formats: what comes before and after the random part, its length and its
    /// alphabet. (No failure message here prints a value.)
    #[test]
    fn fake_secrets_have_0_6_0s_shapes() {
        let base32 = |c: char| c.is_ascii_uppercase() || ('2'..='7').contains(&c);
        let alnum = |c: char| c.is_ascii_alphanumeric();
        let key = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
        type Shape<'a> = (&'a [&'a str], &'a str, usize, &'a dyn Fn(char) -> bool);
        let shapes: [Shape; 6] = [
            (&["AK", "IA"], "", 16, &base32),
            (&["gh", "p_"], "", 36, &alnum),
            (&["sk-", "ant-api03-"], "AA", 93, &key),
            (&["gl", "pat-"], "", 20, &alnum),
            (&[], "9x", 14, &alnum),
            (&[], "7!", 14, &alnum),
        ];
        let mut seen = BTreeSet::new();
        for _ in 0..200 {
            let fakes = fake_secrets().unwrap();
            assert_eq!(fakes.len(), shapes.len());
            for (fake, (before, after, n, of)) in fakes.iter().zip(shapes) {
                let random = fake
                    .value
                    .strip_prefix(&before.concat())
                    .and_then(|v| v.strip_suffix(after))
                    .unwrap_or_else(|| panic!("{}: its fixed parts", fake.what));
                let right = random.len() == n && random.chars().all(of);
                assert!(right, "{}: its random part", fake.what);
                assert!(
                    seen.insert(random.to_string()),
                    "{}: seen before",
                    fake.what
                );
            }
            assert!(entropy(&fakes[0].value) >= 3.3);
        }
        // Every character of an alphabet comes up.
        let all: BTreeSet<char> = random(5000, BASE32).unwrap().chars().collect();
        assert_eq!(all.len(), BASE32.len());
        assert_eq!((entropy("aaaa"), entropy("abcd")), (0.0, 2.0));
    }

    /// As 0.6.0's pattern: at least one character before the `]`, which may be a line break
    /// or another marker's start.
    #[test]
    fn markers_are_found_like_0_6_0() {
        let p = marker::PREFIX;
        let text = format!("b {p}b]{p}a]{p}b] {p}] {p}\u{e9}\n{p}x]] {p}open");
        let want = [
            format!("{p}a]"),
            format!("{p}b]"),
            format!("{p}\u{e9}\n{p}x]"),
        ];
        assert!(
            markers(&text)
                .into_iter()
                .eq(want.iter().map(String::as_str))
        );
        assert!(markers("").is_empty());
    }
}
