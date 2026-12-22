//! The local servers of the network tests (tests/net.rs, tests/selftest.rs), all on
//! 127.0.0.1 and each on a port the system chose: a CA of the test's own ([`TestCa`]), a TLS
//! server that answers with what the test says ([`https`]), and a CONNECT proxy in front
//! ([`Front`]). Nothing here ever connects to another machine. The servers' threads end with
//! the test's process.

#![allow(dead_code)]

use crate::common::{Sandbox, checkout};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A closed port: privileged, and nothing listens there.
pub const CLOSED: &str = "127.0.0.1:1";

/// A CA made for one test.
pub struct TestCa {
    pub cert_pem: String,
    pub key_pem: String,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

impl TestCa {
    /// A CA named `name` (its attributes in order), limited to `domains` when there are any,
    /// as core/make_ca.py shapes it; an RSA-3072 key like its own, or a quick ECDSA one.
    pub fn new(name: &[(rcgen::DnType, rcgen::DnValue)], domains: &[&str], rsa: bool) -> TestCa {
        let key = match rsa {
            true => {
                rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_3072)
            }
            false => rcgen::KeyPair::generate(),
        }
        .expect("a CA key");
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        for (kind, value) in name {
            params.distinguished_name.push(kind.clone(), value.clone());
        }
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        if !domains.is_empty() {
            params.name_constraints = Some(rcgen::NameConstraints {
                permitted_subtrees: domains
                    .iter()
                    .map(|d| rcgen::GeneralSubtree::DnsName(d.to_string()))
                    .collect(),
                excluded_subtrees: vec![],
            });
        }
        let cert_pem = params.self_signed(&key).expect("a CA").pem();
        let key_pem = key.serialize_pem();
        TestCa {
            cert_pem,
            key_pem,
            issuer: rcgen::Issuer::new(params, key),
        }
    }

    /// A quick CA named `name`, for any domain.
    pub fn named(name: &str) -> TestCa {
        TestCa::new(&[(rcgen::DnType::CommonName, name.into())], &[], false)
    }

    /// A TLS server's settings with a certificate of this CA for `names`.
    pub fn server(&self, names: &[&str]) -> Arc<rustls::ServerConfig> {
        let key = rcgen::KeyPair::generate().expect("a server key");
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(names).expect("server names");
        // Python's strict checks (3.13 and later) want the issuer's key named.
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&key, &self.issuer).expect("a certificate");
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
        server_config(cert.der().clone(), key.into())
    }
}

/// A TLS server's settings with the certificate `cert` alone and its key.
pub fn server_config(
    cert: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Arc<rustls::ServerConfig> {
    let config = rustls::ServerConfig::builder_with_provider(proxy::ca::provider())
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("a server certificate");
    Arc::new(config)
}

/// Serves each connection to a new port of 127.0.0.1 on a thread of its own.
pub fn serve(each: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a local port");
    let addr = listener.local_addr().expect("its address");
    let each = Arc::new(each);
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let each = each.clone();
            std::thread::spawn(move || {
                let _ = conn.set_read_timeout(Some(Duration::from_secs(60)));
                each(conn);
            });
        }
    });
    addr
}

/// Reads up to and with the blank line that ends a request's head.
fn read_head(conn: &mut impl Read) -> Option<String> {
    let mut head = Vec::new();
    let mut byte = [0u8];
    while !head.ends_with(b"\r\n\r\n") {
        conn.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    String::from_utf8(head).ok()
}

/// The value of the header `name` in `head`.
pub fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

/// A request a server of [`https`] got.
#[derive(Clone, Debug)]
pub struct Got {
    pub head: String,
    pub body: Vec<u8>,
}

/// A TLS server's address, and the requests it got.
pub struct Https {
    pub addr: SocketAddr,
    pub got: Arc<Mutex<Vec<Got>>>,
}

/// A TLS server with `config`. For each connection it reads one request and has `answer`
/// write the answer (the raw bytes of an HTTP response, at its own pace) to the stream;
/// then it closes.
pub fn https(
    config: Arc<rustls::ServerConfig>,
    answer: impl Fn(&Got, &mut dyn Write) + Send + Sync + 'static,
) -> Https {
    let got = Arc::new(Mutex::new(Vec::new()));
    let log = got.clone();
    let addr = serve(move |conn| {
        let session = rustls::ServerConnection::new(config.clone()).expect("a TLS session");
        let mut tls = rustls::StreamOwned::new(session, conn);
        let Some(head) = read_head(&mut tls) else {
            return;
        };
        let length = header(&head, "content-length").and_then(|n| n.parse().ok());
        let mut body = vec![0; length.unwrap_or(0)];
        if tls.read_exact(&mut body).is_err() {
            return;
        }
        let request = Got { head, body };
        log.lock().unwrap().push(request.clone());
        answer(&request, &mut tls);
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });
    Https { addr, got }
}

/// An HTTP answer with `status` (`200 OK`), more header lines (each with its `\r\n`) and a
/// body.
pub fn answer(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 {status}\r\n{headers}content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

/// What a [`Front`] does with a tunnel.
pub enum Route {
    /// Joins it to this server, whatever host was asked for.
    To(SocketAddr),
    /// Joins it to this CONNECT proxy, asking it for [`CLOSED`]: the proxy tells the site
    /// from the TLS handshake, and one it would pass through reaches a closed port of this
    /// machine, never the site.
    Through(SocketAddr),
    /// Answers with these bytes and closes.
    Answer(Vec<u8>),
    /// Reads the request and never answers.
    Silent,
}

/// A CONNECT proxy for `https_proxy`: its address, and the heads of the requests it got.
pub struct Front {
    pub addr: SocketAddr,
    pub heads: Arc<Mutex<Vec<String>>>,
}

impl Front {
    pub fn new(route: Route) -> Front {
        let heads = Arc::new(Mutex::new(Vec::new()));
        let log = heads.clone();
        let addr = serve(move |mut conn| {
            let Some(head) = read_head(&mut conn) else {
                return;
            };
            log.lock().unwrap().push(head);
            let to = match &route {
                Route::To(addr) => {
                    let to = TcpStream::connect(addr).expect("the test's server");
                    let _ = conn.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
                    to
                }
                Route::Through(addr) => {
                    let mut to = TcpStream::connect(addr).expect("the test's proxy");
                    let ask = format!("CONNECT {CLOSED} HTTP/1.1\r\nHost: {CLOSED}\r\n\r\n");
                    to.write_all(ask.as_bytes()).expect("ask the test's proxy");
                    let Some(answer) = read_head(&mut to) else {
                        return;
                    };
                    let _ = conn.write_all(answer.as_bytes());
                    to
                }
                Route::Answer(bytes) => {
                    let _ = conn.write_all(bytes);
                    return;
                }
                Route::Silent => {
                    let _ = conn.read(&mut [0u8]);
                    return;
                }
            };
            join(conn, to);
        });
        Front { addr, heads }
    }

    /// The value of `https_proxy`.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The hosts asked for (`host:port`), in order.
    pub fn hosts(&self) -> Vec<String> {
        let heads = self.heads.lock().unwrap();
        heads
            .iter()
            .filter_map(|head| head.split(' ').nth(1).map(str::to_string))
            .collect()
    }
}

/// Copies both ways until both ends have closed.
fn join(a: TcpStream, b: TcpStream) {
    let copy = |mut from: TcpStream, mut to: TcpStream| {
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(std::net::Shutdown::Write);
    };
    let (a2, b2) = (a.try_clone().expect("dup"), b.try_clone().expect("dup"));
    let there = std::thread::spawn(move || copy(a2, b2));
    copy(b, a);
    let _ = there.join();
}

/// The CA of ai-dlp in these tests, in the shape of core/make_ca.py's.
pub fn ai_dlp_ca() -> TestCa {
    let cn = (rcgen::DnType::CommonName, "ai-dlp test CA".into());
    TestCa::new(&[cn], &["anthropic.com"], true)
}

/// This build's proxy, as a child on a port the system chose; killed when dropped.
pub struct ProxyChild {
    child: Child,
    pub addr: SocketAddr,
}

impl ProxyChild {
    /// Starts it with `ca` as its CA. It looks no listed name up: no test asks a name
    /// server for one.
    pub fn start(sandbox: &Sandbox, ca: &TestCa) -> ProxyChild {
        ProxyChild::start_with(sandbox, ca, &[])
    }

    /// [`ProxyChild::start`] with the variables `env` set.
    pub fn start_with(sandbox: &Sandbox, ca: &TestCa, env: &[(&str, &str)]) -> ProxyChild {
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
            .envs(env.iter().copied())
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
