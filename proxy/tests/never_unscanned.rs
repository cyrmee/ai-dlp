//! Never unscanned, never blocked (Task 7): what the proxy does when the scan engine
//! declines a body, fails on it, panics, hangs or takes the process down, and when more
//! scans wait than the memory budget admits. Whatever happens, an inspected request leaves
//! only scanned (or replaced by a removal note), and is never refused for it.
//!
//! Each test runs the proxy (test harness build) as a child process: this test binary run
//! again with `child_proxy` (below) and the settings in its environment, so a test can abort
//! it, restart it on the same state folder, count its threads or see it exit. The upstream
//! is a TLS server in this process that records what reaches it. Test secrets are made at
//! run time; nothing secret-shaped is written here.
//!
//! `declined_redacts_at_least_what_python_did` compares with 0.6.0's Python engine, recorded
//! once into tests/fixtures/declined-python.json (see
//! [`declined`] for the inputs and how they are made).

// Without the test harness the fault header means nothing: a build without the feature
// has no listener a test could reach, so that is checked in src/http.rs
// (`fault_header_is_ignored_without_test_harness`, through the request path from the head
// to the scan and its event), with its test-harness twin.

mod common;

#[cfg(feature = "test-harness")]
mod harness {
    use super::common;
    use http_body_util::{BodyExt, Full};
    use hyper::body::{Bytes, Incoming};
    use hyper::{Request, Response, Version};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use std::collections::{HashMap, VecDeque};
    use std::convert::Infallible;
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub const HOST: &str = "api.anthropic.com";

    pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        proxy::ca::provider()
    }

    /// A CA certificate and its key.
    pub struct TestCa {
        key: rcgen::KeyPair,
        cert: rcgen::Certificate,
        params: rcgen::CertificateParams,
    }

    impl TestCa {
        pub fn new(cn: &str) -> TestCa {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::default();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, cn);
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            let cert = params.self_signed(&key).unwrap();
            TestCa { key, cert, params }
        }

        pub fn der(&self) -> CertificateDer<'static> {
            self.cert.der().clone()
        }

        fn leaf(&self, names: &[&str]) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
            let key = rcgen::KeyPair::generate().unwrap();
            let params = rcgen::CertificateParams::new(
                names.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            )
            .unwrap();
            let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
            let cert = params.signed_by(&key, &issuer).unwrap();
            (
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
        }
    }

    /// A TLS upstream on 127.0.0.1 that records each request's path, headers of note and
    /// body, and answers 200: `{"ok":true}`, or the reply set for the path.
    pub struct Upstream {
        pub addr: SocketAddr,
        recorded: Arc<Mutex<Vec<Recorded>>>,
        replies: Replies,
    }

    /// An answer the upstream gives at a path: its content-type, content-encoding, and body
    /// in chunks (sent with a content-length, or chunked when `streamed`).
    #[derive(Clone, Debug)]
    pub struct Reply {
        pub content_type: String,
        pub content_encoding: Option<String>,
        pub chunks: Vec<Vec<u8>>,
        pub streamed: bool,
    }

    type Replies = Arc<Mutex<HashMap<String, Reply>>>;

    /// A body sent in the chunks it was given.
    pub struct Chunks {
        chunks: VecDeque<Bytes>,
        streamed: bool,
    }

    impl hyper::body::Body for Chunks {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
            Poll::Ready(
                self.chunks
                    .pop_front()
                    .map(|b| Ok(hyper::body::Frame::data(b))),
            )
        }

        fn is_end_stream(&self) -> bool {
            self.chunks.is_empty()
        }

        fn size_hint(&self) -> hyper::body::SizeHint {
            match self.streamed {
                true => hyper::body::SizeHint::default(),
                false => hyper::body::SizeHint::with_exact(
                    self.chunks.iter().map(|c| c.len() as u64).sum(),
                ),
            }
        }
    }

    #[derive(Clone, Debug)]
    pub struct Recorded {
        pub path: String,
        pub content_encoding: Option<String>,
        pub body: Vec<u8>,
    }

    impl Upstream {
        pub fn start(ca: &TestCa) -> Upstream {
            let (chain, key) = ca.leaf(&[HOST, "127.0.0.1"]);
            let mut config = rustls::ServerConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap();
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let recorded = Arc::new(Mutex::new(Vec::new()));
            let replies: Replies = Arc::new(Mutex::new(HashMap::new()));
            let (record, answers) = (recorded.clone(), replies.clone());
            std::thread::spawn(move || {
                let rt = tokio::runtime::Runtime::new().unwrap();
                rt.block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    while let Ok((tcp, _)) = listener.accept().await {
                        let (acceptor, record, answers) =
                            (acceptor.clone(), record.clone(), answers.clone());
                        tokio::spawn(async move {
                            let Ok(tls) = acceptor.accept(tcp).await else {
                                return;
                            };
                            let service = hyper::service::service_fn(move |req| {
                                let (record, answers) = (record.clone(), answers.clone());
                                async move {
                                    Ok::<_, Infallible>(answer(req, record, answers).await)
                                }
                            });
                            let _ =
                                hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                                    .serve_connection(TokioIo::new(tls), service)
                                    .await;
                        });
                    }
                });
            });
            Upstream {
                addr,
                recorded,
                replies,
            }
        }

        pub fn requests(&self) -> Vec<Recorded> {
            self.recorded.lock().unwrap().clone()
        }

        /// From now on, `path` is answered with `reply`.
        pub fn reply(&self, path: &str, reply: Reply) {
            self.replies.lock().unwrap().insert(path.to_string(), reply);
        }
    }

    async fn answer(
        req: Request<Incoming>,
        record: Arc<Mutex<Vec<Recorded>>>,
        replies: Replies,
    ) -> Response<Chunks> {
        let path = req.uri().path().to_string();
        let reply = replies.lock().unwrap().get(&path).cloned();
        let content_encoding = req
            .headers()
            .get("content-encoding")
            .map(|v| v.to_str().unwrap_or("?").to_string());
        let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
        record.lock().unwrap().push(Recorded {
            path,
            content_encoding,
            body,
        });
        let Some(reply) = reply else {
            return Response::new(Chunks {
                chunks: VecDeque::from([Bytes::from_static(b"{\"ok\":true}")]),
                streamed: false,
            });
        };
        let mut resp = Response::new(Chunks {
            chunks: reply.chunks.into_iter().map(Bytes::from).collect(),
            streamed: reply.streamed,
        });
        let headers = resp.headers_mut();
        headers.insert("content-type", reply.content_type.parse().unwrap());
        if let Some(coding) = reply.content_encoding {
            headers.insert("content-encoding", coding.parse().unwrap());
        }
        resp
    }

    /// The scratch folder of one test: the proxy's CA, settings and state. The folder is
    /// removed when the World is dropped, however the test ends (R-3.15).
    pub struct World {
        pub dir: common::Scratch,
        pub ca: TestCa,
        pub upstream: Upstream,
    }

    impl World {
        /// A new folder with the CA, `anthropic.com` listed, and `options` as options.conf.
        pub fn new(name: &str, options: &str) -> World {
            let dir =
                common::Scratch::new_in(&format!("never-{name}"), env!("CARGO_TARGET_TMPDIR"));
            // A CA name of its own (R-3.16): a client that reached another test's proxy
            // fails with an unknown issuer, not a bad signature.
            let ca = TestCa::new(&common::unique_cn("ai-dlp never-unscanned test CA"));
            std::fs::write(
                dir.join("mitmproxy-ca.pem"),
                format!("{}{}", ca.key.serialize_pem(), ca.cert.pem()),
            )
            .unwrap();
            let upstream_ca = TestCa::new(&common::unique_cn("never-unscanned upstream CA"));
            std::fs::write(dir.join("upstream-ca.pem"), upstream_ca.cert.pem()).unwrap();
            std::fs::write(dir.join("domains.txt"), "anthropic.com\n").unwrap();
            std::fs::write(dir.join("options.conf"), options).unwrap();
            let upstream = Upstream::start(&upstream_ca);
            World { dir, ca, upstream }
        }

        /// Starts the proxy on this folder, with `env` added to its environment.
        pub fn proxy(&self, env: &[(&str, &str)]) -> Child {
            Child::spawn(&self.dir, env)
        }

        /// events.jsonl, one line per event.
        pub fn events(&self) -> Vec<String> {
            std::fs::read_to_string(self.dir.join("events.jsonl"))
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect()
        }

        /// What `scan-in-progress` lists.
        pub fn in_progress(&self) -> Vec<String> {
            std::fs::read_to_string(self.dir.join("scan-in-progress"))
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect()
        }

        /// One request through `child`, over h2 or HTTP/1.1, with `headers`.
        pub async fn send(
            &self,
            child: &Child,
            h2: bool,
            path: &str,
            body: &[u8],
            headers: &[(&str, &str)],
        ) -> Result<(u16, Vec<u8>), String> {
            let sender = self.connect(child, h2).await?;
            sender.send(path, body, headers).await
        }

        /// A connection through `child` to the upstream, as `api.anthropic.com`.
        pub async fn connect(&self, child: &Child, h2: bool) -> Result<Sender, String> {
            Ok(self.connect_local(child, h2, |_| ()).await?.0)
        }

        /// As `connect`, with the client socket's own address (the proxy's `peer`), which
        /// `before` is given once the tunnel is open and before the TLS handshake: the
        /// proxy looks the account up as soon as it intercepts, so a test's table must be
        /// written by then.
        pub async fn connect_local(
            &self,
            child: &Child,
            h2: bool,
            before: impl FnOnce(SocketAddr),
        ) -> Result<(Sender, SocketAddr), String> {
            let tls = self.tls_with(child, h2, before).await?;
            let local = tls.get_ref().0.local_addr().map_err(|e| e.to_string())?;
            self.sender(tls, h2).await.map(|s| (s, local))
        }

        async fn sender(
            &self,
            tls: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
            h2: bool,
        ) -> Result<Sender, String> {
            let io = TokioIo::new(tls);
            Ok(if h2 {
                let (sender, conn) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                        .await
                        .map_err(|e| e.to_string())?;
                tokio::spawn(conn);
                Sender::H2(sender)
            } else {
                let (sender, conn) = hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(|e| e.to_string())?;
                tokio::spawn(conn);
                Sender::H1(tokio::sync::Mutex::new(sender))
            })
        }

        /// A TLS connection through `child` to the upstream, as `api.anthropic.com`,
        /// offering h2 or HTTP/1.1.
        pub async fn tls(
            &self,
            child: &Child,
            h2: bool,
        ) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
            self.tls_with(child, h2, |_| ()).await
        }

        async fn tls_with(
            &self,
            child: &Child,
            h2: bool,
            before: impl FnOnce(SocketAddr),
        ) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
            let mut tcp = tokio::net::TcpStream::connect(child.addr)
                .await
                .map_err(|e| e.to_string())?;
            tcp.write_all(format!("CONNECT {} HTTP/1.1\r\n\r\n", self.upstream.addr).as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut b = [0u8; 1];
                if tcp.read(&mut b).await.map_err(|e| e.to_string())? == 0 {
                    return Err("CONNECT: closed".into());
                }
                head.push(b[0]);
            }
            if !head.starts_with(b"HTTP/1.1 200") {
                return Err(format!("CONNECT: {}", String::from_utf8_lossy(&head)));
            }
            before(tcp.local_addr().map_err(|e| e.to_string())?);
            let mut roots = rustls::RootCertStore::empty();
            roots.add(self.ca.der()).unwrap();
            let mut config = rustls::ClientConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols = vec![match h2 {
                true => b"h2".to_vec(),
                false => b"http/1.1".to_vec(),
            }];
            tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(ServerName::try_from(HOST).unwrap(), tcp)
                .await
                .map_err(|e| format!("TLS: {e}"))
        }
    }

    /// A client connection through the proxy.
    pub enum Sender {
        H1(tokio::sync::Mutex<hyper::client::conn::http1::SendRequest<Full<Bytes>>>),
        H2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
    }

    impl Sender {
        /// POSTs `body` to `path` with `headers` (JSON unless they say otherwise); the
        /// status and the answer's body.
        pub async fn send(
            &self,
            path: &str,
            body: &[u8],
            headers: &[(&str, &str)],
        ) -> Result<(u16, Vec<u8>), String> {
            self.send_bytes(path, Bytes::copy_from_slice(body), headers)
                .await
        }

        /// As `send`, with the body shared rather than copied.
        pub async fn send_bytes(
            &self,
            path: &str,
            body: Bytes,
            headers: &[(&str, &str)],
        ) -> Result<(u16, Vec<u8>), String> {
            let (status, _, body) = self.exchange(path, body, headers).await?;
            Ok((status, body))
        }

        /// As `send`, with the answer's headers too.
        pub async fn exchange(
            &self,
            path: &str,
            body: Bytes,
            headers: &[(&str, &str)],
        ) -> Result<(u16, hyper::HeaderMap, Vec<u8>), String> {
            let h2 = matches!(self, Sender::H2(_));
            let mut req = match h2 {
                true => Request::post(format!("https://{HOST}{path}")).version(Version::HTTP_2),
                false => Request::post(path).header("host", HOST),
            };
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                req = req.header("content-type", "application/json");
            }
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            let req = req.body(Full::new(body)).unwrap();
            let resp = match self {
                Sender::H2(s) => s.clone().send_request(req).await,
                Sender::H1(s) => {
                    // hyper refuses ("operation was canceled": the connection was not
                    // ready) a request sent before its task has noticed that the last
                    // exchange ended, which a loaded machine makes likely: wait for it.
                    let mut s = s.lock().await;
                    s.ready().await.map_err(|e| e.to_string())?;
                    s.send_request(req).await
                }
            }
            .map_err(|e| e.to_string())?;
            let status = resp.status().as_u16();
            let head = resp.headers().clone();
            let bytes = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| e.to_string())?
                .to_bytes()
                .to_vec();
            Ok((status, head, bytes))
        }
    }

    /// The proxy as a child process: this test binary running `child_proxy`.
    pub struct Child {
        pub proc: std::process::Child,
        pub addr: SocketAddr,
        pub log: PathBuf,
    }

    impl Child {
        /// Starts the proxy on a port the system chooses (port 0), and takes its address
        /// from the child's own listening line (the log contract in src/lib.rs): no port is
        /// chosen before the bind, so none can be taken by another test, and the address is
        /// this child's, never another test's proxy's (R-3.16).
        fn spawn(dir: &Path, env: &[(&str, &str)]) -> Child {
            const LISTENING: &str = "ai-dlp: CONNECT proxy (test harness) listening at ";
            static N: AtomicUsize = AtomicUsize::new(0);
            let log = dir.join(format!("proxy-{}.log", N.fetch_add(1, Ordering::SeqCst)));
            let mut cmd = common::command(std::env::current_exe().unwrap(), dir, env);
            cmd.args([
                "harness::child_proxy",
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("AIDLP_CHILD_LISTEN", "127.0.0.1:0")
            .env("AIDLP_CHILD_UPSTREAM_CA", dir.join("upstream-ca.pem"))
            // Not inherited; what the test asks for comes after.
            .env_remove("AIDLP_TEST_WORKER_TIMEOUT")
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap());
            let mut proc = cmd.spawn().unwrap();
            let until = Instant::now() + Duration::from_secs(30);
            loop {
                let text = std::fs::read_to_string(&log).unwrap_or_default();
                let listening = text.lines().find_map(|l| {
                    l.strip_prefix(LISTENING)
                        .and_then(|a| a.trim().parse::<SocketAddr>().ok())
                });
                let exited = proc.try_wait().unwrap();
                if let Some(status) = exited {
                    panic!("the proxy exited at start ({status}): {text}");
                }
                if let Some(addr) = listening {
                    return Child { proc, addr, log };
                }
                assert!(Instant::now() < until, "the proxy did not start: {text}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        pub fn log(&self) -> String {
            std::fs::read_to_string(&self.log).unwrap_or_default()
        }

        /// Waits (up to 60 s, polling) until the log has a line that contains `text`.
        pub async fn until_logged(&self, text: &str) {
            let until = Instant::now() + Duration::from_secs(60);
            while !self.log().lines().any(|l| l.contains(text)) {
                assert!(
                    Instant::now() < until,
                    "never logged `{text}`: {}",
                    self.log()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        /// The process's thread count (/proc).
        pub fn threads(&self) -> usize {
            let status =
                std::fs::read_to_string(format!("/proc/{}/status", self.proc.id())).unwrap();
            status
                .lines()
                .find_map(|l| l.strip_prefix("Threads:"))
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        }

        /// The process's resident memory in bytes (/proc: VmRSS).
        pub fn rss(&self) -> usize {
            let status =
                std::fs::read_to_string(format!("/proc/{}/status", self.proc.id())).unwrap();
            let kb: usize = status
                .lines()
                .find_map(|l| l.strip_prefix("VmRSS:"))
                .unwrap()
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .unwrap();
            kb << 10
        }

        /// Waits up to `limit` for the process to exit.
        pub fn wait_exit(&mut self, limit: Duration) -> Option<std::process::ExitStatus> {
            let until = Instant::now() + limit;
            loop {
                if let Some(status) = self.proc.try_wait().unwrap() {
                    return Some(status);
                }
                if Instant::now() > until {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.proc.kill();
            let _ = self.proc.wait();
        }
    }

    /// The proxy itself, when this binary is run as a test's child (`Child::spawn`): the
    /// settings come from the environment. Run on its own (no AIDLP_CHILD_LISTEN), it does
    /// nothing.
    #[test]
    #[ignore = "the proxy process of the other tests"]
    fn child_proxy() {
        let Some(listen) = std::env::var_os("AIDLP_CHILD_LISTEN") else {
            return;
        };
        let dir = PathBuf::from(std::env::var_os("AI_DLP_STATE_DIR").unwrap());
        let mut config = proxy::Config::from_env(dir).unwrap();
        config.extra_upstream_ca = std::env::var_os("AIDLP_CHILD_UPSTREAM_CA").map(PathBuf::from);
        config.address_lookup = false;
        let listeners = proxy::Listeners {
            connect: vec![listen.to_str().unwrap().parse().unwrap()],
            transparent: vec![],
        };
        let e = proxy::run_blocking(config, listeners);
        panic!("the proxy stopped: {e:?}");
    }

    /// A fresh AWS-style access key id (the access-key prefix and 16 base32 characters),
    /// different on every call.
    pub fn aws_key() -> String {
        static N: AtomicUsize = AtomicUsize::new(0);
        const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        loop {
            let mut x = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
                ^ ((N.fetch_add(1, Ordering::SeqCst) as u64) << 48)
                ^ u64::from(std::process::id());
            let mut key = ["AK", "IA"].concat();
            for _ in 0..16 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                key.push(BASE32[(x % 32) as usize] as char);
            }
            // One the rules find (gitleaks' entropy floor), so a key that leaves is a bug.
            if common::findable_key(&key) {
                return key;
            }
        }
    }

    pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
    }

    pub fn message_with(text: &str) -> Vec<u8> {
        format!(r#"{{"messages":[{{"role":"user","content":"{text}"}}]}}"#).into_bytes()
    }

    /// The marker prefix of ai-dlp's redactions.
    pub fn marker() -> Vec<u8> {
        ["[", "REDACTED", ":"].concat().into_bytes()
    }

    /// Asserts the upstream got one request at `path` and that it holds a marker and not
    /// `key`.
    pub fn assert_redacted(w: &World, path: &str, key: &str) {
        let got: Vec<Recorded> = w
            .upstream
            .requests()
            .into_iter()
            .filter(|r| r.path == path)
            .collect();
        assert_eq!(got.len(), 1, "{path}: requests at the upstream");
        assert!(
            !contains(&got[0].body, key.as_bytes()),
            "{path}: the key left"
        );
        assert!(contains(&got[0].body, &marker()), "{path}: no marker");
    }

    /// The event lines for `path`.
    pub fn events_for(w: &World, path: &str) -> Vec<String> {
        let want = format!("\"path\": \"{path}\"");
        w.events()
            .into_iter()
            .filter(|e| e.contains(&want))
            .collect()
    }
}

#[cfg(feature = "test-harness")]
#[path = "never_unscanned/declined.rs"]
mod declined;

#[cfg(feature = "test-harness")]
mod paths {
    use super::harness::*;
    use std::time::{Duration, Instant};

    /// A request carrying `fault` (and a key): forwarded redacted on h1 and h2. The event of
    /// each carries one note, `note`.
    async fn faulted_requests_are_redacted(w: &World, child: &Child, fault: &str, note: &str) {
        for h2 in [false, true] {
            let key = aws_key();
            let path = format!("/{fault}-{h2}");
            let body = message_with(&format!("deploy with {key} today"));
            let (status, _) = w
                .send(child, h2, &path, &body, &[("x-ai-dlp-test-fault", fault)])
                .await
                .unwrap();
            assert_eq!(status, 200, "{fault} h2={h2}: {}", child.log());
            assert_redacted(w, &path, &key);
            let events = events_for(w, &path);
            assert_eq!(events.len(), 1, "{events:?}");
            let notes = format!("\"notes\": [\"{note}\"]");
            assert!(events[0].contains(&notes), "{fault}: {}", events[0]);
            assert!(
                events[0].contains("\"action\": \"redacted\""),
                "{}",
                events[0]
            );
        }
    }

    /// A body the engine declines is scanned another way and forwarded redacted, with a
    /// note naming the case.
    #[tokio::test(flavor = "multi_thread")]
    async fn declined_body_is_still_redacted() {
        let w = World::new("declined", "");
        let child = w.proxy(&[]);
        faulted_requests_are_redacted(
            &w,
            &child,
            "decline",
            "Rust scan engine declined (test fault); scanned in every readable form with all rules",
        )
        .await;
    }

    /// An engine error: the last resort (built-in rules and listed values), noted.
    #[tokio::test(flavor = "multi_thread")]
    async fn engine_failure_uses_last_resort() {
        let w = World::new("failure", "");
        let child = w.proxy(&[]);
        faulted_requests_are_redacted(
            &w,
            &child,
            "fail",
            "Rust scan engine failed (error); redacted with ai-dlp's built-in rules only",
        )
        .await;
    }

    /// A panic in the engine call is caught: the last resort, and the proxy goes on.
    #[tokio::test(flavor = "multi_thread")]
    async fn engine_panic_uses_last_resort_and_proxy_survives() {
        let w = World::new("panic", "");
        let mut child = w.proxy(&[]);
        faulted_requests_are_redacted(
            &w,
            &child,
            "panic",
            "Rust scan engine failed (panic); redacted with ai-dlp's built-in rules only",
        )
        .await;
        // Still serving, with the engine.
        let key = aws_key();
        let (status, _) = w
            .send(&child, true, "/after", &message_with(&key), &[])
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_redacted(&w, "/after", &key);
        assert!(!events_for(&w, "/after")[0].contains("Rust scan engine"));
        assert!(
            child.wait_exit(Duration::ZERO).is_none(),
            "the proxy exited"
        );
    }

    /// A crash the process cannot catch (abort) mid-scan: the body's fingerprint is left in
    /// `scan-in-progress`; restarted on the same state folder, the proxy gives that body,
    /// sent again, the last resort, with a note, every time it comes while it runs; the
    /// line goes once the last resort ends.
    #[tokio::test(flavor = "multi_thread")]
    async fn abort_mid_scan_restarts_and_resend_gets_last_resort() {
        let w = World::new("abort", "");
        let key = aws_key();
        let body = message_with(&format!("deploy with {key} today"));
        let abort = [("x-ai-dlp-test-fault", "abort")];
        {
            let mut child = w.proxy(&[]);
            let sent = w.send(&child, false, "/first", &body, &abort).await;
            assert!(sent.is_err(), "the abort answered: {sent:?}");
            let status = child.wait_exit(Duration::from_secs(10)).expect("it exits");
            assert!(!status.success());
        }
        assert!(
            w.upstream.requests().is_empty(),
            "nothing left before the abort"
        );
        let listed = w.in_progress();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert!(listed[0].len() == 64 && listed[0].bytes().all(|b| b.is_ascii_hexdigit()));
        let child = w.proxy(&[]);
        let (status, _) = w
            .send(&child, false, "/again", &body, &abort)
            .await
            .unwrap();
        assert_eq!(status, 200, "{}", child.log());
        assert_redacted(&w, "/again", &key);
        let events = events_for(&w, "/again");
        assert!(
            events[0].contains(
                "Rust scan engine failed (crash on an earlier try); redacted with ai-dlp's \
                 built-in rules only"
            ),
            "{}",
            events[0]
        );
        // A plain line again, for the next process: the body is never given to the engine again.
        let left = w.in_progress();
        assert!(left.len() == 1 && !left[0].contains(' '), "{left:?}");
        let (status, _) = w.send(&child, true, "/third", &body, &abort).await.unwrap();
        assert_eq!(status, 200);
        assert_redacted(&w, "/third", &key);
        assert!(events_for(&w, "/third")[0].contains("crash on an earlier try"));
        assert_eq!(w.in_progress(), left);
        // Another body is scanned by the engine as usual.
        let other = aws_key();
        let (status, _) = w
            .send(&child, false, "/other", &message_with(&other), &[])
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_redacted(&w, "/other", &other);
        assert!(!events_for(&w, "/other")[0].contains("Rust scan engine"));
    }

    /// Starts `body` with the `hang` fault on `child` at `path` and waits until its scan
    /// hangs on the engine's thread. The request never ends: the task is returned to be
    /// dropped once the proxy is gone.
    async fn hang_scan(
        w: &World,
        child: &Child,
        path: &str,
        body: &[u8],
    ) -> tokio::task::JoinHandle<Result<(u16, Vec<u8>), String>> {
        let sender = w.connect(child, true).await.unwrap();
        let (task_path, body) = (path.to_string(), body.to_vec());
        let task = tokio::spawn(async move {
            sender
                .send(&task_path, &body, &[("x-ai-dlp-test-fault", "hang")])
                .await
        });
        child
            .until_logged(&format!(
                "test harness: {HOST} {path}: hangs on the engine's thread"
            ))
            .await;
        task
    }

    #[cfg(unix)]
    /// A deliberate stop is not a crash: SIGTERM while a scan runs takes that scan's line
    /// out of `scan-in-progress` (keeping the line a real crash left before), so after the
    /// restart the same body gets the engine's full scan, and the start does not report it
    /// as in progress. A SIGKILL mid-scan still leaves its line: that body is a suspect.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_mid_scan_leaves_no_suspect_and_a_kill_does() {
        use std::os::unix::process::ExitStatusExt;
        let w = World::new("stop-mid-scan", "");
        let (killed_key, stopped_key) = (aws_key(), aws_key());
        let killed = message_with(&format!("deploy with {killed_key} today"));
        let stopped = message_with(&format!("deploy with {stopped_key} today"));
        // Killed mid-scan: the body's line stays.
        {
            let child = w.proxy(&[]);
            let task = hang_scan(&w, &child, "/killed", &killed).await;
            unsafe { libc::kill(child.proc.id() as i32, libc::SIGKILL) };
            drop(child);
            task.abort();
        }
        let after_kill = w.in_progress();
        assert_eq!(after_kill.len(), 1, "{after_kill:?}");
        // Stopped mid-scan: the line of its own scan goes, the killed one's stays.
        {
            let mut child = w.proxy(&[]);
            child
                .until_logged("1 scan(s) were in progress when the proxy last stopped")
                .await;
            let task = hang_scan(&w, &child, "/stopped", &stopped).await;
            assert_eq!(w.in_progress().len(), 2, "{:?}", w.in_progress());
            unsafe { libc::kill(child.proc.id() as i32, libc::SIGTERM) };
            let status = child.wait_exit(Duration::from_secs(10)).expect("stopped");
            assert_eq!(status.signal(), Some(libc::SIGTERM), "{}", child.log());
            task.abort();
        }
        assert_eq!(w.in_progress(), after_kill, "only the killed body's line");
        assert!(
            w.upstream.requests().is_empty(),
            "nothing left unscanned before the stop"
        );
        let child = w.proxy(&[]);
        child.until_logged(" running").await;
        assert!(
            child
                .log()
                .contains("1 scan(s) were in progress when the proxy last stopped"),
            "{}",
            child.log()
        );
        // The stopped body: the engine's scan, no crash note.
        let (status, _) = w
            .send(&child, true, "/stopped-again", &stopped, &[])
            .await
            .unwrap();
        assert_eq!(status, 200, "{}", child.log());
        assert_redacted(&w, "/stopped-again", &stopped_key);
        let events = events_for(&w, "/stopped-again");
        assert_eq!(events.len(), 1, "{events:?}");
        assert!(!events[0].contains("Rust scan engine"), "{}", events[0]);
        // The killed body: a suspect, the last resort.
        let (status, _) = w
            .send(&child, true, "/killed-again", &killed, &[])
            .await
            .unwrap();
        assert_eq!(status, 200, "{}", child.log());
        assert_redacted(&w, "/killed-again", &killed_key);
        assert!(
            events_for(&w, "/killed-again")[0].contains("crash on an earlier try"),
            "{:?}",
            events_for(&w, "/killed-again")
        );
    }

    /// A body that takes the proxy down in the engine, then again in its last resort
    /// (`abort-last-resort`): after the second restart it gets the removal note, with
    /// nothing decoded or scanned, and the proxy stays up.
    #[tokio::test(flavor = "multi_thread")]
    async fn abort_in_the_last_resort_too_gets_the_note_and_no_loop() {
        let w = World::new("abort-twice", "");
        let key = aws_key();
        let body = message_with(&format!("deploy with {key} today"));
        let abort = [("x-ai-dlp-test-fault", "abort-last-resort")];
        for (i, path) in ["/first", "/second"].into_iter().enumerate() {
            let mut child = w.proxy(&[]);
            let sent = w.send(&child, false, path, &body, &abort).await;
            assert!(sent.is_err(), "{path}: the abort answered: {sent:?}");
            let status = child.wait_exit(Duration::from_secs(10)).expect("it exits");
            assert!(!status.success());
            let listed = w.in_progress();
            assert_eq!(listed.len(), 1, "{listed:?}");
            assert_eq!(listed[0].ends_with(" last-resort"), i == 1, "{listed:?}");
        }
        assert!(w.upstream.requests().is_empty());
        let mut child = w.proxy(&[]);
        for path in ["/third", "/fourth"] {
            let (status, _) = w.send(&child, true, path, &body, &abort).await.unwrap();
            assert_eq!(status, 200, "{}", child.log());
            let got: Vec<_> = w
                .upstream
                .requests()
                .into_iter()
                .filter(|r| r.path == path)
                .collect();
            assert_eq!(
                got[0].body,
                b"[REDACTED: request content removed by ai-dlp, it could not be scanned]"
            );
            assert!(
                events_for(&w, path)[0].contains(DOOMED),
                "{:?}",
                events_for(&w, path)
            );
        }
        // The line stays, for the next start too; the proxy is up and scans other bodies.
        assert_eq!(w.in_progress().len(), 1);
        let other = aws_key();
        let (status, _) = w
            .send(&child, true, "/other", &message_with(&other), &[])
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_redacted(&w, "/other", &other);
        assert!(child.wait_exit(Duration::ZERO).is_none(), "{}", child.log());
    }

    /// The note of a body whose last resort took the process down.
    const DOOMED: &str = "the proxy stopped while this request body was in its last resort: \
                          content removed, not scanned";

    /// The body nothing could scan.
    const UNSCANNABLE: &[u8] =
        b"[REDACTED: request content removed by ai-dlp, it could not be scanned]";

    /// A request whose scan hit the deadline gets the last resort, and what that managed
    /// depends on the machine's load (it has a 2 s bound of its own): `path` has one event
    /// whose one note is `why` followed by "redacted with ai-dlp's built-in rules only"
    /// (and then its body has a marker and not `key`), or by a removal note (and then its
    /// body is exactly [`UNSCANNABLE`]). Either way `key` never leaves.
    fn assert_deadline_outcome(w: &World, path: &str, key: &str, why: &str) {
        let events = events_for(w, path);
        assert_eq!(events.len(), 1, "{path}: {events:?}");
        let note = |what: &str| format!("\"notes\": [\"{why}; {what}\"]");
        let redacted = events[0].contains(&note("redacted with ai-dlp's built-in rules only"));
        let removed = [
            "the built-in rules did not answer in time: content removed, not scanned",
            "no thread was free for the built-in rules: content removed, not scanned",
        ]
        .iter()
        .any(|what| events[0].contains(&note(what)));
        assert!(redacted || removed, "{path}: {}", events[0]);
        match redacted {
            true => assert_redacted(w, path, key),
            false => assert_eq!(bodies_at(w, path), vec![UNSCANNABLE.to_vec()], "{path}"),
        }
        assert!(
            bodies_at(w, path)
                .iter()
                .all(|b| !contains(b, key.as_bytes())),
            "{path}: the key left"
        );
    }

    /// The bodies the upstream got at `path`.
    fn bodies_at(w: &World, path: &str) -> Vec<Vec<u8>> {
        w.upstream
            .requests()
            .into_iter()
            .filter(|r| r.path == path)
            .map(|r| r.body)
            .collect()
    }

    /// A body that the deadline (2 s) sends to the last resort, which then takes the
    /// process down: the body's line says `last-resort`, so after the restart it gets the
    /// removal note with nothing decoded or scanned, and the proxy stays up. (Before, the
    /// deadline's last resort was not listed: the restarted proxy ran the last resort again
    /// and went down a second time, and a third.)
    #[tokio::test(flavor = "multi_thread")]
    async fn a_crash_in_the_last_resort_after_the_deadline_dooms_the_body() {
        let w = World::new("deadline-abort", "");
        let env = [("AIDLP_TEST_WORKER_TIMEOUT", "2")];
        let key = aws_key();
        let body = message_with(&format!("deploy with {key} today"));
        let fault = [("x-ai-dlp-test-fault", "hang-abort-last-resort")];
        {
            let mut child = w.proxy(&env);
            let sent = w.send(&child, true, "/first", &body, &fault).await;
            assert!(sent.is_err(), "the abort answered: {sent:?}");
            let status = child.wait_exit(Duration::from_secs(20)).expect("it exits");
            assert!(!status.success());
        }
        let listed = w.in_progress();
        assert!(
            listed.iter().any(|l| l.ends_with(" last-resort")),
            "{listed:?}"
        );
        let mut child = w.proxy(&env);
        let (status, _) = w.send(&child, true, "/again", &body, &fault).await.unwrap();
        assert_eq!(status, 200, "{}", child.log());
        assert_eq!(bodies_at(&w, "/again"), vec![UNSCANNABLE.to_vec()]);
        let events = events_for(&w, "/again");
        assert_eq!(events.len(), 1, "{events:?}");
        assert!(events[0].contains(DOOMED), "{}", events[0]);
        assert!(child.wait_exit(Duration::ZERO).is_none(), "{}", child.log());
        assert!(
            w.upstream
                .requests()
                .iter()
                .all(|r| !contains(&r.body, key.as_bytes()))
        );
    }

    /// A last resort that never ends (after the deadline, 2 s) is bounded too: the request
    /// gets the "could not be scanned" note once the last resort has had 2 s, with one event
    /// saying so. (Before, it waited for ever.)
    #[tokio::test(flavor = "multi_thread")]
    async fn a_hung_last_resort_is_bounded() {
        let w = World::new("lr-hang", "");
        let child = w.proxy(&[("AIDLP_TEST_WORKER_TIMEOUT", "2")]);
        let key = aws_key();
        let started = Instant::now();
        let sent = tokio::time::timeout(
            Duration::from_secs(30),
            w.send(
                &child,
                true,
                "/lr-hang",
                &message_with(&format!("deploy with {key} today")),
                &[("x-ai-dlp-test-fault", "hang-last-resort")],
            ),
        )
        .await
        .expect("answered within 30 s");
        let (status, _) = sent.unwrap();
        assert_eq!(status, 200, "{}", child.log());
        assert!(started.elapsed() >= Duration::from_secs(4));
        assert_eq!(bodies_at(&w, "/lr-hang"), vec![UNSCANNABLE.to_vec()]);
        let events = events_for(&w, "/lr-hang");
        assert_eq!(events.len(), 1, "{events:?}");
        assert!(
            events[0].contains(
                "\"notes\": [\"Rust scan engine did not answer in 2 s and no other scan ended \
                 (hung); the built-in rules did not answer in time: content removed, not \
                 scanned\"]"
            ),
            "{}",
            events[0]
        );
        assert!(events[0].contains("\"unscannable\": 1"), "{}", events[0]);
    }

    /// Three requests whose last resort never ends, on a pool of two threads: the third
    /// waits for a thread. The watchdog sees it wait with no last resort ending for its
    /// window (2 s): the pool is stuck. Each request gets the "could not be scanned" note
    /// with one event, and the proxy exits to be restarted. (Before, the third waited for
    /// ever, and the watchdog did not see it.)
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stuck_last_resort_pool_is_watched() {
        let w = World::new("lr-stuck", "");
        let mut child = w.proxy(&[("AIDLP_TEST_WORKER_TIMEOUT", "2")]);
        let sender = std::sync::Arc::new(w.connect(&child, true).await.unwrap());
        let mut sends = Vec::new();
        for i in 0..3 {
            let sender = sender.clone();
            let body = message_with(&format!("deploy with {} today", aws_key()));
            sends.push(tokio::spawn(async move {
                tokio::time::timeout(
                    Duration::from_secs(30),
                    sender.send(
                        &format!("/stuck-{i}"),
                        &body,
                        &[("x-ai-dlp-test-fault", "hang-last-resort")],
                    ),
                )
                .await
            }));
        }
        for s in sends {
            let (status, _) = s.await.unwrap().expect("answered within 30 s").unwrap();
            assert_eq!(status, 200, "{}", child.log());
        }
        let mut notes = Vec::new();
        for i in 0..3 {
            let path = format!("/stuck-{i}");
            assert_eq!(bodies_at(&w, &path), vec![UNSCANNABLE.to_vec()], "{path}");
            let events = events_for(&w, &path);
            assert_eq!(events.len(), 1, "{path}: {events:?}");
            assert!(
                events[0].contains("content removed, not scanned"),
                "{}",
                events[0]
            );
            notes.push(events[0].clone());
        }
        assert!(
            notes
                .iter()
                .any(|e| e.contains("no thread was free for the built-in rules")),
            "{notes:?}"
        );
        let status = child
            .wait_exit(Duration::from_secs(30))
            .expect("the proxy exits");
        assert_eq!(status.code(), Some(1), "{}", child.log());
        assert!(
            child
                .log()
                .contains("the last resort did not answer in 2 s: none finished in 2 s while"),
            "{}",
            child.log()
        );
    }

    /// A scan past the deadline (shortened to 2 s) gets the last resort; with no other
    /// scan waiting, the watchdog leaves the proxy running.
    #[tokio::test(flavor = "multi_thread")]
    async fn hang_hits_deadline() {
        let w = World::new("hang", "");
        let mut child = w.proxy(&[("AIDLP_TEST_WORKER_TIMEOUT", "2")]);
        let key = aws_key();
        let started = Instant::now();
        let (status, _) = w
            .send(
                &child,
                true,
                "/hang",
                &message_with(&format!("deploy with {key} today")),
                &[("x-ai-dlp-test-fault", "hang")],
            )
            .await
            .unwrap();
        let took = started.elapsed();
        assert_eq!(status, 200, "{}", child.log());
        assert!(took >= Duration::from_secs(2), "{took:?}");
        assert!(took < Duration::from_secs(20), "{took:?}");
        assert_deadline_outcome(
            &w,
            "/hang",
            &key,
            "Rust scan engine did not answer in 2 s and no other scan ended (hung)",
        );
        // Nothing waits behind the hung scan: the proxy goes on, and scans.
        std::thread::sleep(Duration::from_secs(5));
        assert!(child.wait_exit(Duration::ZERO).is_none(), "{}", child.log());
        let other = aws_key();
        let (status, _) = w
            .send(&child, true, "/after", &message_with(&other), &[])
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_redacted(&w, "/after", &other);
    }

    /// A scan past the deadline while other scans end: 0.6.0's busy note.
    #[tokio::test(flavor = "multi_thread")]
    async fn deadline_while_others_finish_is_busy() {
        let w = World::new("busy", "");
        let child = w.proxy(&[("AIDLP_TEST_WORKER_TIMEOUT", "3")]);
        let key = aws_key();
        let slow = w.connect(&child, true).await.unwrap();
        let body = message_with(&format!("deploy with {key} today"));
        let hang = tokio::spawn(async move {
            slow.send("/slow", &body, &[("x-ai-dlp-test-fault", "hang")])
                .await
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        let other = aws_key();
        let (status, _) = w
            .send(&child, true, "/quick", &message_with(&other), &[])
            .await
            .unwrap();
        assert_eq!(status, 200);
        let (status, _) = hang.await.unwrap().unwrap();
        assert_eq!(status, 200, "{}", child.log());
        assert_deadline_outcome(
            &w,
            "/slow",
            &key,
            "Rust scan engine did not answer in 3 s while busy",
        );
    }

    /// 20 MB of JSON text holding `key` at its start, middle and end.
    fn big_body(key: &str, mb: usize) -> Vec<u8> {
        let filler = "lorem ipsum dolor sit amet consectetur ".repeat(mb * 1024 * 1024 / 40 / 2);
        message_with(&format!("{key} {filler} {key} {filler} {key}"))
    }

    /// 8 bodies of 20 MB under `scan-memory = 64M`: each costs more than the whole budget,
    /// so they run one at a time. All of them wait their turn and all leave redacted.
    #[tokio::test(flavor = "multi_thread")]
    async fn overload_queues_and_redacts_all() {
        let w = World::new("overload", "scan-memory = 64M\n");
        let child = w.proxy(&[]);
        let mut sends = Vec::new();
        let mut keys = Vec::new();
        for i in 0..8 {
            let key = aws_key();
            let body = big_body(&key, 20);
            keys.push(key);
            let sender = w.connect(&child, i % 2 == 0).await.unwrap();
            sends.push(tokio::spawn(async move {
                sender.send(&format!("/big-{i}"), &body, &[]).await
            }));
        }
        for s in sends {
            let (status, _) = s.await.unwrap().unwrap();
            assert_eq!(status, 200, "{}", child.log());
        }
        for (i, key) in keys.iter().enumerate() {
            let path = format!("/big-{i}");
            let got: Vec<_> = w
                .upstream
                .requests()
                .into_iter()
                .filter(|r| r.path == path)
                .collect();
            assert_eq!(got.len(), 1);
            assert!(
                !contains(&got[0].body, key.as_bytes()),
                "{path}: the key left"
            );
            assert!(got[0].body.len() > 19 << 20);
        }
        assert!(
            !w.events().iter().any(|e| e.contains("Rust scan engine")),
            "every body went through the engine"
        );
    }

    /// 24 uploads of 16 MB at once, on 24 connections (h1 and h2), under the smallest
    /// `scan-memory` (64M), while one scan holds the only engine thread for 15 s: the
    /// waiting bodies are read under the budget (each frame's bytes are taken from it before
    /// the next is read), so the proxy holds far less than the 384 MB they add up to while
    /// they wait. Then every one is scanned and arrives redacted.
    #[cfg_attr(not(target_os = "linux"), ignore = "reads /proc")]
    #[tokio::test(flavor = "multi_thread")]
    async fn waiting_uploads_are_read_within_the_budget() {
        const N: usize = 24;
        const MB: usize = 16;
        let w = World::new("uploads", "scan-memory = 64M\nscan-workers = 1\n");
        let child = w.proxy(&[]);
        let first = w.connect(&child, true).await.unwrap();
        let sleeping = tokio::spawn(async move {
            first
                .send(
                    "/sleep",
                    &message_with("hold on"),
                    &[("x-ai-dlp-test-fault", "sleep")],
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        let before = child.rss();
        let key = aws_key();
        let body = hyper::body::Bytes::from(big_body(&key, MB));
        let mut sends = Vec::new();
        for i in 0..N {
            let sender = w.connect(&child, i % 2 == 0).await.unwrap();
            let body = body.clone();
            sends.push(tokio::spawn(async move {
                sender.send_bytes(&format!("/up-{i}"), body, &[]).await
            }));
        }
        let mut most = before;
        while !sleeping.is_finished() {
            most = most.max(child.rss());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let (status, _) = sleeping.await.unwrap().unwrap();
        assert_eq!(status, 200, "{}", child.log());
        for s in sends {
            let (status, _) = s.await.unwrap().unwrap();
            assert_eq!(status, 200, "{}", child.log());
        }
        let grew = most.saturating_sub(before);
        eprintln!(
            "RSS grew by {} MB while {N} uploads of {MB} MB waited",
            grew >> 20
        );
        let got = w.upstream.requests();
        for i in 0..N {
            let path = format!("/up-{i}");
            let mine: Vec<_> = got.iter().filter(|r| r.path == path).collect();
            assert_eq!(mine.len(), 1, "{path}");
            assert!(
                !contains(&mine[0].body, key.as_bytes()),
                "{path}: the key left"
            );
            assert!(contains(&mine[0].body, &marker()), "{path}: no marker");
        }
        assert!(
            grew < ((N * MB) << 20) / 2,
            "RSS grew by {} MB while the uploads waited: they were read all at once",
            grew >> 20
        );
    }

    /// How long the uploads of the two tests below may take, all of them: about a minute
    /// each in a debug build, run alone; under the 600 s idle bound, so a stall fails here.
    const UPLOADS_BOUND: Duration = Duration::from_secs(420);

    /// Sends `body` to `/<name>-<i>` on each sender at once; every upload must be answered
    /// 200 within UPLOADS_BOUND, and arrive once, redacted (`key` gone, a marker in).
    async fn uploads_arrive_redacted(
        w: &World,
        child: &Child,
        senders: Vec<std::sync::Arc<Sender>>,
        name: &str,
        body: hyper::body::Bytes,
        key: &str,
    ) {
        let mut sends = Vec::new();
        for (i, sender) in senders.into_iter().enumerate() {
            let (path, body) = (format!("/{name}-{i}"), body.clone());
            sends.push(tokio::spawn(async move {
                sender.send_bytes(&path, body, &[]).await
            }));
        }
        let n = sends.len();
        let all = tokio::time::timeout(UPLOADS_BOUND, async {
            let mut out = Vec::new();
            for s in sends {
                out.push(s.await.unwrap());
            }
            out
        })
        .await
        .unwrap_or_else(|_| panic!("the uploads did not all finish in {UPLOADS_BOUND:?}"));
        for (i, sent) in all.into_iter().enumerate() {
            let (status, _) = sent.unwrap_or_else(|e| panic!("upload {i}: {e}"));
            assert_eq!(status, 200, "upload {i}: {}", child.log());
        }
        let got = w.upstream.requests();
        for i in 0..n {
            let path = format!("/{name}-{i}");
            let mine: Vec<_> = got.iter().filter(|r| r.path == path).collect();
            assert_eq!(mine.len(), 1, "{path}");
            assert!(
                !contains(&mine[0].body, key.as_bytes()),
                "{path}: the key left"
            );
            assert!(contains(&mine[0].body, &marker()), "{path}: no marker");
        }
    }

    /// Four 40 MB uploads multiplexed on one h2 connection, under scan-memory 64M: they fill
    /// the budget part-read. The reader whose turn it is must still get its frames: the
    /// streams that wait for room must not hold the connection's whole flow-control window.
    /// (Before, they did: all four stalled at about 17 MB, and failed after 600 s.)
    #[tokio::test(flavor = "multi_thread")]
    async fn four_large_uploads_on_one_h2_connection_finish() {
        let w = World::new("h2-four", "scan-memory = 64M\n");
        let child = w.proxy(&[]);
        let key = aws_key();
        let body = hyper::body::Bytes::from(big_body(&key, 40));
        let sender = std::sync::Arc::new(w.connect(&child, true).await.unwrap());
        let senders = vec![sender; 4];
        uploads_arrive_redacted(&w, &child, senders, "h2-four", body, &key).await;
    }

    /// A client trickling its body at 2 KB/s comes first, then three 40 MB uploads on other
    /// connections fill scan-memory 64M part-read. Their reading must not hinge on the
    /// trickler: turns pass on. (Before, only the oldest reader, the trickler, could go on,
    /// and the three stalled.)
    #[tokio::test(flavor = "multi_thread")]
    async fn a_trickling_upload_does_not_hold_up_the_others() {
        use tokio::io::AsyncWriteExt;
        let w = World::new("trickle", "scan-memory = 64M\n");
        let child = w.proxy(&[]);
        let mut slow = w.tls(&child, false).await.unwrap();
        let trickle = tokio::spawn(async move {
            let head = format!(
                "POST /trickle HTTP/1.1\r\nhost: {HOST}\r\ncontent-type: application/json\r\n\
                 content-length: 10000000\r\n\r\n"
            );
            slow.write_all(head.as_bytes()).await.unwrap();
            let chunk = vec![b'a'; 2048];
            loop {
                if slow.write_all(&chunk).await.is_err() {
                    return;
                }
                let _ = slow.flush().await;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        tokio::time::sleep(Duration::from_secs(2)).await;
        let key = aws_key();
        let body = hyper::body::Bytes::from(big_body(&key, 40));
        let mut senders = Vec::new();
        for i in 0..3 {
            senders.push(std::sync::Arc::new(
                w.connect(&child, i % 2 == 0).await.unwrap(),
            ));
        }
        uploads_arrive_redacted(&w, &child, senders, "big", body, &key).await;
        trickle.abort();
    }

    /// A small gzip body that decodes past the decoding limit (scan-memory 64M: 12 MiB) is
    /// replaced by the removal note, not decoded whole and not refused.
    #[tokio::test(flavor = "multi_thread")]
    async fn decompression_bomb_is_replaced_by_the_note() {
        use std::io::Write;
        let w = World::new("bomb", "scan-memory = 64M\n");
        let child = w.proxy(&[]);
        let key = aws_key();
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        e.write_all(format!("{{\"messages\":[{{\"role\":\"user\",\"content\":\"{key} ").as_bytes())
            .unwrap();
        let zeros = vec![b' '; 1 << 20];
        for _ in 0..200 {
            e.write_all(&zeros).unwrap();
        }
        e.write_all(b"\"}]}").unwrap();
        let bomb = e.finish().unwrap();
        assert!(bomb.len() < 1 << 20, "{}", bomb.len());
        let (status, _) = w
            .send(
                &child,
                true,
                "/bomb",
                &bomb,
                &[("content-encoding", "gzip")],
            )
            .await
            .unwrap();
        assert_eq!(status, 200, "{}", child.log());
        let got = w.upstream.requests();
        assert_eq!(got.len(), 1);
        assert_eq!(
            got[0].body,
            b"[REDACTED: request content removed by ai-dlp, it could not be scanned]"
        );
        assert_eq!(got[0].content_encoding, None);
        let events = events_for(&w, "/bomb");
        assert!(
            events[0].contains("content-encoding decodes to more than 12 MiB"),
            "{}",
            events[0]
        );
    }

    /// scan-memory changes while the proxy runs: the next content-encoded body is decoded
    /// under the new decoding limit. A gzip body that decodes to 16 MB is past the limit at
    /// 64M (12 MiB: the removal note) and within it at 256M (51 MiB: decoded, scanned and
    /// re-encoded). (Before, the limit came from the settings the engine last had, which a
    /// request applied only after its body was decoded.)
    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_scan_memory_applies_to_the_next_decoding() {
        use std::io::{Read, Write};
        let w = World::new("limits", "scan-memory = 64M\n");
        let child = w.proxy(&[]);
        let key = aws_key();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&big_body(&key, 16)).unwrap();
        let gz = gz.finish().unwrap();
        let gzip = [("content-encoding", "gzip")];
        let (status, _) = w.send(&child, true, "/before", &gz, &gzip).await.unwrap();
        assert_eq!(status, 200, "{}", child.log());
        assert_eq!(bodies_at(&w, "/before"), vec![UNSCANNABLE.to_vec()]);

        let options = w.dir.join("options.conf");
        std::fs::write(&options, "scan-memory = 256M\n").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&options)
            .and_then(|f| f.set_modified(std::time::SystemTime::now() + Duration::from_secs(2)))
            .unwrap();
        let (status, _) = w.send(&child, true, "/after", &gz, &gzip).await.unwrap();
        assert_eq!(status, 200, "{}", child.log());
        let got = bodies_at(&w, "/after");
        assert_eq!(got.len(), 1);
        let mut decoded = Vec::new();
        flate2::read::MultiGzDecoder::new(&got[0][..])
            .read_to_end(&mut decoded)
            .expect("re-encoded as gzip, not the removal note");
        assert!(!contains(&decoded, key.as_bytes()), "the key left");
        assert!(contains(&decoded, &marker()), "no marker");
        assert!(decoded.len() > 15 << 20);
    }

    /// A request that waits for admission holds no thread: 600 of them queued behind one
    /// scan that fills the budget (a hang, so it never ends) leave the thread count where
    /// it was.
    #[cfg_attr(not(target_os = "linux"), ignore = "reads /proc")]
    #[tokio::test(flavor = "multi_thread")]
    async fn waiting_requests_hold_no_blocking_thread() {
        let w = World::new("threads", "scan-memory = 64M\nscan-workers = 1\n");
        let child = w.proxy(&[("AIDLP_TEST_WORKER_TIMEOUT", "300")]);
        let hung = w.connect(&child, true).await.unwrap();
        let big = big_body(&aws_key(), 14);
        let hang = tokio::spawn(async move {
            hung.send("/hung", &big, &[("x-ai-dlp-test-fault", "hang")])
                .await
        });
        tokio::time::sleep(Duration::from_secs(2)).await;
        let before = child.threads();
        let mut waiting = Vec::new();
        for c in 0..6 {
            let sender = std::sync::Arc::new(w.connect(&child, true).await.unwrap());
            for i in 0..100 {
                let sender = sender.clone();
                let body = message_with(&format!("request {c}-{i} with {}", aws_key()));
                waiting.push(tokio::spawn(async move {
                    sender.send(&format!("/w-{c}-{i}"), &body, &[]).await
                }));
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let after = child.threads();
        eprintln!("threads: {before} before, {after} with 600 requests waiting");
        assert!(w.upstream.requests().is_empty(), "nothing is admitted");
        assert!(waiting.iter().all(|t| !t.is_finished()), "all 600 wait");
        assert!(
            after <= before + 8,
            "threads went from {before} to {after} with 600 requests waiting"
        );
        hang.abort();
        for t in waiting {
            t.abort();
        }
    }

    /// The watchdog: no scan finishes for the whole window (2 s) while scans wait, for
    /// admission and in the engine's own pool. A scan hangs on one of the engine's two
    /// threads; a gzip body, admitted here (its encoded size is small), waits in the
    /// engine's pool for room for its decoded size; three more wait for admission. Every
    /// request gets the last resort with the hung note, exactly one event each, and the
    /// proxy exits non-zero so its service restarts it. The crash guard keeps the line of
    /// the scan that ran (the hung body) and forgets the one that never started.
    ///
    /// Each step waits for the state the last one made, never for time to pass (a loaded
    /// machine delays an upload by seconds): the connections are open first; the gzip body
    /// is sent once the hung scan holds its engine thread (the harness's `hangs` line), and
    /// the three once the gzip body is in the engine (its `report` line), so none of them
    /// is scanned, and no scan ends, before the watchdog has its say. The hung body uses
    /// `hang-first-pass`: it hangs at its first engine call (the OCR first pass when
    /// tesseract is installed), so the hang begins before any deadline can pass however
    /// slow the machine is. This test is also the one that reaches the first pass's
    /// deadline path; the other hang tests hang at the scan and reach the scan's.
    #[tokio::test(flavor = "multi_thread")]
    async fn watchdog_exits_when_no_scan_finishes() {
        use std::io::Write;
        let w = World::new("watchdog", "scan-memory = 64M\nscan-workers = 2\n");
        let mut child = w.proxy(&[("AIDLP_TEST_WORKER_TIMEOUT", "2")]);
        let hung = w.connect(&child, true).await.unwrap();
        let queued = w.connect(&child, true).await.unwrap();
        let sender = std::sync::Arc::new(w.connect(&child, true).await.unwrap());
        let hung_body = big_body(&aws_key(), 8);
        let sent = hung_body.clone();
        let hang = tokio::spawn(async move {
            hung.send(
                "/hung",
                &sent,
                &[("x-ai-dlp-test-fault", "hang-first-pass")],
            )
            .await
        });
        child
            .until_logged(&format!(
                "test harness: {HOST} /hung: hangs on the engine's thread"
            ))
            .await;
        let queued_key = aws_key();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&big_body(&queued_key, 10)).unwrap();
        let gz = gz.finish().unwrap();
        let in_engine = tokio::spawn(async move {
            queued
                .send(
                    "/queued",
                    &gz,
                    &[
                        ("content-encoding", "gzip"),
                        ("x-ai-dlp-test-fault", "report"),
                    ],
                )
                .await
        });
        child
            .until_logged(&format!(
                "test harness: {HOST} /queued: handed to the engine"
            ))
            .await;
        let mut waiting = Vec::new();
        let mut keys = Vec::new();
        for i in 0..3 {
            let key = aws_key();
            let body = message_with(&format!("deploy with {key} today"));
            keys.push(key);
            let sender = sender.clone();
            waiting.push(tokio::spawn(async move {
                sender.send(&format!("/wait-{i}"), &body, &[]).await
            }));
        }
        for t in waiting.into_iter().chain([hang, in_engine]) {
            let (status, _) = t.await.unwrap().unwrap();
            assert_eq!(status, 200, "{}", child.log());
        }
        assert!(
            w.upstream
                .requests()
                .iter()
                .all(|r| !contains(&r.body, queued_key.as_bytes())),
            "the queued body's key left"
        );
        // Every request gets the hung note, whatever the load: the engine's answer was
        // never the cause (nothing finished). What the last resort then managed varies
        // with the machine's load, not with the proxy: it redacts the body (an idle
        // machine), or misses its own 2 s bound or finds no thread free for the bodies
        // of many MB (a loaded one), and the body is the "could not be scanned" note.
        // Both are right, and neither lets a key through: each is checked on the wire.
        let hung_note = "Rust scan engine did not answer in 2 s and no other scan ended (hung)";
        let redacted = "redacted with ai-dlp's built-in rules only";
        let removed = [
            "the built-in rules did not answer in time: content removed, not scanned",
            "no thread was free for the built-in rules: content removed, not scanned",
        ];
        let paths = [
            ("/hung", None),
            ("/queued", Some(queued_key.as_str())),
            ("/wait-0", Some(keys[0].as_str())),
            ("/wait-1", Some(keys[1].as_str())),
            ("/wait-2", Some(keys[2].as_str())),
        ];
        for (path, key) in paths {
            let events = events_for(&w, path);
            assert_eq!(events.len(), 1, "{path}: {events:?}");
            let note = |what: &str| format!("\"notes\": [\"{hung_note}; {what}\"]");
            let outcome = if events[0].contains(&note(redacted)) {
                "redacted"
            } else if removed.iter().any(|what| events[0].contains(&note(what))) {
                "removed"
            } else {
                panic!(
                    "{path}: not the hung note with a last-resort outcome: {}",
                    events[0]
                )
            };
            // What the upstream got, decoded (the queued body is gzip, and what a
            // redaction leaves of it is compressed again).
            let got: Vec<_> = w
                .upstream
                .requests()
                .into_iter()
                .filter(|r| r.path == path)
                .map(|r| match r.content_encoding.as_deref() {
                    Some("gzip") => {
                        let mut out = Vec::new();
                        std::io::Read::read_to_end(
                            &mut flate2::read::GzDecoder::new(&r.body[..]),
                            &mut out,
                        )
                        .unwrap_or_else(|e| panic!("{path}: not gzip: {e}"));
                        out
                    }
                    _ => r.body,
                })
                .collect();
            assert!(got.len() <= 1, "{path}: {} requests", got.len());
            if outcome == "removed" {
                // The note stands in for the body: nothing of it leaves.
                assert_eq!(got, vec![UNSCANNABLE.to_vec()], "{path}");
            } else {
                assert!(
                    got.iter().all(|b| contains(b, &marker())),
                    "{path}: redacted, with no marker"
                );
            }
            if let Some(key) = key {
                assert!(
                    got.iter().all(|b| !contains(b, key.as_bytes())),
                    "{path}: the key left"
                );
            }
        }
        for path in ["/wait-0", "/wait-1", "/wait-2"] {
            assert_eq!(bodies_at(&w, path).len(), 1, "{path} was answered");
        }
        let status = child
            .wait_exit(Duration::from_secs(30))
            .expect("the proxy exits");
        assert_eq!(status.code(), Some(1), "{}", child.log());
        assert!(
            child.log().contains("no scan finished in 2 s while"),
            "{}",
            child.log()
        );
        let key = std::fs::read(w.dir.join("marker.key")).unwrap();
        // The scans that ran: the hung body is remembered, and no other scan is (the
        // queued ones never started). A body whose last resort was still running when
        // the process exited (a loaded machine: its 2 s deadline, then its slow last
        // resort) is listed as `last-resort`, which the guard keeps on purpose.
        let hung_line = aidlp_scan::marker::fingerprint(&key, &hung_body);
        let listed = w.in_progress();
        assert!(
            listed.contains(&hung_line),
            "the hung body is remembered: {listed:?}: {}",
            child.log()
        );
        assert!(
            listed
                .iter()
                .all(|l| *l == hung_line || l.ends_with(" last-resort")),
            "only the hung body, and bodies in their last resort, are remembered: \
             {listed:?}: {}",
            child.log()
        );
        assert!(
            child
                .log()
                .contains("1 scan(s) still queued in the engine were never started"),
            "the gzip body did not wait in the engine's pool: {}",
            child.log()
        );
    }

    /// The engine fails, and so does the last resort: the body is the "could not be
    /// scanned" note, and the one note says so. (Before, it said the body was "redacted
    /// with ai-dlp's built-in rules only".)
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_last_resort_says_the_content_was_removed() {
        let w = World::new("lr-fail", "");
        let child = w.proxy(&[]);
        let key = aws_key();
        let (status, _) = w
            .send(
                &child,
                true,
                "/lr-fail",
                &message_with(&format!("deploy with {key} today")),
                &[("x-ai-dlp-test-fault", "fail-last-resort")],
            )
            .await
            .unwrap();
        assert_eq!(status, 200, "{}", child.log());
        assert_eq!(bodies_at(&w, "/lr-fail"), vec![UNSCANNABLE.to_vec()]);
        let events = events_for(&w, "/lr-fail");
        assert_eq!(events.len(), 1, "{events:?}");
        assert!(
            events[0].contains(
                "\"notes\": [\"Rust scan engine failed (error); the built-in rules failed too: \
                 content removed, not scanned\"]"
            ),
            "{}",
            events[0]
        );
    }

    /// A declined body whose sweep runs without gitleaks (the command is missing): its event
    /// has one note, which says gitleaks failed. (Before, a second note.)
    #[tokio::test(flavor = "multi_thread")]
    async fn a_declined_body_gets_one_note_when_gitleaks_fails() {
        let w = World::new("declined-gitleaks", "");
        let missing = w.dir.join("no-such-gitleaks");
        let child = w.proxy(&[("AI_DLP_GITLEAKS", missing.to_str().unwrap())]);
        let key = aws_key();
        let (status, _) = w
            .send(
                &child,
                true,
                "/declined",
                &message_with(&format!("deploy with {key} today")),
                &[("x-ai-dlp-test-fault", "decline")],
            )
            .await
            .unwrap();
        assert_eq!(status, 200, "{}", child.log());
        assert_redacted(&w, "/declined", &key);
        let events = events_for(&w, "/declined");
        assert_eq!(events.len(), 1, "{events:?}");
        let notes = events[0]
            .split("\"notes\": [")
            .nth(1)
            .and_then(|rest| rest.split(']').next())
            .unwrap_or_default();
        assert!(
            notes.starts_with(
                "\"Rust scan engine declined (test fault); scanned in every readable form with \
                 all rules; gitleaks failed ("
            ),
            "{}",
            events[0]
        );
        assert!(
            !notes.contains("\", \""),
            "one note per event: {}",
            events[0]
        );
    }

    /// The fault names the test harness reads, and nothing else.
    #[test]
    fn fault_header_names() {
        for name in [
            "decline",
            "fail",
            "panic",
            "sleep",
            "hang",
            "hang-first-pass",
            "abort",
            "abort-last-resort",
            "hang-last-resort",
            "hang-abort-last-resort",
            "fail-last-resort",
            "report",
        ] {
            assert_eq!(proxy::test_fault(name.as_bytes()), Some(name));
        }
        for other in [&b""[..], b"x", b"Decline", b"panic "] {
            assert_eq!(proxy::test_fault(other), None);
        }
    }
}

/// Account attribution (phase 3, Task 1): the event names the sending port exactly when the
/// request is the installer's (`AI_DLP_REQUESTS_UID`, with copies kept). Through the CONNECT
/// front-end the client's socket points at the proxy, so the real socket tables cannot give
/// a uid; the proxy reads synthetic ones (`AIDLP_TEST_PROC_NET`, test harness builds only)
/// that map the test's socket to a chosen uid.
#[cfg(feature = "test-harness")]
mod account {
    use super::harness::*;
    use std::net::SocketAddr;

    /// `/proc/net/tcp` text with one established row for `local` -> `remote` owned by `uid`.
    fn table(local: SocketAddr, remote: SocketAddr, uid: u32) -> String {
        let hex = |a: SocketAddr| {
            let std::net::IpAddr::V4(ip) = a.ip() else {
                panic!("IPv4 only")
            };
            format!("{:08X}:{:04X}", u32::from_le_bytes(ip.octets()), a.port())
        };
        format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  \
             timeout inode\n   0: {} {} 01 00000000:00000000 00:00000000 00000000  {uid}        \
             0 4242 1 0000000000000000 100 0 0 10 0\n",
            hex(local),
            hex(remote)
        )
    }

    /// The folder `AIDLP_TEST_PROC_NET` names.
    fn proc_net(w: &World) -> std::path::PathBuf {
        let dir = w.dir.join("proc-net");
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn set_row(w: &World, local: SocketAddr, uid: Option<u32>) {
        let text = match uid {
            Some(uid) => table(local, w.upstream.addr, uid),
            None => table("127.0.0.1:1".parse().unwrap(), w.upstream.addr, 1),
        };
        std::fs::write(proc_net(w).join("tcp"), text).unwrap();
    }

    /// Sends one request on a connection whose socket the table gives to `uid`, and returns
    /// the client's port and the event line.
    async fn event_for(
        env: &[(&str, &str)],
        name: &str,
        uid: Option<u32>,
    ) -> (u16, String, World, Child) {
        let w = World::new(name, "");
        let procdir = proc_net(&w);
        let mut vars = vec![("AIDLP_TEST_PROC_NET", procdir.to_str().unwrap())];
        vars.extend_from_slice(env);
        let child = w.proxy(&vars);
        let (sender, local) = w
            .connect_local(&child, false, |l| set_row(&w, l, uid))
            .await
            .unwrap();
        let key = aws_key();
        let (status, _) = sender
            .send("/own", &message_with(&format!("use {key} now")), &[])
            .await
            .unwrap();
        assert_eq!(status, 200, "{}", child.log());
        assert_redacted(&w, "/own", &key);
        let events = events_for(&w, "/own");
        assert_eq!(events.len(), 1, "{events:?}");
        (local.port(), events[0].clone(), w, child)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_installers_request_names_its_port_last() {
        let env = [
            ("AI_DLP_REQUESTS_UID", "4242"),
            ("AI_DLP_KEEP_REQUESTS", "50"),
        ];
        let (port, event, _w, _c) = event_for(&env, "acct-own", Some(4242)).await;
        assert!(event.ends_with(&format!(", \"port\": {port}}}")), "{event}");
        // Stored: the id comes after `bytes`, the port stays last.
        assert!(
            event.contains(", \"bytes\": ") && event.contains(", \"id\": \""),
            "{event}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn another_account_an_unknown_one_or_no_installer_has_no_port() {
        let env = [
            ("AI_DLP_REQUESTS_UID", "4242"),
            ("AI_DLP_KEEP_REQUESTS", "50"),
        ];
        // Another account's.
        let (_, event, _w, _c) = event_for(&env, "acct-other", Some(1000)).await;
        assert!(
            !event.contains("\"port\"") && !event.contains("\"id\""),
            "{event}"
        );
        // No entry for the socket: unknown, never another socket's uid.
        let (_, event, _w, _c) = event_for(&env, "acct-gone", None).await;
        assert!(!event.contains("\"port\""), "{event}");
        // Copies are not kept: not even the installer's request is named.
        let env = [("AI_DLP_REQUESTS_UID", "4242")];
        let (_, event, _w, _c) = event_for(&env, "acct-nokeep", Some(4242)).await;
        assert!(!event.contains("\"port\""), "{event}");
        // No installer's account set (phase 2's case): nothing changes.
        let env = [("AI_DLP_KEEP_REQUESTS", "50")];
        let (_, event, _w, _c) = event_for(&env, "acct-noinstaller", Some(4242)).await;
        assert!(!event.contains("\"port\""), "{event}");
        // uid 0 is a valid installer account, and unset is not 0.
        let env = [("AI_DLP_REQUESTS_UID", "0"), ("AI_DLP_KEEP_REQUESTS", "50")];
        let (port, event, _w, _c) = event_for(&env, "acct-root", Some(0)).await;
        assert!(event.ends_with(&format!(", \"port\": {port}}}")), "{event}");
    }

    /// The table is read once per connection: the second request is attributed as the
    /// first was even after the row is gone, and a new connection finds nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_account_is_looked_up_once_per_connection() {
        let w = World::new("acct-once", "");
        let procdir = proc_net(&w);
        let child = w.proxy(&[
            ("AIDLP_TEST_PROC_NET", procdir.to_str().unwrap()),
            ("AI_DLP_REQUESTS_UID", "4242"),
            ("AI_DLP_KEEP_REQUESTS", "50"),
        ]);
        let (sender, local) = w
            .connect_local(&child, false, |l| set_row(&w, l, Some(4242)))
            .await
            .unwrap();
        for path in ["/one", "/two"] {
            let (status, _) = sender
                .send(path, &message_with("no secret here"), &[])
                .await
                .unwrap();
            assert_eq!(status, 200);
            if path == "/one" {
                set_row(&w, local, None);
            }
        }
        for path in ["/one", "/two"] {
            let events = events_for(&w, path);
            assert!(
                events[0].ends_with(&format!(", \"port\": {}}}", local.port())),
                "{path}: {events:?}"
            );
        }
        let (other, _) = w.connect_local(&child, false, |_| ()).await.unwrap();
        other
            .send("/three", &message_with("no secret here"), &[])
            .await
            .unwrap();
        assert!(!events_for(&w, "/three")[0].contains("\"port\""));
    }

    /// `keep-requests = 0` takes the copies and the loose-pattern log away without another
    /// request, and the next one writes neither.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_copies_leaves_nothing_of_a_request() {
        let w = World::new("acct-none", "");
        let procdir = proc_net(&w);
        let kept = w.dir.join("kept");
        let options = w.dir.join("options-kept.conf");
        std::fs::write(&options, "").unwrap();
        let child = w.proxy(&[
            ("AIDLP_TEST_PROC_NET", procdir.to_str().unwrap()),
            ("AI_DLP_REQUESTS_UID", "4242"),
            ("AI_DLP_KEEP_REQUESTS", "50"),
            ("AI_DLP_REQUESTS_DIR", kept.to_str().unwrap()),
            ("AI_DLP_OPTIONS", options.to_str().unwrap()),
        ]);
        let (sender, _) = w
            .connect_local(&child, false, |l| set_row(&w, l, Some(4242)))
            .await
            .unwrap();
        let names = || -> Vec<String> {
            let all = std::fs::read_dir(&kept).unwrap();
            all.map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        };
        // A password only the loose patterns know: a copy, and a line in the log.
        let body = message_with("the db password: plum-tree-Q7x2-fig ok");
        sender.send("/kept", &body, &[]).await.unwrap();
        assert_eq!(names().len(), 2, "{:?}", names());
        std::fs::write(&options, "keep-requests = 0\n").unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(25);
        while !names().is_empty() {
            assert!(std::time::Instant::now() < until, "{:?} stay", names());
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let (status, _) = sender.send("/gone", &body, &[]).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(events_for(&w, "/gone").len(), 1);
        assert!(names().is_empty(), "{:?}", names());
    }

    /// The table is read as the connection is intercepted, not at its first request: a row
    /// that is gone by then still attributes the request.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_account_is_looked_up_as_the_connection_is_intercepted() {
        let w = World::new("acct-eager", "");
        let procdir = proc_net(&w);
        let child = w.proxy(&[
            ("AIDLP_TEST_PROC_NET", procdir.to_str().unwrap()),
            ("AI_DLP_REQUESTS_UID", "4242"),
            ("AI_DLP_KEEP_REQUESTS", "50"),
        ]);
        let (sender, local) = w
            .connect_local(&child, false, |l| set_row(&w, l, Some(4242)))
            .await
            .unwrap();
        // Let the proxy's lookup run, then take the row away: only an eager lookup has it.
        std::thread::sleep(std::time::Duration::from_millis(500));
        std::fs::remove_file(procdir.join("tcp")).unwrap();
        let (status, _) = sender
            .send("/eager", &message_with("no secret here"), &[])
            .await
            .unwrap();
        assert_eq!(status, 200);
        let event = &events_for(&w, "/eager")[0];
        assert!(
            event.ends_with(&format!(", \"port\": {}}}", local.port())),
            "{event}"
        );
    }

    /// A strong password made at run time: no rule finds it bare.
    fn password(seed: u64) -> String {
        let mut x = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
            ^ (seed << 1 | 1);
        let mut pick = |set: &[u8], n: usize| -> String {
            (0..n)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    set[(x % set.len() as u64) as usize] as char
                })
                .collect()
        };
        [
            pick(b"ABCDEFGHJKLMNPQRSTUVWXYZ", 3),
            pick(b"abcdefghijkmnopqrstuvwxyz", 5),
            pick(b"23456789", 3),
            pick(b"!#%*+-_", 2),
            pick(b"abcdefghijkmnopqrstuvwxyz", 3),
        ]
        .concat()
    }

    /// One request through `child` on a connection the table gives to `uid`.
    async fn send(w: &World, child: &Child, uid: u32, path: &str, text: String) {
        let (sender, _) = w
            .connect_local(child, false, |l| set_row(w, l, Some(uid)))
            .await
            .unwrap();
        let (status, _) = sender.send(path, &message_with(&text), &[]).await.unwrap();
        assert_eq!(status, 200, "{}", child.log());
    }

    /// The body the upstream got at `path`.
    fn body_at(w: &World, path: &str) -> Vec<u8> {
        let got: Vec<Vec<u8>> = w
            .upstream
            .requests()
            .into_iter()
            .filter(|r| r.path == path)
            .map(|r| r.body)
            .collect();
        assert_eq!(got.len(), 1, "{path}: requests at the upstream");
        got[0].clone()
    }

    #[cfg(unix)]
    /// Learned values are per account; what was learned since the last save is saved when
    /// the proxy is stopped (0.6.0's `done()`), owner-only, and the next proxy redacts it.
    #[tokio::test(flavor = "multi_thread")]
    async fn learned_values_are_per_account_and_saved_at_stop() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::ExitStatusExt;
        let w = World::new("acct-learn", "");
        let procdir = proc_net(&w);
        let env = [("AIDLP_TEST_PROC_NET", procdir.to_str().unwrap())];
        let (first, second) = (password(1), password(2));
        let mut child = w.proxy(&env);
        // Learned by 5001: the first is saved at once, the second within LEARN_SAVE_EVERY
        // of it is not, yet.
        send(
            &w,
            &child,
            5001,
            "/learn-1",
            format!("run PGPASSWORD='{first}' psql"),
        )
        .await;
        send(
            &w,
            &child,
            5001,
            "/learn-2",
            format!("run PGPASSWORD='{second}' psql"),
        )
        .await;
        for path in ["/learn-1", "/learn-2"] {
            let body = body_at(&w, path);
            assert!(!contains(&body, first.as_bytes()) && !contains(&body, second.as_bytes()));
        }
        let saved = std::fs::read(w.dir.join("learned.json")).unwrap();
        assert!(contains(&saved, first.as_bytes()) && !contains(&saved, second.as_bytes()));
        // Another account has not learned them.
        send(
            &w,
            &child,
            5002,
            "/other",
            format!("the value is {first} ok"),
        )
        .await;
        assert!(contains(&body_at(&w, "/other"), first.as_bytes()));
        // Stopped: saved, then ended by the signal as before.
        unsafe { libc::kill(child.proc.id() as i32, libc::SIGTERM) };
        let status = child
            .wait_exit(std::time::Duration::from_secs(10))
            .expect("stopped");
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{}", child.log());
        let path = w.dir.join("learned.json");
        let saved = std::fs::read(&path).unwrap();
        assert!(saved.starts_with(b"{\"5001\": [["), "the account's key");
        assert!(contains(&saved, first.as_bytes()) && contains(&saved, second.as_bytes()));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // The next proxy has them, for that account only.
        let child = w.proxy(&env);
        send(
            &w,
            &child,
            5001,
            "/after",
            format!("the value is {second} ok"),
        )
        .await;
        assert!(!contains(&body_at(&w, "/after"), second.as_bytes()));
        send(
            &w,
            &child,
            5002,
            "/after-other",
            format!("the value is {second} ok"),
        )
        .await;
        assert!(contains(&body_at(&w, "/after-other"), second.as_bytes()));
    }

    /// A proxy for the installer (uid 4242), keeping `keep` copies in `<dir>/requests`.
    fn installer_proxy(w: &World, keep: &str) -> Child {
        let procdir = proc_net(w);
        let requests = w.dir.join("requests");
        w.proxy(&[
            ("AIDLP_TEST_PROC_NET", procdir.to_str().unwrap()),
            ("AI_DLP_REQUESTS_UID", "4242"),
            ("AI_DLP_KEEP_REQUESTS", keep),
            ("AI_DLP_REQUESTS_DIR", requests.to_str().unwrap()),
        ])
    }

    /// The stored copies, oldest first: (file name, text).
    fn copies(w: &World) -> Vec<(String, String)> {
        let mut names: Vec<String> = match std::fs::read_dir(w.dir.join("requests")) {
            Ok(rd) => rd
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".json"))
                .collect(),
            Err(_) => Vec::new(),
        };
        names.sort();
        names
            .into_iter()
            .map(|n| {
                let text = std::fs::read_to_string(w.dir.join("requests").join(&n)).unwrap();
                (n, text)
            })
            .collect()
    }

    /// `text` as the inside of a JSON string.
    fn esc(text: &str) -> String {
        text.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    }

    /// `<ms>-<8 hex>`, the id of a copy.
    fn is_id(id: &str) -> bool {
        let Some((ms, rand)) = id.split_once('-') else {
            return false;
        };
        ms.len() == 13
            && ms.bytes().all(|b| b.is_ascii_digit())
            && rand.len() == 8
            && rand.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    /// 0.6.0's copy of an installer's request: `<id>.json` in the requests folder, the
    /// record's keys in its order with `", "` and `": "`, the headers masked but the known
    /// harmless ones, the redacted body laid out with two spaces, the event naming the id.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_installers_request_is_stored_as_0_6_0_stores_it() {
        let w = World::new("store-own", "");
        let child = installer_proxy(&w, "50");
        let (sender, _) = w
            .connect_local(&child, false, |l| set_row(&w, l, Some(4242)))
            .await
            .unwrap();
        let key = aws_key();
        let text = format!("use {key} now\nsecond \"line\" caf\u{e9}");
        let (status, _) = sender
            .send(
                "/stored?q=1",
                &message_with(&esc(&text)),
                &[("authorization", "Bearer abc"), ("x-app", "cli")],
            )
            .await
            .unwrap();
        assert_eq!(status, 200, "{}", child.log());
        let sent = String::from_utf8(body_at(&w, "/stored")).unwrap();
        assert!(!sent.contains(&key));
        let copies = copies(&w);
        assert_eq!(copies.len(), 1, "{copies:?}");
        let (name, file) = &copies[0];
        let id = name.strip_suffix(".json").expect("<id>.json");
        assert!(is_id(id), "{name}");
        // Modes: the folder 0750 and the file 0640 (the umask only takes away).
        let requests = w.dir.join("requests");
        assert_eq!(crate::common::mode_or(&requests, 0o750) & !0o750, 0);
        assert_eq!(
            crate::common::mode_or(&requests.join(name), 0o640) & !0o640,
            0
        );
        // No temporary file is left.
        assert!(
            std::fs::read_dir(&requests)
                .unwrap()
                .flatten()
                .all(|e| !e.file_name().to_string_lossy().ends_with(".tmp"))
        );
        // The body that left, laid out with two spaces.
        let marker = &sent[sent.find("[REDACTED:").unwrap()..];
        let marker = &marker[..=marker.find(']').unwrap()];
        let shown = format!("use {marker} now\nsecond \"line\" caf\u{e9}");
        let content = esc(&shown);
        let body = format!(
            "{{\n  \"messages\": [\n    {{\n      \"role\": \"user\",\n      \"content\": \"{content}\"\n    }}\n  ]\n}}"
        );
        let body = esc(&body);
        let head = format!(
            "{{\"id\": \"{id}\", \"method\": \"POST\", \"host\": \"api.anthropic.com\", \"path\": \"/stored\", \"headers\": ["
        );
        assert!(file.starts_with(&head), "{file}");
        // Headers: values only for the harmless ones; the query is not in the path.
        assert!(file.contains("[\"authorization\", \"[hidden]\"]"), "{file}");
        assert!(file.contains("[\"x-app\", \"cli\"]"), "{file}");
        assert!(
            file.contains("[\"content-type\", \"application/json\"]"),
            "{file}"
        );
        assert!(!file.contains("Bearer") && !file.contains(&key));
        let tail = file
            .split_once("], \"body\": ")
            .expect("body after headers")
            .1;
        let rule = &marker["[REDACTED:".len()..marker.rfind(':').unwrap()];
        let want = format!(
            "\"{body}\", \"truncated\": false, \"redactions\": [{{\"rule\": \"{rule}\", \"marker\": \"{marker}\", \"fp\": \""
        );
        assert!(tail.starts_with(&want), "{tail}\n{want}");
        let fp = tail[want.len()..]
            .strip_suffix("\"}]}")
            .expect("the record ends");
        assert!(fp.len() == 64 && fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        // The event links it, after `bytes` and before the rest.
        let event = events_for(&w, "/stored").remove(0);
        assert!(event.contains(&format!(", \"id\": \"{id}\"")), "{event}");
        assert!(event.find("\"bytes\"") < event.find("\"id\""), "{event}");
        assert!(event.find("\"id\"") < event.find("\"rules\""), "{event}");
    }

    /// Never a copy for another account, an unidentified one, with copies off, or with no
    /// installer: nothing is stored, the folder is not even made, and the event has no id.
    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_is_stored_for_any_other_account() {
        type Env<'a> = &'a [(&'a str, &'a str)];
        let cases: [(&str, Option<u32>, Env); 4] = [
            ("store-other", Some(4243), &[]),
            ("store-unknown", None, &[]),
            ("store-off", Some(4242), &[("AI_DLP_KEEP_REQUESTS", "0")]),
            (
                "store-noinstaller",
                Some(4242),
                &[("AI_DLP_REQUESTS_UID", "")],
            ),
        ];
        for (name, uid, env) in cases {
            let w = World::new(name, "");
            let procdir = proc_net(&w);
            let requests = w.dir.join("requests");
            let mut vars = vec![
                ("AIDLP_TEST_PROC_NET", procdir.to_str().unwrap()),
                ("AI_DLP_REQUESTS_UID", "4242"),
                ("AI_DLP_KEEP_REQUESTS", "50"),
                ("AI_DLP_REQUESTS_DIR", requests.to_str().unwrap()),
            ];
            vars.extend_from_slice(env);
            let child = w.proxy(&vars);
            let (sender, _) = w
                .connect_local(&child, false, |l| set_row(&w, l, uid))
                .await
                .unwrap();
            let pw = password(9);
            let (status, _) = sender
                .send(
                    "/nobody",
                    &message_with(&format!("the token is {pw} ok")),
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(status, 200, "{name}: {}", child.log());
            assert!(!requests.exists(), "{name}: the folder was made");
            let event = &events_for(&w, "/nobody")[0];
            assert!(!event.contains("\"id\""), "{name}: {event}");
        }
    }

    /// Only KEEP_REQUESTS copies stay, the newest; ids are strictly increasing.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_oldest_copies_go_beyond_keep_requests() {
        let w = World::new("store-keep", "");
        let child = installer_proxy(&w, "3");
        let (sender, _) = w
            .connect_local(&child, false, |l| set_row(&w, l, Some(4242)))
            .await
            .unwrap();
        let mut ids = Vec::new();
        for i in 0..6 {
            let path = format!("/keep-{i}");
            let (status, _) = sender
                .send(&path, &message_with("nothing here"), &[])
                .await
                .unwrap_or_else(|e| panic!("{path}: {e}: {}", child.log()));
            assert_eq!(status, 200);
            let event = &events_for(&w, &path)[0];
            let id = event
                .split("\"id\": \"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap();
            ids.push(id.to_string());
        }
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted, ids, "ids increase");
        let left: Vec<String> = copies(&w).into_iter().map(|(n, _)| n).collect();
        let want: Vec<String> = ids[3..].iter().map(|id| format!("{id}.json")).collect();
        assert_eq!(left, want);
    }

    #[cfg(unix)]
    /// The loose-hits log: a line per value only the loose patterns found, naming the
    /// copy, with the value's shape and fingerprint and the text around its marker, and
    /// never the value; owner-only like the copies. Written for the installer's requests
    /// only.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_loose_log_names_what_only_the_loose_patterns_found() {
        let w = World::new("store-loose", "");
        let child = installer_proxy(&w, "50");
        let (sender, _) = w
            .connect_local(&child, false, |l| set_row(&w, l, Some(4242)))
            .await
            .unwrap();
        // Another account's loose hit is not logged (a second connection).
        let (other, _) = w
            .connect_local(&child, false, |l| set_row(&w, l, Some(4243)))
            .await
            .unwrap();
        let pw = password(7);
        let text = format!("the token is {pw} ok");
        other
            .send("/loose-other", &message_with(&text), &[])
            .await
            .unwrap();
        // The installer's own: after a connection whose row is its own again.
        let (sender2, _) = w
            .connect_local(&child, false, |l| set_row(&w, l, Some(4242)))
            .await
            .unwrap();
        drop(sender);
        let (status, _) = sender2
            .send("/loose-own", &message_with(&text), &[])
            .await
            .unwrap();
        assert_eq!(status, 200, "{}", child.log());
        let log = std::fs::read_to_string(w.dir.join("requests/loose.jsonl")).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 1, "{log}");
        let line = lines[0];
        assert!(!line.contains(&pw), "the value is in the log");
        let id = copies(&w)[0].0.trim_end_matches(".json").to_string();
        assert_eq!(
            copies(&w).len(),
            1,
            "the other account's request was stored"
        );
        let sent = String::from_utf8(body_at(&w, "/loose-own")).unwrap();
        let field = |name: &str| -> String {
            let at = line.find(&format!("\"{name}\": \"")).expect(name) + name.len() + 5;
            line[at..].split('"').next().unwrap().to_string()
        };
        assert!(line.starts_with("{\"time\": "), "{line}");
        let keys: Vec<&str> = [
            "host",
            "path",
            "request_id",
            "rule",
            "hint",
            "marker",
            "fp",
            "shape",
            "before",
            "after",
        ]
        .to_vec();
        let at: Vec<usize> = keys
            .iter()
            .map(|k| line.find(&format!("\"{k}\": ")).unwrap())
            .collect();
        assert!(
            at.windows(2).all(|w| w[0] < w[1]),
            "keys in 0.6.0's order: {line}"
        );
        assert_eq!(field("host"), "api.anthropic.com");
        assert_eq!(field("path"), "/loose-own");
        assert_eq!(field("request_id"), id);
        assert_eq!(field("rule"), "password-like");
        assert_eq!(field("hint"), "the token is \u{2026}");
        assert!(line.contains("\"shape\": {\"length\": "), "{line}");
        assert_eq!(field("fp").len(), 64);
        // The text around the marker, when the request still holds this marker (a rule
        // that overlaps the value may have named it otherwise).
        if sent.contains(&field("marker")) {
            assert_eq!(field("before"), "the token is ");
            assert_eq!(field("after"), " ok");
        }
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(w.dir.join("requests/loose.jsonl"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777 & !0o640, 0);
    }

    // ---- reveal (phase 3, Task 4) ----

    use hyper::body::Bytes;

    /// The first marker in `body`.
    fn marker_in(body: &[u8]) -> String {
        let text = String::from_utf8_lossy(body);
        let prefix = String::from_utf8(marker()).unwrap();
        let start = text.find(&prefix).expect("a marker");
        let end = start + text[start..].find(']').unwrap() + 1;
        text[start..end].to_string()
    }

    /// A proxy for the installer (uid 4242). Copies are not kept: reveal does not need them.
    fn reveal_proxy(w: &World) -> Child {
        let procdir = proc_net(w);
        w.proxy(&[
            ("AIDLP_TEST_PROC_NET", procdir.to_str().unwrap()),
            ("AI_DLP_REQUESTS_UID", "4242"),
        ])
    }

    /// Sends a fresh key to `path` as `uid` (None: the table has no row for the socket);
    /// the key and the marker the upstream got in its place.
    async fn learn(w: &World, child: &Child, uid: Option<u32>, path: &str) -> (String, String) {
        let key = aws_key();
        let (sender, _) = w
            .connect_local(child, false, |l| set_row(w, l, uid))
            .await
            .unwrap();
        let (status, _) = sender
            .send(path, &message_with(&format!("use {key} now")), &[])
            .await
            .unwrap();
        assert_eq!(status, 200, "{}", child.log());
        let body = body_at(w, path);
        assert!(!contains(&body, key.as_bytes()), "{path}: the key left");
        (key, marker_in(&body))
    }

    /// One request to `path` as `uid`, over h2 or HTTP/1.1: (status, headers, body).
    async fn ask(
        w: &World,
        child: &Child,
        uid: Option<u32>,
        h2: bool,
        path: &str,
    ) -> (u16, hyper::HeaderMap, Vec<u8>) {
        let (sender, _) = w
            .connect_local(child, h2, |l| set_row(w, l, uid))
            .await
            .unwrap();
        sender
            .exchange(path, Bytes::from_static(b"{\"messages\":[]}"), &[])
            .await
            .unwrap()
    }

    fn sse_event(name: &str, data: &str) -> Vec<u8> {
        format!("event: {name}\ndata: {data}\n\n").into_bytes()
    }

    /// The model's streamed answer (as tests/e2e/src/sse.rs builds it): a text block that
    /// mentions `marker`, then a tool_use block whose input holds it cut in two
    /// `input_json_delta` fragments; one chunk per event.
    fn model_stream(marker: &str) -> Reply {
        let (a, b) = marker.split_at(marker.len() / 2);
        let delta = |index: u32, kind: &str, field: &str, text: &str| {
            let mut v = Vec::new();
            aidlp_scan::json::write_string(&mut v, text.as_bytes(), false);
            let text = String::from_utf8(v).unwrap();
            sse_event(
                "content_block_delta",
                &format!(
                    r#"{{"type":"content_block_delta","index":{index},"delta":{{"type":"{kind}","{field}":{text}}}}}"#
                ),
            )
        };
        Reply {
            content_type: "text/event-stream; charset=utf-8".into(),
            content_encoding: None,
            chunks: vec![
                sse_event(
                    "message_start",
                    r#"{"type":"message_start","message":{"id":"msg_1","role":"assistant","content":[]}}"#,
                ),
                sse_event(
                    "content_block_start",
                    r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
                ),
                delta(
                    0,
                    "text_delta",
                    "text",
                    &format!("the value is {marker} ok"),
                ),
                sse_event(
                    "content_block_stop",
                    r#"{"type":"content_block_stop","index":0}"#,
                ),
                sse_event(
                    "content_block_start",
                    r#"{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"write","input":{}}}"#,
                ),
                delta(
                    1,
                    "input_json_delta",
                    "partial_json",
                    &format!("{{\"line\":\"{a}"),
                ),
                delta(1, "input_json_delta", "partial_json", &format!("{b}\"}}")),
                sse_event(
                    "content_block_stop",
                    r#"{"type":"content_block_stop","index":1}"#,
                ),
                sse_event("message_stop", r#"{"type":"message_stop"}"#),
            ],
            streamed: true,
        }
    }

    /// What a client reads from a stream: (the tool input joined from its deltas, the
    /// text block's text).
    fn tool_and_text(stream: &[u8]) -> (String, String) {
        use aidlp_scan::json::Node;
        let field = |pairs: &[(Vec<u8>, Node)], k: &[u8]| {
            pairs
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.clone())
        };
        let (mut tool, mut text) = (Vec::new(), Vec::new());
        for line in stream.split(|&b| b == b'\n') {
            let Some(data) = line.strip_prefix(b"data:") else {
                continue;
            };
            let Ok(Node::Object(d)) = aidlp_scan::json::parse(data) else {
                panic!("not JSON: {}", String::from_utf8_lossy(data));
            };
            let Some(Node::Object(delta)) = field(&d, b"delta") else {
                continue;
            };
            if let Some(Node::Str(s)) = field(&delta, b"partial_json") {
                tool.extend(s);
            }
            if let Some(Node::Str(s)) = field(&delta, b"text") {
                text.extend(s);
            }
        }
        (
            String::from_utf8(tool).unwrap(),
            String::from_utf8(text).unwrap(),
        )
    }

    /// The REVEAL events so far, waiting up to 5 s for `n` of them (they are written as the
    /// stream ends).
    fn reveals(w: &World, n: usize) -> Vec<String> {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let got: Vec<String> = w
                .events()
                .into_iter()
                .filter(|e| e.contains("\"method\": \"REVEAL\""))
                .collect();
            if got.len() >= n || std::time::Instant::now() > until {
                return got;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    /// Reveal on: a marker in a streamed tool call (cut across two deltas) is filled with
    /// the installer's value, over HTTP/1.1 and h2, the text block keeps it, and each
    /// response has its REVEAL event and log line. Another account's markers, and the
    /// installer's markers in another account's stream, or an unknown account's, stay.
    #[tokio::test(flavor = "multi_thread")]
    async fn reveal_fills_the_installers_streamed_tool_calls_only() {
        let w = World::new("reveal-sse", "reveal = on\n");
        let child = reveal_proxy(&w);
        let (key, m) = learn(&w, &child, Some(4242), "/learn").await;
        w.upstream.reply("/sse", model_stream(&m));
        for h2 in [false, true] {
            let (status, head, body) = ask(&w, &child, Some(4242), h2, "/sse").await;
            assert_eq!(status, 200, "{}", child.log());
            assert!(head.get("content-length").is_none());
            let (tool, text) = tool_and_text(&body);
            assert_eq!(tool, format!("{{\"line\":\"{key}\"}}"), "h2 {h2}");
            assert_eq!(
                text,
                format!("the value is {m} ok"),
                "the text block was changed"
            );
        }
        let events = reveals(&w, 2);
        assert_eq!(events.len(), 2, "{events:?}");
        for e in &events {
            assert!(e.contains("\"action\": \"allowed\""), "{e}");
            assert!(e.contains("\"host\": \"api.anthropic.com\""), "{e}");
            assert!(e.contains("\"path\": \"/sse\", \"bytes\": 0, "), "{e}");
            assert!(
                e.ends_with(
                    "\"notes\": [\"reveal: filled 1 redacted value(s) into tool calls the \
                     model wrote\"]}"
                ),
                "{e}"
            );
        }
        assert!(
            child
                .log()
                .contains("ai-dlp: revealed 1 value(s) in tool calls from api.anthropic.com"),
            "{}",
            child.log()
        );
        // Another account: its own marker, and the installer's, stay markers.
        let (_, other) = learn(&w, &child, Some(5005), "/learn-other").await;
        w.upstream.reply("/sse-other", model_stream(&other));
        let (_, _, body) = ask(&w, &child, Some(5005), false, "/sse-other").await;
        assert_eq!(tool_and_text(&body).0, format!("{{\"line\":\"{other}\"}}"));
        let (_, _, body) = ask(&w, &child, Some(5005), false, "/sse").await;
        assert_eq!(tool_and_text(&body).0, format!("{{\"line\":\"{m}\"}}"));
        // An unknown account (no row for the socket): nothing filled.
        let (_, _, body) = ask(&w, &child, None, false, "/sse").await;
        assert_eq!(tool_and_text(&body).0, format!("{{\"line\":\"{m}\"}}"));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_eq!(
            reveals(&w, 0).len(),
            2,
            "only the installer's streams were filled"
        );
    }

    /// `reveal` is read as options.conf changes: off leaves the marker byte for byte, on
    /// fills it, off again leaves it.
    #[tokio::test(flavor = "multi_thread")]
    async fn reveal_follows_the_option_as_it_changes() {
        let w = World::new("reveal-live", "");
        let child = reveal_proxy(&w);
        let (key, m) = learn(&w, &child, Some(4242), "/learn").await;
        let reply = model_stream(&m);
        let sent = reply.chunks.concat();
        w.upstream.reply("/sse", reply);
        let (_, _, body) = ask(&w, &child, Some(4242), false, "/sse").await;
        assert_eq!(body, sent, "reveal off: the stream is passed byte for byte");
        std::fs::write(w.dir.join("options.conf"), "reveal = on\n").unwrap();
        let (_, _, body) = ask(&w, &child, Some(4242), false, "/sse").await;
        assert_eq!(tool_and_text(&body).0, format!("{{\"line\":\"{key}\"}}"));
        std::fs::write(w.dir.join("options.conf"), "reveal = off # again\n").unwrap();
        let (_, _, body) = ask(&w, &child, Some(4242), false, "/sse").await;
        assert_eq!(body, sent);
        assert_eq!(reveals(&w, 1).len(), 1);
    }

    /// A JSON answer: the tool_use input is filled, the text block is not, and the document
    /// is written as 0.6.0's `_json_text` writes it; through gzip (decoded, filled, encoded
    /// again) with a content-length that is the length sent.
    #[tokio::test(flavor = "multi_thread")]
    async fn reveal_fills_json_tool_calls_through_their_encoding() {
        use std::io::{Read, Write};
        let w = World::new("reveal-json", "reveal = on\n");
        let child = reveal_proxy(&w);
        let (key, m) = learn(&w, &child, Some(4242), "/learn").await;
        let doc = format!(
            r#"{{"id":"msg_1","content":[{{"type":"text","text":"the value is {m} ok"}},{{"type":"tool_use","id":"t","name":"Bash","input":{{"command":"use {m}"}}}}],"usage":{{"n":1.50}}}}"#
        );
        let want = format!(
            r#"{{"id": "msg_1", "content": [{{"type": "text", "text": "the value is {m} ok"}}, {{"type": "tool_use", "id": "t", "name": "Bash", "input": {{"command": "use {key}"}}}}], "usage": {{"n": 1.5}}}}"#
        );
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(doc.as_bytes()).unwrap();
        let gz = gz.finish().unwrap();
        let (a, b) = gz.split_at(gz.len() / 2);
        w.upstream.reply(
            "/json-gz",
            Reply {
                content_type: "application/json".into(),
                content_encoding: Some("gzip".into()),
                chunks: vec![a.to_vec(), b.to_vec()],
                streamed: true,
            },
        );
        w.upstream.reply(
            "/json",
            Reply {
                content_type: "application/json".into(),
                content_encoding: None,
                chunks: vec![doc.clone().into_bytes()],
                streamed: false,
            },
        );
        for h2 in [false, true] {
            let (status, head, body) = ask(&w, &child, Some(4242), h2, "/json-gz").await;
            assert_eq!(status, 200, "{}", child.log());
            assert_eq!(head["content-encoding"], "gzip");
            assert_eq!(head["content-length"], body.len().to_string().as_str());
            let mut plain = String::new();
            flate2::read::GzDecoder::new(&body[..])
                .read_to_string(&mut plain)
                .unwrap();
            assert_eq!(plain, want, "h2 {h2}");
            let (_, head, body) = ask(&w, &child, Some(4242), h2, "/json").await;
            assert_eq!(head["content-length"], body.len().to_string().as_str());
            assert_eq!(String::from_utf8(body).unwrap(), want, "h2 {h2}");
        }
        assert_eq!(reveals(&w, 4).len(), 4);
    }

    /// What reveal does not rewrite goes on as it came: an event stream with a
    /// content-encoding (0.6.0 never filled one), a JSON answer over the bound (8 MiB),
    /// another content-type.
    #[tokio::test(flavor = "multi_thread")]
    async fn reveal_passes_on_what_it_does_not_rewrite() {
        use std::io::Write;
        let w = World::new("reveal-asis", "reveal = on\n");
        let child = reveal_proxy(&w);
        let (_, m) = learn(&w, &child, Some(4242), "/learn").await;
        let stream = model_stream(&m).chunks.concat();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&stream).unwrap();
        let gz = gz.finish().unwrap();
        w.upstream.reply(
            "/sse-gz",
            Reply {
                content_type: "text/event-stream".into(),
                content_encoding: Some("gzip".into()),
                chunks: vec![gz.clone()],
                streamed: true,
            },
        );
        let big = format!(
            r#"{{"content":[{{"type":"tool_use","input":{{"command":"use {m}"}}}}],"pad":"{}"}}"#,
            "x".repeat(8 << 20)
        )
        .into_bytes();
        w.upstream.reply(
            "/big",
            Reply {
                content_type: "application/json".into(),
                content_encoding: None,
                chunks: big.chunks(1 << 20).map(<[u8]>::to_vec).collect(),
                streamed: true,
            },
        );
        w.upstream.reply(
            "/plain",
            Reply {
                content_type: "text/plain".into(),
                content_encoding: None,
                chunks: vec![stream.clone()],
                streamed: false,
            },
        );
        let (_, head, body) = ask(&w, &child, Some(4242), false, "/sse-gz").await;
        assert_eq!(head["content-encoding"], "gzip");
        assert_eq!(body, gz, "the encoded stream changed");
        let (status, _, body) = ask(&w, &child, Some(4242), false, "/big").await;
        assert_eq!(status, 200);
        assert!(body == big, "the JSON over the bound changed");
        let (_, _, body) = ask(&w, &child, Some(4242), true, "/plain").await;
        assert_eq!(body, stream);
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(reveals(&w, 0).is_empty());
    }

    /// A relayed host (intercepted, not inspected) never has its answer revealed, even for
    /// the installer's account with reveal on and the marker in its vault.
    #[tokio::test(flavor = "multi_thread")]
    async fn reveal_never_touches_a_relayed_hosts_answer() {
        let w = World::new("reveal-relay", "reveal = on\n");
        let child = reveal_proxy(&w);
        let (key, m) = learn(&w, &child, Some(4242), "/learn").await;
        let reply = model_stream(&m);
        let sent = reply.chunks.concat();
        w.upstream.reply("/sse", reply);
        // Control: inspected, filled.
        let (_, _, body) = ask(&w, &child, Some(4242), false, "/sse").await;
        assert_eq!(tool_and_text(&body).0, format!("{{\"line\":\"{key}\"}}"));
        assert_eq!(reveals(&w, 1).len(), 1);
        // The same host, now relayed (domains.txt is read again as it changes).
        std::fs::write(w.dir.join("domains.txt"), "relay anthropic.com\n").unwrap();
        for h2 in [false, true] {
            let (status, _, body) = ask(&w, &child, Some(4242), h2, "/sse").await;
            assert_eq!(status, 200, "{}", child.log());
            assert_eq!(body, sent, "a relayed answer changed (h2 {h2})");
        }
        // Not inspected: one request event for /sse (the control's), one REVEAL.
        let requests = events_for(&w, "/sse")
            .into_iter()
            .filter(|e| !e.contains("\"method\": \"REVEAL\""))
            .count();
        assert_eq!(requests, 1);
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_eq!(reveals(&w, 0).len(), 1);
    }
}
