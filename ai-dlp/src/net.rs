//! The HTTPS requests the commands make themselves: the self-test, `version`, and the team
//! service's policy and reports (0.6.0: urllib and curl).
//!
//! - **https only.** Any other scheme is refused, in a redirect too.
//! - **The caller chooses what the environment may decide.** [`Environment`] holds the
//!   proxy and trust-store variables: a user command takes them from its process
//!   ([`Environment::of_process`]), a root helper passes [`Environment::none`], and then
//!   nothing here reads the environment. The C library's resolver still does (LOCALDOMAIN,
//!   RES_OPTIONS, ...): `ai-dlp admin` removes its variables before it runs a helper
//!   (`crate::env::drop_unsafe_variables`).
//! - **Everything is bounded:** one deadline for the whole call (connecting, the TLS
//!   handshake, every redirect, the body), the size of a response's head and body, and the
//!   number of redirects.
//! - A test harness build connects only to this machine ([`tcp`]): a test that forgets its
//!   local server or proxy fails instead of reaching a real host.

use crate::env::Lookup;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, body::Incoming};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use std::ffi::{OsStr, OsString};
use std::future::Future;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

/// The most bytes of a response's head (its status line and headers) read, the proxy's
/// answer to CONNECT included.
const MAX_HEAD: usize = 64 << 10;

/// The most headers of a response.
const MAX_HEADERS: usize = 100;

/// The most redirects [`Client::get`] follows (urllib's `max_redirections`).
pub const MAX_REDIRECTS: usize = 10;

/// Where the system keeps its trusted CA certificates: the first of these files that
/// exists, and every one of the folders that does (their hash-named files, [`is_hashed`]).
const CA_FILES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];
const CA_DIRS: &[&str] = &["/etc/ssl/certs", "/etc/pki/tls/certs"];

/// Why a request failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The server answered with this status, not the answer asked for.
    Status(u16, String),
    /// The answer is over the caller's limit of this many bytes.
    TooLarge(usize),
    /// Not finished within the time allowed.
    TimedOut,
    /// Anything else.
    Other(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Status(code, reason) => write!(f, "HTTP Error {code}: {reason}"),
            Error::TooLarge(limit) => write!(f, "larger than {limit} bytes"),
            Error::TimedOut => f.write_str("timed out"),
            Error::Other(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

fn other(why: impl std::fmt::Display) -> Error {
    Error::Other(why.to_string())
}

/// An I/O error, an OS one as Python shows it without a path (`[Errno 111] Connection
/// refused`).
fn io_error(e: std::io::Error) -> Error {
    match e.raw_os_error() {
        Some(n) => Error::Other(format!("[Errno {n}] {}", crate::py::strerror(n))),
        None => other(e),
    }
}

/// hyper's error with its cause (its own text alone says little).
fn http_error(e: hyper::Error) -> Error {
    match std::error::Error::source(&e) {
        Some(cause) => Error::Other(format!("{e}: {cause}")),
        None => other(e),
    }
}

/// What the environment decides about a request: the proxy (`https_proxy`, `no_proxy`) and
/// where the system's CA certificates are (`SSL_CERT_FILE`, `SSL_CERT_DIR`). No `Debug`: a
/// proxy URL may hold a password.
#[derive(Clone, Default)]
pub struct Environment {
    proxy: Option<String>,
    no_proxy: Option<String>,
    cert_file: Option<OsString>,
    cert_dir: Option<OsString>,
}

impl Environment {
    /// Nothing taken from the environment: no proxy, the system's own CA files. For root.
    pub fn none() -> Environment {
        Environment::default()
    }

    /// From the variables `var` returns: the proxy as urllib's `getproxies_environment` takes
    /// it (the lower-case name wins, and an empty one means none, whatever the upper-case
    /// one says).
    pub fn from_lookup(var: Lookup) -> Environment {
        let pick = |lower: Option<OsString>, upper: Option<OsString>| {
            lower
                .or(upper)
                .filter(|v| !v.is_empty())
                .map(|v| v.to_string_lossy().into_owned())
        };
        Environment {
            proxy: pick(var("https_proxy"), var("HTTPS_PROXY")),
            no_proxy: pick(var("no_proxy"), var("NO_PROXY")),
            cert_file: var("SSL_CERT_FILE"),
            cert_dir: var("SSL_CERT_DIR"),
        }
    }

    /// From this process's variables. For the user commands only.
    pub fn of_process() -> Environment {
        Environment::from_lookup(&crate::env::var)
    }

    /// The proxy a request to `authority` (`host[:port]`) goes through, if any.
    pub fn proxy_for(&self, authority: &str) -> Result<Option<Proxy>, Error> {
        match &self.proxy {
            Some(proxy) if !self.bypasses(authority) => Proxy::parse(proxy).map(Some),
            _ => Ok(None),
        }
    }

    /// urllib's `proxy_bypass_environment`: whether `no_proxy` names `authority`: `*` alone,
    /// or a comma-separated list of names, each also covering what ends in `.name`.
    fn bypasses(&self, authority: &str) -> bool {
        let Some(list) = &self.no_proxy else {
            return false;
        };
        if list == "*" {
            return true;
        }
        let whole = authority.to_lowercase();
        let host = match whole.rsplit_once(':') {
            Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
            _ => whole.as_str(),
        };
        list.split(',').any(|name| {
            let name = name.trim();
            if name.is_empty() {
                return false;
            }
            let name = name.trim_start_matches('.').to_lowercase();
            let covers =
                |h: &str| h == name || h.strip_suffix(&name).is_some_and(|h| h.ends_with('.'));
            covers(host) || covers(&whole)
        })
    }
}

/// The HTTP proxy a request is tunnelled through. No `Debug`: it may hold a password.
pub struct Proxy {
    pub host: String,
    pub port: u16,
    /// The `Proxy-Authorization` header's value.
    pub authorization: Option<String>,
}

impl Proxy {
    /// A proxy setting as urllib's `_parse_proxy` reads it: `http://[user:password@]host[:port]`
    /// or the same without `http://`; the port is 443 when there is none, as in urllib. Any
    /// other scheme is refused (urllib would talk plain HTTP to it all the same).
    fn parse(setting: &str) -> Result<Proxy, Error> {
        let bad = || other("https_proxy is not an http:// proxy address");
        let rest = match setting.split_once(':') {
            Some((scheme, rest)) if rest.starts_with('/') && !scheme.contains('/') => {
                if !scheme.eq_ignore_ascii_case("http") {
                    return Err(bad());
                }
                let rest = rest.strip_prefix("//").ok_or_else(bad)?;
                // The path starts after the user and password, which may hold a `/`.
                let from = rest.find('@').unwrap_or(0);
                let end = rest[from..].find('/').map_or(rest.len(), |at| from + at);
                &rest[..end]
            }
            _ => setting,
        };
        let (user, address) = match rest.rsplit_once('@') {
            Some((user, address)) => (Some(user), address),
            None => (None, rest),
        };
        let address = String::from_utf8(unquote(address)).map_err(|_| bad())?;
        let (host, port) = split_port(&address, 443).ok_or_else(bad)?;
        let authorization = user
            .and_then(|u| u.split_once(':'))
            .filter(|(user, password)| !user.is_empty() && !password.is_empty())
            .map(|(user, password)| {
                let pair = [&unquote(user)[..], b":", &unquote(password)[..]].concat();
                format!("Basic {}", base64(&pair))
            });
        Ok(Proxy {
            host,
            port,
            authorization,
        })
    }

    /// Connects to the proxy and has it open a tunnel to `url`'s host.
    async fn tunnel(&self, url: &Url, deadline: Instant) -> Result<TcpStream, Error> {
        let mut conn = tcp(&self.host, self.port, deadline).await?;
        let to = match url.host.contains(':') {
            true => format!("[{}]:{}", url.host, url.port),
            false => format!("{}:{}", url.host, url.port),
        };
        let mut ask = format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n");
        if let Some(value) = &self.authorization {
            ask.push_str(&format!("Proxy-Authorization: {value}\r\n"));
        }
        ask.push_str("\r\n");
        conn.write_all(ask.as_bytes()).await.map_err(io_error)?;
        // Byte by byte up to the blank line: what follows is the tunnel's.
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() >= MAX_HEAD {
                return Err(other("the proxy's answer to CONNECT is too long"));
            }
            match conn.read_u8().await {
                Ok(byte) => head.push(byte),
                Err(_) => return Err(other("the proxy closed the connection")),
            }
        }
        let head = String::from_utf8_lossy(&head);
        let status = head.lines().next().unwrap_or_default();
        let mut parts = status.splitn(3, ' ');
        match (parts.next(), parts.next()) {
            (Some(version), Some("200")) if version.starts_with("HTTP/1.") => Ok(conn),
            (Some(version), Some(code)) if version.starts_with("HTTP/1.") => {
                let reason = parts.next().unwrap_or_default().trim();
                Err(Error::Other(format!(
                    "Tunnel connection failed: {code} {reason}"
                )))
            }
            _ => Err(other("the proxy did not answer CONNECT with HTTP")),
        }
    }
}

/// Which CA certificates a server's certificate must come from.
pub enum Roots {
    /// These only.
    Only(Vec<CertificateDer<'static>>),
    /// The system's trust store, as OpenSSL finds it for 0.6.0: the file and folder of the
    /// [`Environment`] where it names them, the system's own otherwise.
    System,
}

impl Roots {
    fn store(self, env: &Environment) -> Result<RootCertStore, Error> {
        let mut store = RootCertStore::empty();
        match self {
            Roots::Only(certs) => {
                for cert in certs {
                    if !is_ca(&cert) {
                        return Err(other("not a CA certificate"));
                    }
                    store
                        .add(cert)
                        .map_err(|e| Error::Other(format!("not a CA certificate: {e}")))?;
                }
            }
            Roots::System => {
                let (file, dirs) = system_paths(env, crate::paths::test_root().as_deref());
                // A file that cannot be read or parsed is skipped, as OpenSSL does.
                let hashed = dirs.iter().flat_map(|dir| hashed_files(dir));
                let certs = file
                    .into_iter()
                    .chain(hashed)
                    .flat_map(|f| certificates(&f));
                store.add_parsable_certificates(certs.filter(is_ca));
            }
        }
        if store.is_empty() {
            return Err(other("no trusted CA certificate found"));
        }
        Ok(store)
    }
}

/// The CA file and folders of [`Roots::System`]: those `env` names, else the system's own
/// (under `root`). An empty variable names nothing, and the system's is not used either.
fn system_paths(env: &Environment, root: Option<&Path>) -> (Option<PathBuf>, Vec<PathBuf>) {
    let system = |paths: &[&str]| -> Vec<PathBuf> {
        paths
            .iter()
            .map(|path| crate::paths::under(root, path))
            .filter(|path| path.exists())
            .collect()
    };
    let file = match &env.cert_file {
        Some(file) => Some(PathBuf::from(file)).filter(|f| !f.as_os_str().is_empty()),
        None => system(CA_FILES).into_iter().next(),
    };
    let dirs = match &env.cert_dir {
        Some(dirs) => dirs
            .as_bytes()
            .split(|&b| b == b':')
            .filter(|dir| !dir.is_empty())
            .map(|dir| PathBuf::from(OsStr::from_bytes(dir)))
            .collect(),
        None => system(CA_DIRS),
    };
    (file, dirs)
}

/// Whether `name` is one OpenSSL looks up in a folder of CAs: the hash of the CA's name,
/// a dot and a number (`0a1b2c3d.0`). Any other file there is not a CA the system trusts:
/// RHEL's servers keep their own certificates in /etc/pki/tls/certs.
fn is_hashed(name: &OsStr) -> bool {
    match name.as_bytes().split_at_checked(8) {
        Some((hash, [b'.', number @ ..])) => {
            hash.iter().all(|b| b"0123456789abcdef".contains(b))
                && !number.is_empty()
                && number.iter().all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

/// The hash-named files of the folder `dir`; none when it cannot be read.
fn hashed_files(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .filter(|entry| is_hashed(&entry.file_name()))
        .map(|entry| entry.path())
        .collect()
}

/// The certificates in the PEM file `path`, those that can be read.
fn certificates(path: &Path) -> Vec<CertificateDer<'static>> {
    if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return Vec::new();
    }
    let pem = std::fs::read(path).unwrap_or_default();
    CertificateDer::pem_slice_iter(&pem).flatten().collect()
}

/// Whether `cert` may sign others, as OpenSSL decides it (`check_ca`), which rustls does not
/// ask of a certificate it is told to trust: its key usage, if it says, has keyCertSign; and
/// it says it is a CA (basicConstraints), or is an old root without extensions (version 1,
/// self-signed), or has a key usage and no basicConstraints.
fn is_ca(cert: &CertificateDer<'_>) -> bool {
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(cert) else {
        return false;
    };
    let (Ok(basic), Ok(usage)) = (cert.basic_constraints(), cert.key_usage()) else {
        return false;
    };
    if usage.as_ref().is_some_and(|u| !u.value.key_cert_sign()) {
        return false;
    }
    match basic {
        Some(basic) => basic.value.ca,
        None => {
            let v1 = cert.version() == x509_parser::x509::X509Version::V1;
            usage.is_some() || (v1 && cert.subject().as_raw() == cert.issuer().as_raw())
        }
    }
}

/// An `https://` URL.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Url {
    /// `host[:port]` as written, for the `Host` header and `no_proxy`.
    authority: String,
    /// The host alone, an IPv6 address without its brackets.
    host: String,
    port: u16,
    /// The path and the query.
    target: String,
}

impl Url {
    fn parse(url: &str) -> Result<Url, Error> {
        let rest = match url.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => rest,
            _ => return Err(other("not an https:// URL")),
        };
        let rest = rest.split('#').next().unwrap_or_default();
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, target) = rest.split_at(end);
        if authority.contains('@') {
            return Err(other("a URL with a user name is not supported"));
        }
        let (host, port) = split_port(authority, 443)
            .ok_or_else(|| other("the URL's host or port is not valid"))?;
        Ok(Url {
            authority: authority.to_string(),
            host,
            port,
            target: match target.starts_with('/') {
                true => quote(target.as_bytes()),
                false => format!("/{}", quote(target.as_bytes())),
            },
        })
    }

    /// The URL a `Location` header names, from this one (Python's `urljoin`); only https.
    fn join(&self, location: &[u8]) -> Result<Url, Error> {
        let to = quote(location);
        let to = to.split('#').next().unwrap_or_default();
        let scheme = to.split_once(':').map(|(s, _)| s).filter(|s| {
            s.starts_with(|c: char| c.is_ascii_alphabetic())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
        });
        match scheme {
            Some(s) if !s.eq_ignore_ascii_case("https") => {
                return Err(other("redirected to a URL that is not https"));
            }
            Some(_) => return Url::parse(to),
            None if to.starts_with("//") => return Url::parse(&format!("https:{to}")),
            None => {}
        }
        let path = self.target.split('?').next().unwrap_or_default();
        let target = match to.chars().next() {
            None => self.target.clone(),
            Some('/') => to.to_string(),
            Some('?') => format!("{path}{to}"),
            Some(_) => format!("{}{to}", &path[..path.rfind('/').map_or(0, |at| at + 1)]),
        };
        let (path, query) = target.split_at(target.find('?').unwrap_or(target.len()));
        Ok(Url {
            target: format!("{}{query}", without_dots(path)),
            ..self.clone()
        })
    }
}

/// The URL as text (curl's `%{redirect_url}`).
impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "https://{}{}", self.authority, self.target)
    }
}

/// `path` (it starts with `/`) without its `.` and `..` parts (RFC 3986, 5.2.4).
fn without_dots(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').skip(1).collect();
    let mut out: Vec<&str> = Vec::new();
    for (n, part) in parts.iter().enumerate() {
        let last = n + 1 == parts.len();
        match *part {
            "." | ".." => {
                if *part == ".." {
                    out.pop();
                }
                if last {
                    out.push("");
                }
            }
            part => out.push(part),
        }
    }
    format!("/{}", out.join("/"))
}

/// `text` with every byte a URL may not hold (a space, a control, anything not ASCII) as
/// `%XX`.
fn quote(text: &[u8]) -> String {
    text.iter()
        .map(|&b| match b {
            0x21..=0x7E => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// `text` with its `%XX` escapes decoded (Python's `unquote`).
fn unquote(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let hex = |at: usize| {
        bytes
            .get(at)
            .and_then(|&b| char::from(b).to_digit(16))
            .map(|d| d as u8)
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match (bytes[at], hex(at + 1), hex(at + 2)) {
            (b'%', Some(high), Some(low)) => {
                out.push(high << 4 | low);
                at += 3;
            }
            (b, _, _) => {
                out.push(b);
                at += 1;
            }
        }
    }
    out
}

/// Standard base64, padded.
pub(crate) fn base64(data: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .chain([&0, &0])
            .take(3)
            .fold(0u32, |n, &b| n << 8 | u32::from(b));
        for i in 0..4 {
            out.push(match i <= chunk.len() {
                true => char::from(DIGITS[(n >> (18 - 6 * i) & 63) as usize]),
                false => '=',
            });
        }
    }
    out
}

/// The host (an IPv6 address without its brackets) and the port (`default` when there is
/// none) of `host[:port]`; None when either is not valid.
fn split_port(authority: &str, default: u16) -> Option<(String, u16)> {
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => {
            let (host, port) = rest.split_once(']')?;
            host.parse::<std::net::Ipv6Addr>().ok()?;
            match port {
                "" => (host, ""),
                port => (host, port.strip_prefix(':')?),
            }
        }
        None => {
            let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
            let named = |b: u8| b.is_ascii_alphanumeric() || b"-._".contains(&b);
            if host.is_empty() || !host.bytes().all(named) {
                return None;
            }
            (host, port)
        }
    };
    let port = match port {
        "" => default,
        port if port.bytes().all(|b| b.is_ascii_digit()) => port.parse().ok()?,
        _ => return None,
    };
    Some((host.to_string(), port))
}

/// A TCP connection to `host`, looked up once, by `deadline` ([`connect_any`]). The one place
/// this crate connects from: a test harness build refuses any host but this machine's
/// loopback, before it looks the name up.
pub(crate) async fn tcp(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, Error> {
    #[cfg(feature = "test-harness")]
    if host != "localhost"
        && !host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    {
        return Err(other("a test harness build connects only to this machine"));
    }
    let found = tokio::net::lookup_host((host, port)).await;
    let addresses: Vec<SocketAddr> = found.map_err(io_error)?.collect();
    connect_any(&addresses, deadline).await
}

/// A connection to the first of `addresses` that takes one. Each gets an equal share of the
/// time left when its turn comes, so one that never answers (an IPv6 address on a network
/// without IPv6) leaves time for the next. The error is the last address's.
async fn connect_any(addresses: &[SocketAddr], deadline: Instant) -> Result<TcpStream, Error> {
    let mut failed = other("the name has no address");
    for (n, address) in addresses.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        let share = left / (addresses.len() - n) as u32;
        failed = match tokio::time::timeout(share, TcpStream::connect(address)).await {
            Ok(Ok(conn)) => return Ok(conn),
            Ok(Err(e)) => io_error(e),
            Err(_) => Error::TimedOut,
        };
    }
    Err(failed)
}

/// Runs `work` to its end, or to [`Error::TimedOut`] at the deadline it is given, `timeout`
/// from now. A name lookup still under way then is left behind, not waited for.
pub(crate) fn within<T, F: Future<Output = Result<T, Error>>>(
    timeout: Duration,
    work: impl FnOnce(Instant) -> F,
) -> Result<T, Error> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(io_error)?;
    let result = runtime.block_on(async {
        let deadline = Instant::now() + timeout;
        tokio::time::timeout_at(deadline, work(deadline))
            .await
            .unwrap_or(Err(Error::TimedOut))
    });
    runtime.shutdown_background();
    result
}

/// An HTTPS client. Each call makes its own connection (several, when redirected) and ends
/// within the client's `timeout`.
pub struct Client {
    tls: Arc<ClientConfig>,
    env: Environment,
    timeout: Duration,
}

impl Client {
    pub fn new(roots: Roots, env: Environment, timeout: Duration) -> Result<Client, Error> {
        let mut tls = ClientConfig::builder_with_provider(proxy::ca::provider())
            .with_safe_default_protocol_versions()
            .map_err(other)?
            .with_root_certificates(roots.store(&env)?)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Client {
            tls: Arc::new(tls),
            env,
            timeout,
        })
    }

    /// POSTs `body`; the first `limit` bytes of the answer's body: the server has taken the
    /// request, so a longer answer, whose rest is not read, is no error. Any status but 2xx is
    /// an error, a redirect too: urllib follows one with a GET, without the body, and would
    /// take that answer for success.
    pub fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        limit: usize,
    ) -> Result<Vec<u8>, Error> {
        within(self.timeout, |deadline| async move {
            let url = Url::parse(url)?;
            let body = Bytes::copy_from_slice(body);
            let sent = self
                .send(Method::POST, &url, headers, body, deadline)
                .await?;
            read(sent.answer, limit).await.map(|(body, _)| body)
        })
    }

    /// GETs `url`, following at most [`MAX_REDIRECTS`] redirects, to https only; the
    /// answer's body, at most `limit` bytes.
    pub fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, Error> {
        within(self.timeout, |deadline| async move {
            let mut url = Url::parse(url)?;
            for _ in 0..=MAX_REDIRECTS {
                let sent = self
                    .send(Method::GET, &url, &[], Bytes::new(), deadline)
                    .await?;
                match redirect(&sent.answer) {
                    Some(to) => url = url.join(to)?,
                    None => {
                        return match read(sent.answer, limit).await? {
                            (body, true) => Ok(body),
                            (_, false) => Err(Error::TooLarge(limit)),
                        };
                    }
                }
            }
            Err(other(format!("more than {MAX_REDIRECTS} redirects")))
        })
    }

    /// The URL `url` redirects to (HEAD), not followed; None when it does not redirect.
    pub fn head_location(&self, url: &str) -> Result<Option<String>, Error> {
        within(self.timeout, |deadline| async move {
            let url = Url::parse(url)?;
            let sent = self
                .send(Method::HEAD, &url, &[], Bytes::new(), deadline)
                .await?;
            match redirect(&sent.answer) {
                Some(to) => Ok(Some(url.join(to)?.to_string())),
                None => refuse_status(sent.answer.status()).map(|()| None),
            }
        })
    }

    /// Sends one request on a connection of its own; the answer's head has been read.
    async fn send(
        &self,
        method: Method,
        url: &Url,
        headers: &[(&str, &str)],
        body: Bytes,
        deadline: Instant,
    ) -> Result<Sent, Error> {
        let mut request = Request::new(Full::new(body));
        *request.method_mut() = method;
        *request.uri_mut() = url.target.parse().map_err(other)?;
        let map = request.headers_mut();
        let host = HeaderValue::from_str(&url.authority).map_err(other)?;
        map.insert(header::HOST, host);
        let agent = user_agent();
        map.insert(
            header::USER_AGENT,
            HeaderValue::from_str(&agent).map_err(other)?,
        );
        map.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        map.insert(header::CONNECTION, HeaderValue::from_static("close"));
        for (name, value) in headers {
            map.insert(
                HeaderName::from_bytes(name.as_bytes()).map_err(other)?,
                HeaderValue::from_str(value).map_err(other)?,
            );
        }
        let conn = match self.env.proxy_for(&url.authority)? {
            Some(proxy) => proxy.tunnel(url, deadline).await?,
            None => tcp(&url.host, url.port, deadline).await?,
        };
        let name = ServerName::try_from(url.host.clone()).map_err(other)?;
        let conn = tokio_rustls::TlsConnector::from(self.tls.clone())
            .connect(name, conn)
            .await
            .map_err(io_error)?;
        let (mut sender, driver) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(MAX_HEAD)
            .max_headers(MAX_HEADERS)
            .handshake(hyper_util::rt::TokioIo::new(conn))
            .await
            .map_err(http_error)?;
        // Runs the connection until the answer is read; it ends with the runtime.
        tokio::spawn(async move {
            let _ = driver.await;
        });
        let answer = sender.send_request(request).await.map_err(http_error)?;
        Ok(Sent {
            answer,
            _sender: sender,
        })
    }
}

/// `ai-dlp/<version>`, the agent 0.6.0's team service names.
fn user_agent() -> String {
    format!("ai-dlp/{}", aidlp_scan::pypatterns::VERSION)
}

/// An answer whose body is not read yet, with what keeps its connection open.
struct Sent {
    answer: Response<Incoming>,
    _sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
}

/// Where the answer redirects to: the `Location` of a 301, 302, 303, 307 or 308.
fn redirect(answer: &Response<Incoming>) -> Option<&[u8]> {
    if !matches!(answer.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    answer.headers().get(header::LOCATION).map(|v| v.as_bytes())
}

/// An error for any status but 2xx.
fn refuse_status(status: StatusCode) -> Result<(), Error> {
    if status.is_success() {
        return Ok(());
    }
    let reason = status.canonical_reason().unwrap_or_default();
    Err(Error::Status(status.as_u16(), reason.to_string()))
}

/// The first `limit` bytes of a 2xx answer's body, and whether that is all of it; the rest
/// is not read.
async fn read(answer: Response<Incoming>, limit: usize) -> Result<(Vec<u8>, bool), Error> {
    refuse_status(answer.status())?;
    let mut body = answer.into_body();
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(http_error)?.into_data() {
            let room = limit - out.len();
            out.extend_from_slice(&data[..data.len().min(room)]);
            if data.len() > room {
                return Ok((out, false));
            }
        }
    }
    Ok((out, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let shown = |url: &str| Url::parse(url).map(|u| (u.host.clone(), u.port, u.to_string()));
        let ok = |host: &str, port, url: &str| Ok((host.to_string(), port, url.to_string()));
        assert_eq!(
            shown("https://a.example"),
            ok("a.example", 443, "https://a.example/")
        );
        assert_eq!(
            shown("HTTPS://a.example:8443/x y?q=\u{e9}#part"),
            ok("a.example", 8443, "https://a.example:8443/x%20y?q=%C3%A9")
        );
        assert_eq!(
            shown("https://a.example?q"),
            ok("a.example", 443, "https://a.example/?q")
        );
        assert_eq!(shown("https://[::1]:1/"), ok("::1", 1, "https://[::1]:1/"));
        for bad in [
            "http://a.example/",
            "a.example",
            "file:///etc/passwd",
            "https://",
            "https:///x",
            "https://user:pw@a.example/",
            "https://a.example:99999/",
            "https://a.example:x/",
            "https://a.example:+1/",
            "https://a b/",
            "https://a\r\nHost: b/",
            "https://[::1/",
            "https://[a.example]/",
        ] {
            assert!(shown(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn redirects_are_resolved_and_stay_on_https() {
        let base = Url::parse("https://a.example:8443/one/two?q=1").unwrap();
        for (location, want) in [
            ("https://b.example/x", "https://b.example/x"),
            ("//b.example/x", "https://b.example/x"),
            ("/x?y#z", "https://a.example:8443/x?y"),
            ("three", "https://a.example:8443/one/three"),
            ("../three", "https://a.example:8443/three"),
            ("../../../three/.", "https://a.example:8443/three/"),
            ("?r=2", "https://a.example:8443/one/two?r=2"),
            ("", "https://a.example:8443/one/two?q=1"),
            ("/a b", "https://a.example:8443/a%20b"),
        ] {
            let got = base.join(location.as_bytes()).unwrap().to_string();
            assert_eq!(got, want, "{location}");
        }
        for bad in [
            "http://a.example/",
            "HTTP://a.example/",
            "file:///etc/passwd",
            "ftp:x",
        ] {
            assert!(base.join(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// The caller chooses: [`Environment::none`] finds only the system's files.
    #[test]
    fn system_paths_are_the_callers_choice() {
        let root = tempfile::tempdir().unwrap();
        let at = |path: &str| root.path().join(path);
        std::fs::create_dir_all(at("etc/ssl/certs")).unwrap();
        std::fs::write(at("etc/ssl/cert.pem"), "").unwrap();
        let system = (Some(at("etc/ssl/cert.pem")), vec![at("etc/ssl/certs")]);
        assert_eq!(
            system_paths(&Environment::none(), Some(root.path())),
            system
        );
        let env = |file: Option<&str>, dir: Option<&str>| Environment {
            cert_file: file.map(OsString::from),
            cert_dir: dir.map(OsString::from),
            ..Environment::none()
        };
        // Each variable replaces its own half, as in OpenSSL.
        assert_eq!(
            system_paths(&env(Some("/f"), None), Some(root.path())),
            (Some("/f".into()), system.1.clone())
        );
        assert_eq!(
            system_paths(&env(None, Some("/a::/b")), Some(root.path())),
            (system.0.clone(), vec!["/a".into(), "/b".into()])
        );
        assert_eq!(
            system_paths(&env(Some(""), Some("")), Some(root.path())),
            (None, vec![])
        );
    }

    /// A listener that takes no connection: its queue (of one) is full, so Linux drops
    /// every further SYN, as a network that swallows them does.
    fn dead() -> (std::net::TcpListener, Vec<std::net::TcpStream>, SocketAddr) {
        use std::os::fd::AsRawFd;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // SAFETY: listen(2) on a listening socket only changes its queue's length.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let address = listener.local_addr().unwrap();
        let mut queued = Vec::new();
        while let Ok(conn) =
            std::net::TcpStream::connect_timeout(&address, Duration::from_millis(200))
        {
            queued.push(conn);
            assert!(queued.len() < 10, "the queue does not fill up");
        }
        (listener, queued, address)
    }

    /// An address that never answers does not use up the time of the ones after it, and all
    /// of them together stay within the deadline.
    #[test]
    fn one_dead_address_leaves_time_for_the_next() {
        const TIMEOUT: Duration = Duration::from_millis(900);
        let (_listener, _queued, dead) = dead();
        let live = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live = live.local_addr().map(|addr| (live, addr)).unwrap();
        let connect = |addresses: &[SocketAddr]| {
            let start = std::time::Instant::now();
            let got = within(TIMEOUT, |deadline| async move {
                connect_any(addresses, deadline)
                    .await?
                    .peer_addr()
                    .map_err(other)
            });
            (got, start.elapsed())
        };
        let (got, took) = connect(&[dead, live.1]);
        assert_eq!(got, Ok(live.1));
        assert!(took >= TIMEOUT / 3 && took < TIMEOUT * 2 / 3, "{took:?}");
        let (got, took) = connect(&[dead, dead, live.1]);
        assert_eq!(got, Ok(live.1));
        assert!(took < TIMEOUT, "{took:?}");
        // A refused address costs nothing.
        let closed: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(connect(&[closed, live.1]).1 < TIMEOUT / 3);
        let (got, took) = connect(&[dead, dead]);
        assert_eq!(got, Err(Error::TimedOut));
        assert!(took >= TIMEOUT && took < TIMEOUT * 3 / 2, "{took:?}");
        assert!(matches!(connect(&[]).0, Err(Error::Other(_))));
    }
}
