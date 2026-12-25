//! ai-dlp's proxy daemon (`ai-dlp proxy`): listeners, the per-connection decision from the
//! TLS ClientHello, passthrough of everything that is not inspected, interception (the CA's
//! leaf certificates, upstream TLS, HTTP) of listed and relayed domains, and the scan hook
//! that redacts inspected request bodies (and never sends one unscanned, nor refuses one
//! because it could not be scanned) and writes their events. The rest comes in later
//! phase-2 tasks (docs/superpowers/plans/2026-12-19-phase2-proxy-core.md).
//!
//! It runs on tokio's multi-thread runtime ([`run_blocking`]), with the system allocator.

mod account;
#[cfg(windows)]
pub use account::{number_of_text, program_at};
mod addresses;
mod admission;
mod attachments;
mod buffers;
pub mod ca;
pub mod clienthello;
pub mod config;
pub mod decision;
pub mod domains;
pub mod encoding;
mod events;
mod guard;
pub mod host;
mod http;
mod idle;
pub mod inputs;
mod intercept;
mod lastresort;
mod learned;
mod limits;
pub mod listen;
pub mod log;
mod looselog;
mod lru;
mod memory;
pub mod notes;
mod ocr;
pub mod origin;
pub mod passthrough;
pub mod pytext;
mod refusal;
mod reveal;
mod scan;
pub mod stats;
mod store;
pub mod sys;
pub mod upstream;
mod vault;
mod watchdog;
mod websocket;

/// The helper every test starts a proxy with (ruling R-3.10), shared with tests/.
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod test_support;

pub use account::listener_uids;
#[cfg(windows)]
pub use account::own_account;
pub use config::{Config, ConfigError};
pub use listen::Listeners;

use ca::CaWatch;
use domains::DomainList;
use rustls::crypto::CryptoProvider;
use std::fmt;
use std::io;
use std::net::SocketAddr;
#[cfg(feature = "test-harness")]
use std::path::PathBuf;
use std::sync::Arc;
use upstream::Upstream;

/// What every connection's task shares.
pub(crate) struct Shared {
    pub domains: Arc<DomainList>,
    /// The addresses known to serve a listed domain.
    pub addresses: addresses::Addresses,
    /// The addresses the listeners are bound at: a destination among them is refused.
    pub own_listeners: Vec<std::net::SocketAddr>,
    /// The CA leaves are made with and what it covers, read again when its files change
    /// (None inside when it cannot be read: listed and relayed connections are then
    /// closed, never passed through).
    pub ca: Arc<CaWatch>,
    pub provider: Arc<CryptoProvider>,
    pub upstream: Upstream,
    /// The scan engine and its inputs.
    pub scanner: Arc<scan::Scanner>,
    /// Places under the connection cap (`AI_DLP_MAX_CONNECTIONS`): an accept loop takes
    /// one before it accepts, and the connection holds it until its task ends.
    pub places: Arc<tokio::sync::Semaphore>,
    /// Which account sent a request, and whose are stored.
    pub accounts: Arc<account::Accounts>,
    /// Hang-ups and refused certificates, by host (crate::refusal).
    pub refusals: refusal::Refusals,
    /// What the open tunnelled WebSockets watch to close once inspected (R-3.7).
    pub tunnels: websocket::TunnelWatch,
}

/// The fault an `x-ai-dlp-test-fault` header value asks for, by name: `decline`, `fail`,
/// `panic`, `sleep`, `hang`, `hang-first-pass`, `abort`, `abort-last-resort`,
/// `hang-last-resort`, `hang-abort-last-resort`, `fail-last-resort` or `report` (test harness
/// builds only: no other build has this function, nor reads the header).
#[cfg(feature = "test-harness")]
pub fn test_fault(value: &[u8]) -> Option<&'static str> {
    scan::Fault::parse(value).map(scan::Fault::name)
}

/// Why the proxy stopped (or never started).
#[derive(Debug)]
pub enum RunError {
    /// Nothing to listen on.
    NoListeners,
    /// A listener could not be bound.
    Bind(SocketAddr, io::Error),
    /// The runtime could not be made.
    Runtime(io::Error),
    /// The upstream TLS settings could not be made.
    UpstreamTls(String),
    /// The extra upstream CA (`--trust-upstream-ca`) cannot be used.
    #[cfg(feature = "test-harness")]
    UpstreamCa(PathBuf, String),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunError::NoListeners => write!(f, "no listener to run"),
            RunError::Bind(addr, e) => write!(f, "cannot listen at {addr}: {e}"),
            RunError::Runtime(e) => write!(f, "cannot start the runtime: {e}"),
            RunError::UpstreamTls(e) => write!(f, "upstream TLS: {e}"),
            #[cfg(feature = "test-harness")]
            RunError::UpstreamCa(path, e) => write!(f, "{}: {e}", path.display()),
        }
    }
}

impl std::error::Error for RunError {}

/// Runs the proxy on a new multi-thread runtime until a listener fails to bind. It does not
/// return otherwise: the process ends by signal.
pub fn run_blocking(config: Config, listeners: Listeners) -> Result<(), RunError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("ai-dlp-proxy")
        .build()
        .map_err(RunError::Runtime)?;
    runtime.block_on(run(config, listeners))
}

/// Binds every listener, logging `listening at HOST:PORT` for each, then serves.
pub async fn run(config: Config, listeners: Listeners) -> Result<(), RunError> {
    if listeners.is_empty() {
        return Err(RunError::NoListeners);
    }
    // Every listener is bound first: each must know all their addresses (self-connect guard).
    let mut transparent = Vec::new();
    for addr in &listeners.transparent {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| RunError::Bind(*addr, e))?;
        let local = listener.local_addr().unwrap_or(*addr);
        transparent.push((listener, local));
    }
    #[allow(unused_mut)]
    let mut connect = Vec::new();
    #[cfg(feature = "test-harness")]
    for addr in &listeners.connect {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| RunError::Bind(*addr, e))?;
        let local = listener.local_addr().unwrap_or(*addr);
        connect.push((listener, local));
    }
    serve(config, transparent, connect).await
}

/// Listeners a test has bound itself (test harness only): port 0, kept open from the bind
/// to the proxy, so no other test can take the port in between, and the test knows the
/// address before the proxy starts.
#[cfg(feature = "test-harness")]
#[derive(Debug, Default)]
pub struct Bound {
    pub transparent: Vec<std::net::TcpListener>,
    pub connect: Vec<std::net::TcpListener>,
}

/// [`run_blocking`] on listeners the caller has bound (test harness only).
#[cfg(feature = "test-harness")]
pub fn run_bound_blocking(config: Config, bound: Bound) -> Result<(), RunError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("ai-dlp-proxy")
        .build()
        .map_err(RunError::Runtime)?;
    runtime.block_on(async move {
        let take = |listeners: Vec<std::net::TcpListener>| {
            listeners
                .into_iter()
                .map(|l| {
                    let local = l.local_addr().map_err(RunError::Runtime)?;
                    l.set_nonblocking(true)
                        .and_then(|()| tokio::net::TcpListener::from_std(l))
                        .map(|l| (l, local))
                        .map_err(|e| RunError::Bind(local, e))
                })
                .collect::<Result<Vec<_>, RunError>>()
        };
        let (transparent, connect) = (take(bound.transparent)?, take(bound.connect)?);
        if transparent.is_empty() && connect.is_empty() {
            return Err(RunError::NoListeners);
        }
        serve(config, transparent, connect).await
    })
}

/// Serves on bound listeners: the transparent ones, and the CONNECT front-end's (test
/// harness builds; always empty otherwise).
async fn serve(
    config: Config,
    transparent: Vec<(tokio::net::TcpListener, SocketAddr)>,
    connect: Vec<(tokio::net::TcpListener, SocketAddr)>,
) -> Result<(), RunError> {
    #[cfg(not(feature = "test-harness"))]
    let _: Vec<(tokio::net::TcpListener, SocketAddr)> = connect;
    // R-2.23: descriptors first, then the cap they allow.
    let max_connections = limits::apply(config.max_connections);
    #[allow(unused_mut)]
    let mut own_listeners = Vec::new();
    own_listeners.extend(transparent.iter().map(|(_, local)| *local));
    #[cfg(feature = "test-harness")]
    own_listeners.extend(connect.iter().map(|(_, local)| *local));
    let provider = ca::provider();
    let ca = Arc::new(CaWatch::new(
        &config.confdir,
        config.ca_file.clone(),
        provider.clone(),
    ));
    #[allow(unused_mut)]
    let mut extra_roots = Vec::new();
    #[cfg(feature = "test-harness")]
    if let Some(path) = &config.extra_upstream_ca {
        extra_roots = extra_upstream_roots(path)?;
    }
    #[cfg(feature = "test-harness")]
    let address_lookup = config.address_lookup;
    #[cfg(not(feature = "test-harness"))]
    let address_lookup = true;
    let upstream = Upstream::new(provider.clone(), extra_roots, own_listeners.clone())
        .map_err(|e| RunError::UpstreamTls(e.to_string()))?;
    let scanner = Arc::new(scan::Scanner::new(&config, &provider));
    let shared = Arc::new(Shared {
        domains: Arc::new(DomainList::new(config.domains_file.clone(), ca.clone())),
        addresses: addresses::Addresses::new(),
        own_listeners,
        ca,
        provider,
        upstream,
        scanner,
        places: Arc::new(tokio::sync::Semaphore::new(max_connections)),
        accounts: Arc::new(account::Accounts::new(&config)),
        refusals: refusal::Refusals::default(),
        tunnels: websocket::TunnelWatch::default(),
    });
    memory::settle();
    // Read domains.txt now, so its "inspecting N domain(s)" line comes first.
    shared.domains.current().await;
    // Resolve the listed domains now and every RESOLVE_EVERY seconds (0.6.0's `running`).
    if address_lookup {
        tokio::spawn(addresses::resolve_loop(shared.clone()));
    }
    // One watcher for every tunnelled WebSocket (crate::websocket, R-3.7).
    tokio::spawn(websocket::tunnel_watch_loop(shared.clone()));
    // A proxy whose scans no longer end exits, to be restarted (crate::watchdog).
    tokio::spawn(watchdog::run(shared.scanner.clone()));
    // What is free goes back to the system when there is nothing to do (crate::memory).
    tokio::spawn(memory::run(shared.scanner.clone()));
    // Learned values are saved every LEARN_SAVE_EVERY seconds, and when the proxy is
    // stopped (0.6.0's `done()`); a stop is not a crash, so the crash guard forgets this
    // process's scans then (crate::guard).
    tokio::spawn(learned::flush_loop(shared.scanner.learned().clone()));
    let scanner = shared.scanner.clone();
    learned::save_on_exit(shared.scanner.learned().clone(), move || {
        let gone = scanner.stop_guard();
        if gone > 0 {
            log::line(format_args!(
                "ai-dlp: stopping: {gone} scan(s) in progress are not remembered as a crash"
            ));
        }
    });
    #[allow(unused_mut)]
    let mut serving: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    for (listener, local) in transparent {
        // Log contract (tests/e2e/README.md): "listening at <addr>", once bound.
        log::line(format_args!(
            "ai-dlp: transparent proxy listening at {local}"
        ));
        serving.spawn(listen::transparent::accept_loop(listener, shared.clone()));
    }
    #[cfg(feature = "test-harness")]
    for (listener, local) in connect {
        // Log contract (tests/e2e/README.md): "listening at <addr>", once bound.
        log::line(format_args!(
            "ai-dlp: CONNECT proxy (test harness) listening at {local}"
        ));
        serving.spawn(listen::connect::accept_loop(listener, shared.clone()));
    }
    // Log contract (tests/e2e/README.md): "ai-dlp <version> running", as 0.6.0's
    // `running()` hook logs it once mitmproxy serves; the full tier waits for it.
    log::line(format_args!("ai-dlp {} running", aidlp_scan::VERSION));
    // The accept loops never end.
    while serving.join_next().await.is_some() {}
    Ok(())
}

/// The certificates of the `--trust-upstream-ca` PEM file (test harness only).
#[cfg(feature = "test-harness")]
fn extra_upstream_roots(
    path: &std::path::Path,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, RunError> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let bad = |e: String| RunError::UpstreamCa(path.to_path_buf(), e);
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|e| bad(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| bad(e.to_string()))?;
    if certs.is_empty() {
        return Err(bad("no certificate".into()));
    }
    Ok(certs)
}
