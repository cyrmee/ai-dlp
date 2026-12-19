//! ai-dlp's proxy daemon (`ai-dlp proxy`): listeners, the per-connection decision from the
//! TLS ClientHello, and passthrough of everything that is not inspected. Interception, the
//! scan hook and events come in later phase-2 tasks
//! (docs/superpowers/plans/2026-12-19-phase2-proxy-core.md).
//!
//! It runs on tokio's multi-thread runtime ([`run_blocking`]), with the system allocator.

pub mod clienthello;
pub mod config;
pub mod decision;
pub mod domains;
pub mod host;
pub mod listen;
pub mod log;
pub mod passthrough;
pub mod stats;

pub use config::{Config, ConfigError};
pub use listen::Listeners;

use domains::DomainList;
use std::fmt;
use std::io;
#[cfg(feature = "test-harness")]
use std::net::SocketAddr;
use std::sync::Arc;

/// What every connection's task shares.
pub(crate) struct Shared {
    #[allow(dead_code)] // read from Task 3 on (the CA in the confdir, the upstream CA)
    pub config: Config,
    pub domains: DomainList,
    /// The addresses the listeners are bound at: a destination among them is refused.
    pub own_listeners: Vec<std::net::SocketAddr>,
}

/// Why the proxy stopped (or never started).
#[derive(Debug)]
pub enum RunError {
    /// Nothing to listen on.
    NoListeners,
    /// A listener could not be bound.
    #[cfg(feature = "test-harness")]
    Bind(SocketAddr, io::Error),
    /// The runtime could not be made.
    Runtime(io::Error),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunError::NoListeners => write!(f, "no listener to run"),
            #[cfg(feature = "test-harness")]
            RunError::Bind(addr, e) => write!(f, "cannot listen at {addr}: {e}"),
            RunError::Runtime(e) => write!(f, "cannot start the runtime: {e}"),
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
    #[cfg(feature = "test-harness")]
    let mut connect = Vec::new();
    #[cfg(feature = "test-harness")]
    for addr in &listeners.connect {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| RunError::Bind(*addr, e))?;
        let local = listener.local_addr().unwrap_or(*addr);
        connect.push((listener, local));
    }
    #[allow(unused_mut)]
    let mut own_listeners = Vec::new();
    #[cfg(feature = "test-harness")]
    own_listeners.extend(connect.iter().map(|(_, local)| *local));
    let shared = Arc::new(Shared {
        domains: DomainList::new(config.domains_file.clone()),
        config,
        own_listeners,
    });
    // Read domains.txt now, so its "inspecting N domain(s)" line comes first.
    shared.domains.current();
    #[allow(unused_mut)]
    let mut serving: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    #[cfg(feature = "test-harness")]
    for (listener, local) in connect {
        // Log contract (tests/e2e/README.md): "listening at <addr>", once bound.
        log::line(format_args!(
            "ai-dlp: CONNECT proxy (test harness) listening at {local}"
        ));
        serving.spawn(listen::connect::accept_loop(listener, shared.clone()));
    }
    // The accept loops never end.
    while serving.join_next().await.is_some() {}
    Ok(())
}
