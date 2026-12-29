//! Outside-in tests for ai-dlp.
//!
//! A test starts a [`world::World`]: a temp folder with its own config, state and log
//! folders, the proxy under test listening on 127.0.0.1, and fake HTTPS upstreams on
//! 127.0.0.0/8 ([`upstream::FakeUpstream`]). The [`client::Client`] sends `CONNECT
//! <upstream ip:port>` to the proxy, then TLS with the AI domain as SNI, the way an app
//! behind an explicit proxy would. Tests check only what can be seen from outside: what
//! the upstream received, what the client got, and the files in the world's folders.
//!
//! Everything is synchronous for the tests; the network work runs on one shared tokio
//! runtime inside the crate.
//!
//! The full tier ([`system`], tests/system.rs) instead drives the installed package in a
//! systemd container with the real redirect: see tests/e2e/container/run-arch.sh.

pub mod ca;
pub mod client;
pub mod cmd;
pub mod fingerprint;
pub mod fixtures;
pub mod gen;
pub mod load;
pub mod sse;
pub mod system;
pub mod target;
pub mod tun;
pub mod upstream;
pub mod world;

/// The `http` crate's `Version` and `HeaderMap` (hyper re-exports them). Tests use
/// `aidlp_e2e::{Version, HeaderMap}` (or the same names from `client`); the crate does not
/// depend on `http` directly.
pub use hyper::{HeaderMap, Version};

use std::sync::OnceLock;
use tokio::runtime::Runtime;

/// The most header bytes a test client or fake upstream takes over h2: what Chrome does.
pub(crate) const MAX_HEADER_LIST: u32 = 256 << 10;

/// The runtime every fake upstream and client request runs on.
pub(crate) fn rt() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_name("e2e-net")
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

/// The TLS implementation every client and upstream uses (ring: pure Rust and C, no
/// cmake). Deprecated only for lacking post-quantum key exchange, which no test needs.
#[allow(deprecated)]
pub(crate) fn tls_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::ring::default_provider())
}

/// The ai-dlp checkout this crate lives in (tests/e2e is two levels down).
pub fn checkout() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("checkout path")
}
