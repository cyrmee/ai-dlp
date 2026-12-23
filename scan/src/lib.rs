//! aidlp_scan: ai-dlp's scanner, a plain Rust library. `engine::Engine` is what a program
//! calls (the proxy); with the `python` feature the crate is also the Python extension
//! module the mitmproxy addon loads (python.rs), a thin wrapper over it.
//!
//! Text is handled as bytes in surrogatepass form: Python's `text.encode("utf-8",
//! "surrogatepass")` (see text.rs).

pub mod cache;
pub mod checks;
pub mod engine;
pub mod extract;
pub mod gitleaks;
pub mod json;
pub mod listed;
pub mod marker;
pub mod mime;
pub mod pool;
pub mod present;
pub mod proto;
pub mod pybin;
pub mod pyre;
#[cfg(feature = "python")]
pub mod python;
pub mod rebuild;
pub mod redact;
pub mod replace;
pub mod rules;
/// The patterns and constants of core/rules, VERSION and SOURCE_DIGEST, written by build.rs
/// into OUT_DIR/rules.rs (see codegen/emit.rs); each item has its Python name.
#[allow(dead_code, clippy::all)]
pub mod rules_data {
    include!(concat!(env!("OUT_DIR"), "/rules.rs"));
}
/// rules_data under the name the engine's files use.
pub use rules_data as pypatterns;
#[rustfmt::skip]
pub mod tables;
pub mod text;

pub use engine::{admission, COST_BASE, COST_FACTOR, GITLEAKS_TIMEOUT, SMALL_BODY, VERSION};
/// The API a program calls, as `aidlp_scan::Engine` and so on. (The Python module's own class,
/// `python::Engine`, stays in its module.)
pub use engine::{Engine, EngineConfig, Redacted, ScanError, ScanInput};
pub use tables::{PY_VERSION, UNIDATA_VERSION};
