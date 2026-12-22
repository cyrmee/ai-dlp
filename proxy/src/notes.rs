//! The fixed parts of the notes that say why the engine alone did not scan a body: the
//! scanner writes them (scan.rs `Why`, `declined_notes`), and `ai-dlp stats` and `doctor`
//! read them back from the event log. 0.6.0's `ai-dlp stats` knows the first two.

/// Declined by design; the reason and `)` follow.
pub const DECLINED: &str = "Rust scan engine declined (";
/// Failed; the kind and `)` follow.
pub const FAILED: &str = "Rust scan engine failed (";
/// The kind of a failure the crash guard remembers.
pub const CRASH: &str = "crash on an earlier try";
/// No answer in time; `<N> s ` and [`BUSY`] or [`HUNG`] follow.
pub const NO_ANSWER: &str = "Rust scan engine did not answer in ";
/// Other scans ended meanwhile.
pub const BUSY: &str = "while busy";
/// No other scan ended meanwhile.
pub const HUNG: &str = "and no other scan ended (hung)";
