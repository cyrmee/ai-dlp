//! The proxy's own log: one line per message on stderr, which the service's journal (and
//! the e2e harness's proxy.log) collects. Some lines are contracts that tests and tools wait
//! on (tests/e2e/README.md, "Log contracts the Rust proxy must honour"); their wording is
//! kept by the callers, with a comment naming the contract.

use std::fmt;
use std::io::Write;

/// Writes `message` and a newline to stderr in one write, so lines from several tasks never
/// interleave. A failed write (stderr closed) is ignored: logging never stops the proxy.
pub fn line(message: fmt::Arguments<'_>) {
    let text = format!("{message}\n");
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}
