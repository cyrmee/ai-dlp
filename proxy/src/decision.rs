//! The per-connection decision, from the ClientHello, as 0.6.0's `tls_clienthello`
//! (core/ai_dlp.py) makes it:
//! - a listed name (SNI): intercept and inspect;
//! - a relay name: intercept, then pass on without inspecting;
//! - no name, or ECH, to an address known to serve a listed domain: intercept too (Task 6);
//! - anything else: passed through untouched, never decrypted.

use crate::clienthello::ClientHello;
use crate::domains::Lists;

/// What happens to a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Spliced to its destination untouched.
    PassThrough,
    /// A listed name: decrypted and inspected.
    Inspect,
    /// A relay name: decrypted, then passed on without inspection.
    Relay,
}

/// The decision for `hello` with the domain lists `lists`.
pub fn decide(hello: &ClientHello, lists: &Lists) -> Decision {
    let sni = hello.sni.as_deref();
    if lists.inspected(sni) {
        Decision::Inspect
    } else if lists.relayed(sni) {
        Decision::Relay
    } else {
        Decision::PassThrough
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(sni: Option<&str>, ech: bool) -> ClientHello {
        ClientHello {
            sni: sni.map(String::from),
            ech,
        }
    }

    #[test]
    fn decides_like_0_6_0() {
        let lists = Lists::parse("anthropic.com\nrelay gemini.google.com\n", |_| {});
        let d = |sni, ech| decide(&hello(sni, ech), &lists);
        assert_eq!(d(Some("api.anthropic.com"), false), Decision::Inspect);
        assert_eq!(d(Some("API.ANTHROPIC.COM."), false), Decision::Inspect);
        assert_eq!(d(Some("gemini.google.com"), false), Decision::Relay);
        assert_eq!(d(Some("x.gemini.google.com"), false), Decision::Relay);
        assert_eq!(d(Some("google.com"), false), Decision::PassThrough);
        assert_eq!(d(Some("evilanthropic.com"), false), Decision::PassThrough);
        assert_eq!(d(Some("example.org"), false), Decision::PassThrough);
        // No name or ECH to an address not known to serve a listed domain.
        assert_eq!(d(None, false), Decision::PassThrough);
        assert_eq!(d(None, true), Decision::PassThrough);
        assert_eq!(d(Some("example.org"), true), Decision::PassThrough);
    }

    #[test]
    fn a_listed_name_wins_over_relay() {
        let lists = Lists::parse("google.com\nrelay gemini.google.com\n", |_| {});
        assert_eq!(
            decide(&hello(Some("gemini.google.com"), false), &lists),
            Decision::Inspect
        );
    }
}
