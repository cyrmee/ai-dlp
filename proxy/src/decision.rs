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
    /// No name, or Encrypted Client Hello, to a known AI address: decrypted (leaf for the
    /// address), and its requests inspected. `ech` says which of the two it was.
    Forced { ech: bool },
}

/// The decision for `hello` with the domain lists `lists`; `known_address`: the connection's
/// destination is a known AI address ([`crate::addresses`]).
pub fn decide(hello: &ClientHello, lists: &Lists, known_address: bool) -> Decision {
    let sni = hello.sni.as_deref();
    if lists.inspected(sni) {
        Decision::Inspect
    } else if lists.relayed(sni) {
        Decision::Relay
    } else if known_address && (sni.is_none_or(str::is_empty) || hello.ech) {
        Decision::Forced { ech: hello.ech }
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
        let lists = Lists::parse("anthropic.com\nrelay gemini.google.com\n", |_, _| {});
        let d = |sni, ech| decide(&hello(sni, ech), &lists, false);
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
    fn no_name_or_ech_to_a_known_address_is_forced() {
        let lists = Lists::parse("anthropic.com\nrelay gemini.google.com\n", |_, _| {});
        let d = |sni, ech, known| decide(&hello(sni, ech), &lists, known);
        assert_eq!(d(None, false, true), Decision::Forced { ech: false });
        assert_eq!(d(Some(""), false, true), Decision::Forced { ech: false });
        // ECH, with or without the outer name, and with an unlisted one.
        assert_eq!(d(None, true, true), Decision::Forced { ech: true });
        assert_eq!(
            d(Some("cloudflare-ech.com"), true, true),
            Decision::Forced { ech: true }
        );
        // An ordinary hello with an unlisted name to a known address is passed through.
        assert_eq!(d(Some("example.org"), false, true), Decision::PassThrough);
        // Not known: passed through.
        assert_eq!(d(None, true, false), Decision::PassThrough);
        // A listed or relay name decides by itself, known address or not.
        assert_eq!(d(Some("api.anthropic.com"), true, true), Decision::Inspect);
        assert_eq!(d(Some("gemini.google.com"), true, true), Decision::Relay);
    }

    #[test]
    fn a_listed_name_wins_over_relay() {
        let lists = Lists::parse("google.com\nrelay gemini.google.com\n", |_, _| {});
        assert_eq!(
            decide(&hello(Some("gemini.google.com"), false), &lists, false),
            Decision::Inspect
        );
    }
}
