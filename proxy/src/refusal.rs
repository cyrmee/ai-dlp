//! Certificate refusals: an app that refuses ai-dlp's certificate for a listed host, with a
//! TLS alert or by hanging up during the handshake again and again, is recorded as a
//! `rejected` event, as 0.6.0 does (core/ai_dlp.py `tls_failed_client`,
//! `tls_established_client` and `refusal_kind`), so `ai-dlp doctor`, `ai-dlp stats` and the
//! widget can name it. Nothing of its requests left (nothing was ever sent).
//!
//! 0.6.0 reads the error text mitmproxy keeps for a failed client handshake
//! (`conn.error`). That text is mitmproxy's own rewrite (`ClientTLSLayer.on_handshake_error`)
//! of an OpenSSL error. [`failure`] produces the same text from what rustls reports, by the
//! table in [`failure`]'s doc, and [`refusal_kind`] is `refusal_kind` itself, so the two
//! halves can each be checked against 0.6.0:
//! - the alert rows were checked against OpenSSL 3.5 through pyOpenSSL: every fatal alert a
//!   client can send during the handshake ends in `refused` through mitmproxy's rewrite and
//!   0.6.0's `refusal_kind` (the unit test `every_alert_ends_in_a_refusal` lists them);
//! - the rest follow mitmproxy's tls.py (`receive_handshake_data`, `on_handshake_error`).
//!
//! What counts (the same rules as 0.6.0):
//! - a real refusal (an alert, or any other failure after the certificate went out) is
//!   recorded at once;
//! - a hang-up (the connection ended after the proxy's first flight, with no alert) counts
//!   only when it is the third within `HANGUP_WINDOW` for that host, with no successful
//!   handshake for it in between; it is recorded as "the app hung up during the handshake N
//!   times in a row";
//! - an app that left before seeing the certificate, a malformed hello, and a TLS version
//!   mismatch are not recorded;
//! - one event per host per `REJECTED_EVERY`.
//!
//! Both maps (hang-ups and last events, by host) hold at most 1,000 hosts, the oldest first
//! out.

use crate::lru::Ordered;
use aidlp_scan::pypatterns as pp;
use rustls::AlertDescription;
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// REJECTED_EVERY: between two "certificate refused" events for one host.
pub(crate) const REJECTED_EVERY: Duration = Duration::from_secs(pp::REJECTED_EVERY as u64);
/// HANGUPS_TO_REPORT: hang-ups in a row that count as a refusal.
pub(crate) const HANGUPS_TO_REPORT: usize = pp::HANGUPS_TO_REPORT as usize;
/// HANGUP_WINDOW: within which they must happen.
pub(crate) const HANGUP_WINDOW: Duration = Duration::from_secs(pp::HANGUP_WINDOW as u64);
/// Hosts kept in each map.
pub(crate) const MAP_MAX: usize = 1_000;
/// The longest reason the log and the event keep (0.6.0's `error[:160]`).
const REASON_MAX: usize = 160;

/// The note of every `rejected` event.
pub(crate) const NOTE: &str = "the app refused ai-dlp's certificate (it pins certificates or does \
                               not trust the CA); nothing was sent";

/// What a failed handshake says about the certificate (0.6.0's `refusal_kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The app said it does not trust the certificate.
    Refused,
    /// The app closed the connection during the handshake.
    Hangup,
}

/// `refusal_kind`: what a failed client handshake says about ai-dlp's certificate, from
/// mitmproxy's error text. None: the app left before seeing the certificate, or the failure
/// has nothing to do with it (a TLS version mismatch, a malformed hello).
pub(crate) fn refusal_kind(error: &str) -> Option<Kind> {
    let e = error.to_lowercase();
    if e.is_empty()
        || e == "connection closed early"
        || e.contains("cannot parse clienthello")
        || e.contains("agree on a tls version")
    {
        return None;
    }
    // (Checked first: mitmproxy's hang-up message also mentions "does not trust".)
    if e.contains("disconnected during the handshake") || e == "connection closed" {
        return Some(Kind::Hangup);
    }
    if [
        "unknown ca",
        "bad certificate",
        "certificate unknown",
        "does not trust",
    ]
    .iter()
    .any(|k| e.contains(k))
    {
        return Some(Kind::Refused);
    }
    e.contains("may not trust").then_some(Kind::Refused)
}

/// Where in the handshake a failure came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// Reading the client's hello.
    Hello,
    /// After it: the proxy's flight, then the client's answer.
    Handshake,
}

/// A failed client handshake, as mitmproxy sees it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Failure {
    /// `conn.error`: what 0.6.0's `refusal_kind` reads.
    pub error: String,
    /// mitmproxy's own log line for it (None for "connection closed early": it logs none).
    pub log: Option<String>,
}

/// The alerts a client can send, with the text OpenSSL gives the receiving side (checked
/// against OpenSSL 3.5, the experiment of the module doc). Every row ends in a refusal:
/// the three that name the certificate (`unknown ca`, `bad certificate`, `certificate
/// unknown`) through mitmproxy's "does not trust" rewrite, the others through its generic
/// "may not trust" one. One unit test per row (`alert_rows`).
pub(crate) const ALERTS: &[(AlertDescription, &str)] = &[
    (
        AlertDescription::UnexpectedMessage,
        "tls alert unexpected message",
    ),
    (AlertDescription::BadRecordMac, "tls alert bad record mac"),
    (
        AlertDescription::HandshakeFailure,
        "tls alert handshake failure",
    ),
    (
        AlertDescription::BadCertificate,
        "tls alert bad certificate",
    ),
    (
        AlertDescription::UnsupportedCertificate,
        "tls alert unsupported certificate",
    ),
    (
        AlertDescription::CertificateRevoked,
        "tls alert certificate revoked",
    ),
    (
        AlertDescription::CertificateExpired,
        "tls alert certificate expired",
    ),
    (
        AlertDescription::CertificateUnknown,
        "tls alert certificate unknown",
    ),
    (
        AlertDescription::IllegalParameter,
        "tls alert illegal parameter",
    ),
    (AlertDescription::UnknownCA, "tlsv1 alert unknown ca"),
    (AlertDescription::AccessDenied, "tlsv1 alert access denied"),
    (AlertDescription::DecodeError, "tlsv1 alert decode error"),
    (AlertDescription::DecryptError, "tlsv1 alert decrypt error"),
    (
        AlertDescription::ProtocolVersion,
        "tlsv1 alert protocol version",
    ),
    (
        AlertDescription::InsufficientSecurity,
        "tlsv1 alert insufficient security",
    ),
    (
        AlertDescription::InternalError,
        "tlsv1 alert internal error",
    ),
    (
        AlertDescription::InappropriateFallback,
        "tlsv1 alert inappropriate fallback",
    ),
    (AlertDescription::UserCanceled, "tlsv1 alert user cancelled"),
    (
        AlertDescription::MissingExtension,
        "tlsv13 alert missing extension",
    ),
    (
        AlertDescription::UnsupportedExtension,
        "tlsv1 unsupported extension",
    ),
    (
        AlertDescription::UnrecognisedName,
        "tlsv1 unrecognized name",
    ),
    (
        AlertDescription::CertificateRequired,
        "tlsv13 alert certificate required",
    ),
    (
        AlertDescription::NoApplicationProtocol,
        "tlsv1 alert no application protocol",
    ),
];

/// The text of OpenSSL's errors in pyOpenSSL's repr, which mitmproxy's `receive_handshake_data`
/// leaves in place unless one of its own cases matches.
fn openssl(text: &str) -> String {
    format!("OpenSSL Error([('SSL routines', '', '{text}')])")
}

/// mitmproxy's `last_err in [...]` rewrite (`receive_handshake_data`): the alert that
/// OpenSSL 3 words as `tlsv1 alert unknown ca` becomes the bare text.
fn alert_error(text: &str) -> String {
    match text {
        "tlsv1 alert unknown ca" => text.to_string(),
        _ => openssl(text),
    }
}

/// The error mitmproxy would hold (`conn.error`, after `on_handshake_error`) for a client
/// handshake that failed with `err` at `stage`; `flight`: the proxy had sent its first flight
/// (the certificate) when it did. `dest` is what mitmproxy names: the SNI, else the
/// destination.
///
/// | what rustls (or the socket) reports | mitmproxy's text | kind |
/// |---|---|---|
/// | end of stream, reset or broken pipe, `flight` | `connection closed` -> "The client disconnected during the handshake..." | hang-up |
/// | the same, no flight yet | `connection closed early` | none |
/// | the hello cannot be read (`Stage::Hello`, a rustls error) | `Cannot parse ClientHello: ...` | none |
/// | `AlertReceived(a)`, any alert in [`ALERTS`] (or one unknown) | OpenSSL's text for it | refused |
/// | `PeerIncompatible` of a TLS version (`ServerDoesNotSupportTls12Or13`, `Tls12NotOffered`, `Tls12NotOfferedOrEnabled`) | `('SSL routines', '', 'unsupported protocol')` -> "cannot agree on a TLS version" | none |
/// | any other rustls error, or io error (a protocol violation, no cipher in common, no ALPN in common) | `OpenSSL Error(...)` -> "The client may not trust the proxy's certificate" | refused |
///
/// The last row follows 0.6.0 (mitmproxy's catch-all): an app that sends bytes the proxy
/// cannot follow after its certificate went out is counted as refusing it.
pub(crate) fn failure(err: &io::Error, stage: Stage, flight: bool, dest: &str) -> Failure {
    let raw = raw_error(err, stage, flight);
    rewrite(&raw, dest)
}

fn raw_error(err: &io::Error, stage: Stage, flight: bool) -> String {
    let rustls = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match rustls {
        Some(_) if stage == Stage::Hello => format!("Cannot parse ClientHello: {err}"),
        Some(rustls::Error::AlertReceived(alert)) => {
            match ALERTS.iter().find(|(a, _)| a == alert) {
                Some((_, text)) => alert_error(text),
                None => openssl(&format!("tls alert {alert:?}").to_lowercase()),
            }
        }
        Some(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::ServerDoesNotSupportTls12Or13
            | rustls::PeerIncompatible::Tls12NotOffered
            | rustls::PeerIncompatible::Tls12NotOfferedOrEnabled,
        )) => "OpenSSL Error([('SSL routines', '', 'unsupported protocol')])".to_string(),
        Some(other) => openssl(&other.to_string()),
        None => match err.kind() {
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected => match (stage, flight) {
                (Stage::Handshake, true) => "connection closed".to_string(),
                _ => "connection closed early".to_string(),
            },
            _ if stage == Stage::Hello => format!("Cannot parse ClientHello: {err}"),
            _ => openssl(&err.to_string()),
        },
    }
}

/// mitmproxy's `ClientTLSLayer.on_handshake_error`: the text it keeps as the connection's
/// error, and the line it logs.
fn rewrite(raw: &str, dest: &str) -> Failure {
    let error = if raw.starts_with("Cannot parse ClientHello") {
        raw.to_string()
    } else if raw
        .contains("('SSL routines', 'tls_early_post_process_client_hello', 'unsupported protocol')")
        || raw.contains("('SSL routines', '', 'unsupported protocol')")
    {
        "Client and mitmproxy cannot agree on a TLS version to use. You may need to adjust \
         mitmproxy's tls_version_client_min option."
            .to_string()
    } else if raw.contains("unknown ca")
        || raw.contains("bad certificate")
        || raw.contains("certificate unknown")
    {
        format!("The client does not trust the proxy's certificate for {dest} ({raw})")
    } else if raw == "connection closed" {
        format!(
            "The client disconnected during the handshake. If this happens consistently for \
             {dest}, this may indicate that the client does not trust the proxy's certificate."
        )
    } else if raw == "connection closed early" {
        raw.to_string()
    } else {
        format!("The client may not trust the proxy's certificate for {dest} ({raw})")
    };
    let log = (error != "connection closed early")
        .then(|| format!("Client TLS handshake failed. {error}"));
    Failure { error, log }
}

/// The hang-ups and the refusals recorded so far, by host.
#[derive(Default)]
pub(crate) struct Refusals {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// Hang-ups within the window, per host (`_hangups`).
    hangups: Ordered<String, Vec<Instant>>,
    /// When a refusal was last recorded, per host (`_rejected`).
    rejected: Ordered<String, Instant>,
}

impl Refusals {
    /// `tls_established_client`: a handshake for this host worked, so earlier hang-ups were
    /// not a refused certificate.
    pub(crate) fn established(&self, host: &str) {
        let host = host.to_lowercase();
        let host = host.trim_end_matches('.');
        self.state().hangups.remove(&host.to_string());
    }

    /// `tls_failed_client`, from the point where the host is known to be a listed one and
    /// `kind` is the failure's: the reason to record, or None when this failure is not (yet,
    /// or again) a recorded refusal.
    pub(crate) fn failed(
        &self,
        host: &str,
        kind: Kind,
        error: &str,
        now: Instant,
    ) -> Option<String> {
        let host = host.to_lowercase();
        let host = host.trim_end_matches('.').to_string();
        let mut state = self.state();
        let mut reason = error.to_string();
        if kind == Kind::Hangup {
            let mut recent: Vec<Instant> = state
                .hangups
                .get(&host)
                .map(|times| {
                    times
                        .iter()
                        .copied()
                        .filter(|t| now.saturating_duration_since(*t) < HANGUP_WINDOW)
                        .collect()
                })
                .unwrap_or_default();
            recent.push(now);
            let count = recent.len();
            state.hangups.set(host.clone(), recent);
            while state.hangups.len() > MAP_MAX {
                state.hangups.pop_first();
            }
            if count < HANGUPS_TO_REPORT {
                return None;
            }
            state.hangups.remove(&host);
            reason = format!("the app hung up during the handshake {count} times in a row");
        }
        // Apps retry in a loop: one event per host per REJECTED_EVERY.
        if state
            .rejected
            .get(&host)
            .is_some_and(|last| now.saturating_duration_since(*last) < REJECTED_EVERY)
        {
            return None;
        }
        state.rejected.set(host, now);
        while state.rejected.len() > MAP_MAX {
            state.rejected.pop_first();
        }
        Some(reason.chars().take(REASON_MAX).collect())
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    fn sizes(&self) -> (usize, usize) {
        let state = self.state();
        (state.hangups.len(), state.rejected.len())
    }
}

/// How often a `refused` event (a request the proxy itself refused, ruling R-2.17) may be
/// written for one host and reason: as `rejected`, once per `REJECTED_EVERY`, so a loop of
/// bad requests cannot push the real history out of events.jsonl. At most [`MAP_MAX`]
/// (host, note) pairs are remembered, the oldest first out.
#[derive(Default)]
pub(crate) struct RefusedLimit {
    last: Mutex<Ordered<(String, String), Instant>>,
}

impl RefusedLimit {
    /// Whether an event for this host and note is due now (and counts it as written).
    pub(crate) fn allow(&self, host: &str, note: &str, now: Instant) -> bool {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let key = (host.to_string(), note.to_string());
        if last
            .get(&key)
            .is_some_and(|at| now.saturating_duration_since(*at) < REJECTED_EVERY)
        {
            return false;
        }
        last.set(key, now);
        while last.len() > MAP_MAX {
            last.pop_first();
        }
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.last.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEST: &str = "api.example.test";

    fn alert(a: AlertDescription) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, rustls::Error::AlertReceived(a))
    }

    fn kind_of(err: &io::Error, stage: Stage, flight: bool) -> Option<Kind> {
        refusal_kind(&failure(err, stage, flight, DEST).error)
    }

    /// One test per row of [`ALERTS`]: the alert's text, and the kind it ends in.
    #[test]
    fn alert_rows() {
        for (alert_description, text) in ALERTS {
            let f = failure(&alert(*alert_description), Stage::Handshake, true, DEST);
            assert!(
                f.error.contains(text),
                "{alert_description:?}: {} lacks {text}",
                f.error
            );
            assert_eq!(
                refusal_kind(&f.error),
                Some(Kind::Refused),
                "{alert_description:?}: {}",
                f.error
            );
            assert!(
                f.log
                    .is_some_and(|l| l.starts_with("Client TLS handshake failed. "))
            );
        }
    }

    /// One test per alert, with its literal expectations (not read from [`ALERTS`]): the text
    /// OpenSSL 3.5 gives for it (tests/tools/alert_check.py checks them against OpenSSL and
    /// mitmproxy), the wording mitmproxy's rewrite gives it, and the kind 0.6.0 reads in it.
    macro_rules! alert_row {
        ($name:ident, $alert:expr, $text:expr, $wording:expr) => {
            #[test]
            fn $name() {
                let f = failure(&alert($alert), Stage::Handshake, true, DEST);
                assert!(f.error.contains($text), "{}", f.error);
                assert!(
                    f.error.starts_with($wording),
                    "{} does not start with {}",
                    f.error,
                    $wording
                );
                assert_eq!(refusal_kind(&f.error), Some(Kind::Refused));
                assert_eq!(
                    f.log.as_deref(),
                    Some(format!("Client TLS handshake failed. {}", f.error).as_str())
                );
            }
        };
    }
    const TRUST: &str = "The client does not trust the proxy's certificate for api.example.test (";
    const MAY: &str = "The client may not trust the proxy's certificate for api.example.test (";
    alert_row!(
        alert_unexpected_message,
        AlertDescription::UnexpectedMessage,
        "tls alert unexpected message",
        MAY
    );
    alert_row!(
        alert_bad_record_mac,
        AlertDescription::BadRecordMac,
        "tls alert bad record mac",
        MAY
    );
    alert_row!(
        alert_handshake_failure,
        AlertDescription::HandshakeFailure,
        "tls alert handshake failure",
        MAY
    );
    alert_row!(
        alert_bad_certificate,
        AlertDescription::BadCertificate,
        "tls alert bad certificate",
        TRUST
    );
    alert_row!(
        alert_unsupported_certificate,
        AlertDescription::UnsupportedCertificate,
        "tls alert unsupported certificate",
        MAY
    );
    alert_row!(
        alert_certificate_revoked,
        AlertDescription::CertificateRevoked,
        "tls alert certificate revoked",
        MAY
    );
    alert_row!(
        alert_certificate_expired,
        AlertDescription::CertificateExpired,
        "tls alert certificate expired",
        MAY
    );
    alert_row!(
        alert_certificate_unknown,
        AlertDescription::CertificateUnknown,
        "tls alert certificate unknown",
        TRUST
    );
    alert_row!(
        alert_illegal_parameter,
        AlertDescription::IllegalParameter,
        "tls alert illegal parameter",
        MAY
    );
    alert_row!(
        alert_unknown_ca,
        AlertDescription::UnknownCA,
        "tlsv1 alert unknown ca",
        TRUST
    );
    alert_row!(
        alert_access_denied,
        AlertDescription::AccessDenied,
        "tlsv1 alert access denied",
        MAY
    );
    alert_row!(
        alert_decode_error,
        AlertDescription::DecodeError,
        "tlsv1 alert decode error",
        MAY
    );
    alert_row!(
        alert_decrypt_error,
        AlertDescription::DecryptError,
        "tlsv1 alert decrypt error",
        MAY
    );
    alert_row!(
        alert_protocol_version,
        AlertDescription::ProtocolVersion,
        "tlsv1 alert protocol version",
        MAY
    );
    alert_row!(
        alert_insufficient_security,
        AlertDescription::InsufficientSecurity,
        "tlsv1 alert insufficient security",
        MAY
    );
    alert_row!(
        alert_internal_error,
        AlertDescription::InternalError,
        "tlsv1 alert internal error",
        MAY
    );
    alert_row!(
        alert_inappropriate_fallback,
        AlertDescription::InappropriateFallback,
        "tlsv1 alert inappropriate fallback",
        MAY
    );
    alert_row!(
        alert_user_canceled,
        AlertDescription::UserCanceled,
        "tlsv1 alert user cancelled",
        MAY
    );
    alert_row!(
        alert_missing_extension,
        AlertDescription::MissingExtension,
        "tlsv13 alert missing extension",
        MAY
    );
    alert_row!(
        alert_unsupported_extension,
        AlertDescription::UnsupportedExtension,
        "tlsv1 unsupported extension",
        MAY
    );
    alert_row!(
        alert_unrecognised_name,
        AlertDescription::UnrecognisedName,
        "tlsv1 unrecognized name",
        MAY
    );
    alert_row!(
        alert_certificate_required,
        AlertDescription::CertificateRequired,
        "tlsv13 alert certificate required",
        MAY
    );
    alert_row!(
        alert_no_application_protocol,
        AlertDescription::NoApplicationProtocol,
        "tlsv1 alert no application protocol",
        MAY
    );

    /// The alerts' kinds, as 0.6.0 gives them for what OpenSSL 3.5 reports (the pyOpenSSL
    /// experiment): every fatal alert, whatever its text, is a refusal.
    #[test]
    fn every_alert_ends_in_a_refusal() {
        assert_eq!(ALERTS.len(), 23);
        for (a, _) in ALERTS {
            assert_eq!(
                kind_of(&alert(*a), Stage::Handshake, true),
                Some(Kind::Refused)
            );
            // Before the flight too (a hello-stage alert cannot happen; the stage after it).
            assert_eq!(
                kind_of(&alert(*a), Stage::Handshake, false),
                Some(Kind::Refused)
            );
        }
        // An alert this table does not know is a refusal as well.
        assert_eq!(
            kind_of(
                &alert(AlertDescription::Unknown(250)),
                Stage::Handshake,
                true
            ),
            Some(Kind::Refused)
        );
    }

    #[test]
    fn unknown_ca_reads_as_0_6_0s_does_not_trust_text() {
        let f = failure(
            &alert(AlertDescription::UnknownCA),
            Stage::Handshake,
            true,
            DEST,
        );
        assert_eq!(
            f.error,
            "The client does not trust the proxy's certificate for api.example.test \
             (tlsv1 alert unknown ca)"
        );
    }

    #[test]
    fn bad_certificate_and_certificate_unknown_say_does_not_trust() {
        for a in [
            AlertDescription::BadCertificate,
            AlertDescription::CertificateUnknown,
        ] {
            let f = failure(&alert(a), Stage::Handshake, true, DEST);
            assert!(
                f.error
                    .starts_with("The client does not trust the proxy's certificate for ")
            );
        }
    }

    #[test]
    fn other_alerts_say_may_not_trust() {
        let f = failure(
            &alert(AlertDescription::HandshakeFailure),
            Stage::Handshake,
            true,
            DEST,
        );
        assert!(
            f.error
                .starts_with("The client may not trust the proxy's certificate for "),
            "{}",
            f.error
        );
    }

    #[test]
    fn a_hangup_after_the_flight_is_a_hangup() {
        for kind in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::NotConnected,
        ] {
            let f = failure(&kind.into(), Stage::Handshake, true, DEST);
            assert_eq!(refusal_kind(&f.error), Some(Kind::Hangup), "{kind:?}");
            assert!(
                f.log.as_deref().is_some_and(|l| l.contains(
                    "The client disconnected during the handshake. If this happens consistently for api.example.test"
                )),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn a_close_before_the_flight_is_closed_early_and_logs_nothing() {
        let f = failure(
            &io::ErrorKind::UnexpectedEof.into(),
            Stage::Handshake,
            false,
            DEST,
        );
        assert_eq!(f.error, "connection closed early");
        assert_eq!(f.log, None);
        assert_eq!(refusal_kind(&f.error), None);
        // The hello never arrived whole: also before any flight.
        let f = failure(
            &io::ErrorKind::UnexpectedEof.into(),
            Stage::Hello,
            false,
            DEST,
        );
        assert_eq!(f.error, "connection closed early");
    }

    #[test]
    fn a_hello_rustls_cannot_parse_is_not_a_refusal() {
        let err = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidMessage(rustls::InvalidMessage::MissingData("x")),
        );
        let f = failure(&err, Stage::Hello, false, DEST);
        assert!(
            f.error.starts_with("Cannot parse ClientHello"),
            "{}",
            f.error
        );
        assert_eq!(refusal_kind(&f.error), None);
    }

    #[test]
    fn a_tls_version_mismatch_is_not_a_refusal() {
        for e in [
            rustls::PeerIncompatible::ServerDoesNotSupportTls12Or13,
            rustls::PeerIncompatible::Tls12NotOffered,
            rustls::PeerIncompatible::Tls12NotOfferedOrEnabled,
        ] {
            let err = io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::PeerIncompatible(e),
            );
            let f = failure(&err, Stage::Handshake, false, DEST);
            assert!(
                f.error
                    .starts_with("Client and mitmproxy cannot agree on a TLS version"),
                "{}",
                f.error
            );
            assert_eq!(refusal_kind(&f.error), None);
        }
    }

    /// 0.6.0's catch-all: anything else after the hello reads "may not trust".
    #[test]
    fn other_failures_are_refusals_as_in_0_6_0() {
        let err = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoCipherSuitesInCommon),
        );
        assert_eq!(kind_of(&err, Stage::Handshake, false), Some(Kind::Refused));
        let err = io::Error::new(io::ErrorKind::InvalidData, rustls::Error::DecryptError);
        assert_eq!(kind_of(&err, Stage::Handshake, true), Some(Kind::Refused));
        let err = io::Error::other("something else");
        assert_eq!(kind_of(&err, Stage::Handshake, true), Some(Kind::Refused));
    }

    /// 0.6.0's `refusal_kind`, line by line, on the texts mitmproxy gives it.
    #[test]
    fn refusal_kind_is_0_6_0s() {
        let cases: &[(&str, Option<Kind>)] = &[
            ("", None),
            ("connection closed early", None),
            ("Cannot parse ClientHello: 1603", None),
            (
                "Client and mitmproxy cannot agree on a TLS version to use.",
                None,
            ),
            ("connection closed", Some(Kind::Hangup)),
            (
                "The client disconnected during the handshake. If this happens consistently for x, this may indicate that the client does not trust the proxy's certificate.",
                Some(Kind::Hangup),
            ),
            (
                "The client does not trust the proxy's certificate for x (tlsv1 alert unknown ca)",
                Some(Kind::Refused),
            ),
            ("sslv3 alert bad certificate", Some(Kind::Refused)),
            ("Certificate Unknown", Some(Kind::Refused)),
            (
                "The client may not trust the proxy's certificate for x (OpenSSL ZeroReturnError())",
                Some(Kind::Refused),
            ),
            ("something unrelated", None),
        ];
        for (text, want) in cases {
            assert_eq!(refusal_kind(text), *want, "{text}");
        }
    }

    fn t0() -> Instant {
        Instant::now()
    }

    #[test]
    fn a_refusal_is_recorded_at_once_with_its_text() {
        let r = Refusals::default();
        let reason = r.failed("a.test", Kind::Refused, "x".repeat(300).as_str(), t0());
        assert_eq!(reason.unwrap().chars().count(), 160);
    }

    #[test]
    fn the_third_hangup_in_the_window_is_the_refusal() {
        let r = Refusals::default();
        let now = t0();
        assert_eq!(r.failed("a.test", Kind::Hangup, "", now), None);
        assert_eq!(
            r.failed("a.test", Kind::Hangup, "", now + Duration::from_secs(10)),
            None
        );
        assert_eq!(
            r.failed("a.test", Kind::Hangup, "", now + Duration::from_secs(20))
                .as_deref(),
            Some("the app hung up during the handshake 3 times in a row")
        );
        // The count starts again.
        assert_eq!(
            r.failed("a.test", Kind::Hangup, "", now + Duration::from_secs(30)),
            None
        );
    }

    #[test]
    fn hangups_outside_the_window_do_not_add_up() {
        let now = t0();
        // 121 s apart: each is alone in its window, however many there are.
        let r = Refusals::default();
        for i in 0..6 {
            assert_eq!(
                r.failed(
                    "a.test",
                    Kind::Hangup,
                    "",
                    now + Duration::from_secs(121 * i)
                ),
                None,
                "{i}"
            );
        }
        // 0, 60 and 119 s: all inside 120 s of the last.
        let r = Refusals::default();
        assert_eq!(r.failed("a.test", Kind::Hangup, "", now), None);
        assert_eq!(
            r.failed("a.test", Kind::Hangup, "", now + Duration::from_secs(60)),
            None
        );
        assert!(
            r.failed("a.test", Kind::Hangup, "", now + Duration::from_secs(119))
                .is_some()
        );
        // The first fell out of the window by the third: only two count.
        let r = Refusals::default();
        assert_eq!(r.failed("a.test", Kind::Hangup, "", now), None);
        assert_eq!(
            r.failed("a.test", Kind::Hangup, "", now + Duration::from_secs(60)),
            None
        );
        assert_eq!(
            r.failed("a.test", Kind::Hangup, "", now + Duration::from_secs(120)),
            None
        );
    }

    #[test]
    fn a_successful_handshake_clears_the_count() {
        let r = Refusals::default();
        let now = t0();
        assert_eq!(r.failed("a.test", Kind::Hangup, "", now), None);
        assert_eq!(r.failed("a.test", Kind::Hangup, "", now), None);
        r.established("A.test.");
        assert_eq!(r.failed("a.test", Kind::Hangup, "", now), None);
        assert_eq!(r.failed("a.test", Kind::Hangup, "", now), None);
        assert!(r.failed("a.test", Kind::Hangup, "", now).is_some());
    }

    #[test]
    fn hosts_are_counted_apart_and_case_and_trailing_dot_do_not_matter() {
        let r = Refusals::default();
        let now = t0();
        assert_eq!(r.failed("a.test", Kind::Hangup, "", now), None);
        assert_eq!(r.failed("b.test", Kind::Hangup, "", now), None);
        assert_eq!(r.failed("A.TEST.", Kind::Hangup, "", now), None);
        assert!(r.failed("a.test", Kind::Hangup, "", now).is_some());
    }

    #[test]
    fn one_event_per_host_per_rejected_every() {
        let r = Refusals::default();
        let now = t0();
        assert!(r.failed("a.test", Kind::Refused, "e", now).is_some());
        assert!(
            r.failed("a.test", Kind::Refused, "e", now + Duration::from_secs(599))
                .is_none()
        );
        // Another host is not held back.
        assert!(
            r.failed("b.test", Kind::Refused, "e", now + Duration::from_secs(1))
                .is_some()
        );
        assert!(
            r.failed("a.test", Kind::Refused, "e", now + Duration::from_secs(600))
                .is_some()
        );
        // A hang-up refusal is held back the same way, and its count is spent.
        let r = Refusals::default();
        assert!(r.failed("a.test", Kind::Refused, "e", now).is_some());
        for _ in 0..2 {
            assert!(
                r.failed("a.test", Kind::Hangup, "", now + Duration::from_secs(5))
                    .is_none()
            );
        }
        assert!(
            r.failed("a.test", Kind::Hangup, "", now + Duration::from_secs(5))
                .is_none()
        );
        assert_eq!(r.sizes().0, 0, "the count was spent");
    }

    #[test]
    fn both_maps_hold_at_most_a_thousand_hosts() {
        let r = Refusals::default();
        let now = t0();
        for i in 0..1_200 {
            r.failed(&format!("h{i}.test"), Kind::Hangup, "", now);
            r.failed(&format!("r{i}.test"), Kind::Refused, "e", now);
        }
        assert_eq!(r.sizes(), (MAP_MAX, MAP_MAX));
        // The oldest went first: the first host's hang-up count is gone, the last one's stays.
        assert_eq!(r.failed("h0.test", Kind::Hangup, "", now), None);
        assert_eq!(r.failed("h1199.test", Kind::Hangup, "", now), None);
        assert!(r.failed("h1199.test", Kind::Hangup, "", now).is_some());
        // ... and the first refusal may be recorded again, the last may not.
        assert!(r.failed("r0.test", Kind::Refused, "e", now).is_some());
        assert!(r.failed("r1199.test", Kind::Refused, "e", now).is_none());
    }

    #[test]
    fn refused_events_are_limited_per_host_and_note() {
        let l = RefusedLimit::default();
        let now = t0();
        assert!(l.allow("a.test", "n1", now));
        for i in 1..100 {
            assert!(
                !l.allow("a.test", "n1", now + Duration::from_secs(i)),
                "{i}"
            );
        }
        // Another note, another host: their own turn.
        assert!(l.allow("a.test", "n2", now));
        assert!(l.allow("b.test", "n1", now));
        assert!(l.allow("a.test", "n1", now + REJECTED_EVERY));
        for i in 0..1_200 {
            l.allow(&format!("h{i}.test"), "n", now);
        }
        assert_eq!(l.len(), MAP_MAX);
    }

    #[test]
    fn the_constants_are_0_6_0s() {
        assert_eq!(REJECTED_EVERY, Duration::from_secs(600));
        assert_eq!(HANGUPS_TO_REPORT, 3);
        assert_eq!(HANGUP_WINDOW, Duration::from_secs(120));
    }
}
