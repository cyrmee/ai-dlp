//! The scan hook: an inspected request's decoded body through the `aidlp_scan` engine
//! (`Engine::redact_job`), with the inputs 0.6.0 gives it ([`crate::inputs`]), on a
//! blocking thread (the engine's calls block until done; ruling R-2.1).
//!
//! 0.6.0 hands a body the Rust engine declines or fails on to its Python engine. There is
//! no Python here: until the declined, failed and last-resort paths exist (phase 2, Task 7),
//! the caller answers such a request itself and never forwards it ([`crate::http`]).

use crate::config::Config;
use crate::encoding::{self, Codec, Codings, DecodeError, Encoding};
use crate::inputs::Inputs;
use crate::log;
use aidlp_scan::engine::Job;
use aidlp_scan::{Engine, EngineConfig, Redacted, ScanError};
use hyper::body::Bytes;
use rustls::crypto::CryptoProvider;
use std::sync::{Arc, Mutex};

/// A request header that makes the scan fail as asked, without the engine: `decline` or
/// `fail`. Test harness builds only; Task 7 adds the other faults.
#[cfg(feature = "test-harness")]
pub(crate) const FAULT_HEADER: &str = "x-ai-dlp-test-fault";

/// A fault a request asked for with `x-ai-dlp-test-fault` (test harness builds only).
#[cfg_attr(not(feature = "test-harness"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    Decline,
    Fail,
}

pub(crate) struct Scanner {
    /// None when it could not be made (logged): inspected requests are then not sent.
    engine: Option<Engine>,
    inputs: Inputs,
    /// The limits the engine was last given.
    limits: Mutex<(usize, usize)>,
}

/// The note that replaces a body 0.6.0 cannot decode when its readable bytes hold a secret.
pub(crate) const REMOVED_NOTE: &[u8] =
    b"[REDACTED: request content removed by ai-dlp, it contained a secret]";

impl Scanner {
    /// The engine, with the marker key from the state folder and the limits options.conf
    /// sets (as 0.6.0's `RustEngine`).
    pub(crate) fn new(config: &Config, provider: &CryptoProvider) -> Scanner {
        let inputs = Inputs::new(config, provider);
        let limits = inputs.snapshot().limits;
        let engine = Engine::new(EngineConfig {
            marker_key: inputs.marker_key().to_vec(),
            marker_ids: config.marker_ids,
            gitleaks_cmd: vec![config.gitleaks_cmd.clone()],
            max_threads: limits.0,
            memory_budget: limits.1,
            ..EngineConfig::default()
        });
        let engine = match engine {
            Ok(engine) => {
                log::line(format_args!(
                    "ai-dlp: scanning with the Rust engine (up to {} threads, {} MB for scans \
                     in progress)",
                    limits.0,
                    limits.1 >> 20
                ));
                Some(engine)
            }
            Err(e) => {
                log::line(format_args!(
                    "ai-dlp: the scan engine could not be made ({e}); inspected requests are \
                     not sent"
                ));
                None
            }
        };
        Scanner {
            engine,
            inputs,
            limits: Mutex::new(limits),
        }
    }

    /// An inspected request's body, decoded, scanned and re-encoded: all of it on one
    /// blocking thread (the decoders, the engine and the encoders all block; R-2.1).
    pub(crate) async fn inspect(self: &Arc<Self>, req: Inspected) -> Outcome {
        let this = self.clone();
        let place = req.place.clone();
        tokio::task::spawn_blocking(move || this.inspect_blocking(req))
            .await
            .unwrap_or_else(|e| {
                not_scanned(
                    &place,
                    &ScanError::Failed(format!("the scan task ended: {e}")),
                )
            })
    }

    fn inspect_blocking(&self, req: Inspected) -> Outcome {
        let encoding = match &req.content_encoding {
            None => Encoding::Codings(Codings::default()),
            Some(value) => encoding::classify(value),
        };
        let decoded = match &encoding {
            Encoding::Codings(c) => c.decode(&req.raw),
            Encoding::Codec(c) => c.decode(&req.raw).map(Bytes::from),
            Encoding::Unknown => return self.undecodable(&req),
            Encoding::Unsupported(name) => {
                // 0.6.0 decodes bz2 (and refuses compress like any unknown name); nothing
                // here can decode either, so neither is sent unscanned (R-2.14, R-2.15).
                log::line(format_args!(
                    "ai-dlp: {}: a {name} content-encoding cannot be inspected; not sent",
                    req.place
                ));
                return Outcome::Answer(
                    415,
                    format!(
                        "ai-dlp: a {name} content-encoding cannot be inspected; the request \
                         was not sent"
                    ),
                );
            }
        };
        let content = match decoded {
            Ok(content) => content,
            // A coding that is decoded here but does not decode whole and cleanly: nothing
            // of it is sent (R-2.15).
            Err(DecodeError::Unconsumed(why) | DecodeError::Undecodable(why)) => {
                log::line(format_args!(
                    "ai-dlp: {}: the body does not decode whole under its content-encoding \
                     ({why}); not sent",
                    req.place
                ));
                return Outcome::Answer(
                    400,
                    "ai-dlp: the request body does not decode whole under its \
                     content-encoding; it was not sent"
                        .into(),
                );
            }
        };
        match encoding {
            Encoding::Codings(codings) => self.decoded(&req, &codings, content),
            Encoding::Codec(codec) => self.codec(&req, codec, content),
            Encoding::Unknown | Encoding::Unsupported(_) => unreachable!("answered above"),
        }
    }

    /// The raw-bytes scan of an encoded body (R-2.15, belt and braces): whether its
    /// readable bytes, as they came, hold a finding that is not in the decoded `content`
    /// (a gzip header field, brotli metadata, ...). A value that is in the content was
    /// scanned there, and what leaves is re-encoded from the scanned content.
    fn raw_finding(&self, req: &Inspected, content: &[u8]) -> Result<bool, ScanError> {
        let found = self.raw_scan_blocking(&req.raw, req.fault)?;
        Ok(found
            .iter()
            .any(|(_, value)| !content.windows(value.len().max(1)).any(|w| w == &value[..])))
    }

    /// A decoded body: redacted. Without a content-encoding it goes as it came when the
    /// scan changed nothing; with one, it is always re-encoded from what was scanned
    /// (R-2.15), or replaced by the removal note when its raw bytes hold a finding.
    fn decoded(&self, req: &Inspected, codings: &Codings, content: Bytes) -> Outcome {
        let reply = match self.redact_blocking(content.clone(), req) {
            Ok(reply) => reply,
            Err(e) => return not_scanned(&req.place, &e),
        };
        log_reply(&req.place, &reply);
        if codings.is_identity() {
            if req.echo {
                return Outcome::Echo(Bytes::from(reply.cleaned));
            }
            let changed = reply.cleaned != content;
            return Outcome::Forward {
                body: match changed {
                    true => Bytes::from(reply.cleaned),
                    false => req.raw.clone(),
                },
                changed,
                drop_encoding: false,
            };
        }
        let raw_found = match self.raw_finding(req, &content) {
            Ok(found) => found,
            Err(e) => return not_scanned(&req.place, &e),
        };
        if raw_found {
            log::line(format_args!(
                "ai-dlp: {}: the encoded bytes hold a finding outside the content; content \
                 removed",
                req.place
            ));
            return removed(req);
        }
        if req.echo {
            return Outcome::Echo(Bytes::from(reply.cleaned));
        }
        match codings.encode(&reply.cleaned) {
            Ok(encoded) => Outcome::Forward {
                body: Bytes::from(encoded),
                changed: true,
                drop_encoding: false,
            },
            // mitmproxy: an encoding that fails drops content-encoding.
            Err(_) => Outcome::Forward {
                body: Bytes::from(reply.cleaned),
                changed: true,
                drop_encoding: true,
            },
        }
    }

    /// A body in a Python codec (base64, hex, ...): its decoded content is redacted and its
    /// readable bytes scanned as they came. With a finding it is replaced by the removal
    /// note; without, the content is re-encoded with the codec. (0.6.0 re-encodes the
    /// redacted content.)
    fn codec(&self, req: &Inspected, codec: Codec, content: Bytes) -> Outcome {
        let reply = match self.redact_blocking(content.clone(), req) {
            Ok(reply) => reply,
            Err(e) => return not_scanned(&req.place, &e),
        };
        log_reply(&req.place, &reply);
        let raw_found = match self.raw_finding(req, &content) {
            Ok(found) => found,
            Err(e) => return not_scanned(&req.place, &e),
        };
        let found = reply.cleaned != content || raw_found;
        log::line(format_args!(
            "ai-dlp: {}: content-encoding {codec:?} decoded for scanning; {}",
            req.place,
            if found {
                "content removed"
            } else {
                "re-encoded"
            }
        ));
        if found {
            return removed(req);
        }
        if req.echo {
            return Outcome::Echo(content);
        }
        Outcome::Forward {
            body: Bytes::from(codec.encode(&content)),
            changed: true,
            drop_encoding: false,
        }
    }

    /// 0.6.0's path for a content-encoding it cannot decode: the readable bytes are scanned;
    /// when they hold a secret the body is replaced by the removal note.
    fn undecodable(&self, req: &Inspected) -> Outcome {
        let found = match self.raw_scan_blocking(&req.raw, req.fault) {
            Ok(found) => found,
            Err(e) => return not_scanned(&req.place, &e),
        };
        log::line(format_args!(
            "ai-dlp: {}: undecodable content-encoding; {}",
            req.place,
            if found.is_empty() {
                "sent after a raw scan"
            } else {
                "content removed"
            }
        ));
        removed_or_raw(req, !found.is_empty())
    }

    /// `redact()` of a decoded body, as 0.6.0's `_rust_scan`: the listed values, no learned
    /// values (phase 3), the allow list, the personal-data settings, no OCR text (phase 3),
    /// the gitleaks rules and the marker labels. The labels in the reply are kept.
    fn redact_blocking(&self, body: Bytes, req: &Inspected) -> Result<Redacted, ScanError> {
        fault_error(req.fault)?;
        let engine = self
            .engine
            .as_ref()
            .ok_or_else(|| ScanError::Failed("the scan engine could not be made".into()))?;
        let input = self.inputs.snapshot();
        self.configure(engine, input.limits);
        // The body is shared with the engine, not copied (ruling R-4b).
        let reply = engine.redact_job(Job {
            body: Arc::new(body),
            content_type: req.content_type.clone(),
            known: input.known,
            learned: Vec::new(),
            allow: input.allow,
            pii_enabled: input.pii_enabled,
            email_allow: input.email_allow,
            media_text: Vec::new(),
            ocr_notes: Vec::new(),
            gitleaks_config: input.gitleaks_config,
            config_stamp: input.config_stamp,
            labels: input.labels,
        })?;
        self.inputs.add_labels(&reply.labels);
        Ok(reply)
    }

    /// New limits from options.conf, from the next scan on (only when they changed).
    fn configure(&self, engine: &Engine, limits: (usize, usize)) {
        let mut current = self.limits.lock().unwrap_or_else(|e| e.into_inner());
        if *current != limits && engine.configure(limits.0, limits.1).is_ok() {
            *current = limits;
            log::line(format_args!(
                "ai-dlp: Rust engine limits: up to {} threads, {} MB for scans in progress",
                limits.0,
                limits.1 >> 20
            ));
        }
    }

    /// 0.6.0's scan of a body whose content-encoding cannot be decoded: the built-in rules
    /// over its readable runs, and the listed values found in them. Returns (rule, value)
    /// for each finding.
    fn raw_scan_blocking(
        &self,
        raw: &[u8],
        fault: Option<Fault>,
    ) -> Result<Vec<(String, Vec<u8>)>, ScanError> {
        fault_error(fault)?;
        let failed = |e: aidlp_scan::extract::ScanError| ScanError::Failed(e.message);
        let runs = aidlp_scan::extract::readable_runs(raw).map_err(failed)?;
        let mut found =
            aidlp_scan::rules::fallback_scan(std::slice::from_ref(&runs), &[]).map_err(failed)?;
        for known in self.inputs.known() {
            if aidlp_scan::present::contains_secret(&runs, &known).map_err(failed)? {
                found.push(("known-secret".to_string(), known));
            }
        }
        Ok(found)
    }
}

/// An inspected request's body and what its scan needs from the head.
pub(crate) struct Inspected {
    pub raw: Bytes,
    /// Every content-encoding value, joined with ", "; None: no header.
    pub content_encoding: Option<Vec<u8>>,
    /// The content-type, in surrogatepass form.
    pub content_type: Vec<u8>,
    pub fault: Option<Fault>,
    /// The echo header asks for the body back instead.
    pub echo: bool,
    /// 0.6.0's `where`, for the log.
    pub place: String,
}

/// What becomes of an inspected request.
pub(crate) enum Outcome {
    /// Sent upstream: the body, whether it differs from what came, and whether the
    /// content-encoding header goes (the body is no longer encoded).
    Forward {
        body: Bytes,
        changed: bool,
        drop_encoding: bool,
    },
    /// The echo header's answer: the body as it would have left. Nothing is sent.
    Echo(Bytes),
    /// The proxy answers with this status and text. Nothing is sent.
    Answer(u16, String),
}

fn fault_error(fault: Option<Fault>) -> Result<(), ScanError> {
    match fault {
        Some(Fault::Decline) => Err(ScanError::Declined("test fault".into())),
        Some(Fault::Fail) => Err(ScanError::Failed("test fault".into())),
        None => Ok(()),
    }
}

/// The removal note in place of the body (content-encoding dropped); for an echo request,
/// the note as the answer.
fn removed(req: &Inspected) -> Outcome {
    removed_or_raw(req, true)
}

/// The removal note when something was found (content-encoding dropped), else the body as
/// it came; for an echo request, that body as the answer.
fn removed_or_raw(req: &Inspected, found: bool) -> Outcome {
    let (body, changed) = match found {
        true => (Bytes::from_static(REMOVED_NOTE), true),
        false => (req.raw.clone(), false),
    };
    if req.echo {
        return Outcome::Echo(body);
    }
    Outcome::Forward {
        body,
        changed,
        drop_encoding: changed,
    }
}

/// 0.6.0's log lines for a reply: the counts, the engine's warnings and the notes.
fn log_reply(place: &str, reply: &Redacted) {
    if !reply.counts.is_empty() {
        log::line(format_args!(
            "ai-dlp: redacted {} in {place}",
            summary(&reply.counts)
        ));
    }
    for line in &reply.log {
        log::line(format_args!("{line}"));
    }
    for note in &reply.notes {
        log::line(format_args!(
            "ai-dlp: {place}: {}",
            String::from_utf8_lossy(note)
        ));
    }
}

/// A request the engine declined or failed on. 0.6.0 scans it with its Python engine; here
/// (until Task 7's declined and last-resort paths) it is answered by the proxy (502) and
/// never forwarded.
fn not_scanned(place: &str, e: &ScanError) -> Outcome {
    let reason: String = e
        .message()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(80)
        .collect();
    let kind = match e {
        ScanError::Declined(_) => "declined",
        ScanError::Failed(_) => "failed",
    };
    log::line(format_args!(
        "ai-dlp: {place}: the scan engine {kind} this request ({reason}); it was not sent"
    ));
    Outcome::Answer(
        502,
        format!("ai-dlp: this request could not be scanned (engine {kind}); it was not sent"),
    )
}

/// `_summary(counts)`: "rule xN, ..." in rule order.
pub(crate) fn summary<'a>(counts: impl IntoIterator<Item = (&'a String, &'a u64)>) -> String {
    counts
        .into_iter()
        .map(|(rule, n)| format!("{rule} x{n}"))
        .collect::<Vec<_>>()
        .join(", ")
}
