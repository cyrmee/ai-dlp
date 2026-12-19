//! The scan hook: an inspected request's decoded body through the `aidlp_scan` engine
//! (`Engine::redact_job`), with the inputs 0.6.0 gives it ([`crate::inputs`]), on a
//! blocking thread (the engine's calls block until done; ruling R-2.1).
//!
//! 0.6.0 hands a body the Rust engine declines or fails on to its Python engine. There is
//! no Python here: until the declined, failed and last-resort paths exist (phase 2, Task 7),
//! the caller answers such a request itself and never forwards it ([`crate::http`]).

use crate::config::Config;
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

    /// `redact()` of a decoded body, as 0.6.0's `_rust_scan`: the listed values, no learned
    /// values (phase 3), the allow list, the personal-data settings, no OCR text (phase 3),
    /// the gitleaks rules and the marker labels. The labels in the reply are kept.
    pub(crate) async fn redact(
        self: &Arc<Self>,
        body: Bytes,
        content_type: Vec<u8>,
        fault: Option<Fault>,
    ) -> Result<Redacted, ScanError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.redact_blocking(body, content_type, fault))
            .await
            .unwrap_or_else(|e| Err(ScanError::Failed(format!("the scan task ended: {e}"))))
    }

    fn redact_blocking(
        &self,
        body: Bytes,
        content_type: Vec<u8>,
        fault: Option<Fault>,
    ) -> Result<Redacted, ScanError> {
        match fault {
            Some(Fault::Decline) => return Err(ScanError::Declined("test fault".into())),
            Some(Fault::Fail) => return Err(ScanError::Failed("test fault".into())),
            None => {}
        }
        let engine = self
            .engine
            .as_ref()
            .ok_or_else(|| ScanError::Failed("the scan engine could not be made".into()))?;
        let input = self.inputs.snapshot();
        self.configure(engine, input.limits);
        // The body is shared with the engine, not copied (ruling R-4b).
        let reply = engine.redact_job(Job {
            body: Arc::new(body),
            content_type,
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
    pub(crate) async fn raw_scan(
        self: &Arc<Self>,
        raw: Bytes,
        fault: Option<Fault>,
    ) -> Result<Vec<(String, Vec<u8>)>, ScanError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            match fault {
                Some(Fault::Decline) => return Err(ScanError::Declined("test fault".into())),
                Some(Fault::Fail) => return Err(ScanError::Failed("test fault".into())),
                None => {}
            }
            let failed = |e: aidlp_scan::extract::ScanError| ScanError::Failed(e.message);
            let runs = aidlp_scan::extract::readable_runs(&raw).map_err(failed)?;
            let mut found = aidlp_scan::rules::fallback_scan(std::slice::from_ref(&runs), &[])
                .map_err(failed)?;
            for known in this.inputs.known() {
                if aidlp_scan::present::contains_secret(&runs, &known).map_err(failed)? {
                    found.push(("known-secret".to_string(), known));
                }
            }
            Ok(found)
        })
        .await
        .unwrap_or_else(|e| Err(ScanError::Failed(format!("the scan task ended: {e}"))))
    }
}

/// `_summary(counts)`: "rule xN, ..." in rule order.
pub(crate) fn summary<'a>(counts: impl IntoIterator<Item = (&'a String, &'a u64)>) -> String {
    counts
        .into_iter()
        .map(|(rule, n)| format!("{rule} x{n}"))
        .collect::<Vec<_>>()
        .join(", ")
}
