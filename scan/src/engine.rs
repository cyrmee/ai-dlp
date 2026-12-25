//! The engine: what the proxy calls.
//!
//! `Engine::redact` is `_redact` in core/ai_dlp.py for one request (redact.rs), run on the
//! engine's own threads (pool.rs) and admitted by its estimated memory. Texts are in
//! surrogatepass form (see text.rs): the notes, the OCR texts and notes, and the values.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use crate::{
    extract, gitleaks, json, marker, pool, present, pypatterns, pyre, redact, replace, rules,
};

pub use crate::redact::{Body, Job};
pub use crate::replace::Counts;

/// The version of the Rust ai-dlp. linux/install.sh reads this line.
pub const VERSION: &str = "0.7.6";

/// `GITLEAKS_TIMEOUT` in ai_dlp.py, seconds.
pub const GITLEAKS_TIMEOUT: f64 = 120.0;

/// What a scan is estimated to cost in memory: `COST_FACTOR` times the body, plus `COST_BASE`.
pub const COST_FACTOR: usize = 5;
pub const COST_BASE: usize = 1 << 20;
/// `SMALL_BODY` in ai_dlp.py: smaller requests may pass waiting larger ones.
pub const SMALL_BODY: usize = pypatterns::SMALL_BODY as usize;

/// The shortest marker key the engine takes, in bytes: ai_dlp.py's `marker_key()` is 32 random
/// bytes (a shorter key file is replaced). Markers and fingerprints are signed with it, and
/// under a short or empty key anyone could compute them.
pub const MIN_MARKER_KEY: usize = 32;

/// Why a marker key of `len` bytes is refused, or None.
pub fn marker_key_problem(len: usize) -> Option<String> {
    (len < MIN_MARKER_KEY).then(|| {
        format!(
            "the marker key is {len} bytes; it must be at least {MIN_MARKER_KEY} (random) bytes"
        )
    })
}

/// How a job on a body of `len` bytes is admitted: (its estimated cost, whether it is small).
pub fn admission(len: usize) -> (usize, bool) {
    (
        COST_FACTOR.saturating_mul(len).saturating_add(COST_BASE),
        len < SMALL_BODY,
    )
}

/// How an engine is made: the arguments of the Python module's `Engine(...)`, as Rust values.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    /// The machine's marker key (`marker_key()`): it fixes the ids in the markers. At least
    /// `MIN_MARKER_KEY` bytes; the default (empty) must be replaced.
    pub marker_key: Vec<u8>,
    /// Ids in the markers (`MARKER_IDS`).
    pub marker_ids: bool,
    /// The gitleaks command (`GITLEAKS_CMD`).
    pub gitleaks_cmd: Vec<String>,
    /// Scan with gitleaks' rules built in (crate::leaks), and start the command only for a rules
    /// file they do not know; else always start it.
    pub builtin_rules: bool,
    /// The most engine threads (0 counts as 1); they start as the load needs them.
    pub max_threads: usize,
    /// Scans are admitted while their estimated memory fits in this many bytes.
    pub memory_budget: usize,
    /// How long one gitleaks run may take.
    pub gitleaks_timeout: Duration,
    /// Python's `sys.get_int_max_str_digits()` (0: no limit), which `json.loads` obeys.
    pub int_max_str_digits: usize,
    /// Idle engine threads exit after this long.
    pub idle_exit: Duration,
}

impl Default for EngineConfig {
    /// The Python signature's defaults: `gitleaks_timeout` `GITLEAKS_TIMEOUT`,
    /// `int_max_str_digits` Python's default (4300) and `idle_exit` `pool::IDLE_EXIT`. The
    /// other arguments have none there (ai_dlp.py always passes them); here they are
    /// ai_dlp.py's own defaults: no marker key (set one: `Engine::new` refuses a key shorter
    /// than `MIN_MARKER_KEY`), marker ids on (`MARKER_IDS`),
    /// `gitleaks` from PATH (`GITLEAKS_CMD`'s last resort), and the `auto` limits: one thread
    /// per core up to `MAX_THREADS_CAP`, and `SCAN_MEMORY_AUTO_MIN` bytes (the machine's
    /// memory is not read here, so the floor of `scan-memory = auto`).
    fn default() -> EngineConfig {
        EngineConfig {
            marker_key: Vec::new(),
            marker_ids: true,
            gitleaks_cmd: vec!["gitleaks".to_string()],
            builtin_rules: false,
            max_threads: std::thread::available_parallelism()
                .map_or(1, |n| n.get())
                .min(pool::MAX_THREADS_CAP),
            memory_budget: pypatterns::SCAN_MEMORY_AUTO_MIN as usize,
            gitleaks_timeout: Duration::from_secs_f64(GITLEAKS_TIMEOUT),
            int_max_str_digits: json::INT_MAX_STR_DIGITS,
            idle_exit: pool::IDLE_EXIT,
        }
    }
}

/// One request: the arguments of the Python module's `Engine.redact`, in its order, as the
/// Rust values it converts them to. Texts are surrogatepass bytes.
#[derive(Clone, Copy, Debug)]
pub struct ScanInput<'a> {
    pub body: &'a [u8],
    pub content_type: &'a [u8],
    /// The listed values (`known`).
    pub known: &'a [Vec<u8>],
    /// (rule, value) pairs found in earlier requests.
    pub learned: &'a [(String, Vec<u8>)],
    /// Fingerprints of values marked as not secret.
    pub allow: &'a HashSet<String>,
    /// Personal-data rules on (sorted), and email domains exempt (`pii`).
    pub pii_enabled: &'a [String],
    pub email_allow: &'a [String],
    /// OCR text by the sha256 digest of each image or PDF, in the order `ocr_media` gave it
    /// (the order counts: it is the order they are scanned and removed in).
    pub media_text: &'a [(Vec<u8>, Vec<u8>)],
    /// `Gitleaks.current_config()`: the config file, and a stamp that changes with the rules.
    pub gitleaks_config: Option<&'a str>,
    pub config_stamp: &'a str,
    /// `MARKER_LABELS` as the caller has it (sorted).
    pub labels: &'a [String],
    /// The notes `ocr_media` wrote (they come right after those of `texts_of`).
    pub ocr_notes: &'a [Vec<u8>],
}

/// What `redact()` gives back, and what Python learned on the way: the Python module's
/// reply dict, and the warnings it logs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Redacted {
    /// The body to send.
    pub cleaned: Vec<u8>,
    /// Values redacted, per rule.
    pub counts: Counts,
    /// The request's notes, in order (surrogatepass bytes).
    pub notes: Vec<Vec<u8>>,
    /// (rule, value): what the request held (`found`).
    pub found: Vec<(String, Vec<u8>)>,
    /// (rule, value, hint): what only the loose patterns found (`loose`).
    pub loose: Vec<(String, Vec<u8>, Vec<u8>)>,
    /// `MARKER_LABELS` afterwards, sorted.
    pub labels: Vec<String>,
    /// The warnings Python logs on the way (`log.warning`), in order.
    pub log: Vec<String>,
}

/// Why the engine gives no reply. Either way the request is not lost: the caller scans it
/// another way (the Python proxy: with its Python engine).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// Declined by design: the engine cannot give Python's answer for this body (a header
    /// outside the grammar read here, a depth limit, a regex engine limit), or Python itself
    /// raises there. The Python module raises `aidlp_scan.Refused`.
    Declined(String),
    /// The engine failed (a panic, no thread to run on). The Python module raises
    /// RuntimeError.
    Failed(String),
}

impl ScanError {
    pub fn message(&self) -> &str {
        match self {
            ScanError::Declined(m) | ScanError::Failed(m) => m,
        }
    }
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanError::Declined(m) => write!(f, "declined: {m}"),
            ScanError::Failed(m) => write!(f, "engine failed: {m}"),
        }
    }
}

impl std::error::Error for ScanError {}

impl From<extract::ScanError> for ScanError {
    fn from(e: extract::ScanError) -> ScanError {
        match e.kind {
            extract::ErrorKind::Failed => ScanError::Failed(e.message),
            extract::ErrorKind::Refused | extract::ErrorKind::Raises => {
                ScanError::Declined(e.message)
            }
        }
    }
}

/// The engine: its threads, the marker key and setting, and the gitleaks runner. Every
/// request's work runs on the engine's threads; the calls block their caller until done.
pub struct Engine {
    pub(crate) state: Arc<redact::EngineState>,
    pub(crate) pool: pool::Pool,
    /// The Python process's `sys.get_int_max_str_digits()` (0: no limit).
    int_max_str_digits: usize,
}

impl Engine {
    /// Up to `max_threads` engine threads (16 MiB stacks), started as the load needs them,
    /// scans admitted while their estimated memory fits in `memory_budget` bytes (see
    /// pool.rs); idle threads exit after `idle_exit`. Failed when the marker key is shorter
    /// than `MIN_MARKER_KEY`, or when no thread can start.
    pub fn new(cfg: EngineConfig) -> Result<Engine, ScanError> {
        if let Some(why) = marker_key_problem(cfg.marker_key.len()) {
            return Err(ScanError::Failed(why));
        }
        let pool =
            pool::Pool::new(cfg.max_threads, cfg.memory_budget)?.with_idle_exit(cfg.idle_exit);
        Ok(Engine {
            state: Arc::new(redact::EngineState {
                lists: redact::Lists::default(),
                key: marker::MarkerKey {
                    key: cfg.marker_key,
                    ids: cfg.marker_ids,
                },
                gitleaks: match cfg.builtin_rules {
                    true => gitleaks::Runner::builtin(cfg.gitleaks_cmd, cfg.gitleaks_timeout),
                    false => gitleaks::Runner::new(cfg.gitleaks_cmd, cfg.gitleaks_timeout),
                },
            }),
            pool,
            int_max_str_digits: cfg.int_max_str_digits,
        })
    }

    /// New pool limits (`max_threads`, `memory_budget` in bytes), applied from the next
    /// admission on. Lowering them never stops a running scan.
    pub fn configure(&self, max_threads: usize, memory_budget: usize) -> Result<(), ScanError> {
        self.pool.configure(max_threads, memory_budget);
        Ok(())
    }

    /// `redact()` of one request (see redact.rs). The input is copied for the engine's
    /// thread; `redact_job` takes a job the caller owns, its body shared rather than copied.
    pub fn redact(&self, input: &ScanInput) -> Result<Redacted, ScanError> {
        self.redact_job(Job {
            body: Arc::new(input.body.to_vec()),
            content_type: input.content_type.to_vec(),
            known: input.known.to_vec(),
            learned: Arc::new(input.learned.to_vec()),
            allow: input.allow.clone(),
            pii_enabled: input.pii_enabled.to_vec(),
            email_allow: input.email_allow.to_vec(),
            media_text: input.media_text.to_vec(),
            ocr_notes: input.ocr_notes.to_vec(),
            gitleaks_config: input.gitleaks_config.map(str::to_string),
            config_stamp: input.config_stamp.to_string(),
            labels: input.labels.to_vec(),
        })
    }

    /// `redact()` of one request the caller has made into a `Job`, which moves to the
    /// engine's thread. The job's body is only read: a caller that keeps another reference
    /// to it (the Python module keeps the bytes object's) drops the last one itself.
    pub fn redact_job(&self, job: Job) -> Result<Redacted, ScanError> {
        self.redact_job_started(job, || {})
    }

    /// `redact_job`, with `started` called on the engine's thread once the pool has admitted
    /// the job, before its scan begins (the Rust proxy's crash guard tells a scan that ran
    /// from one that only waited in the pool's queue).
    pub fn redact_job_started(
        &self,
        job: Job,
        started: impl FnOnce() + Send + 'static,
    ) -> Result<Redacted, ScanError> {
        let len = (*job.body).as_ref().len();
        self.redact_job_len(job, len, started)
    }

    /// What `redact_job_admitted` admits a job by: its body and its OCR text (`media_text`,
    /// keys and texts), which the scan holds and reads as it holds and reads the body.
    pub fn job_len(job: &Job) -> usize {
        job.media_text
            .iter()
            .fold((*job.body).as_ref().len(), |n, (k, t)| {
                n.saturating_add(k.len()).saturating_add(t.len())
            })
    }

    /// `redact_job_started`, admitted to the pool by [`Engine::job_len`] (the body and its
    /// OCR text) rather than by the body alone.
    pub fn redact_job_admitted(
        &self,
        job: Job,
        started: impl FnOnce() + Send + 'static,
    ) -> Result<Redacted, ScanError> {
        let len = Engine::job_len(&job);
        self.redact_job_len(job, len, started)
    }

    fn redact_job_len(
        &self,
        job: Job,
        len: usize,
        started: impl FnOnce() + Send + 'static,
    ) -> Result<Redacted, ScanError> {
        let (cost, small) = admission(len);
        let state = self.state.clone();
        let int_max = self.int_max_str_digits;
        self.pool
            .submit(cost, small, move || {
                started();
                json::with_int_max_str_digits(int_max, || redact::redact(&job, &state))
            })
            .and_then(|r| r)
            .map_err(ScanError::from)
    }

    /// The images and PDFs that `texts_of(body, content_type)` finds, in Python's order:
    /// what `redact()` OCRs. Declined when the body cannot be parsed here (whatever the
    /// reason), Failed when the engine fails. It parses the whole body, as `redact` does,
    /// so it is admitted to the pool as `redact` is (`admission`): an 8 MB body's parse
    /// takes tens of MB, and charged a flat `COST_BASE` twenty of them ran at once past the
    /// budget. The body is read in place, never copied (as in `redact_job`).
    pub fn media_of(&self, body: Body, content_type: Vec<u8>) -> Result<Vec<Vec<u8>>, ScanError> {
        self.media_of_started(body, content_type, || {})
    }

    /// `media_of`, with `started` called on the engine's thread once the pool has admitted
    /// the job, before its parse begins (as `redact_job_started`).
    pub fn media_of_started(
        &self,
        body: Body,
        content_type: Vec<u8>,
        started: impl FnOnce() + Send + 'static,
    ) -> Result<Vec<Vec<u8>>, ScanError> {
        let int_max = self.int_max_str_digits;
        let (cost, small) = admission((*body).as_ref().len());
        let out = self.pool.submit(cost, small, move || {
            started();
            json::with_int_max_str_digits(int_max, || {
                let mut media = Vec::new();
                let mut notes = extract::Notes::new();
                extract::texts_of(
                    (*body).as_ref(),
                    &content_type,
                    Some(&mut media),
                    &mut notes,
                )
                .map(|_| media)
            })
        });
        match out {
            Ok(Ok(media)) => Ok(media),
            Ok(Err(e)) => Err(ScanError::Declined(e.message)),
            Err(e) => Err(e.into()),
        }
    }

    /// Lets go of what the engine keeps between requests: every cache, and the regexes'
    /// match data. Only speed depends on them: the next request is scanned as a new one is.
    pub fn clear_caches(&self) {
        present::clear_caches();
        replace::clear_cache();
        extract::clear_caches();
        rules::clear_caches();
        self.state.gitleaks.clear_cache();
        self.state.lists.clear();
        pyre::drop_match_data();
    }

    /// Each cache's entries and bytes (`<name>_entries`, `<name>_bytes`), then the pool's
    /// `PoolStats` fields under their names, in that order.
    pub fn stats(&self) -> Vec<(String, usize)> {
        let mut all = present::cache_stats();
        all.extend(replace::cache_stats());
        all.extend(extract::cache_stats());
        all.extend(rules::cache_stats());
        let (n, b) = self.state.gitleaks.cache_stats();
        all.push(("gitleaks", n, b));
        let mut out = Vec::with_capacity(all.len() * 2 + 7);
        for (name, entries, bytes) in all {
            out.push((format!("{name}_entries"), entries));
            out.push((format!("{name}_bytes"), bytes));
        }
        let p = self.pool.stats();
        for (name, v) in [
            ("threads", p.threads),
            ("threads_peak", p.threads_peak),
            ("busy", p.busy),
            ("queued", p.queued),
            ("in_flight_bytes", p.in_flight_bytes),
            ("budget", p.budget),
            ("max_threads", p.max_threads),
        ] {
            out.push((name.to_string(), v));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_job_is_admitted_by_its_body_size() {
        assert_eq!(admission(0), (COST_BASE, true));
        assert!(admission(SMALL_BODY - 1).1);
        assert_eq!(
            admission(8 << 20),
            (COST_FACTOR * (8 << 20) + COST_BASE, false)
        );
        assert_eq!(admission(usize::MAX).0, usize::MAX);
    }

    #[test]
    fn scan_errors_keep_their_kind() {
        let e: ScanError = extract::ScanError::failed("x").into();
        assert_eq!(e, ScanError::Failed("x".into()));
        let e: ScanError = extract::ScanError::refused("y").into();
        assert_eq!(e, ScanError::Declined("y".into()));
        let e: ScanError = extract::ScanError::raises("z").into();
        assert_eq!(e, ScanError::Declined("z".into()));
    }
}
