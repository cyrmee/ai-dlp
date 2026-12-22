//! The scan hook: an inspected request's decoded body through the `aidlp_scan` engine
//! (`Engine::redact_job`), with the inputs 0.6.0 gives it ([`crate::inputs`]), on a
//! blocking thread (the engine's calls block until done; ruling R-2.1).
//!
//! Never unscanned, never blocked. 0.6.0 handed a body its Rust engine declined or failed
//! on to its Python engine; there is no Python here, and these paths stand in:
//!
//! - **Admission.** A request waits for its turn under `scan-memory` holding no thread
//!   ([`crate::admission`]); only then does its scan take a blocking thread.
//! - **Declined** (`ScanError::Declined`): every readable view of the body is scanned with
//!   all the rules, and the findings are replaced wherever they appear; when that cannot be
//!   guaranteed, the body becomes the removal note ([`crate::lastresort::every_view`]).
//! - **Failed, or a panic** (caught around the engine call, and around the last resort
//!   too): 0.6.0's last resort, the built-in rules and the listed values over the body read
//!   as text ([`crate::lastresort::last_resort`]); if even that fails, the removal note.
//! - **A crash the process cannot catch**: the crash guard ([`crate::guard`]) remembers the
//!   body, and the same body sent again after the restart gets the last resort.
//! - **Deadline.** A scan running past `WORKER_TIMEOUT` (360 s) is left to finish on its
//!   own and the request gets the last resort, on a separate pool of `LAST_RESORT_THREADS`
//!   threads, with a busy note (other scans ended meanwhile) or a hung note (none did).
//!   The last resort is bounded too (the wait for its pool, and its run), and every path to
//!   it goes through the crash guard. The watchdog ([`crate::watchdog`]) restarts a proxy
//!   whose scans, or last resorts, no longer end.
//! - **Decoding limit.** A content-encoded body is decoded to at most
//!   [`decode_limit`] bytes; past that it is replaced by the removal note.
//! - **OCR** ([`crate::ocr`]). With tesseract installed, a first pass under the request's
//!   admission finds its images and PDFs (`media_of`, or for a declined body
//!   [`lastresort::media_blobs`]); the admission is given back while they are read on the
//!   runtime, and the scan is admitted again for the body and the OCR text together.
//!
//! Every path records the request's event with a note saying what was done.

use crate::admission::{Gate, Hung, LastResortPool};
use crate::attachments::{Attachment, Tracker};
use crate::buffers::Buffers;
use crate::config::Config;
use crate::encoding::{self, Codec, Codings, DecodeError, Encoding};
use crate::events::{Event, Events};
use crate::guard::{CrashGuard, Entry, Status};
use crate::inputs::Inputs;
use crate::lastresort::{self, UNSCANNABLE};
use crate::learned::{self, Learned};
use crate::log;
use crate::looselog::{Hit, LooseLog, Sent};
use crate::store::{Copy, Requests};
use crate::vault::Vault;
use aidlp_scan::engine::Job;
use aidlp_scan::marker::{Labels, MarkerKey};
use aidlp_scan::replace::Counts;
use aidlp_scan::{Engine, EngineConfig, Redacted, ScanError};
use hyper::body::Bytes;
use rustls::crypto::CryptoProvider;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A request header that makes the scan fail as asked: `decline`, `fail`, `panic`, `sleep`,
/// `hang`, `hang-first-pass`, `abort`, `abort-last-resort`, `hang-last-resort`,
/// `hang-abort-last-resort` or `fail-last-resort`; or, with `report`, only says when the
/// body is handed to the engine.
/// Test harness builds only.
#[cfg(feature = "test-harness")]
pub(crate) const FAULT_HEADER: &str = "x-ai-dlp-test-fault";

/// A fault a request asked for with `x-ai-dlp-test-fault` (test harness builds only),
/// acted out where the engine is called: the engine declines or fails, the call panics,
/// takes `SLEEP` and then scans, never ends (at the scan's engine call, so the scan's own
/// deadline is reached), or takes the process down (`std::process::abort`, without a core
/// dump). `HangFirstPass` never ends at the body's first engine call instead: the first pass
/// for OCR when there is one (its deadline is the first pass's), else the scan.
/// `AbortLastResort` aborts in the engine call and in the last resort too;
/// `HangLastResort` and `HangAbortLastResort` never end in the engine call, and in the last
/// resort never end, or abort; `FailLastResort` fails in the engine call and panics in the
/// last resort. `Report` acts nothing out: it logs each time the body is handed to the
/// engine (its first pass for OCR, then its scan), as a hang logs when it begins on the
/// engine's thread, so a test can wait for a state rather than for time to pass
/// ([`harness_line`]).
#[cfg(feature = "test-harness")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    Decline,
    Fail,
    Panic,
    Sleep,
    Hang,
    HangFirstPass,
    Abort,
    AbortLastResort,
    HangLastResort,
    HangAbortLastResort,
    FailLastResort,
    Report,
}

#[cfg(feature = "test-harness")]
impl Fault {
    /// The fault a header value names; None for any other value.
    pub(crate) fn parse(value: &[u8]) -> Option<Fault> {
        match value {
            b"decline" => Some(Fault::Decline),
            b"fail" => Some(Fault::Fail),
            b"panic" => Some(Fault::Panic),
            b"sleep" => Some(Fault::Sleep),
            b"hang" => Some(Fault::Hang),
            b"hang-first-pass" => Some(Fault::HangFirstPass),
            b"abort" => Some(Fault::Abort),
            b"abort-last-resort" => Some(Fault::AbortLastResort),
            b"hang-last-resort" => Some(Fault::HangLastResort),
            b"hang-abort-last-resort" => Some(Fault::HangAbortLastResort),
            b"fail-last-resort" => Some(Fault::FailLastResort),
            b"report" => Some(Fault::Report),
            _ => None,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Fault::Decline => "decline",
            Fault::Fail => "fail",
            Fault::Panic => "panic",
            Fault::Sleep => "sleep",
            Fault::Hang => "hang",
            Fault::HangFirstPass => "hang-first-pass",
            Fault::Abort => "abort",
            Fault::AbortLastResort => "abort-last-resort",
            Fault::HangLastResort => "hang-last-resort",
            Fault::HangAbortLastResort => "hang-abort-last-resort",
            Fault::FailLastResort => "fail-last-resort",
            Fault::Report => "report",
        }
    }
}

/// Threads for scans past the deadline (and requests a hung engine leaves): the last
/// resort only, apart from the engine's scans.
const LAST_RESORT_THREADS: usize = 2;

pub(crate) struct Scanner {
    /// None when it could not be made (logged): every request then gets the last resort.
    engine: Option<Engine>,
    inputs: Inputs,
    /// The limits the engine was last given.
    limits: Mutex<(usize, usize)>,
    /// events.jsonl.
    events: Events,
    /// How often a `refused` event is written per host and reason (crate::refusal).
    refused: crate::refusal::RefusedLimit,
    /// The stored copies of the installer's account's requests, and the loose-hits log in
    /// the same folder.
    requests: Requests,
    loose: LooseLog,
    /// The attachments reported so far.
    attachments: Tracker,
    gate: Arc<Gate>,
    /// The bodies being read, and those waiting for or in their scan, under the budget.
    buffers: Arc<Buffers>,
    guard: Arc<CrashGuard>,
    /// gitleaks for the declined path (the engine's own runner is its own).
    gitleaks: aidlp_scan::gitleaks::Runner,
    worker_timeout: Duration,
    last_resorts: Arc<LastResortPool>,
    /// Requests between their arrival here and their outcome.
    inspecting: AtomicUsize,
    marker_ids: bool,
    /// The values learned per account (`<state>/learned.json`).
    learned: Arc<Learned>,
    /// Markers and their values per account, for reveal.
    vault: Vault,
    /// The images and PDFs of a request read before its scan (crate::ocr).
    ocr: crate::ocr::Ocr,
    /// Bytes of images and PDFs that first passes found and that are still in memory
    /// before or during their OCR (what the tests compare with what `scan-memory` holds).
    files_live: AtomicUsize,
}

/// What an inspected request's event says that the scan knows (the head's part is
/// [`Inspected`]): 0.6.0's `record_event` arguments, none of them a value from the request.
struct Record {
    action: &'static str,
    /// The decoded body's length; 0 for a body that was not decoded.
    size: usize,
    counts: Counts,
    notes: Vec<Vec<u8>>,
    test: bool,
    attachments: Vec<Attachment>,
    /// The event names the sending port when the request is the installer's. False for the
    /// undecodable path, whose 0.6.0 event never does.
    named: bool,
    /// What the stored copy and the loose log are made from, for the installer's account's
    /// requests that were scanned (0.6.0's `after_scan`).
    kept: Option<Kept>,
}

/// What `after_scan` keeps of a scanned request.
struct Kept {
    /// The body as it left, decoded.
    body: Vec<u8>,
    found: Vec<(String, Vec<u8>)>,
    loose: Vec<Hit>,
}

/// An outcome and the event that records it. A request the proxy refuses (400, 415, 501)
/// has no 0.6.0 counterpart; its event is a `refused` one ([`refused_record`]).
type Scanned = (Outcome, Option<Record>);

/// How a request's content is scanned.
#[derive(Clone, Debug)]
enum Route {
    /// By the engine (and the declined and last-resort paths when it does not); with the
    /// crash guard's flag that says the scan waits in the engine's queue, and what OCR read
    /// of its images and PDFs before ([`Scanner::read_media`]).
    Engine(Option<Arc<AtomicBool>>, Arc<OcrRead>),
    /// By the last resort only, for this reason.
    LastResort(Why),
}

/// What OCR read of a request's images and PDFs before its scan, handed to the scan once:
/// to the engine (`media_text`, `ocr_notes`), or, for a body the engine declined, to the
/// declined path with the files found in its readable forms.
#[derive(Default)]
pub(crate) struct OcrRead {
    /// What OCR read, and for a declined body the files found in its readable forms
    /// ([`lastresort::media_blobs`]); taken by whichever path uses it.
    handoff: Mutex<Option<(crate::ocr::Read, Vec<lastresort::Blob>)>>,
    /// The body was declined when its images and PDFs were looked for.
    declined: bool,
}

impl std::fmt::Debug for OcrRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OcrRead")
    }
}

impl OcrRead {
    fn take(&self) -> Option<(crate::ocr::Read, Vec<lastresort::Blob>)> {
        self.handoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }
}

/// OCR text by digest and the OCR notes, as the engine's job takes them.
type ForEngine = (Vec<(Vec<u8>, Vec<u8>)>, Vec<Vec<u8>>);

impl OcrRead {
    /// The OCR text and notes as the engine's job takes them.
    fn for_engine(&self) -> ForEngine {
        let handoff = self.handoff.lock().unwrap_or_else(|e| e.into_inner());
        match &*handoff {
            Some((read, _)) => (
                read.media_text
                    .iter()
                    .map(|(k, t)| (k.clone(), t.to_vec()))
                    .collect(),
                read.notes.clone(),
            ),
            None => Default::default(),
        }
    }
}

/// What the first pass found in a body (crate::ocr).
enum Found {
    /// Nothing to read (no image or PDF, no OCR, or the body cannot be read here: its scan
    /// will say so).
    Nothing,
    /// The images and PDFs `media_of` found.
    Media(Vec<Vec<u8>>),
    /// The body is declined: the images and PDFs in its readable forms.
    Declined(Vec<lastresort::Blob>),
}

/// What the first pass hands to the scan ([`Scanner::media_first`]).
struct FirstPass {
    /// The admission the scan runs under.
    permit: crate::admission::Permit,
    /// What OCR read.
    ocr: Arc<OcrRead>,
    /// What stays held under `scan-memory` until the scan ends: the OCR text's room, a
    /// declined body's forms.
    held: Vec<crate::buffers::Reservation>,
    /// The body's crash-guard entry, when the first pass found nothing to read: the scan
    /// keeps it.
    entry: Option<Entry>,
}

impl FirstPass {
    /// Nothing to read: the scan goes on under the same admission (and guard entry).
    fn nothing(permit: crate::admission::Permit, entry: Option<Entry>) -> FirstPass {
        FirstPass {
            permit,
            ocr: Arc::new(OcrRead::default()),
            held: Vec::new(),
            entry,
        }
    }
}

impl Found {
    /// The files to read, a declined body's files with their forms (their bytes moved to
    /// the first), and whether it was declined; None when there is nothing to read.
    fn split(self) -> Option<(Vec<Vec<u8>>, Vec<lastresort::Blob>, bool)> {
        match self {
            Found::Nothing => None,
            Found::Media(media) => Some((media, Vec::new(), false)),
            Found::Declined(mut blobs) => {
                let media = blobs
                    .iter_mut()
                    .map(|b| std::mem::take(&mut b.raw))
                    .collect();
                Some((media, blobs, true))
            }
        }
    }
}

/// Files counted in [`Scanner::files_live`] while this lives.
struct Live<'a>(&'a AtomicUsize, usize);

impl<'a> Live<'a> {
    fn new(count: &'a AtomicUsize, media: &[Vec<u8>]) -> Live<'a> {
        let n = media.iter().map(Vec::len).sum();
        count.fetch_add(n, Ordering::SeqCst);
        Live(count, n)
    }
}

impl Drop for Live<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::SeqCst);
    }
}

/// The bytes of a declined body's base64 forms of its files.
fn forms_bytes(blobs: &[lastresort::Blob]) -> usize {
    blobs.iter().flat_map(|b| &b.forms).map(Vec::len).sum()
}

/// The bytes a first pass leaves in memory: the files, and a declined body's forms.
fn in_hand(media: &[Vec<u8>], blobs: &[lastresort::Blob]) -> usize {
    media
        .iter()
        .map(Vec::len)
        .sum::<usize>()
        .saturating_add(forms_bytes(blobs))
}

/// The note that replaces a body 0.6.0 cannot decode when its readable bytes hold a secret.
pub(crate) const REMOVED_NOTE: &[u8] =
    b"[REDACTED: request content removed by ai-dlp, it contained a secret]";

// The `refused` events (ruling R-2.17, revisited): requests only the Rust proxy refuses,
// which 0.6.0 forwards or scans. `action` is `refused`, which 0.6.0's `ai-dlp stats` and the
// widget skip (they count `allowed`, `redacted` and `rejected` only), so no total moves;
// `method` and `path` are the request's, `bytes` 0, and the one note says why in fixed text
// (never a value from the request).
/// A malformed or ambiguous host (400).
pub(crate) const REFUSED_HOST: &str = "refused by ai-dlp (400): the request's host is ambiguous or \
                                       malformed; nothing was sent";
/// A transfer-encoding other than chunked (501).
pub(crate) const REFUSED_TRANSFER_ENCODING: &str = "refused by ai-dlp (501): a transfer-encoding other \
                                                    than chunked cannot be inspected; nothing was sent";
/// A request body that did not arrive whole (400).
pub(crate) const REFUSED_BODY: &str =
    "refused by ai-dlp (400): the request body did not arrive whole; nothing was sent";
/// A bz2 or compress content-encoding (415).
pub(crate) const REFUSED_ENCODING: &str = "refused by ai-dlp (415): a bz2 or compress content-encoding cannot be \
                                           inspected; nothing was sent";
/// A body that does not decode whole under its content-encoding (400).
pub(crate) const REFUSED_UNDECODABLE: &str = "refused by ai-dlp (400): the request body does not decode whole under its \
                                              content-encoding; nothing was sent";

/// The event of a request the proxy refused: see the notes above.
fn refused_record(note: &str, test: bool) -> Record {
    Record {
        action: "refused",
        size: 0,
        counts: Counts::new(),
        notes: vec![note.as_bytes().to_vec()],
        test,
        attachments: Vec::new(),
        named: true,
        kept: None,
    }
}

// One note per event, saying what was done, in 0.6.0's shape. Declined and failed keep
// 0.6.0's prefixes (`Rust scan engine declined (` / `Rust scan engine failed (`), which its
// `ai-dlp stats` classifies; busy and hung have texts of their own (0.6.0's stats matches
// its RUST_BUSY_NOTE and RUST_HUNG_NOTE whole, and those say "scanned by the Python
// engine"). tests/e2e/README.md "Differences from 0.6.0" maps every note to its kind.

use crate::notes;

/// Why a body went to the last resort: its note's first part. What the last resort then
/// did is the rest ([`Why::redacted`], [`Why::failed`], [`Why::timed_out`]).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Why(String);

impl Why {
    /// An engine error (`error`) or a panic (`panic`).
    fn failed(kind: &str) -> Why {
        Why(format!("{}{kind})", notes::FAILED))
    }

    /// The deadline passed and no other scan ended meanwhile, or the watchdog found the
    /// engine hung (0.6.0's RUST_HUNG_NOTE case).
    fn hung(secs: u64) -> Why {
        Why(format!("{}{secs} s {}", notes::NO_ANSWER, notes::HUNG))
    }

    /// The deadline passed while other scans ended (0.6.0's RUST_BUSY_NOTE case).
    fn busy(secs: u64) -> Why {
        Why(format!("{}{secs} s {}", notes::NO_ANSWER, notes::BUSY))
    }

    /// A body the crash guard remembers (new; 0.6.0 has no crash guard).
    fn crash() -> Why {
        Why::failed(notes::CRASH)
    }

    fn note(&self, what: &str) -> Vec<Vec<u8>> {
        vec![format!("{}; {what}", self.0).into_bytes()]
    }

    /// The last resort redacted the body.
    fn redacted(&self) -> Vec<Vec<u8>> {
        self.note("redacted with ai-dlp's built-in rules only")
    }

    /// The scan failed outside the engine and the last resort (a panic while decoding, say):
    /// the body is the "could not be scanned" note.
    fn removed(&self) -> Vec<Vec<u8>> {
        self.note("content removed, not scanned")
    }

    /// The last resort failed: the body is the "could not be scanned" note.
    fn last_resort_failed(&self) -> Vec<Vec<u8>> {
        self.note("the built-in rules failed too: content removed, not scanned")
    }

    /// The last resort did not answer within its bound (or the watchdog found its pool
    /// stuck): the body is the "could not be scanned" note.
    fn timed_out(&self) -> Vec<Vec<u8>> {
        self.note("the built-in rules did not answer in time: content removed, not scanned")
    }

    /// No last-resort thread became free within the bound (or the watchdog found the pool
    /// stuck): the body is the "could not be scanned" note.
    fn no_thread(&self) -> Vec<Vec<u8>> {
        self.note("no thread was free for the built-in rules: content removed, not scanned")
    }
}

/// A declined body, and what was done (`what`).
fn declined_notes(reason: &str, what: &str) -> Vec<Vec<u8>> {
    vec![format!("{}{reason}); {what}", notes::DECLINED).into_bytes()]
}

/// The note of a body whose last resort stopped the proxy (new).
const DOOMED_NOTE: &[u8] =
    b"the proxy stopped while this request body was in its last resort: content removed, \
      not scanned";

/// The most a content-encoded body is decoded to: the largest body whose estimated scan
/// cost (`COST_FACTOR` times its size plus `COST_BASE`) fits in the scan memory budget, and
/// never less than `SMALL_BODY`. (12 MiB at the smallest `scan-memory`, 64M; 51 MiB at the
/// smallest automatic budget, 256 MiB.)
pub(crate) fn decode_limit(budget: usize) -> usize {
    (budget.saturating_sub(aidlp_scan::COST_BASE) / aidlp_scan::COST_FACTOR)
        .max(aidlp_scan::SMALL_BODY)
}

/// A reason as 0.6.0 notes it: white space collapsed, at most 80 characters.
fn short(reason: &str) -> String {
    let text: String = reason
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(80)
        .collect();
    match text.is_empty() {
        true => "no reason given".into(),
        false => text,
    }
}

/// Counts the requests being inspected while it lives.
struct Inspecting<'a>(&'a AtomicUsize);

impl Drop for Inspecting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Scanner {
    /// The engine, with the marker key from the state folder and the limits options.conf
    /// sets (as 0.6.0's `RustEngine`), and the crash guard's file in the state folder.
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
                     redacted with the built-in rules only"
                ));
                None
            }
        };
        let guard = CrashGuard::new(&config.state_dir, inputs.marker_key());
        if config.ocr_tools.tesseract.is_none() {
            log::line(format_args!(
                "ai-dlp: tesseract not found; images and PDFs get the readable-text scan only"
            ));
        }
        let vault = Vault::new(
            MarkerKey {
                key: inputs.marker_key().to_vec(),
                ids: config.marker_ids,
            },
            config.requests_uid,
        );
        Scanner {
            engine,
            limits: Mutex::new(limits),
            events: Events::new(config.events_file.clone()),
            refused: crate::refusal::RefusedLimit::default(),
            requests: Requests::new(
                config.requests_dir.clone(),
                config.keep_requests,
                MarkerKey {
                    key: inputs.marker_key().to_vec(),
                    ids: config.marker_ids,
                },
            ),
            loose: LooseLog::new(),
            attachments: Tracker::new(),
            gate: Gate::new(limits.0, limits.1),
            buffers: Buffers::new(limits.1),
            guard,
            gitleaks: aidlp_scan::gitleaks::Runner::new(
                vec![config.gitleaks_cmd.clone()],
                Duration::from_secs_f64(aidlp_scan::GITLEAKS_TIMEOUT),
            ),
            worker_timeout: config.worker_timeout,
            last_resorts: LastResortPool::new(LAST_RESORT_THREADS),
            inspecting: AtomicUsize::new(0),
            marker_ids: config.marker_ids,
            learned: Arc::new(Learned::new(
                config.state_dir.join("learned.json"),
                config.requests_uid,
            )),
            vault,
            inputs,
            ocr: crate::ocr::Ocr::new(config.ocr_tools.clone()),
            files_live: AtomicUsize::new(0),
        }
    }

    /// The learned values, for the timer and the stop signal that save them.
    pub(crate) fn learned(&self) -> &Arc<Learned> {
        &self.learned
    }

    /// The reveal vault.
    pub(crate) fn vault(&self) -> &Vault {
        &self.vault
    }

    /// `options.on(key)`: the option's value is `on`, `true`, `yes` or `1` (blocking: it may
    /// read options.conf).
    pub(crate) fn option_on(&self, key: &str) -> bool {
        matches!(
            self.inputs.options().get(key).map(String::as_str),
            Some("on" | "true" | "yes" | "1")
        )
    }

    /// `_revealed`: the log line and the `REVEAL` event of a response that had `n` markers
    /// filled (blocking: it writes the event).
    pub(crate) fn record_reveal(&self, host: &str, path: &str, n: usize) {
        log::line(format_args!(
            "ai-dlp: revealed {n} value(s) in tool calls from {host}"
        ));
        let notes =
            [
                format!("reveal: filled {n} redacted value(s) into tool calls the model wrote")
                    .into_bytes(),
            ];
        self.events.record(&Event {
            action: "allowed",
            host,
            method: "REVEAL",
            path,
            size: 0,
            notes: &notes,
            counts: &Counts::new(),
            reason: None,
            test: false,
            attachments: &[],
            id: None,
            port: None,
        });
    }

    /// `learned.current(uid)`, as `_scan` passes it, without the values whose rule is a
    /// personal-data rule that options.conf now turns off (`enabled`). 0.6.0 redacts such a
    /// value until LEARN_TTL whatever the setting; here an options change reaches every
    /// body (KNOWN_0_6_0_BUGS, `options_change_applies_to_a_repeated_body`), the way 0.6.0
    /// applies the allow list to learned values. The values stay learned.
    fn learned_for(&self, uid: Option<u32>, enabled: &[String]) -> Vec<learned::Pair> {
        self.learned
            .current(uid)
            .iter()
            .filter(|(rule, _)| {
                !aidlp_scan::pypatterns::PII_RULES.contains(&rule.as_str())
                    || enabled.contains(rule)
            })
            .cloned()
            .collect()
    }

    /// 0.6.0's `_remember(uid, found)`: the rule findings that are learnable become the
    /// account's learned values (listed values, `known-secret`, are known already), and
    /// every finding's marker maps to its value in the account's vault. Never fails the
    /// request: a panic here is logged (without values) and the request goes on.
    fn remember(&self, uid: Option<u32>, found: &[(String, Vec<u8>)]) {
        if found.is_empty() {
            return;
        }
        let done = catch_unwind(AssertUnwindSafe(|| {
            let rules: Vec<learned::Pair> = found
                .iter()
                .filter(|(rule, value)| rule != "known-secret" && learned::learnable(value))
                .cloned()
                .collect();
            self.learned.add(uid, rules);
            self.vault.remember(uid, found);
        }));
        if let Err(panic) = done {
            log::line(format_args!(
                "ai-dlp: could not remember this request's findings ({})",
                aidlp_scan::pool::panic_message(&*panic)
            ));
        }
    }

    pub(crate) fn gate(&self) -> &Arc<Gate> {
        &self.gate
    }

    pub(crate) fn last_resorts(&self) -> &Arc<LastResortPool> {
        &self.last_resorts
    }

    pub(crate) fn buffers(&self) -> &Arc<Buffers> {
        &self.buffers
    }

    pub(crate) fn worker_timeout(&self) -> Duration {
        self.worker_timeout
    }

    /// Before a deliberate exit: the crash guard forgets the scans still queued in the
    /// engine (nothing ran on their bodies). Returns how many.
    pub(crate) fn forget_queued(&self) -> usize {
        self.guard.forget_queued()
    }

    /// Before the process ends on a stop signal: the crash guard forgets this process's
    /// scans (a deliberate stop is not a crash) and writes nothing more
    /// ([`CrashGuard::stop`]). Returns how many lines went.
    pub(crate) fn stop_guard(&self) -> usize {
        self.guard.stop()
    }

    /// Requests being inspected now.
    pub(crate) fn inspecting(&self) -> usize {
        self.inspecting.load(Ordering::SeqCst)
    }

    /// Scans admitted here that wait inside the engine's own pool.
    pub(crate) fn engine_queued(&self) -> usize {
        self.engine.as_ref().map_or(0, |e| {
            e.stats()
                .into_iter()
                .find(|(name, _)| name == "queued")
                .map_or(0, |(_, n)| n)
        })
    }

    /// An inspected request's body, decoded, scanned and re-encoded: admitted under the
    /// memory budget (waiting holds no thread), then all of it on one blocking thread (the
    /// decoders, the engine and the encoders all block; R-2.1), within the deadline.
    pub(crate) async fn inspect(self: &Arc<Self>, req: Inspected) -> Outcome {
        self.inspecting.fetch_add(1, Ordering::SeqCst);
        let _inspecting = Inspecting(&self.inspecting);
        let permit = match self.gate.acquire(req.raw.len()).await {
            Ok(permit) => permit,
            Err(Hung) => {
                let secs = self.worker_timeout.as_secs();
                return self.last_resort(req, Why::hung(secs)).await;
            }
        };
        let finished_before = self.gate.finished();
        // `WORKER_TIMEOUT` bounds the request's time admitted: the first pass, its OCR and
        // its scan, as 0.6.0's bounds `media_of`, OCR and the scan together (waiting for
        // admission again after OCR, holding no thread, is not counted).
        let mut spent = Duration::ZERO;
        let first = match self.ocr.available() {
            false => FirstPass::nothing(permit, None),
            true => match self.media_first(&req, permit, &mut spent).await {
                Ok(done) => done,
                Err(why) => return self.last_resort(req, why).await,
            },
        };
        let FirstPass {
            permit,
            ocr,
            held: room,
            entry,
        } = first;
        // Whoever takes it first records the event: the scan, or the last resort that
        // stands in for it here.
        let claim = Arc::new(AtomicBool::new(false));
        let (this, task_req, task_claim) = (self.clone(), req.clone(), claim.clone());
        let mut task = tokio::task::spawn_blocking(move || {
            // The OCR text's room under `scan-memory`, and a declined body's forms, are
            // held until the scan ends.
            let (_permit, _room) = (permit, room);
            this.inspect_blocking(&task_req, &task_claim, ocr, entry)
        });
        // The deadline, or the watchdog declaring the engine hung (a scan still waiting in
        // the engine's own queue is answered then too).
        let left = self.worker_timeout.saturating_sub(spent);
        let ended = tokio::select! {
            ended = tokio::time::timeout(left, &mut task) => ended.ok(),
            () = self.gate.wait_hung() => None,
        };
        match ended {
            Some(Ok(outcome)) => outcome,
            Some(Err(_)) if claim.swap(true, Ordering::SeqCst) => {
                // The task recorded its event, then failed: nothing of its outcome is left.
                unscannable_outcome(req.echo)
            }
            Some(Err(e)) => {
                log::line(format_args!(
                    "ai-dlp: {}: the scan task ended ({e}); redacting with the built-in rules",
                    req.place
                ));
                self.last_resort(req, Why::failed("panic")).await
            }
            None if claim.swap(true, Ordering::SeqCst) => {
                // The scan ended just now and recorded its event: its outcome stands.
                task.await.unwrap_or_else(|_| unscannable_outcome(req.echo))
            }
            None => {
                let secs = self.worker_timeout.as_secs();
                let busy = !self.gate.hung() && self.gate.finished() > finished_before;
                log::line(format_args!(
                    "ai-dlp: {}: the Rust scan engine did not answer in {secs} s{}; this \
                     request is redacted with the built-in rules",
                    req.place,
                    match busy {
                        true => " while busy",
                        false => "",
                    }
                ));
                let why = match busy {
                    true => Why::busy(secs),
                    false => Why::hung(secs),
                };
                self.last_resort(req, why).await
            }
        }
    }

    /// The first pass, for OCR (0.6.0's `media_of`, then `ocr_media`): under the request's
    /// admission, on a blocking thread, the images and PDFs of its decoded body
    /// ([`Scanner::find_media`]); then, the admission given back, OCR on the runtime
    /// ([`crate::ocr::Ocr::media`]), at most `OCR_REQUEST_DEADLINE` and no longer than the
    /// request's deadline allows; then admission again, charged for the body and the OCR
    /// text, for the scan. With nothing to read, the first admission goes on to the scan.
    ///
    /// What OCR holds is counted under `scan-memory` ([`crate::buffers`], "In hand"): the
    /// files the first pass found (and a declined body's base64 forms of them) are held from
    /// the moment it ends when they fit in the budget; the request then waits for room for
    /// the most OCR text it may get (the decoding limit), within the OCR deadline. When
    /// they do not fit, they are let go, and the request waits for room for them and the
    /// text together, then finds them again (a second first pass): so no request holds
    /// files the budget has no room for, and every body read before the budget was used
    /// cannot add its files past it. Once read, the files are given back; the text it got
    /// and the forms stay held until its scan ends (the reservations returned).
    /// With nothing to read, the body's guard entry goes on to its scan too.
    /// `spent` gains the time admitted so far, and the OCR's. Err: the request's deadline
    /// passed, or the engine was declared hung, before the scan could start (the reason
    /// for the last resort).
    async fn media_first(
        self: &Arc<Self>,
        req: &Inspected,
        permit: crate::admission::Permit,
        spent: &mut Duration,
    ) -> Result<FirstPass, Why> {
        let secs = self.worker_timeout.as_secs();
        let hung = || Why::hung(secs);
        let (permit, found, took, entry) =
            self.first_pass(req, permit, self.worker_timeout).await?;
        *spent += took;
        let Some((mut media, mut blobs, mut declined)) = found.split() else {
            return Ok(FirstPass::nothing(permit, entry));
        };
        let mut live = Live::new(&self.files_live, &media);
        let text_limit = decode_limit(self.inputs.limits().1);
        let deadline = self
            .ocr
            .deadline()
            .min(self.worker_timeout.saturating_sub(*spent));
        let began = std::time::Instant::now();
        let in_hand = in_hand(&media, &blobs);
        let mut held = Vec::new();
        // Neither a thread nor admission is held while the request waits or the tools run.
        let room = match self.buffers.try_hold(in_hand) {
            Some(files) => {
                drop(permit);
                held.push(files);
                // Apart from the body readers' queue: a request waiting for OCR room holds
                // no body back (crate::buffers). Its files cannot come free meanwhile.
                let stuck = req.held.saturating_add(in_hand);
                tokio::select! {
                    room = self.buffers.room(text_limit, stuck, deadline) => room,
                    () = self.gate.wait_hung() => return Err(hung()),
                }
            }
            None => {
                drop((
                    std::mem::take(&mut media),
                    std::mem::take(&mut blobs),
                    permit,
                ));
                drop(live);
                live = Live::new(&self.files_live, &media);
                let wanted = in_hand.saturating_add(text_limit);
                let room = tokio::select! {
                    room = self.buffers.room(wanted, req.held, deadline) => room,
                    () = self.gate.wait_hung() => return Err(hung()),
                };
                match room {
                    // No room came: the scan goes on without OCR (and a declined body's
                    // files are found again by its scan, for the OCR text cached).
                    None => {
                        declined = false;
                        None
                    }
                    Some(room) => {
                        let permit = self.admit_again(req.raw.len()).await?;
                        let left = self
                            .worker_timeout
                            .saturating_sub(*spent)
                            .saturating_sub(began.elapsed());
                        let (permit, found, _, entry) = self.first_pass(req, permit, left).await?;
                        let Some(again) = found.split() else {
                            *spent += began.elapsed();
                            return Ok(FirstPass::nothing(permit, entry));
                        };
                        drop(permit);
                        (media, blobs, declined) = again;
                        live = Live::new(&self.files_live, &media);
                        // The same body: the same files. Should they be more, the rest is
                        // in memory already (at most the decoding limit).
                        let more = self::in_hand(&media, &blobs).saturating_sub(in_hand);
                        if more > 0 {
                            held.push(self.buffers.hold(more));
                        }
                        Some(room)
                    }
                }
            }
        };
        let read = match &room {
            Some(_) => {
                let left = deadline.saturating_sub(began.elapsed());
                tokio::select! {
                    read = self.ocr.media(&media, text_limit, left) => read,
                    () = self.gate.wait_hung() => return Err(hung()),
                }
            }
            None => {
                log::line(format_args!(
                    "ai-dlp: {}: no scan memory came free for OCR in {} s",
                    req.place,
                    deadline.as_secs()
                ));
                crate::ocr::Read::stopped(deadline)
            }
        };
        drop((media, live));
        // The files are gone; the text, and a declined body's forms, stay until the scan
        // ends.
        held.extend(room);
        let keep = forms_bytes(&blobs).saturating_add(read.len());
        let mut extra = held
            .iter()
            .map(crate::buffers::Reservation::bytes)
            .sum::<usize>()
            .saturating_sub(keep);
        for r in &mut held {
            let n = extra.min(r.bytes());
            r.give_back(n);
            extra -= n;
        }
        *spent += began.elapsed();
        let permit = self
            .admit_again(req.raw.len().saturating_add(read.len()))
            .await?;
        Ok(FirstPass {
            permit,
            ocr: Arc::new(OcrRead {
                handoff: Mutex::new(Some((read, blobs))),
                declined,
            }),
            held,
            entry: None,
        })
    }

    /// One look for a request's images and PDFs ([`Scanner::find_media`]) under `permit`,
    /// on a blocking thread, within `limit`: the permit back, what was found, how long it
    /// took, and with nothing found the body's guard entry for its scan. Err: past `limit`,
    /// or the engine was declared hung (the reason for the last resort, logged).
    async fn first_pass(
        self: &Arc<Self>,
        req: &Inspected,
        permit: crate::admission::Permit,
        limit: Duration,
    ) -> Result<(crate::admission::Permit, Found, Duration, Option<Entry>), Why> {
        let finished_before = self.gate.finished();
        let began = std::time::Instant::now();
        let (this, task_req) = (self.clone(), req.clone());
        let mut task = tokio::task::spawn_blocking(move || {
            let (found, entry) = catch_unwind(AssertUnwindSafe(|| this.find_media(&task_req)))
                .unwrap_or((Found::Nothing, None));
            (permit, found, entry)
        });
        let ended = tokio::select! {
            ended = tokio::time::timeout(limit, &mut task) => ended.ok(),
            () = self.gate.wait_hung() => None,
        };
        let secs = self.worker_timeout.as_secs();
        match ended {
            Some(Ok((permit, found, entry))) => Ok((permit, found, began.elapsed(), entry)),
            // Cannot happen (caught above); the scan goes on without OCR.
            Some(Err(_)) => {
                let took = began.elapsed();
                let permit = self.admit_again(req.raw.len()).await?;
                Ok((permit, Found::Nothing, took, None))
            }
            None => {
                let busy = !self.gate.hung() && self.gate.finished() > finished_before;
                log::line(format_args!(
                    "ai-dlp: {}: the Rust scan engine did not answer in {secs} s{}; this \
                     request is redacted with the built-in rules",
                    req.place,
                    match busy {
                        true => " while busy",
                        false => "",
                    }
                ));
                Err(match busy {
                    true => Why::busy(secs),
                    false => Why::hung(secs),
                })
            }
        }
    }

    /// Admission for the scan after OCR, charged `len` bytes; Err when the engine was
    /// declared hung meanwhile.
    async fn admit_again(&self, len: usize) -> Result<crate::admission::Permit, Why> {
        self.gate
            .acquire(len)
            .await
            .map_err(|Hung| Why::hung(self.worker_timeout.as_secs()))
    }

    /// The images and PDFs of a request's decoded body, as the engine finds them
    /// (`media_of`), or for a body it declines, in its readable forms. Under the crash
    /// guard, as the scan (a body the guard remembers gets no OCR: its scan is the last
    /// resort). With nothing found, the body's guard entry is returned for its scan, which
    /// follows under the same admission: its line stays as it is, rather than going and
    /// coming back (final review M-4: two rewrites of the file fewer per request).
    fn find_media(&self, req: &Inspected) -> (Found, Option<Entry>) {
        let Some(engine) = &self.engine else {
            return (Found::Nothing, None);
        };
        let fingerprint = self.guard.fingerprint(&req.raw);
        if !matches!(self.guard.status(&fingerprint), Status::Fresh) {
            return (Found::Nothing, None);
        }
        let entry = self.guard.enter(fingerprint);
        let limit = decode_limit(self.apply_limits(self.inputs.limits()).1);
        let encoding = match &req.content_encoding {
            None => Encoding::Codings(Codings::default()),
            Some(value) => encoding::classify(value),
        };
        let content = match &encoding {
            Encoding::Codings(c) => c.decode(&req.raw, limit).ok(),
            Encoding::Codec(c) => c.decode(&req.raw, limit).ok().map(Bytes::from),
            Encoding::Unknown | Encoding::Unsupported(_) => None,
        };
        let Some(content) = content else {
            return (Found::Nothing, Some(entry));
        };
        let queued = entry.engine_queue();
        queued.store(true, Ordering::SeqCst);
        let started = queued.clone();
        #[cfg(feature = "test-harness")]
        let (fault, place) = (req.fault, req.place.clone());
        #[cfg(feature = "test-harness")]
        if fault == Some(Fault::Report) {
            harness_line(&place, "handed to the engine (first pass)");
        }
        let media = engine.media_of_started(
            Arc::new(content.clone()),
            req.content_type.clone(),
            move || {
                started.store(false, Ordering::SeqCst);
                // `hang-first-pass` hangs at the body's first engine call, this one.
                #[cfg(feature = "test-harness")]
                if fault == Some(Fault::HangFirstPass) {
                    hang_on_engine_thread(&place);
                }
            },
        );
        queued.store(false, Ordering::SeqCst);
        let found = match media {
            Ok(media) if media.is_empty() => Found::Nothing,
            Ok(media) => Found::Media(media),
            Err(ScanError::Declined(_)) => match lastresort::media_blobs(&content, limit) {
                Ok(blobs) if !blobs.is_empty() => Found::Declined(blobs),
                _ => Found::Nothing,
            },
            Err(_) => Found::Nothing,
        };
        match found {
            // Handed to the scan: until it starts, the body waits for the engine, so a
            // watchdog exit in between does not leave it a suspect (crate::guard).
            Found::Nothing => {
                entry.engine_queue().store(true, Ordering::SeqCst);
                (found, Some(entry))
            }
            // OCR runs on the runtime, no longer in the guard's care; the scan enters again.
            found => (found, None),
        }
    }

    /// The last resort for a request, on its own small pool (the waiting holds no thread),
    /// through the crash guard ([`Scanner::last_resort_blocking`]). Bounded: a request waits
    /// for one of the pool's threads at most twice `WORKER_TIMEOUT` (or until the watchdog
    /// finds the pool stuck), and for its last resort at most `WORKER_TIMEOUT`; past either,
    /// its body is the "could not be scanned" note. Its event is recorded whatever happens.
    async fn last_resort(self: &Arc<Self>, req: Inspected, why: Why) -> Outcome {
        let Some(run) = self.last_resorts.acquire(self.worker_timeout * 2).await else {
            log::line(format_args!(
                "ai-dlp: {}: no last-resort thread was free; request body replaced by a note",
                req.place
            ));
            return self
                .unscannable(&req, &AtomicBool::new(false), why.no_thread())
                .await;
        };
        let claim = Arc::new(AtomicBool::new(false));
        let (this, task_req, task_claim, task_why) =
            (self.clone(), req.clone(), claim.clone(), why.clone());
        let mut task = tokio::task::spawn_blocking(move || {
            let _run = run;
            this.last_resort_blocking(&task_req, task_why, &task_claim)
        });
        let ended = tokio::select! {
            ended = tokio::time::timeout(self.worker_timeout, &mut task) => ended.ok(),
            () = self.last_resorts.wait_stuck() => None,
        };
        match ended {
            Some(Ok(outcome)) => outcome,
            Some(Err(_)) if claim.load(Ordering::SeqCst) => unscannable_outcome(req.echo),
            Some(Err(e)) => {
                log::line(format_args!(
                    "ai-dlp: {}: the last resort ended ({e}); request body replaced by a note",
                    req.place
                ));
                self.unscannable(&req, &claim, why.last_resort_failed())
                    .await
            }
            None if claim.swap(true, Ordering::SeqCst) => {
                // The last resort ended just now and recorded its event: its outcome stands.
                task.await.unwrap_or_else(|_| unscannable_outcome(req.echo))
            }
            None => {
                log::line(format_args!(
                    "ai-dlp: {}: the last resort did not answer in time; request body \
                     replaced by a note",
                    req.place
                ));
                self.unscannable(&req, &AtomicBool::new(false), why.timed_out())
                    .await
            }
        }
    }

    /// The "could not be scanned" note for a request, and its event with `notes` unless
    /// `claim` was taken (written on a blocking thread).
    async fn unscannable(
        self: &Arc<Self>,
        req: &Inspected,
        claim: &AtomicBool,
        notes: Vec<Vec<u8>>,
    ) -> Outcome {
        if !claim.swap(true, Ordering::SeqCst) {
            let (this, req) = (self.clone(), req.clone());
            let _ = tokio::task::spawn_blocking(move || this.record_unscannable(&req, notes)).await;
        }
        unscannable_outcome(req.echo)
    }

    /// The `rejected` event of a certificate an app refused (0.6.0's `tls_failed_client`):
    /// `method` TLS, no path, `reason` as 0.6.0 words it, `port` only for the installer's
    /// account. Blocking: it writes the event.
    pub(crate) fn record_rejected(&self, host: &str, reason: &str, port: Option<u16>) {
        self.events.record(&Event {
            action: "rejected",
            host,
            method: "TLS",
            path: "",
            size: 0,
            notes: &[crate::refusal::NOTE.as_bytes().to_vec()],
            counts: &Counts::new(),
            reason: Some(reason),
            test: false,
            attachments: &[],
            id: None,
            port,
        });
    }

    /// Whether a `refused` event for this host and note is due (one per `REJECTED_EVERY`).
    pub(crate) fn refused_allowed(&self, host: &str, note: &str) -> bool {
        self.refused.allow(host, note, std::time::Instant::now())
    }

    /// The `refused` event of a request the proxy refused before the scan could see it (a
    /// malformed host, a transfer-encoding, a body that did not arrive): `note` is one of the
    /// `REFUSED_*` texts. Blocking.
    pub(crate) fn record_refusal(
        &self,
        host: &str,
        method: &str,
        path: &str,
        note: &str,
        port: Option<u16>,
    ) {
        self.events.record(&Event {
            action: "refused",
            host,
            method,
            path,
            size: 0,
            notes: &[note.as_bytes().to_vec()],
            counts: &Counts::new(),
            reason: None,
            test: false,
            attachments: &[],
            id: None,
            port,
        });
    }

    /// The event of a request whose body was replaced by the "could not be scanned" note.
    fn record_unscannable(&self, req: &Inspected, notes: Vec<Vec<u8>>) {
        let mut counts = Counts::new();
        counts.insert("unscannable".into(), 1);
        self.events.record(&Event {
            action: "redacted",
            host: &req.host,
            method: &req.method,
            path: &req.path,
            // A WebSocket message's event names what is sent: the note.
            size: match req.websocket {
                true => UNSCANNABLE.len(),
                false => 0,
            },
            notes: &notes,
            counts: &counts,
            reason: None,
            test: req.echo,
            attachments: &[],
            id: None,
            port: req.port,
        });
    }

    /// The largest WebSocket message that is scanned: the decoding limit ([`decode_limit`])
    /// of the scan memory budget as last applied (every scan applies options.conf's limits
    /// first, the WebSocket's handshake's too). Reads no file.
    pub(crate) fn message_limit(&self) -> usize {
        decode_limit(self.limits.lock().unwrap_or_else(|e| e.into_inner()).1)
    }

    /// A WebSocket message that is not scanned (`why`: over the limit, say): it becomes the
    /// "could not be scanned" note, logged and recorded as such.
    pub(crate) async fn message_removed(self: &Arc<Self>, req: Inspected, why: String) -> Bytes {
        log::line(format_args!(
            "ai-dlp: {}: {why}; message replaced by a note",
            req.place
        ));
        let this = self.clone();
        let note = format!("{why}: content removed").into_bytes();
        let _ =
            tokio::task::spawn_blocking(move || this.record_unscannable(&req, vec![note])).await;
        Bytes::from_static(UNSCANNABLE)
    }

    /// A body whose last resort took the process down: the removal note, nothing decoded or
    /// scanned.
    fn doomed(&self, req: &Inspected, claim: &AtomicBool) -> Outcome {
        log::line(format_args!(
            "ai-dlp: {}: this body stopped the proxy in its last resort; request body replaced \
             by a note, unscanned",
            req.place
        ));
        if !claim.swap(true, Ordering::SeqCst) {
            self.record_unscannable(req, vec![DOOMED_NOTE.to_vec()]);
        }
        unscannable_outcome(req.echo)
    }

    /// The last resort, through the crash guard: a doomed body gets the removal note, and
    /// any other is listed as in its last resort while that runs.
    fn last_resort_blocking(&self, req: &Inspected, why: Why, claim: &AtomicBool) -> Outcome {
        let fingerprint = self.guard.fingerprint(&req.raw);
        if self.guard.status(&fingerprint) == Status::Doomed {
            return self.doomed(req, claim);
        }
        let _entry = self.guard.enter_last_resort(fingerprint);
        self.scan_blocking(req, &Route::LastResort(why), claim)
    }

    /// The crash guard, then the scan: a body a scan died on before gets the last resort,
    /// and one whose last resort died too gets the removal note, nothing scanned. `entry`:
    /// the body's own, from a first pass that found nothing to read (a body the guard
    /// remembers never has one).
    fn inspect_blocking(
        &self,
        req: &Inspected,
        claim: &AtomicBool,
        ocr: Arc<OcrRead>,
        entry: Option<Entry>,
    ) -> Outcome {
        let fingerprint = self.guard.fingerprint(&req.raw);
        match self.guard.status(&fingerprint) {
            Status::Doomed => self.doomed(req, claim),
            Status::Suspect => {
                let _entry = self.guard.enter(fingerprint);
                log::line(format_args!(
                    "ai-dlp: {}: a scan of this body was in progress when the proxy last \
                     stopped; redacting with the built-in rules",
                    req.place
                ));
                self.scan_blocking(req, &Route::LastResort(Why::crash()), claim)
            }
            Status::Fresh => {
                // The first pass's entry when it found nothing (the line stays as it is).
                let entry = entry.unwrap_or_else(|| self.guard.enter(fingerprint));
                self.scan_blocking(req, &Route::Engine(Some(entry.engine_queue()), ocr), claim)
            }
        }
    }

    /// The scan, then the event, before anything is answered or sent (so an echo answer is
    /// never seen before its event). A panic anywhere in it gives the removal note.
    fn scan_blocking(&self, req: &Inspected, route: &Route, claim: &AtomicBool) -> Outcome {
        let (outcome, record) = catch_unwind(AssertUnwindSafe(|| self.scan_request(req, route)))
            .unwrap_or_else(|panic| {
                log::line(format_args!(
                    "ai-dlp: {}: the scan failed ({}); request body replaced by a note",
                    req.place,
                    aidlp_scan::pool::panic_message(&*panic)
                ));
                let mut counts = Counts::new();
                counts.insert("unscannable".into(), 1);
                let record = Record {
                    action: "redacted",
                    size: 0,
                    counts,
                    notes: match route {
                        Route::Engine(..) => Why::failed("panic").removed(),
                        Route::LastResort(why) => why.removed(),
                    },
                    test: req.echo,
                    attachments: Vec::new(),
                    named: true,
                    kept: None,
                };
                (unscannable_outcome(req.echo), Some(record))
            });
        let first = !claim.swap(true, Ordering::SeqCst);
        // A WebSocket message has an event only when something was redacted, and it names
        // the length of the message as it goes on (`len(msg.content)` after the scan).
        let record = match record {
            Some(mut r) if req.websocket => {
                r.size = sent_len(&outcome);
                (!r.counts.is_empty()).then_some(r)
            }
            record => record,
        };
        // A request the proxy refused is recorded at most once per host and reason.
        let record = record.filter(|r| {
            r.action != "refused"
                || r.notes.first().is_none_or(|note| {
                    self.refused_allowed(&req.host, &String::from_utf8_lossy(note))
                })
        });
        if let Some(r) = record
            && first
        {
            // 0.6.0's `after_scan`: the stored copy, then the loose log with its id, before
            // the event that names it.
            let id = r.kept.as_ref().and_then(|kept| {
                catch_unwind(AssertUnwindSafe(|| self.keep_copy(req, kept, &outcome)))
                    .unwrap_or_else(|panic| {
                        log::line(format_args!(
                            "ai-dlp: could not store request details: {}",
                            aidlp_scan::pool::panic_message(&*panic)
                        ));
                        None
                    })
            });
            self.events.record(&Event {
                action: r.action,
                host: &req.host,
                method: &req.method,
                path: &req.path,
                size: r.size,
                notes: &r.notes,
                counts: &r.counts,
                reason: None,
                test: r.test,
                attachments: &r.attachments,
                id: id.as_deref(),
                port: if r.named { req.port } else { None },
            });
        }
        outcome
    }

    /// The stored copy of a request of the installer's account and its loose-log lines:
    /// 0.6.0's `after_scan` (the copy is of what left; the log needs the copy's id). The
    /// copy's id, if it was stored.
    fn keep_copy(&self, req: &Inspected, kept: &Kept, outcome: &Outcome) -> Option<String> {
        let headers = copy_headers(req, outcome);
        let known = self.inputs.known();
        let id = self.requests.store(&Copy {
            method: &req.method,
            host: &req.host,
            path: &req.path,
            headers: &headers,
            content_type: &req.content_type,
            body: &kept.body,
            found: &kept.found,
            known: &known,
        });
        self.loose.record(
            &self.requests,
            &Sent {
                hits: &kept.loose,
                body: &kept.body,
                content_type: &req.content_type,
                host: &req.host,
                path: &req.path,
            },
            id.as_deref(),
        );
        id
    }

    fn scan_request(&self, req: &Inspected, route: &Route) -> Scanned {
        let encoding = match &req.content_encoding {
            None => Encoding::Codings(Codings::default()),
            Some(value) => encoding::classify(value),
        };
        // options.conf's limits as of now, applied before the body is decoded under them.
        let limit = decode_limit(self.apply_limits(self.inputs.limits()).1);
        let decoded = match &encoding {
            Encoding::Codings(c) => c.decode(&req.raw, limit),
            Encoding::Codec(c) => c.decode(&req.raw, limit).map(Bytes::from),
            Encoding::Unknown => return self.undecodable(req, route),
            Encoding::Unsupported(name) => {
                // 0.6.0 decodes bz2 (and refuses compress like any unknown name); nothing
                // here can decode either, so neither is sent unscanned (R-2.14, R-2.15).
                log::line(format_args!(
                    "ai-dlp: {}: a {name} content-encoding cannot be inspected; not sent",
                    req.place
                ));
                return (
                    Outcome::Answer(
                        415,
                        format!(
                            "ai-dlp: a {name} content-encoding cannot be inspected; the \
                             request was not sent"
                        ),
                    ),
                    Some(refused_record(REFUSED_ENCODING, req.echo)),
                );
            }
        };
        let content = match decoded {
            Ok(content) => content,
            // Too large to decode whole: neither sent unscanned nor refused.
            Err(DecodeError::TooLarge(limit)) => {
                log::line(format_args!(
                    "ai-dlp: {}: the body decodes to more than {} MiB; content removed",
                    req.place,
                    limit >> 20
                ));
                let mut counts = Counts::new();
                counts.insert("unscannable".into(), 1);
                let note = format!(
                    "content-encoding decodes to more than {} MiB (the decoding limit): \
                     content removed",
                    limit >> 20
                );
                let record = Record {
                    action: "redacted",
                    size: 0,
                    counts,
                    notes: vec![note.into_bytes()],
                    test: req.echo,
                    attachments: Vec::new(),
                    named: true,
                    kept: None,
                };
                return (unscannable_outcome(req.echo), Some(record));
            }
            // A coding that is decoded here but does not decode whole and cleanly: nothing
            // of it is sent (R-2.15).
            Err(DecodeError::Unconsumed(why) | DecodeError::Undecodable(why)) => {
                log::line(format_args!(
                    "ai-dlp: {}: the body does not decode whole under its content-encoding \
                     ({why}); not sent",
                    req.place
                ));
                return (
                    Outcome::Answer(
                        400,
                        "ai-dlp: the request body does not decode whole under its \
                         content-encoding; it was not sent"
                            .into(),
                    ),
                    Some(refused_record(REFUSED_UNDECODABLE, req.echo)),
                );
            }
        };
        match encoding {
            Encoding::Codings(codings) => self.decoded(req, route, &codings, content),
            Encoding::Codec(codec) => self.codec(req, route, codec, content),
            Encoding::Unknown | Encoding::Unsupported(_) => unreachable!("answered above"),
        }
    }

    /// The raw-bytes scan of an encoded body (R-2.15, belt and braces): the rules of the
    /// findings in its readable bytes, as they came, that are not in the decoded `content`
    /// (a gzip header field, brotli metadata, ...). A value that is in the content was
    /// scanned there, and what leaves is re-encoded from the scanned content.
    fn raw_finding(&self, req: &Inspected, content: &[u8]) -> Result<Vec<String>, ScanError> {
        let found = self.raw_scan_blocking(&req.raw)?;
        Ok(found
            .into_iter()
            .filter(|(_, value)| !content.windows(value.len().max(1)).any(|w| w == &value[..]))
            .map(|(rule, _)| rule)
            .collect())
    }

    /// The event of a request that was scanned: `redacted` when anything was redacted, else
    /// `allowed`; its attachments are the ones in the decoded body (found after the scan,
    /// as 0.6.0 does).
    fn record(
        &self,
        req: &Inspected,
        content: &[u8],
        reply: &Redacted,
        extra: &[String],
    ) -> Record {
        let mut counts = reply.counts.clone();
        for rule in extra {
            *counts.entry(rule.clone()).or_insert(0) += 1;
        }
        Record {
            action: if counts.is_empty() {
                "allowed"
            } else {
                "redacted"
            },
            size: content.len(),
            counts,
            notes: reply.notes.clone(),
            test: req.echo,
            // `websocket_message` passes none.
            attachments: match req.websocket {
                true => Vec::new(),
                false => self.attachments.find(content, &req.content_type),
            },
            named: true,
            kept: None,
        }
    }

    /// A decoded body: redacted. Without a content-encoding it goes as it came when the
    /// scan changed nothing; with one, it is always re-encoded from what was scanned
    /// (R-2.15), or replaced by the removal note when its raw bytes hold a finding.
    fn decoded(
        &self,
        req: &Inspected,
        route: &Route,
        codings: &Codings,
        content: Bytes,
    ) -> Scanned {
        let reply = self.redact(content.clone(), req, route);
        log_reply(&req.place, &reply);
        if codings.is_identity() {
            let mut record = self.record(req, &content, &reply, &[]);
            record.kept = keep(req, &reply.cleaned, &reply, true);
            if req.echo {
                return (Outcome::Echo(Bytes::from(reply.cleaned)), Some(record));
            }
            let changed = reply.cleaned != content;
            let outcome = Outcome::Forward {
                body: match changed {
                    true => Bytes::from(reply.cleaned),
                    false => req.raw.clone(),
                },
                changed,
                drop_encoding: false,
            };
            return (outcome, Some(record));
        }
        let raw_rules = match self.raw_finding(req, &content) {
            Ok(rules) => rules,
            Err(e) => return self.raw_scan_failed(req, &e),
        };
        let mut record = self.record(req, &content, &reply, &raw_rules);
        record.kept = match raw_rules.is_empty() {
            true => keep(req, &reply.cleaned, &reply, true),
            false => keep(req, REMOVED_NOTE, &reply, false),
        };
        if !raw_rules.is_empty() {
            log::line(format_args!(
                "ai-dlp: {}: the encoded bytes hold a finding outside the content; content \
                 removed",
                req.place
            ));
            return (removed(req), Some(record));
        }
        if req.echo {
            return (Outcome::Echo(Bytes::from(reply.cleaned)), Some(record));
        }
        let outcome = match codings.encode(&reply.cleaned) {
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
        };
        (outcome, Some(record))
    }

    /// A body in a Python codec (base64, hex, ...): its decoded content is redacted and its
    /// readable bytes scanned as they came. With a finding it is replaced by the removal
    /// note; without, the content is re-encoded with the codec. (0.6.0 re-encodes the
    /// redacted content.)
    fn codec(&self, req: &Inspected, route: &Route, codec: Codec, content: Bytes) -> Scanned {
        let reply = self.redact(content.clone(), req, route);
        log_reply(&req.place, &reply);
        let raw_rules = match self.raw_finding(req, &content) {
            Ok(rules) => rules,
            Err(e) => return self.raw_scan_failed(req, &e),
        };
        let found = reply.cleaned != content || !raw_rules.is_empty();
        log::line(format_args!(
            "ai-dlp: {}: content-encoding {codec:?} decoded for scanning; {}",
            req.place,
            if found {
                "content removed"
            } else {
                "re-encoded"
            }
        ));
        let mut record = self.record(req, &content, &reply, &raw_rules);
        record.kept = match found {
            true => keep(req, REMOVED_NOTE, &reply, false),
            false => keep(req, &content, &reply, true),
        };
        if found {
            // The body is replaced, so the event says so even when the findings left no
            // rule behind in the counts.
            record.action = "redacted";
            return (removed(req), Some(record));
        }
        if req.echo {
            return (Outcome::Echo(content), Some(record));
        }
        let outcome = Outcome::Forward {
            body: Bytes::from(codec.encode(&content)),
            changed: true,
            drop_encoding: false,
        };
        (outcome, Some(record))
    }

    /// The readable bytes of an encoded body could not be scanned: the body is replaced
    /// by the removal note.
    fn raw_scan_failed(&self, req: &Inspected, e: &ScanError) -> Scanned {
        log::line(format_args!(
            "ai-dlp: {}: the raw bytes could not be scanned ({}); request body replaced by a \
             note",
            req.place,
            short(e.message())
        ));
        let mut counts = Counts::new();
        counts.insert("unscannable".into(), 1);
        let record = Record {
            action: "redacted",
            size: 0,
            counts,
            notes: vec![
                format!(
                    "scanner error ({}): request content removed",
                    short(e.message())
                )
                .into_bytes(),
            ],
            test: req.echo,
            attachments: Vec::new(),
            named: true,
            kept: None,
        };
        (unscannable_outcome(req.echo), Some(record))
    }

    /// 0.6.0's path for a content-encoding it cannot decode: the readable bytes are scanned;
    /// when they hold a secret the body is replaced by the removal note. Its event has the
    /// rules of the findings, `bytes` 0 and the note, as 0.6.0's (no echo flag, no
    /// attachments).
    fn undecodable(&self, req: &Inspected, route: &Route) -> Scanned {
        #[cfg(not(feature = "test-harness"))]
        let _ = route;
        #[cfg(feature = "test-harness")]
        if let Route::Engine(..) = route
            && let Err(e) = raw_fault(req.fault)
        {
            return self.raw_scan_failed(req, &e);
        }
        let found = match self.raw_scan_blocking(&req.raw) {
            Ok(found) => found,
            Err(e) => return self.raw_scan_failed(req, &e),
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
        let mut counts = Counts::new();
        for (rule, _) in &found {
            *counts.entry(rule.clone()).or_insert(0) += 1;
        }
        let mut note = aidlp_scan::pypatterns::UNDECODABLE_NOTE.as_bytes().to_vec();
        note.extend_from_slice(match found.is_empty() {
            true => b"only readable bytes scanned",
            false => b"content removed",
        });
        let record = Record {
            action: if found.is_empty() {
                "allowed"
            } else {
                "redacted"
            },
            size: 0,
            counts,
            notes: vec![note],
            test: false,
            attachments: Vec::new(),
            named: false,
            kept: None,
        };
        (removed_or_raw(req, !found.is_empty()), Some(record))
    }

    /// The content, redacted: by the engine, and when it does not, by the declined path or
    /// the last resort (the module's doc). Never fails.
    fn redact(&self, content: Bytes, req: &Inspected, route: &Route) -> Redacted {
        if let Route::LastResort(why) = route {
            #[cfg(feature = "test-harness")]
            last_resort_fault(req.fault);
            return self.last_resort_reply(&content, why, req);
        }
        let (queued, ocr) = match route {
            Route::Engine(queued, ocr) => (queued.clone(), ocr.clone()),
            Route::LastResort(_) => (None, Arc::new(OcrRead::default())),
        };
        let tried = catch_unwind(AssertUnwindSafe(|| {
            self.redact_blocking(content.clone(), req, queued, &ocr)
        }));
        // What the request held is remembered for its account (0.6.0's request() calls
        // `_remember` after `_scan`); the last resort finds nothing to remember, as 0.6.0's
        // `_fallback_redact` gives no `found`.
        let remembered = |reply: Redacted| {
            self.remember(req.uid, &reply.found);
            reply
        };
        match tried {
            Ok(Ok(reply)) => remembered(reply),
            Ok(Err(ScanError::Declined(reason))) => {
                remembered(self.declined(&content, &reason, req.uid, &ocr))
            }
            Ok(Err(ScanError::Failed(message))) => {
                let kind = match message.starts_with("engine panic") {
                    true => "panic",
                    false => "error",
                };
                log::line(format_args!(
                    "ai-dlp: Rust scan engine failed ({kind}: {}); redacting with the \
                     built-in rules",
                    message.chars().take(200).collect::<String>()
                ));
                self.last_resort_reply(&content, &Why::failed(kind), req)
            }
            Err(panic) => {
                log::line(format_args!(
                    "ai-dlp: Rust scan engine failed (panic: {}); redacting with the built-in \
                     rules",
                    aidlp_scan::pool::panic_message(&*panic)
                ));
                self.last_resort_reply(&content, &Why::failed("panic"), req)
            }
        }
    }

    /// The marker key and setting the engine writes markers with.
    fn marker_key(&self) -> MarkerKey {
        MarkerKey {
            key: self.inputs.marker_key().to_vec(),
            ids: self.marker_ids,
        }
    }

    /// `_fallback_redact`: the last resort, its note saying why it ran; if even that fails,
    /// the removal note (and the count `unscannable`), as 0.6.0, its note saying so.
    fn last_resort_reply(&self, content: &[u8], why: &Why, req: &Inspected) -> Redacted {
        let input = self.inputs.snapshot();
        let known = input.known;
        // The account's learned values too, as 0.6.0's Python engine gets them when its Rust
        // engine does not answer, filtered as its `_redact` filters them (not listed, not a
        // word of the API, not allowed) and by the personal-data settings (`learned_for`).
        let key = self.marker_key();
        let listed: std::collections::HashSet<&[u8]> = known.iter().map(Vec::as_slice).collect();
        let learned: Vec<learned::Pair> = self
            .learned_for(req.uid, &input.pii_enabled)
            .into_iter()
            .filter(|(_, v)| {
                !listed.contains(v.as_slice())
                    && !aidlp_scan::rules::API_WORDS
                        .iter()
                        .any(|w| w.as_bytes() == v)
                    && !input
                        .allow
                        .contains(&aidlp_scan::marker::fingerprint(&key.key, v))
            })
            .collect();
        let labels = Labels::new(self.inputs.labels());
        let done = catch_unwind(AssertUnwindSafe(|| {
            #[cfg(feature = "test-harness")]
            if req.fault == Some(Fault::FailLastResort) {
                panic!("test fault");
            }
            lastresort::last_resort(content, &known, &learned, &key, &labels)
        }));
        let (cleaned, counts, notes) = match done {
            Ok(Ok((cleaned, counts))) => (cleaned, counts, why.redacted()),
            failed => {
                let reason = match failed {
                    Ok(Err(e)) => e.message,
                    Err(panic) => aidlp_scan::pool::panic_message(&*panic),
                    Ok(Ok(_)) => unreachable!(),
                };
                log::line(format_args!(
                    "ai-dlp: built-in rules failed too ({}); request body replaced by a note",
                    short(&reason)
                ));
                let mut counts = Counts::new();
                counts.insert("unscannable".into(), 1);
                (UNSCANNABLE.to_vec(), counts, why.last_resort_failed())
            }
        };
        let labels: Vec<String> = labels.snapshot().into_iter().collect();
        self.inputs.add_labels(&labels);
        Redacted {
            cleaned,
            counts,
            notes,
            labels,
            ..Redacted::default()
        }
    }

    /// A body the engine declines: every readable view scanned with all the rules
    /// ([`lastresort::every_view`]), with a note naming the case.
    fn declined(&self, content: &[u8], reason: &str, uid: Option<u32>, ocr: &OcrRead) -> Redacted {
        let reason = short(reason);
        log::line(format_args!(
            "ai-dlp: the Rust scan engine declined a request ({reason}); scanning every \
             readable form with all rules"
        ));
        let input = self.inputs.snapshot();
        let learned = self.learned_for(uid, &input.pii_enabled);
        let labels = Labels::new(input.labels.iter().cloned());
        let key = self.marker_key();
        let (media, ocr_notes) = self.declined_media(content, ocr);
        let settings = lastresort::Settings {
            known: &input.known,
            learned: &learned,
            allow: &input.allow,
            pii_enabled: &input.pii_enabled,
            email_allow: &input.email_allow,
            gitleaks: &self.gitleaks,
            gitleaks_config: input.gitleaks_config.as_deref(),
            config_stamp: &input.config_stamp,
            key: &key,
            labels: &labels,
            media: &media,
        };
        let swept = catch_unwind(AssertUnwindSafe(|| {
            lastresort::every_view(content, &settings)
        }));
        let reply = match swept {
            Ok(Ok(swept)) => {
                let what = match swept.removed {
                    true => "content removed (it could not be redacted in place)",
                    false => "scanned in every readable form with all rules",
                };
                // One note per event (R-2.22): what failed in the sweep goes into it.
                let notes = match swept.failures.is_empty() {
                    true => declined_notes(&reason, what),
                    false => {
                        declined_notes(&reason, &format!("{what}; {}", swept.failures.join("; ")))
                    }
                };
                Redacted {
                    cleaned: swept.cleaned,
                    counts: swept.counts,
                    notes,
                    log: swept.log,
                    found: swept.found,
                    ..Redacted::default()
                }
            }
            failed => {
                let why = match failed {
                    Ok(Err(e)) => e.message,
                    Err(panic) => aidlp_scan::pool::panic_message(&*panic),
                    Ok(Ok(_)) => unreachable!(),
                };
                log::line(format_args!(
                    "ai-dlp: the declined body could not be scanned ({}); request body \
                     replaced by a note",
                    short(&why)
                ));
                let mut counts = Counts::new();
                counts.insert("unscannable".into(), 1);
                Redacted {
                    cleaned: UNSCANNABLE.to_vec(),
                    counts,
                    notes: declined_notes(&reason, "content removed (it could not be scanned)"),
                    ..Redacted::default()
                }
            }
        };
        let labels: Vec<String> = labels.snapshot().into_iter().collect();
        self.inputs.add_labels(&labels);
        let mut reply = reply;
        for note in ocr_notes {
            if !reply.notes.contains(&note) {
                reply.notes.push(note);
            }
        }
        Redacted { labels, ..reply }
    }

    /// The images and PDFs of a declined body with their OCR text, for the declined path,
    /// and the notes of their OCR: those the first pass found in its readable forms and
    /// read; or, for a body only its scan declined, those found now whose text OCR has
    /// cached (no tool runs here).
    fn declined_media(
        &self,
        content: &[u8],
        ocr: &OcrRead,
    ) -> (Vec<lastresort::BlobText>, Vec<Vec<u8>>) {
        let (read, blobs) = match ocr.take() {
            Some((read, blobs)) if ocr.declined => (read, blobs),
            // The first pass's files went to the engine, which declined the body all the
            // same: the files in its readable forms, with what the first pass read.
            Some((read, _)) => (
                read,
                lastresort::media_blobs(content, decode_limit(self.inputs.limits().1))
                    .unwrap_or_default(),
            ),
            None => return Default::default(),
        };
        let mut texts: std::collections::HashMap<Vec<u8>, crate::ocr::Text> =
            read.media_text.into_iter().collect();
        let media = blobs
            .into_iter()
            .filter_map(|blob| {
                let text = texts
                    .remove(&blob.digest[..])
                    .or_else(|| self.ocr.cached_text(&blob.digest))?;
                Some((blob, text))
            })
            .collect();
        (media, read.notes)
    }

    /// `redact()` of a decoded body, as 0.6.0's `RustEngine.redact`: the listed values, the
    /// account's learned values ([`Scanner::learned_for`]), the allow list, the
    /// personal-data settings, the text of its images and PDFs and the notes of their OCR
    /// (read before, [`Scanner::media_first`]), the gitleaks rules and the marker labels;
    /// admitted to the engine by the body and the OCR text together. The labels in the
    /// reply are kept.
    fn redact_blocking(
        &self,
        body: Bytes,
        req: &Inspected,
        queued: Option<Arc<AtomicBool>>,
        ocr: &OcrRead,
    ) -> Result<Redacted, ScanError> {
        #[cfg(feature = "test-harness")]
        act_out(req.fault)?;
        let engine = self
            .engine
            .as_ref()
            .ok_or_else(|| ScanError::Failed("the scan engine could not be made".into()))?;
        let input = self.inputs.snapshot();
        let learned = self.learned_for(req.uid, &input.pii_enabled);
        self.apply_limits(input.limits);
        // The body is shared with the engine, not copied (ruling R-4b).
        let body: aidlp_scan::redact::Body = Arc::new(body);
        // A copy for the engine (admitted with the body): the declined path may need them
        // after. None for a body found declined: the engine declines it too.
        let (media_text, ocr_notes) = match ocr.declined {
            false => ocr.for_engine(),
            true => Default::default(),
        };
        // Waiting in the engine's queue until the engine starts the scan (crate::guard).
        if let Some(queued) = &queued {
            queued.store(true, Ordering::SeqCst);
        }
        #[cfg(feature = "test-harness")]
        let (fault, place) = (req.fault, req.place.clone());
        #[cfg(feature = "test-harness")]
        if fault == Some(Fault::Report) {
            harness_line(&place, "handed to the engine (scan)");
        }
        let started = move || {
            if let Some(queued) = queued {
                queued.store(false, Ordering::SeqCst);
            }
            // A scan that never ends runs on the engine's thread, holding its place there
            // (`hang-first-pass` too, when there was no first pass).
            #[cfg(feature = "test-harness")]
            if matches!(
                fault,
                Some(
                    Fault::Hang
                        | Fault::HangFirstPass
                        | Fault::HangLastResort
                        | Fault::HangAbortLastResort
                )
            ) {
                hang_on_engine_thread(&place);
            }
        };
        let reply = engine.redact_job_admitted(
            Job {
                body,
                content_type: req.content_type.clone(),
                known: input.known,
                learned,
                allow: input.allow,
                pii_enabled: input.pii_enabled,
                email_allow: input.email_allow,
                media_text,
                ocr_notes,
                gitleaks_config: input.gitleaks_config,
                config_stamp: input.config_stamp,
                labels: input.labels,
            },
            started,
        )?;
        self.inputs.add_labels(&reply.labels);
        Ok(reply)
    }

    /// New limits from options.conf, from the next scan on (only when they changed): the
    /// engine's, the admission's and the read bodies' budget. Returns the limits in force.
    fn apply_limits(&self, limits: (usize, usize)) -> (usize, usize) {
        let mut current = self.limits.lock().unwrap_or_else(|e| e.into_inner());
        if *current != limits
            && self
                .engine
                .as_ref()
                .is_none_or(|engine| engine.configure(limits.0, limits.1).is_ok())
        {
            *current = limits;
            self.gate.configure(limits.0, limits.1);
            self.buffers.configure(limits.1);
            log::line(format_args!(
                "ai-dlp: Rust engine limits: up to {} threads, {} MB for scans in progress",
                limits.0,
                limits.1 >> 20
            ));
        }
        *current
    }

    /// 0.6.0's scan of a body whose content-encoding cannot be decoded: the built-in rules
    /// over its readable runs, and the listed values found in them. Returns (rule, value)
    /// for each finding.
    fn raw_scan_blocking(&self, raw: &[u8]) -> Result<Vec<(String, Vec<u8>)>, ScanError> {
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

/// What a copy and the loose log are made from, when the request is the installer's.
fn keep(req: &Inspected, body: &[u8], reply: &Redacted, loose: bool) -> Option<Kept> {
    req.store.then(|| Kept {
        body: body.to_vec(),
        found: reply.found.clone(),
        loose: match loose {
            true => reply.loose.clone(),
            false => Vec::new(),
        },
    })
}

/// The copy's headers: the request's own, changed as the proxy changes them on the way out
/// (http.rs `inspect`: mitmproxy's `set_content` in 0.6.0, which runs before the copy is
/// made): content-encoding gone when the body is no longer encoded, content-length the
/// length of the body sent (none when the client sent it chunked).
fn copy_headers(req: &Inspected, outcome: &Outcome) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut headers = req.headers.clone();
    if let Outcome::Forward {
        body,
        changed,
        drop_encoding,
    } = outcome
    {
        if *drop_encoding {
            headers.retain(|(name, _)| name != b"content-encoding");
        }
        if req.chunked {
            headers.retain(|(name, _)| name != b"content-length");
        } else if *changed {
            let length = body.len().to_string().into_bytes();
            let mut first = true;
            headers.retain_mut(|(name, value)| {
                if name != b"content-length" {
                    return true;
                }
                std::mem::replace(&mut first, false)
                    .then(|| *value = length.clone())
                    .is_some()
            });
            if first {
                headers.push((b"content-length".to_vec(), length));
            }
        }
    }
    headers
}

/// An inspected request's body and what its scan needs from the head.
#[derive(Clone)]
pub(crate) struct Inspected {
    pub raw: Bytes,
    /// Every content-encoding value, joined with ", "; None: no header.
    pub content_encoding: Option<Vec<u8>>,
    /// The content-type, in surrogatepass form.
    pub content_type: Vec<u8>,
    #[cfg(feature = "test-harness")]
    pub fault: Option<Fault>,
    /// The echo header asks for the body back instead.
    pub echo: bool,
    /// 0.6.0's `where`, for the log.
    pub place: String,
    /// What the event names: mitmproxy's `pretty_host`, the method, and the path without
    /// its query.
    pub host: String,
    pub method: String,
    pub path: String,
    /// The sending port, when the request is the installer's (0.6.0's `client_port`): the
    /// event names it so the widget can name the app.
    pub port: Option<u16>,
    /// The sending account (None: unidentified), whose learned values the scan gets and
    /// learns into.
    pub uid: Option<u32>,
    /// The request is the installer's account's (0.6.0's `_may_store`): a copy is stored
    /// and its hits logged.
    pub store: bool,
    /// Its headers as received, for the copy (empty unless `store`).
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The client sent the body chunked (the framing the copy's headers follow).
    pub chunked: bool,
    /// The bytes of its body held under `scan-memory` until its scan ends
    /// ([`crate::buffers`]): what cannot come free while it waits for OCR room.
    pub held: usize,
    /// A client's WebSocket message (crate::websocket), not a request body: as 0.6.0's
    /// `websocket_message`, its event is written only when something was redacted, names
    /// the length of what is sent and no attachments, and nothing of it is stored.
    pub websocket: bool,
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

/// How long the `sleep` fault holds the scan before it goes on.
#[cfg(feature = "test-harness")]
const SLEEP: Duration = Duration::from_secs(15);

/// The fault a test-harness request asked for, where the engine would be called.
#[cfg(feature = "test-harness")]
fn act_out(fault: Option<Fault>) -> Result<(), ScanError> {
    match fault {
        Some(Fault::Decline) => Err(ScanError::Declined("test fault".into())),
        Some(Fault::Fail | Fault::FailLastResort) => Err(ScanError::Failed("test fault".into())),
        Some(Fault::Panic) => panic!("test fault"),
        Some(Fault::Sleep) => {
            std::thread::sleep(SLEEP);
            Ok(())
        }
        // Acted out on the engine's thread (`redact_blocking`).
        Some(
            Fault::Hang | Fault::HangFirstPass | Fault::HangLastResort | Fault::HangAbortLastResort,
        ) => Ok(()),
        Some(Fault::Abort | Fault::AbortLastResort) => abort(),
        Some(Fault::Report) | None => Ok(()),
    }
}

/// The fault a test-harness request asked for, where the last resort runs: it never ends
/// (`hang-last-resort`), or it takes the process down (`abort-last-resort`,
/// `hang-abort-last-resort`).
#[cfg(feature = "test-harness")]
fn last_resort_fault(fault: Option<Fault>) {
    match fault {
        Some(Fault::HangLastResort) => hang(),
        Some(Fault::AbortLastResort | Fault::HangAbortLastResort) => abort(),
        _ => {}
    }
}

/// A line of the test harness's own, for a test to wait on: `ai-dlp: test harness:
/// <place>: <what>` (`Fault::Report`, and a hang as it begins). Test harness builds only,
/// and only for a request with a fault header.
#[cfg(feature = "test-harness")]
fn harness_line(place: &str, what: &str) {
    log::line(format_args!("ai-dlp: test harness: {place}: {what}"));
}

/// On the engine's thread, as a call starts: a hang fault never ends there, holding the
/// thread and its place in the engine's memory (logged first, for a test to wait on).
#[cfg(feature = "test-harness")]
fn hang_on_engine_thread(place: &str) -> ! {
    harness_line(place, "hangs on the engine's thread");
    hang()
}

/// A scan that never ends (test harness).
#[cfg(feature = "test-harness")]
fn hang() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// The fault a test-harness request asked for, where a body that cannot be decoded has its
/// raw bytes scanned: decline and fail make that scan fail.
#[cfg(feature = "test-harness")]
fn raw_fault(fault: Option<Fault>) -> Result<(), ScanError> {
    match fault {
        Some(Fault::Decline) => Err(ScanError::Declined("test fault".into())),
        Some(Fault::Fail) => Err(ScanError::Failed("test fault".into())),
        _ => Ok(()),
    }
}

/// A crash on purpose (test harness): no core dump, so the machine's crash reporter stays
/// quiet (a process that is not dumpable is not dumped).
#[cfg(feature = "test-harness")]
fn abort() -> ! {
    // SAFETY: prctl(PR_SET_DUMPABLE, 0) takes no pointer and only changes this process's
    // dumpable flag.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0);
    }
    std::process::abort()
}

/// The removal note for a body nothing could scan (content-encoding dropped); for an echo
/// request, the note as the answer.
fn unscannable_outcome(echo: bool) -> Outcome {
    let body = Bytes::from_static(UNSCANNABLE);
    if echo {
        return Outcome::Echo(body);
    }
    Outcome::Forward {
        body,
        changed: true,
        drop_encoding: true,
    }
}

/// The length of the body an outcome sends (or answers with); 0 for a refusal.
fn sent_len(outcome: &Outcome) -> usize {
    match outcome {
        Outcome::Forward { body, .. } | Outcome::Echo(body) => body.len(),
        Outcome::Answer(..) => 0,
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

/// `_summary(counts)`: "rule xN, ..." in rule order.
pub(crate) fn summary<'a>(counts: impl IntoIterator<Item = (&'a String, &'a u64)>) -> String {
    counts
        .into_iter()
        .map(|(rule, n)| format!("{rule} x{n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_limit_follows_the_budget() {
        assert_eq!(decode_limit(64 << 20) >> 20, 12);
        assert_eq!(decode_limit(256 << 20) >> 20, 51);
        assert_eq!(decode_limit(0), aidlp_scan::SMALL_BODY);
    }

    #[test]
    fn notes_keep_0_6_0_shapes() {
        // `ai-dlp stats` (0.6.0's aidlp_tool) counts "Rust scan engine failed (" notes as
        // failures and "declined (" as declined.
        // 0.6.0's `ai-dlp stats` classifies these two by prefix; busy and hung by its own
        // exact texts, which these are not.
        assert!(
            Why::failed("error").redacted()[0].starts_with(b"Rust scan engine failed (error); ")
        );
        assert!(Why::crash().redacted()[0].starts_with(b"Rust scan engine failed ("));
        // The whole texts, which the event log and the README keep.
        assert_eq!(
            Why::crash().0,
            "Rust scan engine failed (crash on an earlier try)"
        );
        assert_eq!(
            Why::busy(9).0,
            "Rust scan engine did not answer in 9 s while busy"
        );
        assert_eq!(
            Why::hung(9).0,
            "Rust scan engine did not answer in 9 s and no other scan ended (hung)"
        );
        // What the last resort did, after the reason; the stats prefix stays.
        let why = Why::failed("error");
        for note in [
            why.last_resort_failed(),
            why.timed_out(),
            why.no_thread(),
            why.removed(),
        ] {
            assert!(note[0].starts_with(b"Rust scan engine failed (error); "));
            assert!(note[0].ends_with(b"content removed, not scanned"));
        }
        for note in [&Why::hung(360).redacted()[0], &Why::busy(360).redacted()[0]] {
            assert!(!note.starts_with(b"Rust scan engine failed ("));
            assert!(!note.starts_with(b"Rust scan engine declined ("));
            assert_ne!(&note[..], aidlp_scan::pypatterns::RUST_HUNG_NOTE.as_bytes());
            assert_ne!(&note[..], aidlp_scan::pypatterns::RUST_BUSY_NOTE.as_bytes());
        }
        assert!(declined_notes("x", "y")[0].starts_with(b"Rust scan engine declined (x); "));
        assert_eq!(short("  a \n b  "), "a b");
        assert_eq!(short(""), "no reason given");
        assert_eq!(short(&"x".repeat(100)).len(), 80);
    }

    fn scanner_in(name: &str) -> (Arc<Scanner>, crate::test_support::Scratch) {
        let dir = crate::test_support::Scratch::new(&format!("scan-{name}"));
        let vars = crate::test_support::vars(&dir, &[]);
        let config = crate::Config::from_vars(dir.to_path_buf(), vars).unwrap();
        let scanner = Arc::new(Scanner::new(&config, &crate::ca::provider()));
        (scanner, dir)
    }

    /// A strong password made at run time: no rule finds it bare.
    fn password(seed: u64) -> String {
        let mut x = (u64::from(std::process::id()) << 16) ^ (seed << 1 | 1);
        let mut pick = |set: &[u8], n: usize| -> String {
            (0..n)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    set[(x % set.len() as u64) as usize] as char
                })
                .collect()
        };
        [
            pick(b"ABCDEFGHJKLMNPQRSTUVWXYZ", 3),
            pick(b"abcdefghijkmnopqrstuvwxyz", 5),
            pick(b"23456789", 3),
            pick(b"!#%*+-_", 2),
            pick(b"abcdefghijkmnopqrstuvwxyz", 3),
        ]
        .concat()
    }

    fn request(text: &str, uid: Option<u32>, fault: &[u8]) -> Inspected {
        #[cfg(not(feature = "test-harness"))]
        let _ = fault;
        let body = format!(r#"{{"messages":[{{"role":"user","content":"{text}"}}]}}"#);
        Inspected {
            raw: Bytes::from(body),
            content_encoding: None,
            content_type: b"application/json".to_vec(),
            #[cfg(feature = "test-harness")]
            fault: Fault::parse(fault),
            echo: false,
            place: "api.anthropic.com /v1/messages".into(),
            host: "api.anthropic.com".into(),
            method: "POST".into(),
            path: "/v1/messages".into(),
            port: None,
            uid,
            store: false,
            headers: Vec::new(),
            chunked: false,
            websocket: false,
            held: 0,
        }
    }

    async fn sent(scanner: &Arc<Scanner>, req: Inspected) -> String {
        match scanner.inspect(req).await {
            Outcome::Forward { body, .. } => String::from_utf8(body.to_vec()).unwrap(),
            _ => panic!("not forwarded"),
        }
    }

    fn marker(body: &str) -> &str {
        let at = body.find("[REDACTED:").expect("a marker");
        &body[at..at + body[at..].find(']').unwrap() + 1]
    }

    /// A WebSocket message (crate::websocket) through the body's scan, as 0.6.0's
    /// `websocket_message`: what it holds is learned for its account (`_remember`), and its
    /// event is written only when something was redacted, with method `WS`, `bytes` the
    /// length of what is sent, and no attachments or port.
    #[tokio::test(flavor = "multi_thread")]
    async fn websocket_messages_learn_and_record_as_0_6_0() {
        let (scanner, dir) = scanner_in("ws");
        let message = |text: String, uid: Option<u32>| Inspected {
            raw: Bytes::from(text),
            content_type: b"text/plain".to_vec(),
            place: "websocket api.anthropic.com".into(),
            method: "WS".into(),
            path: "/v1/realtime".into(),
            websocket: true,
            ..request("", uid, b"")
        };
        let value = password(3);
        let first = sent(
            &scanner,
            message(format!("run PGPASSWORD='{value}' psql"), Some(7)),
        )
        .await;
        assert!(!first.contains(&value));
        let bare = format!("the value is {value} ok");
        let later = sent(&scanner, message(bare.clone(), Some(7))).await;
        assert!(!later.contains(&value), "learned from a WebSocket message");
        assert_eq!(marker(&first), marker(&later));
        // Another account has not learned it; nothing redacted, so no event.
        assert_eq!(sent(&scanner, message(bare.clone(), Some(8))).await, bare);
        assert_eq!(
            sent(&scanner, message("nothing here".into(), Some(7))).await,
            "nothing here"
        );
        let events = std::fs::read_to_string(dir.join("events.jsonl")).unwrap();
        let lines: Vec<&str> = events.lines().collect();
        assert_eq!(lines.len(), 2, "{events}");
        for (line, body) in lines.iter().zip([&first, &later]) {
            assert!(line.contains("\"action\": \"redacted\""), "{line}");
            assert!(line.contains("\"method\": \"WS\""), "{line}");
            assert!(line.contains("\"path\": \"/v1/realtime\""), "{line}");
            assert!(
                line.contains(&format!("\"bytes\": {}", body.len())),
                "{line}"
            );
            assert!(!line.contains("\"attachments\""), "{line}");
            assert!(!line.contains("\"port\""), "{line}");
            assert!(!line.contains(&value), "an event holds the value");
        }
    }

    /// 0.6.0's `_remember`: a value a rule found in one request of an account is redacted
    /// in that account's later requests without a rule, with the same marker; other
    /// accounts (and the unidentified one) have not learned it. The vault maps the marker
    /// to the value, for that account only.
    #[tokio::test(flavor = "multi_thread")]
    async fn learned_per_account_and_the_vault() {
        let (scanner, dir) = scanner_in("learn");
        let value = password(1);
        let first = sent(
            &scanner,
            request(&format!("run PGPASSWORD='{value}' psql"), Some(4242), b""),
        )
        .await;
        assert!(!first.contains(&value), "the rule redacts it");
        let bare = format!("the value is {value} ok");
        let later = sent(&scanner, request(&bare, Some(4242), b"")).await;
        assert!(!later.contains(&value), "learned: redacted without a rule");
        assert_eq!(marker(&first), marker(&later), "the same marker");
        for other in [Some(4243), None] {
            let theirs = sent(&scanner, request(&bare, other, b"")).await;
            assert!(theirs.contains(&value), "{other:?} has not learned it");
        }
        let vault = scanner.vault().get(Some(4242)).expect("a vault");
        assert_eq!(
            vault.get(marker(&first).as_bytes()),
            Some(&value.as_bytes().to_vec())
        );
        assert!(scanner.vault().get(Some(4243)).is_none());
        // Saved at once (the first save), under the account's uid.
        let file = std::fs::read_to_string(dir.join("learned.json")).unwrap();
        assert!(file.starts_with(r#"{"4242": [["#), "{}", file.len());
        // The unidentified account learns too (as 0.6.0's -1).
        let other = password(2);
        sent(
            &scanner,
            request(&format!("run PGPASSWORD='{other}' psql"), None, b""),
        )
        .await;
        let later = sent(
            &scanner,
            request(&format!("the value is {other} ok"), None, b""),
        )
        .await;
        assert!(!later.contains(&other));
    }

    // ---- Team-policy effects (phase 3, Task 8). 0.6.0's policy folder (AI_DLP_POLICY_DIR,
    // written by `ai-dlp team`) has four effects on the proxy: options.conf wins over the
    // local one, allow-values.txt joins the allowed values, rules.toml joins the gitleaks
    // rules, and its domains live in domains.txt's managed block (no folder file). Each is
    // read again when its file changes, is gone with the file, and needs no restart.

    /// A scanner over `dir`'s files (`policy/` is its team policy).
    fn scanner_over(dir: &std::path::Path) -> Arc<Scanner> {
        let vars = crate::test_support::vars(dir, &[]);
        let config = crate::Config::from_vars(dir.to_path_buf(), vars).unwrap();
        Arc::new(Scanner::new(&config, &crate::ca::provider()))
    }

    fn policy_file(dir: &std::path::Path, name: &str, text: &str) {
        std::fs::create_dir_all(dir.join("policy")).unwrap();
        std::fs::write(dir.join("policy").join(name), text).unwrap();
    }

    fn drop_policy_file(dir: &std::path::Path, name: &str) {
        std::fs::remove_file(dir.join("policy").join(name)).unwrap();
    }

    /// A team policy's options.conf wins over the local one, key by key, live: a personal-data
    /// rule the local file leaves on is off while the policy says so, and on again when the
    /// policy file goes; `reveal = off` from a policy beats a local `reveal = on`.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_policys_options_win_over_the_local_ones() {
        let dir = tempfile::TempDir::new().unwrap();
        let dir = dir.path();
        std::fs::write(dir.join("options.conf"), "pii-email = on\nreveal = on\n").unwrap();
        let scanner = scanner_over(dir);
        let email = format!("dawit.tesfaye{}@abebemail.com", std::process::id());
        let text = format!("write to {email} please");
        assert!(
            !sent(&scanner, request(&text, None, b""))
                .await
                .contains(&email)
        );
        assert!(scanner.option_on("reveal"));

        policy_file(
            dir,
            "options.conf",
            "# From the team policy\npii-email = off\nreveal = off\n",
        );
        assert!(
            sent(&scanner, request(&text, None, b""))
                .await
                .contains(&email)
        );
        assert!(!scanner.option_on("reveal"));

        // A key the policy does not set stays the local one's.
        policy_file(dir, "options.conf", "reveal = off\n");
        assert!(
            !sent(&scanner, request(&text, None, b""))
                .await
                .contains(&email)
        );
        assert!(!scanner.option_on("reveal"));

        drop_policy_file(dir, "options.conf");
        assert!(
            !sent(&scanner, request(&text, None, b""))
                .await
                .contains(&email)
        );
        assert!(scanner.option_on("reveal"));
    }

    /// A team policy's allow-values.txt lists plain values that are never redacted (each
    /// line's keyed fingerprint joins allow.txt's), live, and only while the file is there.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_policys_allow_values_are_not_redacted() {
        let dir = tempfile::TempDir::new().unwrap();
        let dir = dir.path();
        let scanner = scanner_over(dir);
        let email = format!("selam.bekele{}@abebemail.com", std::process::id());
        let other = format!("liya.hailu{}@abebemail.com", std::process::id());
        let text = format!("write to {email} or {other} please");
        let got = sent(&scanner, request(&text, None, b"")).await;
        assert!(!got.contains(&email) && !got.contains(&other));

        policy_file(dir, "allow-values.txt", &format!("{email}\n\n"));
        let got = sent(&scanner, request(&text, None, b"")).await;
        assert!(got.contains(&email), "the policy's value is allowed");
        assert!(!got.contains(&other), "and only it");

        drop_policy_file(dir, "allow-values.txt");
        let got = sent(&scanner, request(&text, None, b"")).await;
        assert!(
            !got.contains(&email),
            "redacted again once the file is gone"
        );
    }

    /// A team policy's rules.toml adds gitleaks rules to gitleaks.toml (combined into the
    /// state folder's gitleaks-effective.toml), live, and only while the file is there.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_policys_gitleaks_rules_are_added() {
        let dir = tempfile::TempDir::new().unwrap();
        let dir = dir.path();
        let vars = crate::test_support::vars(dir, &[]);
        let config = crate::Config::from_vars(dir.to_path_buf(), vars).unwrap();
        if !std::path::Path::new(&config.gitleaks_cmd).is_file() {
            eprintln!("skipped: no gitleaks command");
            return;
        }
        let scanner = Arc::new(Scanner::new(&config, &crate::ca::provider()));
        std::fs::write(dir.join("gitleaks.toml"), "title = \"rules\"\n").unwrap();
        let token = format!(
            "TEAMTOK-{:012X}",
            u64::from(std::process::id()) << 20 | 0xABC
        );
        let text = format!("our token {token} here");
        assert!(
            sent(&scanner, request(&text, None, b""))
                .await
                .contains(&token)
        );

        policy_file(
            dir,
            "rules.toml",
            "[[rules]]\nid = \"team-token\"\ndescription = \"team token\"\nregex = \'\'\'TEAMTOK-[A-Z0-9]{12}\'\'\'\n",
        );
        let got = sent(&scanner, request(&text, None, b"")).await;
        assert!(!got.contains(&token), "the team's rule redacts it: {got}");
        assert!(dir.join("gitleaks-effective.toml").is_file());

        // Without the file the rule is gone (a value it found stays learned, as 0.6.0's).
        drop_policy_file(dir, "rules.toml");
        let later = format!(
            "TEAMTOK-{:012X}",
            u64::from(std::process::id()) << 20 | 0xDEF
        );
        let text = format!("another token {later} here");
        assert!(
            sent(&scanner, request(&text, None, b""))
                .await
                .contains(&later)
        );
    }

    /// A learned value whose rule is a personal-data rule options.conf turns off is not
    /// redacted while it is off, and again once it is back on (it stays learned).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_personal_data_rule_turned_off_stops_its_learned_values() {
        let (scanner, dir) = scanner_in("pii-off");
        let email = format!("dawit.tesfaye{}@abebemail.com", std::process::id());
        let text = format!("write to {email} please");
        let first = sent(&scanner, request(&text, Some(9), b"")).await;
        assert!(!first.contains(&email));
        assert_eq!(
            scanner.learned.current(Some(9)).len(),
            1,
            "learned, as 0.6.0"
        );
        // Options are read again when they change; a stamp a second old is kept.
        let options = dir.join("options.conf");
        for (setting, redacted) in [("pii-email = off\n", false), ("pii-email = on\n", true)] {
            std::fs::write(&options, setting).unwrap();
            let got = sent(&scanner, request(&text, Some(9), b"")).await;
            assert_eq!(!got.contains(&email), redacted, "{setting}");
        }
    }

    /// When the engine fails, the last resort redacts the account's learned values too
    /// (0.6.0's Python engine, which stood in there, gets them), with their marker; another
    /// account's are not its.
    #[cfg(feature = "test-harness")]
    #[tokio::test(flavor = "multi_thread")]
    async fn the_last_resort_redacts_learned_values() {
        let (scanner, _dir) = scanner_in("last-resort");
        let value = password(5);
        let first = sent(
            &scanner,
            request(&format!("run PGPASSWORD='{value}' psql"), Some(11), b""),
        )
        .await;
        let bare = format!("the value is {value} ok");
        for fault in [&b"fail"[..], b"panic"] {
            let got = sent(&scanner, request(&bare, Some(11), fault)).await;
            assert!(
                !got.contains(&value),
                "the last resort redacts the learned value"
            );
            assert_eq!(marker(&got), marker(&first), "with its marker");
            let other = sent(&scanner, request(&bare, Some(12), fault)).await;
            assert!(other.contains(&value), "another account has not learned it");
        }
    }

    /// A body the engine declines is scanned by the declined path with the account's
    /// learned values, and what it finds is learned (0.6.0's Python engine fills `found`).
    #[cfg(feature = "test-harness")]
    #[tokio::test(flavor = "multi_thread")]
    async fn the_declined_path_learns_and_uses_learned_values() {
        let (scanner, _dir) = scanner_in("declined");
        let value = password(3);
        let first = sent(
            &scanner,
            request(
                &format!("run PGPASSWORD='{value}' psql"),
                Some(7),
                b"decline",
            ),
        )
        .await;
        assert!(!first.contains(&value));
        let bare = format!("the value is {value} ok");
        let later = sent(&scanner, request(&bare, Some(7), b"")).await;
        assert!(!later.contains(&value), "learned on the declined path");
        let other = password(4);
        sent(
            &scanner,
            request(&format!("run PGPASSWORD='{other}' psql"), Some(7), b""),
        )
        .await;
        let declined = sent(
            &scanner,
            request(&format!("the value is {other} ok"), Some(7), b"decline"),
        )
        .await;
        assert!(
            !declined.contains(&other),
            "the declined path redacts learned values"
        );
    }

    /// The declined path learns a base64 run whose decoded text holds a secret, besides the
    /// secret itself, as 0.6.0's Python engine does: its `_redact` puts the encoded hits in
    /// `found` (`hits | encoded`), and `_remember` learns what is learnable of it
    /// (final review, the "plausible" note: parity, kept).
    #[cfg(feature = "test-harness")]
    #[tokio::test(flavor = "multi_thread")]
    async fn the_declined_path_learns_encoded_runs_as_0_6_0() {
        let (scanner, _dir) = scanner_in("declined-encoded");
        let value = password(5);
        let run = base64(format!("run PGPASSWORD='{value}' psql").as_bytes());
        let body = sent(
            &scanner,
            request(&format!("attached {run} here"), Some(7), b"decline"),
        )
        .await;
        assert!(!body.contains(&run), "the run left");
        let learned = scanner.learned.current(Some(7));
        assert!(learned.iter().any(|(_, v)| v == value.as_bytes()));
        assert!(
            learned.iter().any(|(_, v)| v == run.as_bytes()),
            "the encoded run is learned, as in 0.6.0"
        );
    }

    /// A scanner whose OCR runs a fake tesseract (`script`, sh) with a tool timeout of
    /// `timeout`; the folder's `bin/` is its PATH.
    fn scanner_with_tesseract(
        name: &str,
        script: &str,
        timeout: Duration,
    ) -> (Arc<Scanner>, tempfile::TempDir) {
        scanner_with_tools(name, &[("tesseract", script)], timeout, "")
    }

    /// A scanner whose OCR runs fake tools (name, sh script), with `options` as its
    /// options.conf.
    fn scanner_with_tools(
        name: &str,
        tools: &[(&str, &str)],
        timeout: Duration,
        options: &str,
    ) -> (Arc<Scanner>, tempfile::TempDir) {
        scanner_with_ocr_deadline(name, tools, timeout, Duration::from_secs(60), options)
    }

    /// The same, with an OCR deadline of its own.
    fn scanner_with_ocr_deadline(
        name: &str,
        tools: &[(&str, &str)],
        timeout: Duration,
        deadline: Duration,
        options: &str,
    ) -> (Arc<Scanner>, tempfile::TempDir) {
        use std::os::unix::fs::PermissionsExt;
        let scratch = tempfile::Builder::new()
            .prefix(&format!("scan-{name}-"))
            .tempdir()
            .unwrap();
        let dir = scratch.path().to_path_buf();
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(dir.join("options.conf"), options).unwrap();
        for (tool, script) in tools {
            std::fs::write(bin.join(tool), format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(bin.join(tool), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        let path = bin.into_os_string().into_string().unwrap();
        let vars = crate::test_support::vars(&dir, &[("PATH", Some(path))]);
        let config = crate::Config::from_vars(dir.clone(), vars).unwrap();
        let mut scanner = Scanner::new(&config, &crate::ca::provider());
        scanner.ocr = crate::ocr::Ocr::with_limits(config.ocr_tools.clone(), timeout, deadline)
            .in_folder(dir.clone());
        (Arc::new(scanner), scratch)
    }

    fn base64(data: &[u8]) -> String {
        const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
            for i in 0..4 {
                match i <= chunk.len() {
                    true => out.push(ABC[(n >> (18 - 6 * i) & 63) as usize] as char),
                    false => out.push('='),
                }
            }
        }
        out
    }

    /// A request with a text block and a (header-only) PNG image block, and the image's
    /// base64.
    fn image_request() -> (Inspected, String) {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x10\0\0\0\x10".to_vec();
        png.extend_from_slice(&std::process::id().to_be_bytes());
        let data = base64(&png);
        let body = format!(
            r#"{{"messages":[{{"role":"user","content":[{{"type":"text","text":"what is in this picture?"}},{{"type":"image","source":{{"type":"base64","media_type":"image/png","data":"{data}"}}}}]}}]}}"#
        );
        let req = Inspected {
            raw: Bytes::from(body),
            ..request("", None, b"")
        };
        (req, data)
    }

    /// The image's text is read before the scan (`media_text`), and an image whose text
    /// holds a secret is replaced by the removal note.
    #[tokio::test(flavor = "multi_thread")]
    async fn image_whose_text_holds_a_secret_is_removed() {
        let value = password(11);
        let (scanner, dir) = scanner_with_tesseract(
            "ocr-secret",
            &format!("cat >/dev/null\necho \"run PGPASSWORD='{value}' psql\""),
            Duration::from_secs(30),
        );
        let (req, data) = image_request();
        let body = sent(&scanner, req).await;
        assert!(!body.contains(&data), "the image was sent: {body}");
        assert!(!body.contains(&value));
        assert!(
            body.contains("\"[REDACTED: image removed by ai-dlp, it contained "),
            "{body}"
        );
        assert!(body.contains("what is in this picture?"));
        let events = std::fs::read_to_string(dir.path().join("events.jsonl")).unwrap();
        assert!(events.contains("\"action\": \"redacted\""), "{events}");
    }

    /// A tesseract that hangs is killed at the tool timeout; the request is answered, its
    /// image sent with the readable-text scan only and the note 0.6.0 writes.
    #[tokio::test(flavor = "multi_thread")]
    async fn hanging_tesseract_leaves_the_request_answered() {
        let (scanner, dir) = scanner_with_tesseract(
            "ocr-hang",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30",
            Duration::from_secs(1),
        );
        let (req, data) = image_request();
        let raw = req.raw.clone();
        let started = std::time::Instant::now();
        let body = sent(&scanner, req).await;
        assert!(started.elapsed() < Duration::from_secs(20));
        assert_eq!(body.as_bytes(), &raw[..], "sent as it came");
        assert!(body.contains(&data));
        let events = std::fs::read_to_string(dir.path().join("events.jsonl")).unwrap();
        assert!(
            events.contains(
                "\"notes\": [\"image/PDF sent without OCR: tesseract timed out reading an \
                 image or PDF\"]"
            ),
            "{events}"
        );
        let pid = std::fs::read_to_string(dir.path().join("bin").join("pid")).unwrap();
        assert!(
            !std::path::Path::new(&format!("/proc/{}", pid.trim())).exists(),
            "the tool still runs"
        );
    }
    /// OCR holds no admission: while a PDF's tools run, a text-only request is scanned at
    /// once, though the engine admits one scan at a time.
    #[tokio::test(flavor = "multi_thread")]
    async fn slow_ocr_does_not_hold_up_other_requests() {
        let (scanner, _dir) = scanner_with_tools(
            "ocr-slow",
            &[
                ("tesseract", "cat >/dev/null; echo text"),
                ("pdftotext", "exec sleep 4"),
                ("pdfimages", "printf 'page num\\n----\\n'"),
                ("pdfinfo", ""),
                ("pdftoppm", ""),
            ],
            Duration::from_secs(30),
            "scan-workers = 1\n",
        );
        let data = base64(format!("%PDF-1.7 {}", std::process::id()).as_bytes());
        let body = format!(
            r#"{{"messages":[{{"role":"user","content":[{{"type":"document","source":{{"type":"base64","media_type":"application/pdf","data":"{data}"}}}}]}}]}}"#
        );
        let pdf = Inspected {
            raw: Bytes::from(body),
            ..request("", None, b"")
        };
        let started = std::time::Instant::now();
        let slow = tokio::spawn({
            let scanner = scanner.clone();
            async move { sent(&scanner, pdf).await }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        let text_started = std::time::Instant::now();
        let body = sent(&scanner, request("nothing to see here", None, b"")).await;
        assert!(body.contains("nothing to see here"));
        assert!(
            text_started.elapsed() < Duration::from_secs(2),
            "the text request waited {:?}",
            text_started.elapsed()
        );
        assert!(!slow.is_finished(), "the PDF's OCR ended early");
        slow.await.unwrap();
        assert!(started.elapsed() >= Duration::from_secs(4));
    }

    /// A body the engine declines (JSON deeper than it reads) is OCR'd all the same: an
    /// image whose text holds a secret is removed from it.
    #[tokio::test(flavor = "multi_thread")]
    async fn declined_body_image_with_a_secret_is_removed() {
        let value = password(12);
        let (scanner, dir) = scanner_with_tesseract(
            "ocr-declined",
            &format!("cat >/dev/null\necho \"run PGPASSWORD='{value}' psql\""),
            Duration::from_secs(30),
        );
        let (req, data) = image_request();
        let raw = String::from_utf8(req.raw.to_vec()).unwrap();
        let deep = format!("{}1{}", "[".repeat(600), "]".repeat(600));
        let body = format!(r#"{{"deep":{deep},{}"#, &raw[1..]);
        let req = Inspected {
            raw: Bytes::from(body),
            ..req
        };
        let sent = sent(&scanner, req).await;
        assert!(!sent.contains(&data), "the image was sent");
        assert!(!sent.contains(&value));
        assert!(
            sent.contains("[REDACTED: image removed by ai-dlp, it contained "),
            "{}",
            &sent[sent.len().saturating_sub(300)..]
        );
        let events = std::fs::read_to_string(dir.path().join("events.jsonl")).unwrap();
        assert!(events.contains("Rust scan engine declined ("), "{events}");
    }
    /// A request with a (made-up) PDF document block.
    fn pdf_request(salt: u32) -> Inspected {
        let data = base64(format!("%PDF-1.7 {} {salt}", std::process::id()).as_bytes());
        let body = format!(
            r#"{{"messages":[{{"role":"user","content":[{{"type":"document","source":{{"type":"base64","media_type":"application/pdf","data":"{data}"}}}}]}}]}}"#
        );
        Inspected {
            raw: Bytes::from(body),
            ..request("", None, b"")
        }
    }

    /// What OCR holds is counted under `scan-memory`: many requests with the same PDF,
    /// each read text of 1 MiB, never hold more than the budget at once, and do hold it.
    #[tokio::test(flavor = "multi_thread")]
    async fn ocr_memory_stays_within_the_budget() {
        let (scanner, _dir) = scanner_with_tools(
            "ocr-budget",
            &[
                ("tesseract", "cat >/dev/null; echo text"),
                (
                    "pdftotext",
                    "sleep 0.5; head -c 1048576 /dev/zero | tr '\\0' 'a'",
                ),
                ("pdfimages", "printf 'page num\\n----\\n'"),
                ("pdfinfo", ""),
                ("pdftoppm", ""),
            ],
            Duration::from_secs(30),
            "scan-memory = 64m\n",
        );
        let budget = 64 << 20;
        let peak = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let watch = {
            let (scanner, peak, done) = (scanner.clone(), peak.clone(), done.clone());
            tokio::spawn(async move {
                while !done.load(Ordering::SeqCst) {
                    peak.fetch_max(scanner.buffers.held(), Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };
        let requests: Vec<_> = (0..8)
            .map(|_| {
                let scanner = scanner.clone();
                tokio::spawn(async move { sent(&scanner, pdf_request(1)).await })
            })
            .collect();
        for r in requests {
            r.await.unwrap();
        }
        done.store(true, Ordering::SeqCst);
        watch.await.unwrap();
        let peak = peak.load(Ordering::SeqCst);
        assert!(peak > 1 << 20, "OCR's memory was not counted: {peak}");
        assert!(peak <= budget, "{peak} bytes held, over the budget");
        assert_eq!(scanner.buffers.held(), 0, "all given back");
    }

    /// The engine declared hung while a request's OCR runs: the request takes the last
    /// resort with the hung note, as one waiting for its scan does.
    #[tokio::test(flavor = "multi_thread")]
    async fn engine_declared_hung_during_ocr_gives_the_last_resort() {
        let (scanner, dir) = scanner_with_tools(
            "ocr-hung",
            &[
                ("tesseract", "cat >/dev/null; echo text"),
                ("pdftotext", "exec sleep 30"),
                ("pdfimages", ""),
                ("pdfinfo", ""),
                ("pdftoppm", ""),
            ],
            Duration::from_secs(60),
            "",
        );
        let started = std::time::Instant::now();
        let request = tokio::spawn({
            let scanner = scanner.clone();
            async move { scanner.inspect(pdf_request(2)).await }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        scanner.gate.declare_hung();
        let outcome = request.await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(matches!(outcome, Outcome::Forward { .. }));
        let events = std::fs::read_to_string(dir.path().join("events.jsonl")).unwrap();
        assert!(events.contains("(hung)"), "{events}");
    }
    /// One request through the scanner as crate::http sends it: its body's bytes held
    /// under `scan-memory` (read whole) until its scan ends. What was sent, and how long.
    async fn through_http(scanner: &Arc<Scanner>, req: Inspected) -> (String, Duration) {
        let started = std::time::Instant::now();
        let mut held = scanner.buffers.reader();
        held.take(req.raw.len()).await;
        held.read_whole();
        let req = Inspected {
            held: held.bytes(),
            ..req
        };
        let body = sent(scanner, req).await;
        drop(held);
        (body, started.elapsed())
    }

    /// Requests waiting for OCR room hold no body back, and cannot starve one another
    /// (R-3.17): bodies with a PDF holding most of `scan-memory`, so none has room for its
    /// OCR within the budget. A text-only request sent while they wait is answered without
    /// waiting for their OCR, and each of them is OCR'd in turn, none at its deadline
    /// (300 s; on the reader queue they all waited for it, and the text request too).
    #[tokio::test(flavor = "multi_thread")]
    async fn ocr_room_waiters_hold_no_body_back_nor_starve() {
        let (scanner, dir) = scanner_with_ocr_deadline(
            "ocr-room",
            &[
                ("tesseract", "cat >/dev/null; echo text"),
                (
                    "pdftotext",
                    "echo page text that is long enough to need no OCR",
                ),
                ("pdfimages", "printf 'page num\\n----\\n'"),
                ("pdfinfo", ""),
                ("pdftoppm", ""),
            ],
            Duration::from_secs(30),
            Duration::from_secs(300),
            "scan-memory = 64m\n",
        );
        // 4 bodies of 14 MB: 56 MB of the 64 MiB (67.1 MB) budget, and the OCR room 13.2 MB
        // (the decoding limit) each.
        let pad = "lorem ipsum ".repeat(1_166_000);
        let pdf = |n: u32| {
            let data = base64(format!("%PDF-1.7 {} {n}", std::process::id()).as_bytes());
            let body = format!(
                r#"{{"messages":[{{"role":"user","content":[{{"type":"text","text":"{pad}"}},{{"type":"document","source":{{"type":"base64","media_type":"application/pdf","data":"{data}"}}}}]}}]}}"#
            );
            Inspected {
                raw: Bytes::from(body),
                ..request("", None, b"")
            }
        };
        let started = std::time::Instant::now();
        let waiting: Vec<_> = (0..4)
            .map(|n| {
                let (scanner, req) = (scanner.clone(), pdf(n));
                tokio::spawn(async move { through_http(&scanner, req).await })
            })
            .collect();
        // Until some of them wait for OCR room (the oldest goes on past the budget), or 5 s
        // (their first pass done; on the reader queue they wait there, uncounted).
        while scanner.buffers.ocr_waiting() < 2 && started.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (text, took) = through_http(&scanner, request("nothing to see here", None, b"")).await;
        assert!(text.contains("nothing to see here"));
        // At most behind a scan that frees room, never behind OCR's wait.
        assert!(
            took < Duration::from_secs(30),
            "the text request waited {took:?}"
        );
        let mut last = Duration::ZERO;
        for w in waiting {
            last = last.max(w.await.unwrap().1);
        }
        assert!(
            took < last,
            "the text request ({took:?}) waited for all the OCR ({last:?})"
        );
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "{:?}",
            started.elapsed()
        );
        let events = std::fs::read_to_string(dir.path().join("events.jsonl")).unwrap();
        assert!(!events.contains("OCR stopped"), "{events}");
        assert_eq!(events.lines().count(), 5, "{events}");
        assert_eq!(scanner.buffers.held(), 0);
    }

    /// While a request waits for OCR room, the images and PDFs its first pass decoded (and
    /// a declined body's files with their base64 forms) count under `scan-memory` (final
    /// review I-1): no request holds files the budget has no room for. Small gzip bodies,
    /// all read at once, that each decode to a large image (9 MiB; 3 MiB for a declined
    /// body, whose files and forms together must stay under the decoding limit to be
    /// kept), tesseract held until the test lets it go: once things settle, every file in
    /// memory is counted, and what is held passes the budget by at most one request's
    /// files and text (the OCR waiter let past it). Before, every request kept its file,
    /// uncounted, while it waited: 16 × 9 MiB against 45 MB counted.
    async fn media_in_hand_is_counted(declined: bool) {
        use std::io::Write as _;
        let name = format!("ocr-in-hand-{declined}");
        let script = "d=\"$(dirname \"$0\")\"\ncat >/dev/null\necho started >> \"$d/started\"\n\
                      while [ ! -e \"$d/go\" ]; do sleep 0.05; done\necho text";
        let (scanner, dir) = scanner_with_ocr_deadline(
            &name,
            &[("tesseract", script)],
            Duration::from_secs(120),
            Duration::from_secs(120),
            "scan-memory = 64m\nscan-workers = 2\n",
        );
        let image = if declined { 3 << 20 } else { 9 << 20 };
        let (budget, limit) = (64 << 20, decode_limit(64 << 20));
        let deep = format!("{}1{}", "[".repeat(600), "]".repeat(600));
        let body = |n: u32| {
            let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x10\0\0\0\x10".to_vec();
            png.extend_from_slice(&std::process::id().to_be_bytes());
            png.extend_from_slice(&n.to_be_bytes());
            png.resize(image, 0);
            let data = base64(&png);
            let json = format!(
                r#"{{"deep":{},"messages":[{{"role":"user","content":[{{"type":"image","source":{{"type":"base64","media_type":"image/png","data":"{data}"}}}}]}}]}}"#,
                if declined { deep.as_str() } else { "1" }
            );
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            gz.write_all(json.as_bytes()).unwrap();
            Inspected {
                raw: Bytes::from(gz.finish().unwrap()),
                content_encoding: Some(b"gzip".to_vec()),
                ..request("", None, b"")
            }
        };
        const N: u32 = 16;
        let requests: Vec<_> = (0..N)
            .map(|n| {
                let (scanner, req) = (scanner.clone(), body(n));
                tokio::spawn(async move {
                    let mut held = scanner.buffers.reader();
                    held.take(req.raw.len()).await;
                    held.read_whole();
                    let req = Inspected {
                        held: held.bytes(),
                        ..req
                    };
                    let outcome = scanner.inspect(req).await;
                    drop(held);
                    matches!(outcome, Outcome::Forward { .. })
                })
            })
            .collect();
        let started = || {
            std::fs::read_to_string(dir.path().join("bin/started"))
                .unwrap_or_default()
                .lines()
                .count()
        };
        // Until tesseract has started, and the files in memory, the requests waiting for
        // room and the bytes held have not changed for 2 s.
        let began = std::time::Instant::now();
        let mut last = (0, 0, 0, 0);
        let mut since = std::time::Instant::now();
        loop {
            let now = (
                scanner.files_live.load(Ordering::SeqCst),
                scanner.buffers.ocr_waiting(),
                started(),
                scanner.buffers.held(),
            );
            if now != last {
                (last, since) = (now, std::time::Instant::now());
            } else if now.2 > 0 && since.elapsed() > Duration::from_secs(2) {
                break;
            }
            assert!(
                began.elapsed() < Duration::from_secs(60),
                "never settled: {now:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (files, waiting, _, held) = last;
        assert!(files >= image, "no file in memory: {last:?}");
        assert!(waiting > 0, "none waited for room: {last:?}");
        assert!(
            held >= files,
            "{files} bytes of files in memory, {held} counted"
        );
        assert!(
            held <= budget + 2 * limit,
            "{held} bytes held, the budget {budget}"
        );
        std::fs::write(dir.path().join("bin/go"), "").unwrap();
        for r in requests {
            assert!(r.await.unwrap(), "not forwarded");
        }
        assert_eq!(scanner.buffers.held(), 0, "all given back");
        assert_eq!(scanner.files_live.load(Ordering::SeqCst), 0);
        let events = std::fs::read_to_string(dir.path().join("events.jsonl")).unwrap();
        assert_eq!(events.lines().count(), N as usize, "{events}");
        assert!(!events.contains("OCR stopped"), "{events}");
    }

    /// Final review M-4: with OCR available, a body with no image or PDF is listed in
    /// `scan-in-progress` once for its first pass and its scan together (one write as it
    /// enters, one as it leaves), as without OCR; before, the first pass entered and left
    /// on its own, two more rewrites for every inspected request. A body whose files are
    /// read by OCR still has its first pass guarded on its own.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_body_without_media_is_listed_once() {
        let (scanner, _dir) = scanner_with_tesseract(
            "guard-writes",
            "cat >/dev/null; echo text",
            Duration::from_secs(30),
        );
        assert!(scanner.ocr.available());
        let before = scanner.guard.writes();
        sent(&scanner, request("nothing to see here", None, b"")).await;
        assert_eq!(scanner.guard.writes() - before, 2, "plain text");
        let before = scanner.guard.writes();
        let (req, _) = image_request();
        sent(&scanner, req).await;
        assert_eq!(
            scanner.guard.writes() - before,
            4,
            "an image: first pass, then scan"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn media_in_hand_while_waiting_for_ocr_room_is_counted() {
        media_in_hand_is_counted(false).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_declined_bodys_files_and_forms_are_counted() {
        media_in_hand_is_counted(true).await;
    }
}
