//! aidlp_scan: ai-dlp's scanner as a Python extension module.
//!
//! Text crosses the boundary as bytes in surrogatepass form: `text.encode("utf-8",
//! "surrogatepass")` (see text.rs).

pub mod cache;
pub mod checks;
pub mod extract;
pub mod gitleaks;
pub mod json;
pub mod marker;
pub mod mime;
pub mod pool;
pub mod present;
pub mod pybin;
pub mod pyre;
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
pub mod pytables;
pub mod text;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::{PyBytes, PyDict, PyList, PyString, PyTuple};

pub use pytables::{PY_VERSION, UNIDATA_VERSION};

pyo3::create_exception!(
    aidlp_scan,
    Refused,
    PyRuntimeError,
    "The engine declines this request by design: it cannot scan it exactly as Python's redact() \
would (a header outside the grammar read here, a depth limit, a regex engine limit). The \
proxy scans it with Python. Any other engine error is a plain RuntimeError."
);

/// Rust's allocations (the engine's, not Python's) go to mimalloc: freed memory returns to
/// the system sooner than with glibc's malloc under many threads.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// `ai_dlp.VERSION`, read from core/ai_dlp.py's VERSION line by build.rs (Cargo.toml's version
/// is not used): the import path refuses a module of another version.
pub const VERSION: &str = pypatterns::VERSION;

/// `GITLEAKS_TIMEOUT` in ai_dlp.py, seconds.
pub const GITLEAKS_TIMEOUT: f64 = 120.0;

/// What a scan is estimated to cost in memory: `COST_FACTOR` times the body, plus `COST_BASE`.
pub const COST_FACTOR: usize = 5;
pub const COST_BASE: usize = 1 << 20;
/// `SMALL_BODY` in ai_dlp.py: smaller requests may pass waiting larger ones.
pub const SMALL_BODY: usize = pypatterns::SMALL_BODY as usize;

/// How a job on a body of `len` bytes is admitted: (its estimated cost, whether it is small).
pub fn admission(len: usize) -> (usize, bool) {
    (
        COST_FACTOR.saturating_mul(len).saturating_add(COST_BASE),
        len < SMALL_BODY,
    )
}

/// The engine: its threads, the marker key and setting, and the gitleaks runner. Every
/// request's work runs on the engine's threads, the GIL released while it waits.
#[pyclass(module = "aidlp_scan", frozen)]
pub struct Engine {
    state: Arc<redact::EngineState>,
    pool: pool::Pool,
    /// The Python process's `sys.get_int_max_str_digits()` (0: no limit).
    int_max_str_digits: usize,
}

/// A ScanError as the Python exception the proxy sees: `Refused` for a body the engine
/// declines (it cannot give Python's answer, or Python itself raises there), RuntimeError
/// when the engine failed (a panic, no thread to run on).
fn engine_error(e: extract::ScanError) -> PyErr {
    match e.kind {
        extract::ErrorKind::Failed => PyRuntimeError::new_err(e.message),
        extract::ErrorKind::Refused | extract::ErrorKind::Raises => Refused::new_err(e.message),
    }
}

/// An entry point's body, inside `catch_unwind`: a panic is RuntimeError("engine panic: ..."),
/// never PyO3's PanicException (a BaseException, which the proxy's fallback would not catch).
fn entry<T>(f: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(p) => Err(PyRuntimeError::new_err(format!(
            "engine panic: {}",
            pool::panic_message(&*p)
        ))),
    }
}

/// A text from surrogatepass bytes.
fn py_text<'py>(py: Python<'py>, b: &[u8]) -> PyResult<Bound<'py, PyString>> {
    PyString::from_encoded_object(&PyBytes::new(py, b), Some(c"utf-8"), Some(c"surrogatepass"))
}

#[pymethods]
impl Engine {
    /// Up to `max_threads` engine threads (16 MiB stacks), started as the load needs them,
    /// scans admitted while their estimated memory fits in `memory_budget` bytes (see
    /// pool.rs); idle threads exit after `idle_exit_secs`. `int_max_str_digits` is the Python
    /// process's `sys.get_int_max_str_digits()`, which `json.loads` obeys.
    #[new]
    #[pyo3(signature = (marker_key, marker_ids, gitleaks_cmd, max_threads, memory_budget, gitleaks_timeout = GITLEAKS_TIMEOUT, int_max_str_digits = json::INT_MAX_STR_DIGITS, idle_exit_secs = pool::IDLE_EXIT.as_secs_f64()))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        marker_key: Vec<u8>,
        marker_ids: bool,
        gitleaks_cmd: Vec<String>,
        max_threads: usize,
        memory_budget: usize,
        gitleaks_timeout: f64,
        int_max_str_digits: usize,
        idle_exit_secs: f64,
    ) -> PyResult<Self> {
        entry(|| {
            if !gitleaks_timeout.is_finite() || gitleaks_timeout < 0.0 {
                return Err(PyValueError::new_err(
                    "gitleaks_timeout must be a number of seconds",
                ));
            }
            let idle_exit = Duration::try_from_secs_f64(idle_exit_secs)
                .map_err(|_| PyValueError::new_err("idle_exit_secs must be a number of seconds"))?;
            let pool = pool::Pool::new(max_threads, memory_budget)
                .map_err(engine_error)?
                .with_idle_exit(idle_exit);
            Ok(Engine {
                state: Arc::new(redact::EngineState {
                    key: marker::MarkerKey {
                        key: marker_key,
                        ids: marker_ids,
                    },
                    gitleaks: gitleaks::Runner::new(
                        gitleaks_cmd,
                        Duration::from_secs_f64(gitleaks_timeout),
                    ),
                }),
                pool,
                int_max_str_digits,
            })
        })
    }

    /// The images and PDFs that `texts_of(body, content_type)` finds, in Python's order:
    /// what `redact()` OCRs. Raises `Refused` when the body cannot be parsed here,
    /// RuntimeError when the engine fails (a panic). It parses the whole body, as `redact` does, so
    /// it is admitted to the pool as `redact` is (`admission`): an 8 MB body's parse takes
    /// tens of MB, and charged a flat `COST_BASE` twenty of them ran at once past the budget.
    /// The body is read in place, never copied (as in `redact`).
    fn media_of<'py>(
        &self,
        py: Python<'py>,
        body: PyBackedBytes,
        content_type: Vec<u8>,
    ) -> PyResult<Bound<'py, PyList>> {
        entry(|| {
            let int_max = self.int_max_str_digits;
            // (Released here, attached: see `redact`.)
            let body = Arc::new(body);
            let lent = body.clone();
            let out = py.detach(|| {
                let (cost, small) = admission(body.len());
                self.pool.submit(cost, small, move || {
                    json::with_int_max_str_digits(int_max, || {
                        let mut media = Vec::new();
                        let mut notes = extract::Notes::new();
                        extract::texts_of(&lent, &content_type, Some(&mut media), &mut notes)
                            .map(|_| media)
                    })
                })
            });
            drop(body);
            let media = match out {
                Ok(Ok(media)) => media,
                Ok(Err(e)) => return Err(Refused::new_err(e.message)),
                Err(e) => return Err(engine_error(e)),
            };
            PyList::new(py, media.iter().map(|m| PyBytes::new(py, m)))
        })
    }

    /// `redact()` of one request (see redact.rs). Texts are surrogatepass bytes, `labels` the
    /// caller's `MARKER_LABELS`, `media_text` the OCR text by sha256 digest (in `ocr_media`'s
    /// order) and `ocr_notes` the notes `ocr_media` wrote. Returns {"cleaned": bytes,
    /// "counts": {rule: n}, "notes": [str], "found": [(rule, bytes)], "loose": [(rule, bytes,
    /// bytes)], "labels": [str]}. Raises `Refused` (a RuntimeError) for a body the engine
    /// declines, RuntimeError when it fails: the proxy then scans with Python.
    #[pyo3(signature = (body, content_type, known, learned, allow, pii_enabled, email_allow, media_text, gitleaks_config, config_stamp, labels, ocr_notes = Vec::new()))]
    #[allow(clippy::too_many_arguments)]
    fn redact<'py>(
        &self,
        py: Python<'py>,
        body: PyBackedBytes,
        content_type: Vec<u8>,
        known: Vec<Vec<u8>>,
        learned: Vec<(String, Vec<u8>)>,
        allow: HashSet<String>,
        pii_enabled: Vec<String>,
        email_allow: Vec<String>,
        media_text: &Bound<'py, PyDict>,
        gitleaks_config: Option<String>,
        config_stamp: String,
        labels: Vec<String>,
        ocr_notes: Vec<Vec<u8>>,
    ) -> PyResult<Bound<'py, PyDict>> {
        entry(|| {
            let mut media = Vec::with_capacity(media_text.len());
            for (k, v) in media_text.iter() {
                media.push((k.extract::<Vec<u8>>()?, v.extract::<Vec<u8>>()?));
            }
            let (cost, small) = admission(body.len());
            // The caller keeps its reference: the last one to the Python object is dropped
            // here, attached, never on an engine thread.
            let body: redact::Body = Arc::new(body);
            let keep = body.clone();
            let job = redact::Job {
                body,
                content_type,
                known,
                learned,
                allow,
                pii_enabled,
                email_allow,
                media_text: media,
                ocr_notes,
                gitleaks_config,
                config_stamp,
                labels,
            };
            let state = self.state.clone();
            let int_max = self.int_max_str_digits;
            let reply = py
                .detach(|| {
                    self.pool.submit(cost, small, move || {
                        json::with_int_max_str_digits(int_max, || redact::redact(&job, &state))
                    })
                })
                .and_then(|r| r)
                .map_err(engine_error)?;
            drop(keep);
            if !reply.log.is_empty() {
                let logger = py
                    .import("logging")?
                    .call_method1("getLogger", ("ai-dlp",))?;
                for line in &reply.log {
                    logger.call_method1("warning", ("%s", line))?;
                }
            }
            let out = PyDict::new(py);
            out.set_item("cleaned", PyBytes::new(py, &reply.cleaned))?;
            let counts = PyDict::new(py);
            for (rule, n) in &reply.counts {
                counts.set_item(rule, n)?;
            }
            out.set_item("counts", counts)?;
            let notes = PyList::empty(py);
            for n in &reply.notes {
                notes.append(py_text(py, n)?)?;
            }
            out.set_item("notes", notes)?;
            let found = PyList::empty(py);
            for (rule, v) in &reply.found {
                found.append(PyTuple::new(
                    py,
                    [
                        PyString::new(py, rule).into_any(),
                        PyBytes::new(py, v).into_any(),
                    ],
                )?)?;
            }
            out.set_item("found", found)?;
            let loose = PyList::empty(py);
            for (rule, v, hint) in &reply.loose {
                loose.append(PyTuple::new(
                    py,
                    [
                        PyString::new(py, rule).into_any(),
                        PyBytes::new(py, v).into_any(),
                        PyBytes::new(py, hint).into_any(),
                    ],
                )?)?;
            }
            out.set_item("loose", loose)?;
            out.set_item("labels", PyList::new(py, &reply.labels)?)?;
            Ok(out)
        })
    }

    /// New pool limits (`max_threads`, `memory_budget` in bytes), applied from the next
    /// admission on. Lowering them never stops a running scan.
    fn configure(&self, max_threads: usize, memory_budget: usize) -> PyResult<()> {
        entry(|| {
            self.pool.configure(max_threads, memory_budget);
            Ok(())
        })
    }

    /// Each cache's entries and bytes (`<name>_entries`, `<name>_bytes`), and the pool's
    /// `PoolStats` fields under their names.
    fn stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        entry(|| {
            let out = PyDict::new(py);
            let mut all = present::cache_stats();
            all.extend(replace::cache_stats());
            all.extend(extract::cache_stats());
            all.extend(rules::cache_stats());
            let (n, b) = self.state.gitleaks.cache_stats();
            all.push(("gitleaks", n, b));
            for (name, entries, bytes) in all {
                out.set_item(format!("{name}_entries"), entries)?;
                out.set_item(format!("{name}_bytes"), bytes)?;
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
                out.set_item(name, v)?;
            }
            Ok(out)
        })
    }
}

#[cfg(feature = "parity")]
mod parity {
    use super::{
        checks, extract, gitleaks, json, marker, present, pybin, pypatterns, pyre, pytables,
        replace, rules, text,
    };
    use pyo3::exceptions::{PyKeyError, PyValueError};
    use pyo3::prelude::*;
    use pyo3::types::{PyBytes, PyList, PyString, PyTuple};
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;

    // A ScanError of kind Raises: Python itself raises at that point. It is a ValueError too,
    // like every ScanError.
    pyo3::create_exception!(aidlp_scan, PythonRaises, PyValueError);

    fn scan_error(e: extract::ScanError) -> PyErr {
        if e.is_raise() {
            PythonRaises::new_err(e.message)
        } else {
            PyValueError::new_err(e.message)
        }
    }

    fn bytes<'py>(py: Python<'py>, b: &[u8]) -> Bound<'py, PyBytes> {
        PyBytes::new(py, b)
    }

    fn value_error(e: pyre::Error) -> PyErr {
        PyValueError::new_err(e.0)
    }

    #[pyfunction]
    fn char_table<'py>(py: Python<'py>, name: &str) -> PyResult<Bound<'py, PyBytes>> {
        let table = match name {
            "isalnum" => pytables::ISALNUM,
            "isalpha" => pytables::ISALPHA,
            "isdecimal" => pytables::ISDECIMAL,
            "isdigit" => pytables::ISDIGIT,
            "isprintable" => pytables::ISPRINTABLE,
            "isspace" => pytables::ISSPACE,
            "islower" => pytables::ISLOWER,
            "isupper" => pytables::ISUPPER,
            _ => return Err(PyKeyError::new_err(name.to_string())),
        };
        let mut out = vec![0u8; 0x110000];
        for &(a, b) in table {
            out[a as usize..=b as usize].fill(1);
        }
        Ok(bytes(py, &out))
    }

    #[pyfunction]
    fn py_chars(s: &[u8]) -> Vec<u32> {
        text::py_chars(s).map(|(_, c)| c.code()).collect()
    }

    #[pyfunction]
    fn py_len(s: &[u8]) -> usize {
        text::py_len(s)
    }

    #[pyfunction]
    fn decode_surrogateescape<'py>(py: Python<'py>, raw: &[u8]) -> Bound<'py, PyBytes> {
        bytes(py, &text::decode_surrogateescape(raw))
    }

    #[pyfunction]
    fn py_utf8<'py>(py: Python<'py>, text: &[u8]) -> Bound<'py, PyBytes> {
        bytes(py, &text::py_utf8(text))
    }

    #[pyfunction]
    fn verhoeff_ok(digits: &str) -> bool {
        checks::verhoeff_ok(digits.as_bytes())
    }

    #[pyfunction]
    fn luhn_ok(digits: &str) -> bool {
        checks::luhn_ok(digits.as_bytes())
    }

    #[pyfunction]
    fn card_ok(digits: &str) -> bool {
        checks::card_ok(digits.as_bytes())
    }

    #[pyfunction]
    fn iban_ok(value: &str) -> bool {
        checks::iban_ok(value.as_bytes())
    }

    #[pyfunction]
    fn is_own_marker(value: &[u8], labels: Vec<String>) -> PyResult<bool> {
        marker::is_own_marker(value, &marker::Labels::new(labels)).map_err(value_error)
    }

    #[pyfunction]
    fn without_markers<'py>(
        py: Python<'py>,
        text: &[u8],
        labels: Vec<String>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let out =
            marker::without_markers(text, &marker::Labels::new(labels)).map_err(value_error)?;
        Ok(bytes(py, &out))
    }

    #[pyfunction]
    fn unquote<'py>(py: Python<'py>, s: &[u8]) -> Bound<'py, PyBytes> {
        bytes(py, &text::unquote(s))
    }

    #[pyfunction]
    fn unquote_plus<'py>(py: Python<'py>, s: &[u8]) -> Bound<'py, PyBytes> {
        bytes(py, &text::unquote_plus(s))
    }

    #[pyfunction]
    fn quote<'py>(py: Python<'py>, s: &[u8]) -> Bound<'py, PyBytes> {
        bytes(py, &text::quote(s))
    }

    #[pyfunction]
    fn quote_plus<'py>(py: Python<'py>, s: &[u8]) -> Bound<'py, PyBytes> {
        bytes(py, &text::quote_plus(s))
    }

    /// Every pattern of ai_dlp.py, compiled once.
    fn compiled() -> &'static Vec<Result<pyre::Rx, pyre::Error>> {
        static ALL: OnceLock<Vec<Result<pyre::Rx, pyre::Error>>> = OnceLock::new();
        ALL.get_or_init(|| {
            pypatterns::ALL_PATTERNS
                .iter()
                .map(|(_, p)| pyre::Rx::pat(p))
                .collect()
        })
    }

    fn named(name: &str) -> PyResult<&'static pyre::Rx> {
        let i = pypatterns::ALL_PATTERNS
            .iter()
            .position(|(n, _)| *n == name)
            .ok_or_else(|| PyKeyError::new_err(name.to_string()))?;
        compiled()[i]
            .as_ref()
            .map_err(|e| PyValueError::new_err(format!("{name}: {e}")))
    }

    #[pyfunction]
    fn pattern_names() -> Vec<&'static str> {
        pypatterns::ALL_PATTERNS.iter().map(|(n, _)| *n).collect()
    }

    /// Why a pattern does not compile, or None.
    #[pyfunction]
    fn pattern_error(name: &str) -> PyResult<Option<String>> {
        let i = pypatterns::ALL_PATTERNS
            .iter()
            .position(|(n, _)| *n == name)
            .ok_or_else(|| PyKeyError::new_err(name.to_string()))?;
        Ok(compiled()[i].as_ref().err().map(|e| e.0.clone()))
    }

    type Groups = Vec<Option<(usize, usize)>>;

    #[pyfunction]
    fn pattern_finditer(name: &str, subject: &[u8]) -> PyResult<Vec<Groups>> {
        let rx = named(name)?;
        Ok(rx
            .captures_iter(subject)
            .map_err(value_error)?
            .into_iter()
            .map(|c| c.0)
            .collect())
    }

    #[pyfunction]
    fn pattern_match(name: &str, subject: &[u8], pos: usize) -> PyResult<Option<Groups>> {
        Ok(named(name)?
            .match_at(subject, pos)
            .map_err(value_error)?
            .map(|c| c.0))
    }

    #[pyfunction]
    fn pattern_fullmatch(name: &str, subject: &[u8]) -> PyResult<Option<Groups>> {
        Ok(named(name)?
            .fullmatch(subject)
            .map_err(value_error)?
            .map(|c| c.0))
    }

    #[derive(FromPyObject)]
    enum PatternArg {
        Text(String),
        Bytes(Vec<u8>),
    }

    /// finditer of any pattern (str, or bytes) with Python flags, as group spans.
    #[pyfunction]
    fn regex_finditer(pattern: PatternArg, flags: u32, subject: &[u8]) -> PyResult<Vec<Groups>> {
        let rx = match pattern {
            PatternArg::Text(p) => pyre::Rx::new(&p, flags, false),
            PatternArg::Bytes(b) => pyre::Rx::new(
                &b.iter().map(|&c| c as char).collect::<String>(),
                flags,
                true,
            ),
        }
        .map_err(value_error)?;
        Ok(rx
            .captures_iter(subject)
            .map_err(value_error)?
            .into_iter()
            .map(|c| c.0)
            .collect())
    }

    #[pyfunction]
    fn fingerprint(key: &[u8], value: &[u8]) -> String {
        marker::fingerprint(key, value)
    }

    #[pyfunction]
    #[pyo3(signature = (key, ids, rule, value))]
    fn placeholder<'py>(
        py: Python<'py>,
        key: &[u8],
        ids: bool,
        rule: &str,
        value: Option<&[u8]>,
    ) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &marker::placeholder(key, ids, rule, value))
    }

    #[pyfunction]
    fn float_repr(f: f64) -> String {
        json::py_float_repr(f)
    }

    /// `_json_text(json.loads(body), separators=(",", ":")).encode()`, or None if `json.loads`
    /// fails; nesting deeper than `json::MAX_DEPTH` raises RuntimeError.
    #[pyfunction]
    fn json_roundtrip<'py>(py: Python<'py>, body: &[u8]) -> PyResult<Option<Bound<'py, PyBytes>>> {
        match json::parse(body) {
            Ok(n) => Ok(Some(bytes(py, &json::write(&n.collapse_dups())))),
            Err(json::JsonError::NotJson) => Ok(None),
            Err(json::JsonError::TooDeep) => Err(pyo3::exceptions::PyRuntimeError::new_err(
                "JSON nested deeper than MAX_DEPTH",
            )),
        }
    }

    fn byte_list<'py>(py: Python<'py>, items: &[Vec<u8>]) -> PyResult<Bound<'py, PyList>> {
        PyList::new(py, items.iter().map(|b| PyBytes::new(py, b)))
    }

    /// `(texts, media, notes)` of `texts_of(body, ctype)`; texts and media are bytes, notes
    /// are str (decoded from surrogatepass).
    #[pyfunction]
    fn texts_of<'py>(py: Python<'py>, body: &[u8], ctype: &[u8]) -> PyResult<Bound<'py, PyTuple>> {
        let mut media = Vec::new();
        let mut notes = extract::Notes::new();
        let texts =
            extract::texts_of(body, ctype, Some(&mut media), &mut notes).map_err(scan_error)?;
        let notes_py = PyList::empty(py);
        for n in notes.items() {
            notes_py.append(PyString::from_encoded_object(
                &PyBytes::new(py, n),
                Some(c"utf-8"),
                Some(c"surrogatepass"),
            )?)?;
        }
        PyTuple::new(
            py,
            [
                byte_list(py, &texts)?.into_any(),
                byte_list(py, &media)?.into_any(),
                notes_py.into_any(),
            ],
        )
    }

    #[pyfunction]
    fn decoded_pairs<'py>(py: Python<'py>, text: &[u8]) -> PyResult<Bound<'py, PyList>> {
        let pairs = extract::decoded_pairs(text).map_err(scan_error)?;
        PyList::new(
            py,
            pairs
                .iter()
                .map(|(a, b, c)| {
                    PyTuple::new(
                        py,
                        [
                            PyBytes::new(py, a).into_any(),
                            PyBytes::new(py, b).into_any(),
                            pyo3::types::PyBool::new(py, *c).to_owned().into_any(),
                        ],
                    )
                })
                .collect::<PyResult<Vec<_>>>()?,
        )
    }

    #[pyfunction]
    fn b64_text<'py>(py: Python<'py>, run: &[u8]) -> Option<Bound<'py, PyBytes>> {
        extract::b64_text(run).map(|t| bytes(py, &t))
    }

    #[pyfunction]
    fn readable_runs<'py>(py: Python<'py>, raw: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let runs = extract::readable_runs(raw).map_err(|e| PyValueError::new_err(e.message))?;
        Ok(bytes(py, &runs))
    }

    #[pyfunction]
    fn is_base64(data: &[u8]) -> PyResult<bool> {
        extract::is_base64(data).map_err(|e| PyValueError::new_err(e.message))
    }

    #[pyfunction]
    fn is_image_or_pdf(head: &[u8]) -> bool {
        extract::is_image_or_pdf(head)
    }

    #[pyfunction]
    fn a2b_base64<'py>(py: Python<'py>, data: &[u8], strict: bool) -> Option<Bound<'py, PyBytes>> {
        pybin::a2b_base64(data, strict).ok().map(|v| bytes(py, &v))
    }

    #[pyfunction]
    fn a2b_qp<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
        bytes(py, &pybin::a2b_qp(data))
    }

    /// `get_payload(decode=True)` of a str payload under this content-transfer-encoding;
    /// None where Python raises.
    #[pyfunction]
    fn payload_decode<'py>(
        py: Python<'py>,
        payload: &[u8],
        cte: &str,
    ) -> Option<Bound<'py, PyBytes>> {
        pybin::decode_payload(Some(payload), cte)
            .ok()
            .map(|v| bytes(py, &v))
    }

    #[pyfunction]
    fn py_lower<'py>(py: Python<'py>, text: &[u8]) -> Bound<'py, PyBytes> {
        bytes(py, &extract::py_lower(text))
    }

    #[pyfunction]
    fn gitleaks_text<'py>(py: Python<'py>, text: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let w = gitleaks::window(text).map_err(value_error)?;
        Ok(bytes(py, &w))
    }

    /// One runner (cache and process limit) per command and timeout, so that calls share them.
    fn runner(cmd: Vec<String>, timeout: f64) -> Arc<gitleaks::Runner> {
        type Key = (Vec<String>, u64);
        static ALL: OnceLock<Mutex<HashMap<Key, Arc<gitleaks::Runner>>>> = OnceLock::new();
        let mut all = ALL
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        all.entry((cmd.clone(), timeout.to_bits()))
            .or_insert_with(|| {
                Arc::new(gitleaks::Runner::new(cmd, Duration::from_secs_f64(timeout)))
            })
            .clone()
    }

    /// `Runner::scan`; RuntimeError(message) for Python's ScanError cases, OSError(message) for the rest.
    #[pyfunction]
    fn gitleaks_scan<'py>(
        py: Python<'py>,
        cmd: Vec<String>,
        texts: Vec<Vec<u8>>,
        config: Option<String>,
        stamp: String,
        timeout: f64,
    ) -> PyResult<Bound<'py, PyList>> {
        let r = runner(cmd, timeout);
        let found = py
            .detach(|| r.scan(&texts, config.as_deref().map(Path::new), &stamp, false))
            .map_err(|e| match e {
                gitleaks::GitleaksError::Scan(m) => pyo3::exceptions::PyRuntimeError::new_err(m),
                gitleaks::GitleaksError::Other(m) => pyo3::exceptions::PyOSError::new_err(m),
            })?;
        PyList::new(
            py,
            found
                .iter()
                .map(|(rule, secret)| {
                    PyTuple::new(
                        py,
                        [
                            PyString::new(py, rule).into_any(),
                            PyBytes::new(py, secret).into_any(),
                        ],
                    )
                })
                .collect::<PyResult<Vec<_>>>()?,
        )
    }

    fn hits<'py>(py: Python<'py>, found: &[(String, Vec<u8>)]) -> PyResult<Bound<'py, PyList>> {
        PyList::new(
            py,
            found
                .iter()
                .map(|(rule, secret)| {
                    PyTuple::new(
                        py,
                        [
                            PyString::new(py, rule).into_any(),
                            PyBytes::new(py, secret).into_any(),
                        ],
                    )
                })
                .collect::<PyResult<Vec<_>>>()?,
        )
    }

    #[pyfunction]
    fn fallback_scan<'py>(
        py: Python<'py>,
        texts: Vec<Vec<u8>>,
        only: Vec<String>,
    ) -> PyResult<Bound<'py, PyList>> {
        let only: Vec<&str> = only.iter().map(String::as_str).collect();
        let found = py
            .detach(|| rules::fallback_scan(&texts, &only))
            .map_err(scan_error)?;
        hits(py, &found)
    }

    #[pyfunction]
    fn password_rules<'py>(py: Python<'py>, texts: Vec<Vec<u8>>) -> PyResult<Bound<'py, PyList>> {
        let found = py
            .detach(|| rules::password_rules_cached(&texts))
            .map_err(scan_error)?;
        hits(py, &found)
    }

    #[pyfunction]
    fn pii_scan<'py>(
        py: Python<'py>,
        texts: Vec<Vec<u8>>,
        enabled: Vec<String>,
        email_allow: Vec<String>,
    ) -> PyResult<Bound<'py, PyList>> {
        let enabled: Vec<&str> = enabled.iter().map(String::as_str).collect();
        let allow: Vec<&str> = email_allow.iter().map(String::as_str).collect();
        let found = py
            .detach(|| rules::pii_scan(&texts, &enabled, &allow))
            .map_err(scan_error)?;
        hits(py, &found)
    }

    /// `[(rule, value, hint)]` of `audit_hits(body, ctype)`: rule and hint are str (the hint
    /// decoded from surrogatepass), the value bytes.
    #[pyfunction]
    fn audit_hits<'py>(py: Python<'py>, body: &[u8], ctype: &[u8]) -> PyResult<Bound<'py, PyList>> {
        let found = py
            .detach(|| rules::audit_hits(body, ctype))
            .map_err(scan_error)?;
        let mut items = Vec::with_capacity(found.len());
        for ((rule, value), hint) in &found {
            items.push(PyTuple::new(
                py,
                [
                    PyString::new(py, rule).into_any(),
                    PyBytes::new(py, value).into_any(),
                    PyString::from_encoded_object(
                        &PyBytes::new(py, hint),
                        Some(c"utf-8"),
                        Some(c"surrogatepass"),
                    )?
                    .into_any(),
                ],
            )?);
        }
        PyList::new(py, items)
    }

    #[pyfunction]
    fn entropy(value: &[u8]) -> f64 {
        rules::entropy(value)
    }

    #[pyfunction]
    fn clear_audit_cache() {
        rules::loose::clear_audit_cache();
    }

    #[pyfunction]
    fn basic_auth_hits<'py>(py: Python<'py>, texts: Vec<Vec<u8>>) -> PyResult<Bound<'py, PyList>> {
        let found = py
            .detach(|| rules::basic_auth_hits(&texts))
            .map_err(scan_error)?;
        hits(py, &found)
    }

    #[pyfunction]
    fn encoded_hits<'py>(
        py: Python<'py>,
        texts: Vec<Vec<u8>>,
        secrets: Vec<(String, Vec<u8>)>,
    ) -> PyResult<Bound<'py, PyList>> {
        let found = py
            .detach(|| rules::encoded_hits(&texts, &secrets))
            .map_err(scan_error)?;
        hits(py, &found)
    }

    #[pyfunction]
    fn id_plausible(secret: &[u8], texts: Vec<Vec<u8>>) -> PyResult<bool> {
        checks::id_plausible(secret, &texts).map_err(scan_error)
    }

    #[pyfunction]
    fn contains_secret(text: &[u8], secret: &[u8]) -> PyResult<bool> {
        present::contains_secret(text, secret).map_err(scan_error)
    }

    #[pyfunction]
    fn escape<'py>(py: Python<'py>, text: &[u8]) -> Bound<'py, PyBytes> {
        bytes(py, &present::escape(text))
    }

    fn labels_of(labels: Vec<String>) -> marker::Labels {
        marker::Labels::new(labels)
    }

    fn mode(as_bytes: bool) -> present::Mode {
        if as_bytes {
            present::Mode::Bytes
        } else {
            present::Mode::Text
        }
    }

    fn byte_set<'py>(
        py: Python<'py>,
        items: impl IntoIterator<Item = Vec<u8>>,
    ) -> PyResult<Bound<'py, PyList>> {
        PyList::new(py, items.into_iter().map(|b| PyBytes::new(py, &b)))
    }

    #[pyfunction]
    fn present_values<'py>(
        py: Python<'py>,
        texts: Vec<Vec<u8>>,
        values: Vec<Vec<u8>>,
        labels: Vec<String>,
    ) -> PyResult<Bound<'py, PyList>> {
        let labels = labels_of(labels);
        let found = py
            .detach(|| {
                present::present_values(&texts, values.iter().map(|v| v.as_slice()), &labels)
            })
            .map_err(scan_error)?;
        byte_set(py, found)
    }

    #[pyfunction]
    fn present_in_body<'py>(
        py: Python<'py>,
        body: Vec<u8>,
        forms: Vec<Vec<u8>>,
        labels: Vec<String>,
    ) -> PyResult<Bound<'py, PyList>> {
        let labels = labels_of(labels);
        let found = py
            .detach(|| present::present_in_body(&body, forms.iter().map(|v| v.as_slice()), &labels))
            .map_err(scan_error)?;
        byte_set(py, found)
    }

    #[pyfunction]
    fn present_in_views<'py>(
        py: Python<'py>,
        views: Vec<Vec<u8>>,
        values: Vec<Vec<u8>>,
        labels: Vec<String>,
    ) -> PyResult<Bound<'py, PyList>> {
        let labels = labels_of(labels);
        let found = py
            .detach(|| {
                present::present_in_views(&views, values.iter().map(|v| v.as_slice()), &labels)
            })
            .map_err(scan_error)?;
        byte_set(py, found)
    }

    #[pyfunction]
    fn substrings_in<'py>(
        py: Python<'py>,
        text: Vec<u8>,
        forms: Vec<Vec<u8>>,
        as_bytes: bool,
        labels: Vec<String>,
    ) -> PyResult<Bound<'py, PyList>> {
        let labels = labels_of(labels);
        let found =
            present::substrings_in(&text, forms.into_iter().collect(), mode(as_bytes), &labels)
                .map_err(scan_error)?;
        byte_set(py, found)
    }

    /// The pattern text `_matcher` compiles: surrogatepass bytes of the str pattern, or the
    /// bytes pattern.
    #[pyfunction]
    #[allow(clippy::too_many_arguments)]
    fn matcher_pattern<'py>(
        py: Python<'py>,
        numbers: Vec<Vec<u8>>,
        short: Vec<Vec<u8>>,
        long: Vec<Vec<u8>>,
        as_bytes: bool,
        find_all: bool,
        markers_first: bool,
        labels: Vec<String>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let labels: std::collections::BTreeSet<String> = labels.into_iter().collect();
        let codes = present::pattern(
            &numbers,
            &short,
            &long,
            mode(as_bytes),
            find_all,
            markers_first,
            &labels,
        )
        .map_err(scan_error)?;
        Ok(bytes(py, &present::pattern_bytes(&codes, mode(as_bytes))))
    }

    /// `[(start, *m.groups()) for m in _matcher(...).finditer(text)]`, offsets in bytes.
    #[pyfunction]
    #[allow(clippy::too_many_arguments)]
    fn matcher_finditer<'py>(
        py: Python<'py>,
        numbers: Vec<Vec<u8>>,
        short: Vec<Vec<u8>>,
        long: Vec<Vec<u8>>,
        as_bytes: bool,
        find_all: bool,
        markers_first: bool,
        labels: Vec<String>,
        text: Vec<u8>,
    ) -> PyResult<Bound<'py, PyList>> {
        let labels = labels_of(labels);
        let found = py
            .detach(|| {
                present::Matcher::new(
                    &numbers,
                    &short,
                    &long,
                    mode(as_bytes),
                    find_all,
                    markers_first,
                    &labels,
                )?
                .matches(&text)
            })
            .map_err(scan_error)?;
        let mut items = Vec::with_capacity(found.len());
        for caps in &found {
            let mut row = vec![caps.start().into_pyobject(py)?.into_any()];
            for g in 1..=4 {
                row.push(match caps.get(g) {
                    Some((a, b)) => PyBytes::new(py, &text[a..b]).into_any(),
                    None => py.None().into_bound(py),
                });
            }
            items.push(PyTuple::new(py, row)?);
        }
        PyList::new(py, items)
    }

    #[pyfunction]
    fn segments<'py>(py: Python<'py>, body: &[u8]) -> PyResult<Option<Bound<'py, PyList>>> {
        match present::segments(body).map_err(scan_error)? {
            None => Ok(None),
            Some(segs) => Ok(Some(PyList::new(py, segs.iter().copied())?)),
        }
    }

    #[pyfunction]
    fn present_anywhere<'py>(
        py: Python<'py>,
        text: Vec<u8>,
        forms: Vec<Vec<u8>>,
        labels: Vec<String>,
    ) -> PyResult<Bound<'py, PyList>> {
        let labels = labels_of(labels);
        let found = present::present_anywhere(&text, &forms.into_iter().collect(), &labels)
            .map_err(scan_error)?;
        byte_set(py, found)
    }

    /// Runs a job that panics on one of the engine's threads.
    #[pyfunction]
    fn panic_in_pool(py: Python<'_>, engine: &Bound<'_, super::Engine>) -> PyResult<()> {
        let e = engine.get();
        py.detach(|| e.pool.submit(0, true, || -> () { panic!("a test panic") }))
            .map_err(super::engine_error)
    }

    #[pyfunction]
    fn clear_decoded_cache() {
        extract::clear_caches();
    }

    #[pyfunction]
    fn clear_presence_caches() {
        present::clear_caches();
    }

    /// `replace_all(body, hits, Counter())` under this marker key and marker-id setting:
    /// (the rewritten body, the counts per rule). `labels` defaults to Python's initial set.
    #[pyfunction]
    #[pyo3(signature = (key, ids, body, hits, labels = None))]
    fn replace_all<'py>(
        py: Python<'py>,
        key: Vec<u8>,
        ids: bool,
        body: Vec<u8>,
        hits: Vec<(String, Vec<u8>)>,
        labels: Option<Vec<String>>,
    ) -> PyResult<(Bound<'py, PyBytes>, replace::Counts)> {
        let labels = labels.map(labels_of).unwrap_or_default();
        let key = marker::MarkerKey { key, ids };
        let mut counts = replace::Counts::new();
        let out = py
            .detach(|| replace::replace_all(&body, &hits, &mut counts, &labels, &key))
            .map_err(scan_error)?;
        Ok((bytes(py, &out), counts))
    }

    #[pyfunction]
    fn encodings<'py>(py: Python<'py>, value: &[u8]) -> PyResult<Bound<'py, PyList>> {
        byte_set(py, replace::encodings(value))
    }

    /// The presence caches and the cache of rewritten pieces.
    #[pyfunction]
    fn clear_replace_caches() {
        present::clear_caches();
        replace::clear_cache();
    }

    pub fn register(py: Python<'_>, parent: &Bound<'_, PyModule>) -> PyResult<()> {
        let m = PyModule::new(py, "_parity")?;
        m.add("PythonRaises", py.get_type::<PythonRaises>())?;
        m.add_function(wrap_pyfunction!(float_repr, &m)?)?;
        m.add_function(wrap_pyfunction!(json_roundtrip, &m)?)?;
        m.add_function(wrap_pyfunction!(fingerprint, &m)?)?;
        m.add_function(wrap_pyfunction!(placeholder, &m)?)?;
        m.add_function(wrap_pyfunction!(char_table, &m)?)?;
        m.add_function(wrap_pyfunction!(py_chars, &m)?)?;
        m.add_function(wrap_pyfunction!(py_len, &m)?)?;
        m.add_function(wrap_pyfunction!(decode_surrogateescape, &m)?)?;
        m.add_function(wrap_pyfunction!(py_utf8, &m)?)?;
        m.add_function(wrap_pyfunction!(verhoeff_ok, &m)?)?;
        m.add_function(wrap_pyfunction!(luhn_ok, &m)?)?;
        m.add_function(wrap_pyfunction!(card_ok, &m)?)?;
        m.add_function(wrap_pyfunction!(iban_ok, &m)?)?;
        m.add_function(wrap_pyfunction!(is_own_marker, &m)?)?;
        m.add_function(wrap_pyfunction!(without_markers, &m)?)?;
        m.add_function(wrap_pyfunction!(unquote, &m)?)?;
        m.add_function(wrap_pyfunction!(unquote_plus, &m)?)?;
        m.add_function(wrap_pyfunction!(quote, &m)?)?;
        m.add_function(wrap_pyfunction!(quote_plus, &m)?)?;
        m.add_function(wrap_pyfunction!(pattern_names, &m)?)?;
        m.add_function(wrap_pyfunction!(pattern_error, &m)?)?;
        m.add_function(wrap_pyfunction!(pattern_finditer, &m)?)?;
        m.add_function(wrap_pyfunction!(pattern_match, &m)?)?;
        m.add_function(wrap_pyfunction!(pattern_fullmatch, &m)?)?;
        m.add_function(wrap_pyfunction!(regex_finditer, &m)?)?;
        m.add_function(wrap_pyfunction!(texts_of, &m)?)?;
        m.add_function(wrap_pyfunction!(decoded_pairs, &m)?)?;
        m.add_function(wrap_pyfunction!(b64_text, &m)?)?;
        m.add_function(wrap_pyfunction!(readable_runs, &m)?)?;
        m.add_function(wrap_pyfunction!(is_base64, &m)?)?;
        m.add_function(wrap_pyfunction!(is_image_or_pdf, &m)?)?;
        m.add_function(wrap_pyfunction!(a2b_base64, &m)?)?;
        m.add_function(wrap_pyfunction!(a2b_qp, &m)?)?;
        m.add_function(wrap_pyfunction!(payload_decode, &m)?)?;
        m.add_function(wrap_pyfunction!(py_lower, &m)?)?;
        m.add_function(wrap_pyfunction!(gitleaks_text, &m)?)?;
        m.add_function(wrap_pyfunction!(gitleaks_scan, &m)?)?;
        m.add_function(wrap_pyfunction!(fallback_scan, &m)?)?;
        m.add_function(wrap_pyfunction!(password_rules, &m)?)?;
        m.add_function(wrap_pyfunction!(pii_scan, &m)?)?;
        m.add_function(wrap_pyfunction!(audit_hits, &m)?)?;
        m.add_function(wrap_pyfunction!(entropy, &m)?)?;
        m.add_function(wrap_pyfunction!(clear_audit_cache, &m)?)?;
        m.add_function(wrap_pyfunction!(basic_auth_hits, &m)?)?;
        m.add_function(wrap_pyfunction!(encoded_hits, &m)?)?;
        m.add_function(wrap_pyfunction!(id_plausible, &m)?)?;
        m.add_function(wrap_pyfunction!(contains_secret, &m)?)?;
        m.add_function(wrap_pyfunction!(escape, &m)?)?;
        m.add_function(wrap_pyfunction!(present_values, &m)?)?;
        m.add_function(wrap_pyfunction!(present_in_body, &m)?)?;
        m.add_function(wrap_pyfunction!(present_in_views, &m)?)?;
        m.add_function(wrap_pyfunction!(substrings_in, &m)?)?;
        m.add_function(wrap_pyfunction!(matcher_pattern, &m)?)?;
        m.add_function(wrap_pyfunction!(matcher_finditer, &m)?)?;
        m.add_function(wrap_pyfunction!(segments, &m)?)?;
        m.add_function(wrap_pyfunction!(clear_presence_caches, &m)?)?;
        m.add_function(wrap_pyfunction!(panic_in_pool, &m)?)?;
        m.add_function(wrap_pyfunction!(clear_decoded_cache, &m)?)?;
        m.add_function(wrap_pyfunction!(replace_all, &m)?)?;
        m.add_function(wrap_pyfunction!(encodings, &m)?)?;
        m.add_function(wrap_pyfunction!(clear_replace_caches, &m)?)?;
        m.add_function(wrap_pyfunction!(present_anywhere, &m)?)?;
        parent.add_submodule(&m)
    }
}

#[pymodule]
fn aidlp_scan(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("VERSION", VERSION)?;
    m.add("UNIDATA_VERSION", UNIDATA_VERSION)?;
    m.add("PY_VERSION", PY_VERSION)?;
    m.add("Refused", m.py().get_type::<Refused>())?;
    m.add("SOURCE_DIGEST", pypatterns::SOURCE_DIGEST)?;
    m.add_class::<Engine>()?;
    #[cfg(feature = "parity")]
    parity::register(m.py(), m)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_job_is_admitted_by_its_body_size() {
        assert_eq!(admission(0), (COST_BASE, true));
        assert_eq!(admission(SMALL_BODY - 1).1, true);
        assert_eq!(
            admission(8 << 20),
            (COST_FACTOR * (8 << 20) + COST_BASE, false)
        );
        assert_eq!(admission(usize::MAX).0, usize::MAX);
    }
}
