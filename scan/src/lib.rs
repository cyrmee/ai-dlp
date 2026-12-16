//! aidlp_scan: ai-dlp's scanner as a Python extension module.
//!
//! Text crosses the boundary as bytes in surrogatepass form: `text.encode("utf-8",
//! "surrogatepass")` (see text.rs).

pub mod checks;
pub mod json;
pub mod marker;
#[rustfmt::skip]
pub mod pypatterns;
pub mod pyre;
#[rustfmt::skip]
pub mod pytables;
pub mod text;

use pyo3::prelude::*;

pub use pytables::UNIDATA_VERSION;

/// Must equal `ai_dlp.VERSION`; the import path refuses a module of another version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// `GITLEAKS_TIMEOUT` in ai_dlp.py, seconds.
pub const GITLEAKS_TIMEOUT: f64 = 120.0;

#[pyclass(module = "aidlp_scan")]
pub struct Engine {
    #[allow(dead_code)]
    marker_key: Vec<u8>,
    #[allow(dead_code)]
    marker_ids: bool,
    #[allow(dead_code)]
    gitleaks_cmd: Vec<String>,
    #[allow(dead_code)]
    max_threads: usize,
    #[allow(dead_code)]
    memory_budget: usize,
    #[allow(dead_code)]
    gitleaks_timeout: f64,
}

#[pymethods]
impl Engine {
    #[new]
    #[pyo3(signature = (marker_key, marker_ids, gitleaks_cmd, max_threads, memory_budget, gitleaks_timeout = GITLEAKS_TIMEOUT))]
    fn new(
        marker_key: Vec<u8>,
        marker_ids: bool,
        gitleaks_cmd: Vec<String>,
        max_threads: usize,
        memory_budget: usize,
        gitleaks_timeout: f64,
    ) -> Self {
        Engine {
            marker_key,
            marker_ids,
            gitleaks_cmd,
            max_threads,
            memory_budget,
            gitleaks_timeout,
        }
    }
}

#[cfg(feature = "parity")]
mod parity {
    use super::{checks, json, marker, pypatterns, pyre, pytables, text};
    use pyo3::exceptions::{PyKeyError, PyValueError};
    use pyo3::prelude::*;
    use pyo3::types::PyBytes;
    use std::sync::OnceLock;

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

    pub fn register(py: Python<'_>, parent: &Bound<'_, PyModule>) -> PyResult<()> {
        let m = PyModule::new(py, "_parity")?;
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
        parent.add_submodule(&m)
    }
}

#[pymodule]
fn aidlp_scan(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("VERSION", VERSION)?;
    m.add("UNIDATA_VERSION", UNIDATA_VERSION)?;
    m.add_class::<Engine>()?;
    #[cfg(feature = "parity")]
    parity::register(m.py(), m)?;
    Ok(())
}
