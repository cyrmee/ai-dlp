//! aidlp_scan: ai-dlp's scanner as a Python extension module.
//!
//! Text crosses the boundary as bytes in the form `_utf8()` in core/ai_dlp.py writes.

pub mod marker;
mod pytables;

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
    use super::marker;
    use pyo3::prelude::*;
    use pyo3::types::PyBytes;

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

    pub fn register(py: Python<'_>, parent: &Bound<'_, PyModule>) -> PyResult<()> {
        let m = PyModule::new(py, "_parity")?;
        m.add_function(wrap_pyfunction!(fingerprint, &m)?)?;
        m.add_function(wrap_pyfunction!(placeholder, &m)?)?;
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
