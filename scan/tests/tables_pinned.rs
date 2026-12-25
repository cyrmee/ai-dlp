//! The Unicode tables in src/tables.rs are the ones of CPython 3.12 (Unicode 15.0.0),
//! pinned in the source: the module is for Python 3.12 only.

#[test]
fn tables_are_python_3_12() {
    assert_eq!(aidlp_scan::PY_VERSION, "3.12");
    assert_eq!(aidlp_scan::UNIDATA_VERSION, "15.0.0");
}
