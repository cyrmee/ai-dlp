use std::path::Path;
use std::process::Command;

fn main() {
    pyo3_build_config::add_extension_module_link_args();

    // src/pytables.rs is generated from the running Python (scan/build.py does it with the
    // interpreter the module is for). When it is missing, as with a plain `cargo test`,
    // generate it here with whatever Python is on the PATH.
    println!("cargo:rerun-if-changed=gen_tables.py");
    println!("cargo:rerun-if-changed=src/pytables.rs");
    let out = Path::new("src").join("pytables.rs");
    if out.exists() {
        return;
    }
    for python in ["python3", "python"] {
        let ok = Command::new(python)
            .args(["gen_tables.py"])
            .arg(&out)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            return;
        }
    }
    panic!("src/pytables.rs is missing and `python3 gen_tables.py src/pytables.rs` failed; run scan/build.py");
}
