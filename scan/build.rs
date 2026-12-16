use std::path::Path;
use std::process::Command;

/// Runs `python gen.py out` with the first Python found; false if none works.
fn generate(script: &str, out: &Path) -> bool {
    ["python3", "python"].iter().any(|python| {
        Command::new(python)
            .arg(script)
            .arg(out)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    })
}

fn modified(p: &Path) -> Option<std::time::SystemTime> {
    p.metadata().and_then(|m| m.modified()).ok()
}

fn main() {
    pyo3_build_config::add_extension_module_link_args();

    // src/pytables.rs and src/pypatterns.rs are generated from Python (scan/build.py does it
    // with the interpreter the module is for). When one is missing, as with a plain
    // `cargo test`, or pypatterns.rs is older than core/ai_dlp.py, generate it here with
    // whatever Python is on the PATH.
    println!("cargo:rerun-if-changed=gen_tables.py");
    println!("cargo:rerun-if-changed=gen_patterns.py");
    println!("cargo:rerun-if-changed=../core/ai_dlp.py");
    println!("cargo:rerun-if-changed=src/pytables.rs");
    println!("cargo:rerun-if-changed=src/pypatterns.rs");
    let src = Path::new("src");
    let tables = src.join("pytables.rs");
    if !tables.exists() && !generate("gen_tables.py", &tables) {
        panic!("src/pytables.rs is missing and `python3 gen_tables.py` failed; run scan/build.py");
    }
    let patterns = src.join("pypatterns.rs");
    let stale = match (
        modified(&patterns),
        modified(Path::new("../core/ai_dlp.py")),
        modified(Path::new("gen_patterns.py")),
    ) {
        (Some(out), Some(a), Some(b)) => out < a || out < b,
        _ => true,
    };
    if stale && !generate("gen_patterns.py", &patterns) {
        if !patterns.exists() {
            panic!("src/pypatterns.rs is missing and `python3 gen_patterns.py` failed; run scan/build.py");
        }
        println!("cargo:warning=src/pypatterns.rs may be older than core/ai_dlp.py and no Python could regenerate it");
    }
}
