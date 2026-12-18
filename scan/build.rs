use std::path::Path;
use std::process::Command;

/// Runs `python gen.py out` with the first Python found (`first`, when given, is tried
/// before the ones on the PATH); false if none works.
fn generate_with(first: Option<String>, script: &str, out: &Path) -> bool {
    first
        .into_iter()
        .chain(["python3".to_string(), "python".to_string()])
        .any(|python| {
            Command::new(python)
                .arg(script)
                .arg(out)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        })
}

fn generate(script: &str, out: &Path) -> bool {
    generate_with(None, script, out)
}

/// The interpreter an existing pytables.rs was generated with (its `// python: PATH` line):
/// the tables, and the Python version the module is for, come from it.
fn tables_python(tables: &Path) -> Option<String> {
    let text = std::fs::read_to_string(tables).ok()?;
    text.lines()
        .take(5)
        .find_map(|l| l.strip_prefix("// python: "))
        .map(str::to_string)
        .filter(|p| Path::new(p).is_file())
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
    if !tables.exists() {
        if !generate("gen_tables.py", &tables) {
            panic!(
                "src/pytables.rs is missing and `python3 gen_tables.py` failed; run scan/build.py"
            );
        }
    } else if modified(&tables) < modified(Path::new("gen_tables.py")) {
        // gen_tables.py changed: the same Python as before writes the new tables (not
        // whichever python3 is on the PATH, which may be another version).
        if !generate_with(tables_python(&tables), "gen_tables.py", &tables) {
            println!("cargo:warning=src/pytables.rs is older than gen_tables.py and no Python could regenerate it");
        }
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
