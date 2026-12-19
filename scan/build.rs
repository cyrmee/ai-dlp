use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "codegen/digest.rs"]
mod digest;
#[path = "codegen/emit.rs"]
mod emit;
#[path = "codegen/rules.rs"]
mod rules;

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
    write_rules();
    tables();
}

/// OUT_DIR/rules.rs, from core/rules/*.json and core/ai_dlp.py's VERSION line, in Rust (no
/// Python): see codegen/emit.rs. A rules file or a VERSION line that is not valid fails the
/// build, with the file named.
fn write_rules() {
    let manifest =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let core = manifest.join("..").join("core");
    let (ai_dlp, rules_dir) = (core.join("ai_dlp.py"), core.join("rules"));
    println!("cargo:rerun-if-changed={}", ai_dlp.display());
    println!("cargo:rerun-if-changed={}", rules_dir.display()); // a file added or removed
    let source = std::fs::read(&ai_dlp)
        .unwrap_or_else(|e| panic!("{}: cannot be read: {e}", ai_dlp.display()));
    let version = emit::version_of(&source).unwrap_or_else(|e| panic!("{}: {e}", ai_dlp.display()));
    let rules = rules::load(&rules_dir).unwrap_or_else(|e| panic!("{e}"));
    let (digest, files) = digest::source_digest(&ai_dlp, &rules_dir).unwrap_or_else(|e| {
        panic!(
            "the digest of {} and {}: {e}",
            ai_dlp.display(),
            rules_dir.display()
        )
    });
    for f in &files {
        println!("cargo:rerun-if-changed={}", f.display());
    }
    let text = emit::generate(&rules, &version, &digest)
        .unwrap_or_else(|e| panic!("{}: {e}", rules_dir.display()));
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR")).join("rules.rs");
    if std::fs::read(&out).ok().as_deref() != Some(text.as_bytes()) {
        std::fs::write(&out, text).unwrap_or_else(|e| panic!("{}: {e}", out.display()));
    }

    // tests/rules_codegen.rs compares rules.rs with gen_patterns.py's output when
    // tests/fixtures/pypatterns-from-python.rs (git-ignored) is there; else it is ignored.
    println!("cargo::rustc-check-cfg=cfg(aidlp_has_reference)");
    println!("cargo:rerun-if-changed=tests");
    if manifest
        .join("tests/fixtures/pypatterns-from-python.rs")
        .is_file()
    {
        println!("cargo:rustc-cfg=aidlp_has_reference");
    }
}

/// src/pytables.rs is generated from Python (scan/build.py does it with the interpreter the
/// module is for). When it is missing, as with a plain `cargo test`, generate it here with
/// whatever Python is on the PATH. (Until the tables are pinned in the source.)
fn tables() {
    println!("cargo:rerun-if-changed=gen_tables.py");
    println!("cargo:rerun-if-changed=src/pytables.rs");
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
}
