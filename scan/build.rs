use std::path::PathBuf;

#[path = "codegen/digest.rs"]
mod digest;
#[path = "codegen/emit.rs"]
mod emit;
#[path = "codegen/rules.rs"]
mod rules;

fn main() {
    // The Python module only: an extension module does not link libpython.
    #[cfg(feature = "python")]
    pyo3_build_config::add_extension_module_link_args();
    write_rules();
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
}
