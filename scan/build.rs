use std::path::PathBuf;

#[path = "codegen/digest.rs"]
mod digest;
#[path = "codegen/emit.rs"]
mod emit;
#[path = "codegen/pcre2.rs"]
mod pcre2;
#[path = "codegen/rules.rs"]
mod rules;

fn main() {
    // The Python module only: an extension module does not link libpython.
    #[cfg(feature = "python")]
    pyo3_build_config::add_extension_module_link_args();
    check_pcre2_settings();
    write_rules();
}

/// Fails the build unless PCRE2 is built with the settings scan/.cargo/config.toml's [env]
/// sets (see codegen/pcre2.rs): a crate that depends on this one does not get them from it.
fn check_pcre2_settings() {
    let manifest =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let config = manifest.join(".cargo").join("config.toml");
    println!("cargo:rerun-if-changed={}", config.display());
    let text = std::fs::read_to_string(&config)
        .unwrap_or_else(|e| panic!("{}: cannot be read: {e}", config.display()));
    let required =
        pcre2::required_defines(&text).unwrap_or_else(|e| panic!("{}: {e}", config.display()));
    let target = std::env::var("TARGET").expect("TARGET");
    let host = std::env::var("HOST").expect("HOST");
    let vars = pcre2::cflags_vars(&target, &host);
    for var in vars.iter().map(String::as_str).chain([pcre2::STATIC_VAR]) {
        println!("cargo:rerun-if-env-changed={var}");
    }
    if let Err(e) = pcre2::check(|v| std::env::var(v).ok(), &target, &host, &required) {
        panic!("{e}");
    }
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
