//! The source digest the module carries (SOURCE_DIGEST), and that core/ai_dlp.py's
//! _read_source_digest() computes of itself and the rules it loaded: the module is refused
//! unless the two are equal.
//!
//! sha256 of ai_dlp.py's bytes, then, for each `.json` file of the rules folder in byte
//! order of their names: the name's bytes, a 0 byte and the file's bytes. Lowercase hex.
//! Used by build.rs and by tests/rules_codegen.rs.

use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// (the digest in lowercase hex, the rules files hashed, in order).
pub fn source_digest(ai_dlp: &Path, rules_dir: &Path) -> io::Result<(String, Vec<PathBuf>)> {
    let mut h = Sha256::new();
    h.update(std::fs::read(ai_dlp)?);
    let mut names = Vec::new();
    for entry in std::fs::read_dir(rules_dir)? {
        let name = entry?.file_name();
        if name.as_encoded_bytes().ends_with(b".json") && rules_dir.join(&name).is_file() {
            names.push(name);
        }
    }
    names.sort_by(|a, b| a.as_encoded_bytes().cmp(b.as_encoded_bytes()));
    let mut files = Vec::with_capacity(names.len());
    for name in names {
        let path = rules_dir.join(&name);
        h.update(name.as_encoded_bytes());
        h.update([0u8]);
        h.update(std::fs::read(&path)?);
        files.push(path);
    }
    let hex = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok((hex, files))
}
