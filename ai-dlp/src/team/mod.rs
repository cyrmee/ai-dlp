//! The team policy (0.6.0's core/aidlp_team.py), for `ai-dlp team`, the doctor and the sync
//! that runs as root:
//! - [`conf`]: team.conf, the settings;
//! - [`policy`]: a policy document, checked;
//! - [`state`]: the sync's last results, a Python dict kept as JSON;
//! - [`status`]: what `ai-dlp team` says about them.
//!
//! `conf`, `policy` and `state` read no path from the environment, and take bytes the caller
//! has read: root reads the files through `admin::read_private` and writes them through
//! `admin::write_atomic`, the user commands read them as they are. One thing depends on the
//! environment: `policy::validate` compares `expires` with today's local date
//! ([`crate::isodate::today`]), for which the C library reads `TZ`. `ai-dlp admin` drops a
//! `TZ` that names a file first (`env::drop_unsafe_variables`).

pub mod conf;
pub mod policy;
pub mod state;
pub mod status;

use crate::py;

/// The namespace of a policy's SSH signature (`ssh-keygen -Y sign -n`).
pub const NAMESPACE: &str = "ai-dlp-policy";

/// `hashlib.sha256(data).hexdigest()`.
pub fn sha256_hex(data: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A Python text for a message: a lone surrogate, which Python cannot print, escaped.
fn shown(text: impl AsRef<[u8]>) -> String {
    String::from_utf8_lossy(&py::backslashreplace(text)).into_owned()
}

#[cfg(test)]
mod tests {
    #[test]
    fn sha256_of_nothing() {
        let hex = super::sha256_hex(b"");
        assert!(hex.starts_with("e3b0c442") && hex.len() == 64, "{hex}");
    }
}
