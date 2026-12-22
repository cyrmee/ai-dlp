//! team.conf (0.6.0: aidlp_team.py `read_conf`, `conf_problems`): `key = value` lines,
//! `#` comments; `policy-url`, `policy-signer` and `report-url`.

use crate::{py, pytoml};
use proxy::pytext::{py_splitlines_str, py_strip};
use std::path::Path;

/// The settings: Python's dict (a key keeps the position of its first line and takes the
/// value of its last).
pub type Conf = Vec<(String, String)>;

/// `conf.get(key, "")`.
pub fn get<'a>(conf: &'a [(String, String)], key: &str) -> &'a str {
    conf.iter()
        .find(|(k, _)| k == key)
        .map_or("", |(_, v)| v.as_str())
}

/// The settings in the text `raw`: keys stripped and lowercased, values stripped. Err (the
/// text of Python's error) when it is not UTF-8.
pub fn parse(raw: &[u8]) -> Result<Conf, String> {
    let text = std::str::from_utf8(raw).map_err(|e| pytoml::utf8_error(raw, &e))?;
    let mut conf = Conf::new();
    for line in py_splitlines_str(text) {
        let line = line.split('#').next().unwrap_or_default();
        if let Some((k, v)) = line.split_once('=') {
            let (k, v) = (py_strip(k).to_lowercase(), py_strip(v).to_string());
            match conf.iter_mut().find(|(have, _)| *have == k) {
                Some(entry) => entry.1 = v,
                None => conf.push((k, v)),
            }
        }
    }
    Ok(conf)
}

/// [`parse`] of the file `path`, for the user commands (root reads it with
/// `admin::read_private`): no settings when it cannot be read.
pub fn read_conf(path: &Path) -> Result<Conf, String> {
    match std::fs::read(path) {
        Ok(raw) => parse(&raw),
        Err(_) => Ok(Conf::new()),
    }
}

/// What is wrong with the settings, as 0.6.0 words it.
pub fn conf_problems(conf: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["policy-url", "report-url"] {
        let url = get(conf, key);
        if !url.is_empty() && !url_ok(url) {
            out.push(format!("{key}: not an https:// or file:/// URL"));
        }
    }
    if !get(conf, "policy-url").is_empty() && !signer_ok(get(conf, "policy-signer")) {
        out.push(
            "policy-signer: missing, or not an SSH public key (type and base64, no comment)"
                .to_string(),
        );
    }
    for (key, _) in conf {
        if !matches!(key.as_str(), "policy-url" | "policy-signer" | "report-url") {
            out.push(format!("unknown setting {}", py::repr(key)));
        }
    }
    out
}

/// Whether `url` is one the sync may fetch from or report to (`_URL`): `https://`, a host of
/// `[A-Za-z0-9.-]`, a port of 1 to 5 digits or none, and a path of `[A-Za-z0-9._~%/+-]` or
/// none; or `file:///` and such a path. ASCII only, and no line break at the end (Python's
/// `$` takes one, but no caller there has one).
pub fn url_ok(url: &str) -> bool {
    let path_ok = |p: &str| {
        p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~%/+-".contains(&b))
    };
    if let Some(path) = url.strip_prefix("file:///") {
        return !path.is_empty() && path_ok(path);
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && port.is_none_or(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
        && path_ok(path)
}

/// Whether `key` is an SSH public key as team.conf holds it (`_SIGNER`): a known type, one
/// space, base64 with at most three `=`, and no comment. ASCII only.
pub fn signer_ok(key: &str) -> bool {
    let Some((kind, base64)) = key.split_once(' ') else {
        return false;
    };
    let body = base64.trim_end_matches('=');
    KEY_TYPES.contains(&kind)
        && !body.is_empty()
        && base64.len() - body.len() <= 3
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// The key types `_SIGNER` names.
const KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];
