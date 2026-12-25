//! `ai-dlp admin set-option KEY VALUE`: 0.6.0's linux/set-option, which `ai-dlp reveal`,
//! `pii`, `containers`, `workers`, `engine` and `scan-memory` elevate.
//!
//! - Only the known options and well-formed values ([`validate`]); anything else is the
//!   usage on stderr, exit 2, and nothing is read or written.
//! - Every line of options.conf that the proxy reads as setting KEY becomes `KEY = VALUE`;
//!   with none, that line is appended ([`apply`]). The other lines stay byte for byte. The file is root:root 0644
//!   afterwards, whatever it was: the proxy must be able to read what was set.
//! - Prints `KEY = VALUE`. `containers` lives in the firewall rules, so while routing is on
//!   they are loaded again; nft's exit code is then the helper's.

#[cfg(unix)]
use super::firewall_up;
use super::{AdminPaths, INPUT_LIMIT, Owner};
use crate::out::Out;
use aidlp_scan::pypatterns::PII_CATEGORIES;
use proxy::inputs::parse_options_ordered;
use proxy::pytext::py_splitlines;
use std::ffi::OsString;
use std::io;

/// What 0.6.0 prints for anything it refuses.
const USAGE: &str = "\
usage: set-option reveal|containers|pii-<category> on|off
       set-option email-allow DOMAIN[,DOMAIN...]   (empty to clear)
       set-option scan-workers auto|0-16
       set-option scan-engine auto|rust|python
       set-option scan-memory auto|64M-16384M|1G-16G
       set-option keep-requests 0-1000
";

/// The option and its value as they are written (email-allow in lower case, a scan-memory
/// unit in upper case), or None when 0.6.0 refuses them. ASCII only.
pub fn validate(key: &str, value: &str) -> Option<(String, String)> {
    let on_off = matches!(key, "reveal" | "containers")
        || key.strip_prefix("pii-").is_some_and(is_pii_category);
    let value = match key {
        // Its rules are nftables'.
        "containers" if !cfg!(target_os = "linux") => None,
        _ if on_off => is_on_off(value).then(|| value.to_string()),
        "scan-workers" => is_workers(value).then(|| value.to_string()),
        "scan-engine" => is_engine(value).then(|| value.to_string()),
        "keep-requests" => proxy::inputs::is_keep(value).then(|| value.to_string()),
        "scan-memory" if value == "auto" => Some(value.to_string()),
        "scan-memory" => memory_size(value).and_then(|(n, unit)| {
            let fits = match unit {
                'G' => n <= 16,
                _ => (64..=16384).contains(&n),
            };
            fits.then(|| format!("{n}{unit}"))
        }),
        "email-allow" => is_domain_list(value).then(|| value.to_ascii_lowercase()),
        _ => None,
    }?;
    Some((key.to_string(), value))
}

/// `phone`, `email`, ...: what follows `pii-` in an option's name.
pub fn is_pii_category(name: &str) -> bool {
    PII_CATEGORIES.iter().any(|(category, _)| *category == name)
}

pub fn is_on_off(value: &str) -> bool {
    matches!(value, "on" | "off")
}

/// `^(auto|[0-9]|1[0-6])$`.
pub fn is_workers(value: &str) -> bool {
    matches!(
        value.as_bytes(),
        b"auto" | [b'0'..=b'9'] | [b'1', b'0'..=b'6']
    )
}

/// `^(auto|rust|python)$`.
pub fn is_engine(value: &str) -> bool {
    matches!(value, "auto" | "rust" | "python")
}

/// `^([1-9][0-9]{0,4})([MmGg])$`: the number, and the unit in upper case. Not whether the
/// size is one ai-dlp takes.
pub fn memory_size(value: &str) -> Option<(u32, char)> {
    let (&unit, digits) = value.as_bytes().split_last()?;
    let unit = match unit {
        b'M' | b'm' => 'M',
        b'G' | b'g' => 'G',
        _ => return None,
    };
    let well_formed = (1..=5).contains(&digits.len())
        && digits[0] != b'0'
        && digits.iter().all(u8::is_ascii_digit);
    if !well_formed {
        return None;
    }
    Some((value[..digits.len()].parse().ok()?, unit))
}

/// `^[A-Za-z0-9.-]*(,[A-Za-z0-9.-]+)*$`: only the first name may be empty.
pub fn is_domain_list(value: &str) -> bool {
    value.split(',').enumerate().all(|(i, name)| {
        (i == 0 || !name.is_empty())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    })
}

/// options.conf's `text` with `key` set to `value`: every line the proxy reads as setting
/// it (its own parser, [`parse_options_ordered`]: names in any case, Python's blanks and
/// line ends) replaced whole, or, when none does, a line appended, after a newline where
/// the text does not end in one. So `value` is the value in effect. The other lines stay
/// byte for byte; a replaced line that ended in CR LF ends in LF, as sed left it.
pub fn apply(text: &[u8], key: &str, value: &str) -> Vec<u8> {
    let line_set = format!("{key} = {value}");
    let mut out = Vec::with_capacity(text.len() + line_set.len() + 2);
    let mut found = false;
    let lines = py_splitlines(text);
    // Each line is a slice of `text`; its end is what lies before the next one.
    let start = |line: &[u8]| line.as_ptr() as usize - text.as_ptr() as usize;
    for (i, line) in lines.iter().enumerate() {
        let next = lines.get(i + 1).map_or(text.len(), |next| start(next));
        let end = &text[start(line) + line.len()..next];
        if sets(line, key) {
            found = true;
            out.extend_from_slice(line_set.as_bytes());
            out.extend_from_slice(if end == b"\r\n" { b"\n" } else { end });
        } else {
            out.extend_from_slice(line);
            out.extend_from_slice(end);
        }
    }
    if !found {
        if out.last().is_some_and(|&b| b != b'\n') {
            out.push(b'\n');
        }
        out.extend_from_slice(line_set.as_bytes());
        out.push(b'\n');
    }
    out
}

/// Whether the proxy reads the one line `line` as setting `key`.
fn sets(line: &[u8], key: &str) -> bool {
    parse_options_ordered(&String::from_utf8_lossy(line))
        .iter()
        .any(|(name, _)| name == key)
}

/// The helper: see the module doc. Arguments after the second are ignored, as in 0.6.0.
pub fn run(args: &[OsString]) -> i32 {
    // An argument that is not UTF-8 is no option and no value.
    let arg = |i: usize| args.get(i).map_or(Some(""), |a| a.to_str());
    let valid = arg(0)
        .zip(arg(1))
        .and_then(|(key, value)| validate(key, value));
    let Some((key, value)) = valid else {
        eprint!("{USAGE}");
        return 2;
    };
    // Held until the rules are loaded: they must be those of the value written last.
    let lock = match super::lock() {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    let paths = AdminPaths::get();
    let path = &paths.options;
    let text = match super::read_private(path, INPUT_LIMIT) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return super::fail("cannot read the settings", &e, path),
    };
    let text = apply(&text, &key, &value);
    if let Err(e) = super::write_atomic(&lock, path, &text, 0o644, Owner::Root) {
        return super::fail("cannot write the settings", &e, path);
    }
    let mut out = Out::stdout();
    out.line(format!("{key} = {value}"));
    let code = match key.as_str() {
        "containers" => reload_routing(&paths),
        _ => 0,
    };
    out.exit_code(code)
}

/// Never asked for: `containers` is refused ([`validate`]).
#[cfg(windows)]
pub(super) fn reload_routing(_: &AdminPaths) -> i32 {
    1
}

/// Loads the rules again ([`firewall_up`]: one transaction, no moment without rules) when
/// ai-dlp-firewall.service is active; does nothing when it is not. 0.6.0 restarted the unit,
/// which removed the rules first.
#[cfg(unix)]
pub(super) fn reload_routing(paths: &AdminPaths) -> i32 {
    let why = match super::unit_state("ai-dlp-firewall.service") {
        Ok(state) if state == "active" => return firewall_up::run(paths),
        Ok(state) if !state.is_empty() => return 0,
        Ok(_) => "systemctl did not say whether routing is on".to_string(),
        Err(why) => why,
    };
    eprintln!("ai-dlp: containers is set, but the routing rules were not loaded again: {why}");
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_as_they_are_written() {
        let written = |k: &str, v: &str| validate(k, v).map(|(_, v)| v);
        assert_eq!(written("scan-memory", "512m").as_deref(), Some("512M"));
        assert_eq!(written("scan-memory", "16g").as_deref(), Some("16G"));
        assert_eq!(written("email-allow", "A.b,C").as_deref(), Some("a.b,c"));
        assert_eq!(written("email-allow", "").as_deref(), Some(""));
        assert_eq!(written("pii-tin", "off").as_deref(), Some("off"));
        for (k, v) in [
            ("keep-requests", "1001"),
            ("keep-requests", "+5"),
            ("keep-requests", "auto"),
            ("scan-memory", "m"),
            ("scan-memory", ""),
            ("scan-memory", "\u{e9}M"),
            ("scan-memory", "1\u{212a}"),
            ("pii-", "on"),
            ("pii-reveal", "on"),
            ("email-allow", "a,"),
        ] {
            assert_eq!(validate(k, v), None, "{k} {v}");
        }
    }

    #[test]
    fn only_the_options_own_lines_change() {
        let after = |text: &[u8]| apply(text, "reveal", "off");
        assert_eq!(after(b""), b"reveal = off\n");
        assert_eq!(after(b"x"), b"x\nreveal = off\n");
        assert_eq!(after(b"\n"), b"\nreveal = off\n");
        assert_eq!(after(b" reveal=on\r\nx\r\n"), b"reveal = off\nx\r\n");
        assert_eq!(after(b"a\0\xff\nreveal ="), b"a\0\xff\nreveal = off");
        assert_eq!(after(b"x\rREVEAL=on\x0cy"), b"x\rreveal = off\x0cy");
        assert_eq!(after(b"revealed = 1\n"), b"revealed = 1\nreveal = off\n");
    }
}
