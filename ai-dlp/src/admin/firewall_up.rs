//! `ai-dlp admin firewall-up`: 0.6.0's linux/firewall-up, which ai-dlp-firewall.service
//! runs. Loads the routing rules, plus the container rules when options.conf turns
//! `containers` on, as one nftables transaction: `nft -f -` with both files on its stdin.
//!
//! - Base rules that cannot be read, or are blank: one line, exit 1, and nft is not run.
//! - Container rules that cannot be read, are blank, or are refused by nft: the base rules load all the same, one
//!   line says so, and the exit code is nft's. A failure here would leave the unit failed
//!   with its rules loaded, and stopping a failed unit does not remove them.
//! - Settings that are there but cannot be read: the base rules are loaded all the same, as
//!   in 0.6.0, and one line says so. No routing at all would send AI traffic unscanned.
//! - The files are root's own, in root's folder, so a link there is followed, as in 0.6.0.
//! - Otherwise nft's exit code; 127 when there is no nft.

use super::{AdminPaths, INPUT_LIMIT};
use proxy::inputs::parse_options_ordered;
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

/// There while the rules that are loaded lack the container rules because nft refused them.
/// In /run: only root can make a file there, and it goes at a reboot, as the rules do.
pub const REFUSED: &str = "/run/ai-dlp-containers-refused";

const NOT_CONTAINERS: &str =
    "ai-dlp: containers are NOT inspected, only this machine's own traffic";

/// The helper: see the module doc.
pub fn run(paths: &AdminPaths) -> i32 {
    const WHAT: &str = "cannot load the routing rules";
    let mut rules = match read_rules(&paths.nft) {
        Ok(rules) => rules,
        Err(why) => {
            eprintln!("ai-dlp: {WHAT}: {why}");
            return 1;
        }
    };
    let containers = match read(&paths.options) {
        Ok(options) => containers_on(&options),
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => {
            let what = "cannot read the settings, containers are not routed";
            super::fail(what, &e, &paths.options);
            false
        }
    };
    let base = rules.clone();
    let mut both = false;
    if containers {
        match read_rules(&paths.nft_containers) {
            Ok(more) => {
                rules.extend(more);
                both = true;
            }
            Err(why) => eprintln!("{NOT_CONTAINERS}: {why}"),
        }
    }
    let Some(nft) = super::system_tool("nft") else {
        eprintln!("ai-dlp: {WHAT}: nft not found");
        return 127;
    };
    let loaded = |rules: &[u8]| match load(&nft, rules) {
        Ok(code) => code,
        Err(e) => super::fail(WHAT, &e, &nft),
    };
    let mut code = loaded(&rules);
    // One transaction: with either file refused, none of it was loaded.
    let refused = both && code != 0;
    if refused {
        code = loaded(&base);
    }
    if code == 0 {
        note_refused(&paths.containers_refused, refused);
        if refused {
            let file = paths.nft_containers.display();
            eprintln!("{NOT_CONTAINERS}: nft refuses the rules in {file} (see above)");
        }
    }
    code
}

/// Leaves, or removes, the file that tells `ai-dlp containers` and `doctor`, which cannot ask
/// nft, that the container rules were refused. Best effort: the rules matter more.
fn note_refused(file: &Path, refused: bool) {
    let _ = std::fs::remove_file(file);
    if refused {
        let mut new = std::fs::OpenOptions::new();
        let _ = new.write(true).create_new(true).mode(0o644).open(file);
    }
}

fn read(path: &Path) -> io::Result<Vec<u8>> {
    super::read_bounded(File::open(path)?, INPUT_LIMIT)
}

/// The rules in `path`; why not, when it cannot be read or has none.
fn read_rules(path: &Path) -> Result<Vec<u8>, String> {
    let rules = read(path).map_err(|e| super::error_text(&e, path))?;
    match has_rules(&rules) {
        true => Ok(rules),
        false => Err(format!("{} has no rules", path.display())),
    }
}

/// Whether an nftables file's `text` has more than blank lines and comments.
pub fn has_rules(text: &[u8]) -> bool {
    text.split(|&b| b == b'\n')
        .map(<[u8]>::trim_ascii)
        .any(|line| !line.is_empty() && !line.starts_with(b"#"))
}

/// Whether options.conf's text `options` has the container rules loaded: `containers` is on
/// as the proxy reads options (the last line, names in any case), and a line says so in the
/// form 0.6.0's helper looks for, so no rules are loaded that it would not have loaded.
pub fn containers_on(options: &[u8]) -> bool {
    let on = parse_options_ordered(&String::from_utf8_lossy(options))
        .iter()
        .any(|(key, value)| {
            key == "containers" && matches!(value.as_str(), "on" | "true" | "yes" | "1")
        });
    on && options.split(|&b| b == b'\n').any(line_says_on)
}

/// `^\s*containers\s*=\s*(on|true|yes|1)\s*(#.*)?$`.
fn line_says_on(line: &[u8]) -> bool {
    let line = line.split(|&b| b == b'#').next().unwrap_or_default();
    let words: Vec<&[u8]> = line.splitn(2, |&b| b == b'=').collect();
    fn trimmed(s: &[u8]) -> &[u8] {
        let blank = |b: &u8| matches!(b, b' ' | b'\t' | b'\r' | 0x0b | 0x0c);
        let start = s.iter().position(|b| !blank(b)).unwrap_or(s.len());
        let end = s.iter().rposition(|b| !blank(b)).map_or(start, |i| i + 1);
        &s[start..end]
    }
    match words[..] {
        [key, value] => {
            trimmed(key) == b"containers"
                && matches!(trimmed(value), b"on" | b"true" | b"yes" | b"1")
        }
        _ => false,
    }
}

/// Runs `nft -f -` on `rules`; its exit code.
fn load(nft: &Path, rules: &[u8]) -> io::Result<i32> {
    let mut child = Command::new(nft)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()?;
    // nft reads all of its input before it does anything. One that ends early says why
    // itself; success without having read everything is not one.
    let fed = child
        .stdin
        .take()
        .map_or(Ok(()), |mut pipe| pipe.write_all(rules));
    let code = super::status_code(child.wait()?);
    match fed {
        Err(e) if code == 0 => Err(e),
        _ => Ok(code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containers_as_the_script_greps_it() {
        for on in [
            "containers = on",
            "a\n containers=1#",
            "containers = yes \r\nb",
        ] {
            assert!(containers_on(on.as_bytes()), "{on:?}");
        }
        for off in [
            "",
            "containers =",
            "containers = # on",
            "containers = on on",
        ] {
            assert!(!containers_on(off.as_bytes()), "{off:?}");
        }
    }
}
