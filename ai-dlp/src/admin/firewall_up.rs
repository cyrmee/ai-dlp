//! `ai-dlp admin firewall-up`: 0.6.0's linux/firewall-up, which ai-dlp-firewall.service
//! runs. Loads the routing rules, plus the container rules when options.conf turns
//! `containers` on, as one nftables transaction: `nft -f -` with both files on its stdin.
//!
//! - A rules file that cannot be read: one line, exit 1, and nft is not run (0.6.0 fed nft
//!   what it had).
//! - Settings that are there but cannot be read: the base rules are loaded all the same, as
//!   in 0.6.0, and one line says so. No routing at all would send AI traffic unscanned.
//! - The files are root's own, in root's folder, so a link there is followed, as in 0.6.0.
//! - Otherwise nft's exit code; 127 when there is no nft.

use super::set_option::{is_blank, value_part};
use super::{AdminPaths, INPUT_LIMIT};
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

/// The helper: see the module doc.
pub fn run(paths: &AdminPaths) -> i32 {
    let mut files = vec![&paths.nft];
    match read(&paths.options) {
        Ok(options) if containers_on(&options) => files.push(&paths.nft_containers),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            super::fail(
                "cannot read the settings, containers are not routed",
                &e,
                &paths.options,
            );
        }
    }
    let mut rules = Vec::new();
    for file in files {
        match read(file) {
            Ok(text) => rules.extend(text),
            Err(e) => return super::fail("cannot read the routing rules", &e, file),
        }
    }
    const WHAT: &str = "cannot load the routing rules";
    let Some(nft) = super::system_tool("nft") else {
        eprintln!("ai-dlp: {WHAT}: nft not found");
        return 127;
    };
    match load(&nft, &rules) {
        Ok(code) => code,
        Err(e) => super::fail(WHAT, &e, &nft),
    }
}

fn read(path: &Path) -> io::Result<Vec<u8>> {
    super::read_bounded(File::open(path)?, INPUT_LIMIT)
}

/// Whether a line of `options` matches
/// `^\s*containers\s*=\s*(on|true|yes|1)\s*(#.*)?$` (one line that does is enough).
fn containers_on(options: &[u8]) -> bool {
    options.split(|&b| b == b'\n').any(|line| {
        let Some(value) = value_part(line, "containers") else {
            return false;
        };
        let value = value.split(|&b| b == b'#').next().unwrap_or_default();
        let start = value.iter().position(|&b| !is_blank(b)).unwrap_or(0);
        let end = value
            .iter()
            .rposition(|&b| !is_blank(b))
            .map_or(0, |i| i + 1);
        matches!(&value[start.min(end)..end], b"on" | b"true" | b"yes" | b"1")
    })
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
