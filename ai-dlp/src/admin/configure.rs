//! `ai-dlp admin configure`: several settings at once, for the desktop app (app/), so that
//! saving them asks for the password once. The changes come on stdin, one after another:
//!
//! ```text
//! option KEY VALUE           as `set-option` takes them
//! unallow FINGERPRINT        takes a line out of allow.txt
//! forget LENGTH              values, one per line, to take off secrets.txt
//! domains LENGTH             the new domains.txt
//! rules LENGTH               the new gitleaks.toml
//! ```
//!
//! LENGTH bytes and a newline follow the last three.
//!
//! - Everything is read and checked first: one change that is not valid, and nothing is
//!   written (exit 2, one line on stderr, which never holds a value).
//! - Each file is then replaced whole, under the helpers' lock. When one cannot be written
//!   the ones before it stay written (exit 1).
//! - `containers` loads the routing rules again, as `set-option` does. `domains` renews the
//!   CA, as `renew-ca` does, whether or not the list differs: so it also finishes a renewal
//!   that failed.

#[cfg(target_os = "linux")]
use super::renew_ca;
use super::set_option::{apply, reload_routing, validate};
use super::{AdminPaths, INPUT_LIMIT, Lock, Owner, fail};
use crate::commands::config::{Level, rules_problems};
use crate::out::Out;
use proxy::domains::Lists;
use proxy::pytext::first_word;
use std::collections::HashSet;
use std::io;
use std::path::Path;

#[derive(Debug, Default, PartialEq)]
struct Changes {
    options: Vec<(String, String)>,
    unallow: Vec<String>,
    forget: HashSet<Vec<u8>>,
    domains: Option<Vec<u8>>,
    rules: Option<Vec<u8>>,
}

/// The helper: see the module doc.
pub fn run(paths: &AdminPaths) -> i32 {
    let input = match super::read_bounded(io::stdin().lock(), INPUT_LIMIT) {
        Ok(input) => input,
        Err(e) => {
            eprintln!("ai-dlp: cannot read the changes: {e}; nothing was written");
            return 1;
        }
    };
    let changes = parse(&input).and_then(|changes| {
        check(&changes, paths)?;
        Ok(changes)
    });
    let changes = match changes {
        Ok(changes) => changes,
        Err(why) => {
            eprintln!("ai-dlp: {why}; nothing was written");
            return 2;
        }
    };
    if let Err(code) = write(&changes, paths) {
        return code;
    }
    // Valid TOML can still be more than the built-in scanner knows; gitleaks may know it.
    if let Some(Err(why)) = changes
        .rules
        .as_ref()
        .map(|rules| aidlp_scan::leaks::Rules::read(Some(&String::from_utf8_lossy(rules))))
    {
        eprintln!(
            "ai-dlp: the built-in scanner cannot use these rules, so the gitleaks program must \
             be installed: {why}"
        );
    }
    let mut out = Out::stdout();
    out.line("saved");
    let mut code = out.exit_code(0);
    if changes.options.iter().any(|(key, _)| key == "containers") {
        // It loads the rules of the file as it is now, so the lock is needed again.
        code = match super::lock() {
            Ok(_lock) => reload_routing(paths),
            Err(code) => code,
        };
    }
    if changes.domains.is_some() {
        #[cfg(target_os = "macos")]
        let renewed = crate::macos::renew_ca();
        #[cfg(target_os = "linux")]
        let renewed = renew_ca::run();
        #[cfg(windows)]
        let renewed = crate::windows::renew_ca();
        if renewed != 0 {
            eprintln!(
                "ai-dlp: the domain list was saved, but the certificate was not renewed for it"
            );
            code = renewed;
        }
    }
    code
}

fn parse(mut input: &[u8]) -> Result<Changes, String> {
    let mut changes = Changes::default();
    while !input.is_empty() {
        let end = input.iter().position(|&b| b == b'\n');
        let end = end.ok_or("the changes are cut short")?;
        let line = std::str::from_utf8(&input[..end]).map_err(|_| "a change is not text")?;
        input = &input[end + 1..];
        let (what, rest) = line.split_once(' ').unwrap_or((line, ""));
        match what {
            "option" => {
                let (key, value) = rest.split_once(' ').unwrap_or((rest, ""));
                let option = validate(key, value).ok_or("an option or its value is not valid")?;
                changes.options.push(option);
            }
            "unallow" => {
                if rest.len() != 64 || !rest.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("not a fingerprint".into());
                }
                changes.unallow.push(rest.to_ascii_lowercase());
            }
            "forget" => {
                let values = block(&mut input, rest)?;
                let values = values.split(|&b| b == b'\n').filter(|v| !v.is_empty());
                changes.forget.extend(values.map(<[u8]>::to_vec));
            }
            "domains" => changes.domains = Some(block(&mut input, rest)?.to_vec()),
            "rules" => changes.rules = Some(block(&mut input, rest)?.to_vec()),
            _ => return Err("an unknown change".into()),
        }
    }
    Ok(changes)
}

/// Takes `length` bytes and the newline after them off `input`.
fn block<'a>(input: &mut &'a [u8], length: &str) -> Result<&'a [u8], String> {
    let length: usize = length.parse().map_err(|_| "a length is not a number")?;
    if input.len() <= length || input[length] != b'\n' {
        return Err("the changes are cut short".into());
    }
    let (data, rest) = input.split_at(length);
    *input = &rest[1..];
    Ok(data)
}

/// Refuses a domain list or rules that would leave traffic without the scan asked for.
fn check(changes: &Changes, paths: &AdminPaths) -> Result<(), String> {
    if let Some(domains) = &changes.domains {
        let text = std::str::from_utf8(domains).map_err(|_| "the domain list is not text")?;
        let mut bad = None;
        let lists = Lists::parse(text, |entry, _| {
            bad.get_or_insert_with(|| entry.chars().take(80).collect::<String>());
        });
        if let Some(bad) = bad {
            return Err(format!("not a domain name: {bad:?}"));
        }
        if lists.inspect.is_empty() {
            return Err("the domain list has no inspected domain".into());
        }
    }
    if let Some(rules) = &changes.rules {
        let mut problems = Vec::new();
        rules_problems(
            &paths.config_dir.join(RULES),
            Ok(rules.clone()),
            &mut problems,
        );
        if let Some((_, why)) = problems
            .into_iter()
            .find(|(level, _)| *level == Level::Fail)
        {
            return Err(why);
        }
    }
    Ok(())
}

const RULES: &str = "gitleaks.toml";

/// Beside the rules once the user has changed them: the installers then leave them as they are.
const OWN_RULES: &str = "gitleaks.own";

const OWN_RULES_TEXT: &[u8] =
    b"gitleaks.toml was changed in the desktop app: an update of ai-dlp keeps it.\n\
      Delete this file to get the rules of the next version again.\n";

/// Writes every file that changes; or says why not, and gives the exit code.
fn write(changes: &Changes, paths: &AdminPaths) -> Result<(), i32> {
    let lock = &super::lock()?;
    if !changes.options.is_empty() {
        replace(lock, &paths.options, 0o644, Owner::Root, |text| {
            changes
                .options
                .iter()
                .fold(text, |text, (key, value)| apply(&text, key, value))
        })?;
    }
    if !changes.unallow.is_empty() {
        replace(lock, &paths.allow, 0o644, Owner::Keep, |text| {
            without(&text, |line| {
                std::str::from_utf8(line)
                    .ok()
                    .and_then(first_word)
                    .is_some_and(|fp| changes.unallow.contains(&fp.to_ascii_lowercase()))
            })
        })?;
    }
    if !changes.forget.is_empty() {
        let group = Owner::RootGroup(super::ACCOUNT);
        replace(lock, &paths.secrets, 0o640, group, |text| {
            without(&text, |line| changes.forget.contains(line))
        })?;
    }
    if let Some(domains) = &changes.domains {
        replace(lock, &paths.domains, 0o644, Owner::Root, |_| {
            domains.clone()
        })?;
    }
    if let Some(rules) = &changes.rules {
        let file = paths.config_dir.join(RULES);
        let own = paths.config_dir.join(OWN_RULES);
        replace(lock, &own, 0o644, Owner::Root, |_| OWN_RULES_TEXT.to_vec())?;
        replace(lock, &file, 0o644, Owner::Root, |_| rules.clone())?;
    }
    Ok(())
}

/// `text` without the lines that `gone` names.
fn without(text: &[u8], gone: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    text.split_inclusive(|&b| b == b'\n')
        .filter(|line| !gone(line.strip_suffix(b"\n").unwrap_or(line)))
        .collect::<Vec<_>>()
        .concat()
}

fn replace(
    lock: &Lock,
    file: &Path,
    mode: u32,
    owner: Owner,
    change: impl FnOnce(Vec<u8>) -> Vec<u8>,
) -> Result<(), i32> {
    let text = match super::read_private(file, INPUT_LIMIT) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(fail("cannot read the settings", &e, file)),
    };
    super::write_atomic(lock, file, &change(text), mode, owner)
        .map_err(|e| fail("cannot write the settings", &e, file))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_are_read_whole_or_not_at_all() {
        let fp = "aB".repeat(32);
        let text = format!(
            "option reveal on\noption email-allow \nunallow {fp}\nforget 9\none\n\ntwo\n\ndomains 6\na.b\nc\n\nrules 0\n\n"
        );
        let changes = parse(text.as_bytes()).unwrap();
        assert_eq!(changes.options[0], ("reveal".into(), "on".into()));
        assert_eq!(changes.options[1], ("email-allow".into(), "".into()));
        assert_eq!(changes.unallow, ["ab".repeat(32)]);
        let forget: HashSet<Vec<u8>> = [b"one".to_vec(), b"two".to_vec()].into();
        assert_eq!(changes.forget, forget);
        assert_eq!(changes.domains.as_deref(), Some(&b"a.b\nc\n"[..]));
        assert_eq!(changes.rules.as_deref(), Some(&b""[..]));
        for bad in [
            "option reveal maybe\n",
            "option bogus on\n",
            "option reveal on",
            "unallow ab\n",
            "domains 5\nabc\n",
            "domains 3\nabcd\n",
            "domains 3\nabc",
            "domains -1\n\n",
            "domains 18446744073709551615\n\n",
            "bogus\n",
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }
}
