//! `ai-dlp add-secrets [--pgpass] [--pass] [ENV_FILE...]`: 0.6.0's linux/ai-dlp-secrets.
//! Collects secret values and adds them to the exact-match list through the root helper
//! `admin merge-secrets`.
//!
//! - The values: every KEY=VALUE of the files, the last field of ~/.pgpass's lines, the
//!   first line of each entry of the pass store, and stdin's lines when it is not a
//!   terminal (then it counts as a source, even when empty). No source: the help, exit 2.
//! - They are kept as the bytes they came as, once each, from [`MIN_LEN`] characters, in the
//!   order Python sorts them, and go to the helper on its stdin and nowhere else: never in
//!   an argument, a file, an output or an error. Only counts are printed.
//! - sudo when stdout is a terminal, else pkexec.
//!
//! Where 0.6.0 stopped with a traceback (a file it cannot read, no `pass`, a helper that
//! fails), one line `ai-dlp: ...` on stderr, and the same exit 1. Each source is read up to
//! [`INPUT_LIMIT`], the most the helper takes.

use crate::admin::merge_secrets::MIN_LEN;
use crate::admin::{INPUT_LIMIT, error_text, read_bounded};
use crate::elevate::{self, Tty};
use crate::out::Out;
use crate::py;
use aidlp_scan::extract::py_strip;
use proxy::pytext::py_splitlines;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// 0.6.0's docstring, printed with one more newline.
const HELP: &str = "\
Collect secret values and add them to ai-dlp's exact-match list.

Usage:
  ai-dlp-secrets [--pgpass] [--pass] [ENV_FILE ...]
  some-command | ai-dlp-secrets            # one secret per line on stdin

  ENV_FILE   KEY=VALUE files (.env style); every value is added
  --pgpass   password field of every line in ~/.pgpass
  --pass     first line of every entry in your `pass` store (gpg will ask to unlock)

Values shorter than 4 characters are skipped. Nothing is printed except counts.
The list is merged into /etc/ai-dlp/secrets.txt (readable only by root and the
proxy), using sudo in a terminal or pkexec otherwise.
";

/// The command: see the module doc.
pub fn run(args: &[OsString]) -> i32 {
    let mut out = Out::stdout();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        out.line(HELP);
        return out.exit_code(0);
    }
    let values = match gather(args) {
        Ok(Some(values)) => values,
        Ok(None) => {
            out.line(HELP);
            return out.exit_code(2);
        }
        Err(why) => {
            eprintln!("ai-dlp: cannot read the values: {why}");
            return 1;
        }
    };
    let distinct: HashSet<Vec<u8>> = values.into_iter().filter(|v| !v.is_empty()).collect();
    let (mut kept, short): (Vec<_>, Vec<_>) = distinct
        .into_iter()
        .partition(|v| py::raw_len(v) >= MIN_LEN);
    if kept.is_empty() {
        out.line(format!(
            "No values of {MIN_LEN}+ characters found; nothing to add."
        ));
        return out.exit_code(0);
    }
    py::sort(&mut kept);
    let mut data = kept.join(&b'\n');
    data.push(b'\n');
    if let Err(why) = hand_over(&data) {
        eprintln!("ai-dlp: cannot add the values: {why}");
        return 1;
    }
    let skipped = match short.len() {
        0 => String::new(),
        n => format!(" ({n} shorter than {MIN_LEN} chars skipped)"),
    };
    out.line(format!(
        "Added {} value(s) to the ai-dlp secret list{skipped}.",
        kept.len()
    ));
    out.exit_code(0)
}

/// The values of every source `args` name and of stdin, as they come; None when there is no
/// source. An error names a file or a program, never what it holds.
fn gather(args: &[OsString]) -> Result<Option<Vec<Vec<u8>>>, String> {
    let mut values = Vec::new();
    let mut sources = 0;
    for arg in args {
        if arg == "--pgpass" {
            let file = home()?.join(".pgpass");
            if !file.exists() {
                continue;
            }
            pgpass_values(&read_file(&file)?, &mut values);
        } else if arg == "--pass" {
            pass_values(&mut values)?;
        } else {
            env_values(&read_file(&user_path(arg)?)?, &mut values);
        }
        sources += 1;
    }
    // SAFETY: isatty only looks at descriptor 0.
    if unsafe { libc::isatty(0) } != 1 {
        let text = read_bounded(io::stdin().lock(), INPUT_LIMIT).map_err(|e| e.to_string())?;
        values.extend(py_splitlines(&text).into_iter().map(<[u8]>::to_vec));
        sources += 1;
    }
    Ok((sources > 0).then_some(values))
}

/// Feeds `data` to the root helper, which must end with exit 0.
fn hand_over(data: &[u8]) -> Result<(), String> {
    let argv = elevate::admin_argv("merge-secrets", &[]);
    let argv: Vec<&OsStr> = argv.iter().map(OsString::as_os_str).collect();
    let status = elevate::elevate(&argv, Some(data), Tty::Stdout).map_err(|e| e.to_string())?;
    if status.success() {
        return Ok(());
    }
    Err(match (status.code(), status.signal()) {
        (Some(code), _) => format!("the root helper ended with exit code {code}"),
        (None, signal) => format!(
            "the root helper was ended by signal {}",
            signal.unwrap_or(0)
        ),
    })
}

/// The value of each `KEY=VALUE` line of `text`: after the first `=`, without the blanks
/// and one pair of matching quotes around it. Blank lines, `#` comments and lines without
/// `=` have none.
fn env_values(text: &[u8], values: &mut Vec<Vec<u8>>) {
    for line in py_splitlines(text) {
        let line = py_strip(line);
        if line.starts_with(b"#") {
            continue;
        }
        let line = line.strip_prefix(b"export ").unwrap_or(line);
        let Some(at) = line.iter().position(|&b| b == b'=') else {
            continue;
        };
        let value = match py_strip(&line[at + 1..]) {
            [b'"', inner @ .., b'"'] | [b'\'', inner @ .., b'\''] => inner,
            value => value,
        };
        values.push(value.to_vec());
    }
}

/// The fifth field of each line of a .pgpass `text` (`host:port:database:user:` and the
/// rest of the line), where `\` keeps the next character as it is. `#` lines and lines with
/// fewer fields have none.
fn pgpass_values(text: &[u8], values: &mut Vec<Vec<u8>>) {
    for line in py_splitlines(text) {
        if line.starts_with(b"#") {
            continue;
        }
        let (mut fields, mut field, mut escaped) = (0, Vec::new(), false);
        for &b in line {
            if !escaped && b == b'\\' {
                escaped = true;
            } else if !escaped && b == b':' && fields < 4 {
                fields += 1;
                field.clear();
            } else {
                field.push(b);
                escaped = false;
            }
        }
        if fields == 4 {
            values.push(field);
        }
    }
}

/// The first line `pass show` prints for each entry of the store (`PASSWORD_STORE_DIR`,
/// default ~/.password-store). One it cannot show is named on stderr and skipped. pass
/// keeps this process's stdin and terminal: gpg may ask there.
fn pass_values(values: &mut Vec<Vec<u8>>) -> Result<(), String> {
    let store = match crate::env::var("PASSWORD_STORE_DIR") {
        Some(dir) => py::pathlib(Path::new(&dir)),
        None => home()?.join(".password-store"),
    };
    let entries = store_entries(&store);
    if entries.is_empty() {
        return Ok(());
    }
    let not_run = |e: &io::Error| py::os_error(e, Path::new("pass"));
    let pass = crate::run::which_on_path("pass")
        .ok_or_else(|| not_run(&io::Error::from_raw_os_error(libc::ENOENT)))?;
    for name in entries {
        let shown = Command::new(&pass)
            .arg("show")
            .arg(OsStr::from_bytes(&name))
            .stdin(Stdio::inherit())
            .output()
            .map_err(|e| not_run(&e))?;
        match py_splitlines(&shown.stdout).first() {
            Some(first) if shown.status.success() => values.push(first.to_vec()),
            _ => {
                let mut line = b"  skipped pass entry (could not decrypt): ".to_vec();
                line.extend(py::backslashreplace(&name));
                line.push(b'\n');
                let _ = io::stderr().write_all(&line);
            }
        }
    }
    Ok(())
}

/// The entries of the pass store: the paths under it that end in `.gpg`, without that,
/// sorted part by part as Python sorts paths. Folders behind links, and folders that cannot
/// be read, are not looked into (`Path.rglob`).
fn store_entries(store: &Path) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    let mut folders = vec![PathBuf::new()];
    while let Some(folder) = folders.pop() {
        let Ok(listing) = std::fs::read_dir(store.join(&folder)) else {
            continue;
        };
        for entry in listing.flatten() {
            let path = folder.join(entry.file_name());
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                folders.push(path.clone());
            }
            let path = path.into_os_string().into_vec();
            if path.ends_with(b".gpg") {
                found.push(path);
            }
        }
    }
    found.sort_by_cached_key(|path| {
        path.split(|&b| b == b'/')
            .map(py::code_points)
            .collect::<Vec<_>>()
    });
    for path in &mut found {
        path.truncate(path.len() - b".gpg".len());
    }
    found
}

/// `Path.home()`.
fn home() -> Result<PathBuf, String> {
    py::expanduser("~").map(PathBuf::from)
}

/// `Path(arg).expanduser()`, whatever bytes follow the `~name`.
fn user_path(arg: &OsStr) -> Result<PathBuf, String> {
    let path = py::pathlib(Path::new(arg));
    let raw = path.as_os_str().as_bytes();
    if !raw.starts_with(b"~") {
        return Ok(path);
    }
    let end = raw.iter().position(|&b| b == b'/').unwrap_or(raw.len());
    let home = PathBuf::from(py::expanduser(&String::from_utf8_lossy(&raw[..end]))?);
    Ok(match raw.get(end + 1..) {
        Some(rest) => home.join(OsStr::from_bytes(rest)),
        None => home,
    })
}

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    File::open(path)
        .and_then(|file| read_bounded(file, INPUT_LIMIT))
        .map_err(|e| match e.raw_os_error() {
            Some(_) => error_text(&e, path),
            None => format!("{}: {e}", py::path(path)),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lone_quote_is_a_value() {
        let mut values = Vec::new();
        env_values(b"A=\"\nB=''\nC='\"\nexport D = x y ", &mut values);
        assert_eq!(values, [&b"\""[..], b"", b"'\"", b"x y"]);
    }

    #[test]
    fn five_fields_and_escapes() {
        let mut values = Vec::new();
        pgpass_values(
            b"a\\:b:1:d:u:x:y\\\\\\:\\\na:1:d:u\n#:::::\n::::\n",
            &mut values,
        );
        assert_eq!(values, [&b"x:y\\:"[..], b""]);
    }
}
