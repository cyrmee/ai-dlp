//! `ai-dlp harvest ...` (linux/ai-dlp `cmd_harvest`): the folders scanned for secret values,
//! listed in harvest.conf; and `ai-dlp harvest-values FILE` (core/aidlp_tool.py
//! `cmd_harvest_values`), the scan itself, which the root helper `admin harvest` runs as the
//! user.

use crate::elevate::{self, Tty};
use crate::out::Out;
use crate::{harvest, py};
use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The first line of a new harvest.conf.
const HEADER: &str =
    "# Folders ai-dlp scans for secret values (.env files, configs), one per line.\n";

/// The unit that scans, and its journal.
const SERVICE: &str = "ai-dlp-harvest.service";
const JOURNAL: &str = "ai-dlp-harvest";

/// `ai-dlp harvest-values`'s flag for the root helper: exit [`NO_LIST`] when there is no
/// list, rather than scan the home folder's two files alone.
pub const NEED_LIST: &str = "--need-list";

/// The exit code for no list under [`NEED_LIST`] (sysexits' EX_NOINPUT; no other error's).
pub const NO_LIST: i32 = 66;

/// The largest harvest.conf read.
const LIST_LIMIT: u64 = 1 << 20;

/// The line on stderr when the walk was cut short: fixed, so the root helper can pass it on.
pub const CUT_NOTE: &str =
    "harvest: too many files and folders: the scan stopped early (list fewer folders)";

/// `ai-dlp harvest [add DIR | remove DIR | now]` with the list `conf`.
pub fn harvest_command(conf: &Path, args: &[OsString]) -> i32 {
    if let Err(e) = make_list(conf) {
        return failed("write", conf, &e);
    }
    let arg = |n: usize| args.get(n).map(OsString::as_os_str).unwrap_or_default();
    match arg(0).as_bytes() {
        b"add" => add_folder(conf, arg(1)),
        b"remove" => remove_folder(conf, arg(1)),
        b"now" => scan_now(),
        b"" => show_folders(conf),
        _ => {
            let mut out = Out::stdout();
            out.write(crate::USAGE);
            out.exit_code(2)
        }
    }
}

/// Makes harvest.conf, with its header line, when it is not a file.
fn make_list(conf: &Path) -> io::Result<()> {
    if let Some(dir) = conf.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if !conf.is_file() {
        std::fs::write(conf, HEADER)?;
    }
    Ok(())
}

fn failed(what: &str, conf: &Path, e: &io::Error) -> i32 {
    eprintln!(
        "ai-dlp: cannot {what} the folder list: {}",
        py::os_error(e, conf)
    );
    1
}

/// grep's lines: without their `\n`, a last one without it too.
fn file_lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split_inclusive(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\n").unwrap_or(line))
}

fn add_folder(conf: &Path, dir: &OsStr) -> i32 {
    let stderr = |parts: [&[u8]; 3]| {
        let _ = io::stderr().write_all(&parts.concat());
        2
    };
    if !Path::new(dir).is_dir() {
        return stderr([b"not a folder: ", dir.as_bytes(), b"\n"]);
    }
    let dir = match std::fs::canonicalize(dir) {
        Ok(dir) => dir,
        Err(_) => return stderr([b"not a folder: ", dir.as_bytes(), b"\n"]),
    };
    // The line must name this folder when it is read back.
    let listed = dir
        .to_str()
        .and_then(|line| harvest::listed_folders(line).ok());
    if listed.is_none_or(|read| read != [dir.as_path()]) {
        let shown = py::repr(crate::admin::py_arg(dir.as_os_str()));
        let why = b" (its path has a #, a line break, a space at its end, or is not UTF-8)\n";
        return stderr([b"ai-dlp: cannot list this folder: ", shown.as_bytes(), why]);
    }
    let dir = dir.as_os_str().as_bytes();
    let text = match std::fs::read(conf) {
        Ok(text) => text,
        Err(e) => return failed("read", conf, &e),
    };
    if !file_lines(&text).any(|line| line == dir) {
        let end: &[u8] = if text.is_empty() || text.ends_with(b"\n") {
            b""
        } else {
            b"\n"
        };
        let line = [end, dir, b"\n"].concat();
        let written = OpenOptions::new()
            .append(true)
            .open(conf)
            .and_then(|mut file| file.write_all(&line));
        if let Err(e) = written {
            return failed("write", conf, &e);
        }
    }
    let mut out = Out::stdout();
    out.line([b"added ", dir].concat());
    out.line("scanning now...");
    out.exit_code(scan_now())
}

fn remove_folder(conf: &Path, dir: &OsStr) -> i32 {
    // What cannot be resolved is "", as in the wrapper: the empty lines go.
    let dir = readlink_f(Path::new(dir), 40).unwrap_or_default();
    let dir = dir.as_os_str().as_bytes();
    let kept = std::fs::read(conf).map(|text| {
        let mut kept = Vec::with_capacity(text.len() + 1);
        for line in file_lines(&text).filter(|line| *line != dir) {
            kept.extend_from_slice(line);
            kept.push(b'\n');
        }
        kept
    });
    let mut tmp = conf.as_os_str().to_os_string();
    tmp.push(".tmp");
    let written = kept.and_then(|kept| {
        std::fs::write(&tmp, kept)?;
        std::fs::rename(&tmp, conf)
    });
    if let Err(e) = written {
        return failed("write", conf, &e);
    }
    let mut out = Out::stdout();
    out.line(
        [
            b"removed ",
            dir,
            b" (its values are dropped at the next scan)",
        ]
        .concat(),
    );
    out.exit_code(0)
}

/// `readlink -f`: the path with every link resolved; its last part need not exist.
fn readlink_f(path: &Path, links: usize) -> Option<PathBuf> {
    if let Ok(path) = std::fs::canonicalize(path) {
        return Some(path);
    }
    let name = path.file_name()?;
    let parent = match path.parent()? {
        p if p.as_os_str().is_empty() => Path::new("."),
        p => p,
    };
    let path = std::fs::canonicalize(parent).ok()?.join(name);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(path),
        // A link to something missing.
        Ok(m) if m.is_symlink() && links > 0 => {
            let target = std::fs::read_link(&path).ok()?;
            readlink_f(&path.parent()?.join(target), links - 1)
        }
        _ => None,
    }
}

/// Starts the scan as root and prints the end of its journal. As in the wrapper, the exit
/// code is that of the journal's lines, whether the scan could be started or not.
fn scan_now() -> i32 {
    let start = ["systemctl", "start", SERVICE].map(OsStr::new);
    let started = elevate::elevate(&start, None, Tty::Stdin);
    if started.is_err() {
        elevate::exit_code(started);
    }
    let (lines, code) = journal(&["-o", "cat", "--no-pager", "-n", "4"], true);
    let mut out = Out::stdout();
    lines.iter().for_each(|line| out.line(line));
    out.exit_code(code)
}

fn show_folders(conf: &Path) -> i32 {
    let text = match std::fs::read(conf) {
        Ok(text) => text,
        Err(e) => return failed("read", conf, &e),
    };
    let mut out = Out::stdout();
    let conf = conf.as_os_str().as_bytes();
    out.line([b"Folders scanned every 15 minutes (", conf, b"):"].concat());
    let mut none = true;
    for line in file_lines(&text) {
        // `^\s*(#|$)`
        let first = line.iter().find(|b| !matches!(b, b' ' | b'\t'..=b'\r'));
        if first.is_some_and(|b| *b != b'#') {
            out.line([b"  ", line].concat());
            none = false;
        }
    }
    if none {
        out.line("  (none: ai-dlp harvest add ~/source)");
    }
    out.line("Last result:");
    let (lines, code) = journal(&["-o", "short", "--no-pager", "-n", "6"], false);
    for line in &lines {
        out.line([b"  ", &line[..]].concat());
    }
    out.exit_code(code)
}

/// `journalctl -u ai-dlp-harvest ARGS | grep -E 'harvest|list'`: the lines, and the exit
/// code bash gives under `pipefail`: grep's 1 when no line matched, else journalctl's.
fn journal(args: &[&str], errors: bool) -> (Vec<Vec<u8>>, i32) {
    let mut cmd = Command::new("journalctl");
    cmd.args(["-u", JOURNAL]).args(args).stdin(Stdio::null());
    cmd.stderr(if errors {
        Stdio::inherit()
    } else {
        Stdio::null()
    });
    let ran = match cmd.output() {
        Ok(ran) => ran,
        Err(e) => {
            if errors {
                eprintln!("ai-dlp: cannot run journalctl: {e}");
            }
            return (Vec::new(), 1);
        }
    };
    let has = |line: &[u8], word: &[u8]| line.windows(word.len()).any(|w| w == word);
    let lines: Vec<Vec<u8>> = file_lines(&ran.stdout)
        .filter(|line| has(line, b"harvest") || has(line, b"list"))
        .map(<[u8]>::to_vec)
        .collect();
    let code = match lines.is_empty() {
        true => 1,
        false => (ran.status.code()).unwrap_or(128 + ran.status.signal().unwrap_or(0)),
    };
    (lines, code)
}

/// `ai-dlp harvest-values [--need-list] FILE`: the values found in the folders `FILE` lists,
/// one per line, on a stdout that is not a terminal; the count on stderr.
pub fn harvest_values(args: &[OsString]) -> i32 {
    let (need, list) = match args {
        [list] => (false, list),
        [flag, list] if flag == NEED_LIST => (true, list),
        _ => {
            eprintln!("usage: ai-dlp harvest-values FILE");
            return 2;
        }
    };
    // SAFETY: isatty only looks at descriptor 1.
    if unsafe { libc::isatty(1) } == 1 {
        eprintln!("Refusing to print secret values to a terminal; pipe into write-list.");
        return 2;
    }
    let list = Path::new(list);
    if need && !list.is_file() {
        return NO_LIST;
    }
    let shown = py::path(list);
    let folders = match read_folder_list(list) {
        Ok(folders) => folders,
        Err(why) => {
            eprintln!("ai-dlp: cannot read the folder list: {shown}: {why}");
            return 1;
        }
    };
    let found = py::expanduser("~").and_then(|home| harvest::harvest(&folders, Path::new(&home)));
    let found = match found {
        Ok(found) => found,
        Err(why) => {
            eprintln!("ai-dlp: cannot scan for values: {why}");
            return 1;
        }
    };
    let count = found.values.len();
    let mut values: Vec<Vec<u8>> = found.values.into_iter().collect();
    values.retain(|v| !v.contains(&b'\n'));
    py::sort(&mut values);
    let mut text = Vec::with_capacity(values.iter().map(|v| v.len() + 1).sum());
    for value in &values {
        text.extend_from_slice(value);
        text.push(b'\n');
    }
    let mut out = Out::stdout();
    out.write(text);
    if found.cut {
        eprintln!("{CUT_NOTE}");
    }
    eprintln!("harvest: {count} value(s) from {} file(s)", found.files);
    out.exit_code(0)
}

/// The folders the file `list` names: none when it is not a file, or cannot be opened.
fn read_folder_list(list: &Path) -> Result<Vec<PathBuf>, String> {
    // A link is fine here (a dotfiles folder); a FIFO is opened without waiting for it.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(list);
    let Ok(file) = file else {
        return Ok(Vec::new());
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Ok(Vec::new());
    }
    let mut text = Vec::new();
    if file.take(LIST_LIMIT + 1).read_to_end(&mut text).is_err() {
        return Ok(Vec::new());
    }
    if text.len() as u64 > LIST_LIMIT {
        return Err(format!("larger than {} MiB", LIST_LIMIT >> 20));
    }
    let text = std::str::from_utf8(&text).map_err(|e| crate::pytoml::utf8_error(&text, &e))?;
    harvest::listed_folders(text)
}
