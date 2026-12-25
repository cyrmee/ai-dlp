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
#[cfg(target_os = "linux")]
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

/// The first line of a new harvest.conf.
const HEADER: &str =
    "# Folders ai-dlp scans for secret values (.env files, configs), one per line.\n";

/// The unit that scans, and its journal.
#[cfg(target_os = "linux")]
const SERVICE: &str = "ai-dlp-harvest.service";
#[cfg(target_os = "linux")]
const JOURNAL: &str = "ai-dlp-harvest";

/// How many of its last lines are read: one run prints up to five, and systemd its own (0.6.0
/// read 4 or 6).
const JOURNAL_LINES: &str = "10";

/// `ai-dlp harvest-values`'s flag for the root helper: exit [`NO_LIST`] when there is no
/// list, rather than scan the home folder's two files alone; 1 when it cannot be read; and
/// end the values, in the order they were found, with the scan's result
/// ([`harvest::result_line`]).
pub const NEED_LIST: &str = "--need-list";

/// The exit code for no list under [`NEED_LIST`] (sysexits' EX_NOINPUT; no other error's).
pub const NO_LIST: i32 = 66;

/// The largest harvest.conf read.
const LIST_LIMIT: u64 = 1 << 20;

/// `ai-dlp harvest [add DIR | remove DIR | now | auto on|off]` with the list `conf`.
pub fn harvest_command(conf: &Path, args: &[OsString]) -> i32 {
    if let Err(e) = make_list(conf) {
        return failed("write", conf, &e);
    }
    let arg = |n: usize| args.get(n).map(OsString::as_os_str).unwrap_or_default();
    match arg(0).as_encoded_bytes() {
        b"add" => add_folder(conf, arg(1)),
        b"remove" => remove_folder(conf, arg(1)),
        b"now" => scan_now(),
        b"auto" => set_auto(conf, arg(1)),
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
        return stderr([b"not a folder: ", dir.as_encoded_bytes(), b"\n"]);
    }
    let dir = match crate::os::resolved(dir.as_ref()) {
        Ok(dir) => dir,
        Err(_) => return stderr([b"not a folder: ", dir.as_encoded_bytes(), b"\n"]),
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
    let dir = dir.as_os_str().as_encoded_bytes();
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

/// `harvest auto on|off`: whether env files and tools' logins are collected by themselves.
fn set_auto(conf: &Path, to: &OsStr) -> i32 {
    let on = match to.as_encoded_bytes() {
        b"on" => true,
        b"off" => false,
        _ => {
            eprintln!("usage: ai-dlp harvest auto on|off");
            return 2;
        }
    };
    let text = match std::fs::read(conf) {
        Ok(text) => text,
        Err(e) => return failed("read", conf, &e),
    };
    let is_off_line = |line: &[u8]| line.trim_ascii() == harvest::OFF_LINE.as_bytes();
    let mut kept: Vec<u8> = Vec::with_capacity(text.len() + 16);
    for line in file_lines(&text).filter(|line| !is_off_line(line)) {
        kept.extend_from_slice(line);
        kept.push(b'\n');
    }
    if !on {
        kept.extend_from_slice(harvest::OFF_LINE.as_bytes());
        kept.push(b'\n');
    }
    if let Err(e) = replace_list(conf, &kept) {
        return failed("write", conf, &e);
    }
    let mut out = Out::stdout();
    out.line(auto_line(on));
    out.exit_code(scan_now())
}

fn auto_line(on: bool) -> &'static str {
    match on {
        true => {
            "Found by itself: env files in your home folder, and the logins of tools such as \
             AWS, GitHub, Docker, npm and Kubernetes (ai-dlp harvest auto off)"
        }
        false => "Env files and tools' logins are not looked for (ai-dlp harvest auto on)",
    }
}

fn remove_folder(conf: &Path, dir: &OsStr) -> i32 {
    let text = match std::fs::read(conf) {
        Ok(text) => text,
        Err(e) => return failed("read", conf, &e),
    };
    // The folder as given, and as the wrapper resolved it (which fails when its parent has
    // gone too).
    let given = Path::new(dir);
    let resolved = readlink_f(given, 40);
    let names = |line: &[u8]| {
        let same = |path: &Path| path == given || resolved.as_deref() == Some(path);
        same(Path::new(&crate::os::from_bytes(line.to_vec())))
            || std::str::from_utf8(line)
                .ok()
                .and_then(|line| harvest::listed_folders(line).ok())
                .is_some_and(|listed| {
                    listed.iter().any(|path| {
                        same(path) || crate::os::resolved(path).is_ok_and(|path| same(&path))
                    })
                })
    };
    let mut kept = Vec::with_capacity(text.len() + 1);
    let mut found = false;
    for line in file_lines(&text) {
        if !dir.is_empty() && names(line) {
            found = true;
            continue;
        }
        kept.extend_from_slice(line);
        kept.push(b'\n');
    }
    let shown = resolved
        .as_deref()
        .unwrap_or(given)
        .as_os_str()
        .as_encoded_bytes();
    if !found {
        let line = [b"not in the list: ", shown, b"\n"].concat();
        let _ = io::stderr().write_all(&line);
        return 1;
    }
    if let Err(e) = replace_list(conf, &kept) {
        return failed("write", conf, &e);
    }
    let mut out = Out::stdout();
    out.line(
        [
            b"removed ",
            shown,
            b" (its values are dropped at the next complete scan)",
        ]
        .concat(),
    );
    if harvest::is_on(&String::from_utf8_lossy(&kept)) {
        // Its env files are still read, when it is in the home folder.
        out.line(auto_line(true));
    }
    out.exit_code(0)
}

/// Replaces harvest.conf, or the file it links to (a dotfiles folder), keeping its mode.
fn replace_list(conf: &Path, text: &[u8]) -> io::Result<()> {
    let file = std::fs::canonicalize(conf)?;
    let mut tmp = file.as_os_str().to_os_string();
    tmp.push(".tmp");
    let mode = std::fs::metadata(&file)?.permissions();
    std::fs::write(&tmp, text)?;
    std::fs::set_permissions(&tmp, mode)?;
    std::fs::rename(&tmp, &file)
}

/// `readlink -f`: the path with every link resolved; its last part need not exist.
fn readlink_f(path: &Path, links: usize) -> Option<PathBuf> {
    if let Ok(path) = crate::os::resolved(path) {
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
#[cfg(not(target_os = "linux"))]
fn scan_now() -> i32 {
    // The helper says itself how it went.
    let helper = if cfg!(windows) {
        "harvest-now"
    } else {
        "harvest"
    };
    let argv = elevate::admin_argv(helper, &[]);
    let argv: Vec<_> = argv.iter().map(OsString::as_os_str).collect();
    elevate::exit_code(elevate::elevate(&argv, None, Tty::Stdin))
}

#[cfg(target_os = "linux")]
fn scan_now() -> i32 {
    let start = ["systemctl", "start", SERVICE].map(OsStr::new);
    let started = elevate::elevate(&start, None, Tty::Stdin);
    if started.is_err() {
        elevate::exit_code(started);
    }
    let (lines, code) = journal(&["-o", "cat", "--no-pager", "-n", JOURNAL_LINES], true);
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
    let conf = conf.as_os_str().as_encoded_bytes();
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
    out.line(auto_line(harvest::is_on(&String::from_utf8_lossy(&text))));
    // Why the scan is not complete, with the paths the journal does not name.
    let folders = std::str::from_utf8(&text).ok();
    let folders = folders.and_then(|text| harvest::listed_folders(text).ok());
    for folder in folders.unwrap_or_default() {
        let why = match std::fs::read_dir(&folder) {
            Err(e) => Some(py::os_error(&e, &folder)),
            Ok(mut entries) => entries.next().is_none().then(|| {
                let shown = py::repr(crate::admin::py_arg(folder.as_os_str()));
                format!("it is empty (a disk that is not mounted?): {shown}")
            }),
        };
        if let Some(why) = why {
            eprintln!("ai-dlp: cannot scan a folder, so no value is taken off the list: {why}");
        }
    }
    out.line("Last result:");
    let (lines, code) = journal(&["-o", "short", "--no-pager", "-n", JOURNAL_LINES], false);
    for line in &lines {
        out.line([b"  ", &line[..]].concat());
    }
    out.exit_code(code)
}

/// The last lines of the log its service writes (macos/dev.ai-dlp.harvest.plist).
#[cfg(not(target_os = "linux"))]
fn journal(_: &[&str], _: bool) -> (Vec<Vec<u8>>, i32) {
    let log = std::fs::read(if cfg!(windows) {
        r"C:\ProgramData\ai-dlp\logs\harvest.log"
    } else {
        "/var/log/ai-dlp-harvest.log"
    })
    .unwrap_or_default();
    let lines: Vec<Vec<u8>> = file_lines(&log).map(<[u8]>::to_vec).collect();
    let last = lines[lines.len().saturating_sub(5)..].to_vec();
    let code = i32::from(last.is_empty());
    (last, code)
}

/// `journalctl -u ai-dlp-harvest ARGS | grep -E 'harvest|list'`: the lines, and the exit
/// code bash gives under `pipefail`: grep's 1 when no line matched, else journalctl's.
#[cfg(target_os = "linux")]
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
    if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        eprintln!("Refusing to print secret values to a terminal; pipe into write-list.");
        return 2;
    }
    let list = Path::new(list);
    let shown = py::path(list);
    let (folders, auto) = match read_folder_list(list) {
        Ok(listed) => listed,
        Err(NoFolders::NoList) if need => return NO_LIST,
        // 0.6.0 then reads the home folder's two files alone.
        Err(NoFolders::NoList) => (Vec::new(), false),
        Err(NoFolders::Unreadable(_)) if !need => (Vec::new(), false),
        Err(NoFolders::Unreadable(why) | NoFolders::Bad(why)) => {
            eprintln!("ai-dlp: cannot read the folder list: {shown}: {why}");
            return 1;
        }
    };
    let home = match py::expanduser("~") {
        Ok(home) => home,
        Err(why) => {
            eprintln!("ai-dlp: cannot scan for values: {why}");
            return 1;
        }
    };
    let found = harvest::harvest_folders(&folders, Path::new(&home), auto);
    let count = found.values.len();
    let mut values = found.values;
    values.retain(|v| !v.contains(&b'\n'));
    if !need {
        py::sort(&mut values);
    }
    let mut text = Vec::with_capacity(values.iter().map(|v| v.len() + 1).sum());
    for value in &values {
        text.extend_from_slice(value);
        text.push(b'\n');
    }
    if need {
        text.extend(harvest::result_line(&found.gaps, found.folders).as_bytes());
    }
    let mut out = Out::stdout();
    out.write(text);
    // The paths are for the user who runs this by hand; the root helper's child names none.
    if !need {
        for (gap, path) in &found.places {
            let shown = py::repr(crate::admin::py_arg(path.as_os_str()));
            let why = harvest::gap_words(&std::collections::BTreeSet::from([*gap]));
            eprintln!("harvest: {why}: {shown}");
        }
    }
    if !need && !found.gaps.is_empty() {
        let why = harvest::gap_words(&found.gaps);
        eprintln!("harvest: the scan is not complete ({why})");
    }
    eprintln!("harvest: {count} value(s) from {} file(s)", found.files);
    out.exit_code(0)
}

/// Why [`read_folder_list`] gives no folders.
enum NoFolders {
    /// There is no such file (or something else is in its place).
    NoList,
    /// It is there and cannot be read.
    Unreadable(String),
    /// It was read, and is no list.
    Bad(String),
}

/// The folders the file `list` names, and whether it leaves `harvest auto` on.
fn read_folder_list(list: &Path) -> Result<(Vec<PathBuf>, bool), NoFolders> {
    let unreadable = |e: io::Error| match e.raw_os_error() {
        _ if crate::os::no_file(&e) => NoFolders::NoList,
        _ => NoFolders::Unreadable(py::strerror(e.raw_os_error().unwrap_or(libc::EIO))),
    };
    // A link is fine here (a dotfiles folder); a FIFO is not opened, nor waited for.
    if !std::fs::metadata(list).map_err(unreadable)?.is_file() {
        return Err(NoFolders::NoList);
    }
    let file = crate::os::reading(&mut OpenOptions::new(), true)
        .open(list)
        .map_err(unreadable)?;
    let mut text = Vec::new();
    file.take(LIST_LIMIT + 1)
        .read_to_end(&mut text)
        .map_err(unreadable)?;
    if text.len() as u64 > LIST_LIMIT {
        let why = format!("larger than {} MiB", LIST_LIMIT >> 20);
        return Err(NoFolders::Bad(why));
    }
    let text = std::str::from_utf8(&text)
        .map_err(|e| NoFolders::Bad(crate::pytoml::utf8_error(&text, &e)))?;
    let folders = harvest::listed_folders(text).map_err(NoFolders::Bad)?;
    Ok((folders, harvest::is_on(text)))
}
