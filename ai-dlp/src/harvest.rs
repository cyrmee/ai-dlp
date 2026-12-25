//! Finding secret values in the user's folders, as 0.6.0's tool does (core/aidlp_tool.py
//! `harvest_text`, `harvest_folders`, `harvest`): `ai-dlp harvest-values` runs it as the
//! user, and `ai-dlp admin harvest` puts what it prints in the proxy's list.
//!
//! - [`harvest_text`]: the values in one file's text.
//! - [`harvest_folders`]: the values in every matching file under some folders, `~/.pgpass` and
//!   `~/.netrc`. No link is followed below a listed folder, only regular files are opened
//!   (a FIFO or a device never is), and everything is bounded: the depth, the files, the
//!   entries looked at ([`MAX_ENTRIES`]) and the values ([`FILE_VALUES`], [`MAX_VALUE`],
//!   [`MAX_BYTES`]). What was not looked at, or left out, is told as a [`Gap`].
//! - `auto` (src/harvest/auto.rs): the env files of the whole home folder, and the files tools
//!   keep their logins in, without a folder being listed.
//! - [`lines`]: Python's `splitlines()` of a list of any size, without a table of its lines.
//!
//! Values are secrets: nothing here prints one or puts one in an error, and [`Harvest`] has
//! no `Debug`.

use crate::admin::merge_secrets::MIN_LEN;
use aidlp_scan::json::{self, Node};
use aidlp_scan::pyre::Rx;
use aidlp_scan::text::{decode_surrogateescape, py_chars, py_len, py_utf8};
use proxy::pytext::{py_splitlines, py_splitlines_str, py_strip};
use std::collections::{BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

mod auto;
pub use auto::{OFF_LINE, is_on};

/// The largest file read (`HARVEST_MAX_FILE`).
const MAX_FILE: u64 = 256 << 10;

/// The most files read (`HARVEST_MAX_FILES`).
const MAX_FILES: usize = 20_000;

/// How far below a listed folder files are looked for (`HARVEST_MAX_DEPTH`).
const MAX_DEPTH: usize = 8;

/// The most values the proxy's list holds (`HARVEST_MAX_VALUES`).
pub const MAX_VALUES: usize = 20_000;

/// The most folder entries looked at, over all folders (0.6.0 had no bound).
const MAX_ENTRIES: usize = 4_000_000;

/// The most values taken from one file, the first ones in it (0.6.0 had no bound), so one
/// file cannot fill the list.
const FILE_VALUES: usize = 1_000;

/// The longest value, in bytes (0.6.0 had no bound): the proxy looks for each one in every
/// request.
pub const MAX_VALUE: usize = 16 << 10;

/// No more files are read once the values take this many bytes, a line each.
const MAX_BYTES: usize = 32 << 20;

/// Why a scan is not complete: something was not looked at, or was left out. Values it did
/// not find may still be there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Gap {
    Folder,
    /// A listed folder with nothing in it: a disk that is not mounted looks so.
    Empty,
    /// Fewer listed folders gave values than before: told by the root helper, not the scan.
    Gave,
    File,
    Size,
    Walk,
    FileValues,
    Long,
}

impl Gap {
    /// Every gap, with its letter in the child's result line and its words.
    const ALL: &[(Gap, u8, &str)] = &[
        (Gap::Folder, b'd', "a folder is missing or cannot be read"),
        (Gap::Empty, b'e', "a listed folder is empty"),
        (
            Gap::Gave,
            b'g',
            "a listed folder that gave values gives none now",
        ),
        (Gap::File, b'f', "a file cannot be read"),
        (Gap::Size, b's', "a settings file is over 256 KiB"),
        (Gap::Walk, b'w', "too many files, folders or values"),
        (Gap::FileValues, b'n', "a file has over 1000 values"),
        (Gap::Long, b'l', "a value is over 16 KiB"),
    ];
}

/// The words for `gaps`: fixed text.
pub fn gap_words(gaps: &BTreeSet<Gap>) -> String {
    let words = Gap::ALL.iter().filter(|(gap, ..)| gaps.contains(gap));
    words
        .map(|(.., words)| *words)
        .collect::<Vec<_>>()
        .join("; ")
}

/// The letters of `gaps`.
fn gap_letters(gaps: &BTreeSet<Gap>) -> String {
    let letters = Gap::ALL.iter().filter(|(gap, ..)| gaps.contains(gap));
    letters.map(|(_, letter, _)| *letter as char).collect()
}

/// The gaps of `letters`; None when one is no gap's.
fn gaps_of(letters: &str) -> Option<BTreeSet<Gap>> {
    let gap = |letter: u8| Gap::ALL.iter().find(|(_, l, _)| *l == letter);
    letters
        .bytes()
        .map(|b| gap(b).map(|(gap, ..)| *gap))
        .collect()
}

/// How many folders are listed, and how many of them gave values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Folders {
    pub gave: usize,
    pub listed: usize,
}

impl Folders {
    /// Whether a folder that gave values at `last` gives none now, and is still listed as far
    /// as the numbers tell: fewer gave, and no fewer are listed. (One taken off the list as
    /// another is put on looks so too, and an emptied folder is missed when another starts to
    /// give at the same scan.)
    pub fn lost_one_since(self, last: Folders) -> bool {
        self.gave < last.gave && self.listed >= last.listed
    }

    /// None also when more gave values than are listed: such a number, once believed, would
    /// make every later scan look like one that lost a folder.
    fn parse(text: &str) -> Option<Folders> {
        let (gave, listed) = text.split_once(' ')?;
        let number = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| s.parse().ok())?
        };
        let (gave, listed) = (number(gave)?, number(listed)?);
        (gave <= listed).then_some(Folders { gave, listed })
    }
}

/// How the last line of a scan for the root helper starts: the scan's own word that it
/// came to its end. Its gaps' letters follow, then its folders' numbers.
const RESULT: &str = "\0harvest done:";

/// The result line of a scan with these gaps and folders.
pub fn result_line(gaps: &BTreeSet<Gap>, folders: Folders) -> String {
    let Folders { gave, listed } = folders;
    format!("{RESULT}{} {gave} {listed}\n", gap_letters(gaps))
}

/// The values, the gaps and the folders in what a scan for the root helper printed; None
/// when it does not end with a whole result line.
pub fn split_result(output: &[u8]) -> Option<(&[u8], BTreeSet<Gap>, Folders)> {
    let body = output.strip_suffix(b"\n")?;
    let start = body
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |at| at + 1);
    let line = std::str::from_utf8(&body[start..]).ok()?;
    let (letters, folders) = line.strip_prefix(RESULT)?.split_once(' ')?;
    Some((
        &output[..start],
        gaps_of(letters)?,
        Folders::parse(folders)?,
    ))
}

/// How the last harvest went: what `admin harvest` leaves in /etc/ai-dlp/harvest-status for
/// itself and the doctor. Letters and numbers alone: no path, no value.
#[derive(Default)]
pub struct Status {
    pub gaps: BTreeSet<Gap>,
    /// Whether values were left out of the list.
    pub full: bool,
    /// The folders at the last complete scan.
    pub folders: Option<Folders>,
}

impl Status {
    pub fn text(&self) -> Vec<u8> {
        let mut text = format!("gaps {}\n", gap_letters(&self.gaps));
        if self.full {
            text += "full\n";
        }
        if let Some(Folders { gave, listed }) = self.folders {
            text += &format!("folders {gave} {listed}\n");
        }
        text.into_bytes()
    }

    /// The status in `text`; a line that is none is passed over.
    pub fn parse(text: &[u8]) -> Status {
        let mut status = Status::default();
        for line in String::from_utf8_lossy(text).lines() {
            match line.split_once(' ') {
                Some(("gaps", letters)) => status.gaps = gaps_of(letters).unwrap_or_default(),
                Some(("folders", numbers)) => status.folders = Folders::parse(numbers),
                _ => status.full |= line == "full",
            }
        }
        status
    }
}

/// `HARVEST_SKIP_DIRS`; folders whose name starts with a dot are skipped too.
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "build",
    "dist",
    "out",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".gradle",
    ".idea",
    ".next",
    ".cache",
    ".terraform",
    "site-packages",
    "bower_components",
];

/// 0.6.0's patterns, matched as Python matches them.
struct Patterns {
    /// Names whose value is a secret (`HARVEST_KEY`).
    key: Rx,
    /// Names whose value is not, even so: public keys, ids, names (`HARVEST_KEY_SKIP`).
    key_skip: Rx,
    /// The password in a URL (`HARVEST_URL_PW`).
    url: Rx,
    /// Values that stand for one (`HARVEST_PLACEHOLDER`).
    placeholder: Rx,
    /// Plain words, versions, hosts: defaults, not secrets worth redacting in every
    /// conversation (`HARVEST_PLAIN`).
    plain: Rx,
    /// File names read (`HARVEST_FILES`), but for `skip_files`.
    files: Rx,
    skip_files: Rx,
    /// `_ASSIGN` up to its `:` or `=`. The rest of it, `\s*(.*?)\s*$`, is the rest of the
    /// line stripped, which is done by hand: as a pattern it takes time quadratic in a run
    /// of spaces.
    assign: Rx,
    /// `_SECTION`.
    section: Rx,
    netrc: Rx,
}

static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| {
    let rx = |parts: &[&str]| Rx::text(&parts.concat()).expect("a fixed pattern");
    // A redaction marker, its opening bracket escaped.
    let marker = format!(r"|\{}[^\]]*\]", aidlp_scan::marker::PREFIX);
    Patterns {
        key: rx(&[
            r"(?i)(pass(word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key",
            r"|credentials?|auth[_-]?(key|token|secret|pass)|client[_-]?secret|signing[_-]?key",
            r"|encryption[_-]?key|master[_-]?key|salt|dsn)",
        ]),
        key_skip: rx(&[
            r"(?i)(public|publishable|_id$|_ids$|username|user_name|_user$|_url$|_uri$|_host$",
            r"|_port$|_path$|_file$|_dir$|_name$|_type$|_method$|_mode$|expir|ttl|timeout|length",
            r"|enabled|_header|issuer|audience|algorithm|realm|scope|_limit|_max|_min|_count",
            r"|endpoint|url$|uri$|logger|level|class|content|policy|format|prefix|suffix|version",
            r"|strength|regex|pattern|hint|label|reset|provider|store[_-]?type|validity)",
        ]),
        url: rx(&[r#"(?i)[a-z][a-z0-9+.\-]{1,20}://[^\s:/@"']{1,64}:([^\s@/"']{3,128})@"#]),
        placeholder: rx(&[
            r"(?i)^(null|none|nil|true|false|undefined|empty|string|required|optional|changeme|change_me",
            r"|password|passwd|secret|example|placeholder|redacted|todo|xxx+|\*+|\.+|<[^>]*>|\$\{[^}]*\}",
            r"|\$[A-Za-z_][A-Za-z0-9_]*|\$\([^)]*\)|\{\{.*\}\}|%\([^)]*\)s",
            r"|(your|my)[_-]?(password|passwd|pass|secret|token|key|api[_-]?key|value)",
            &marker,
            r"|[0-9]{1,5})$",
        ]),
        plain: rx(&[
            r"^([A-Za-z_\-./:]{1,40}|[0-9]{1,7}|v?[0-9]+(\.[0-9]+)+([\-+][A-Za-z0-9.]+)?",
            r"|[a-z][a-z0-9+.\-]*://[^@\s]*|[a-z][a-z0-9_]*(\.[a-z0-9_]+)+)$",
        ]),
        files: rx(&[
            r"^(\.env(\.[A-Za-z0-9_-]+)?|.*\.env|.*\.properties|application[A-Za-z0-9_.-]*\.ya?ml",
            r"|bootstrap[A-Za-z0-9_.-]*\.ya?ml|docker-compose[A-Za-z0-9_.-]*\.ya?ml",
            r"|compose[A-Za-z0-9_.-]*\.ya?ml|values[A-Za-z0-9_.-]*\.ya?ml",
            r"|secrets?[A-Za-z0-9_.-]*\.(ya?ml|json|toml|ini|conf)|.*\.tfvars|\.pgpass|\.netrc",
            r"|\.my\.cnf|credentials|config\.(json|toml|ya?ml|ini))$",
        ]),
        skip_files: rx(&[r"(?i)(example|sample|template|dist|defaults?)(\.|$)"]),
        assign: rx(&[
            r#"^\s*(?:export\s+)?(?:-\s+)?["']?([A-Za-z0-9_.\-\[\]]{1,120})["']?\s*[:=]"#,
        ]),
        section: rx(&[r"^\s*\[+\s*([A-Za-z0-9_.\-]+)\s*\]+\s*(?:#.*)?$"]),
        netrc: rx(&[r"(?:^|\s)password\s+(\S+)"]),
    }
});

/// Whether `rx` is found in `s` (Python's `search`); false for a match the engine cannot
/// decide (a lone surrogate beside a character of U+10F800 or above).
fn found(rx: &Rx, s: &[u8]) -> bool {
    rx.is_match(s).unwrap_or(false)
}

/// Group 1 of every match of `rx` in `s`.
fn groups<'a>(rx: &Rx, s: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    rx.captures_iter(s)
        .unwrap_or_default()
        .into_iter()
        .filter_map(move |m| m.get(1).map(|(a, b)| &s[a..b]))
}

/// Python's `str.strip()`, and how many characters it takes off the start.
fn strip(s: &[u8]) -> (&[u8], usize) {
    let mut span: Option<(usize, usize)> = None;
    let mut indent = 0;
    for (at, c) in py_chars(s) {
        if !c.is_space() {
            span = Some((span.map_or(at, |(start, _)| start), at + c.len_utf8()));
        } else if span.is_none() {
            indent += 1;
        }
    }
    let (start, end) = span.unwrap_or((s.len(), s.len()));
    (&s[start..end], indent)
}

/// The first place `what` is in `s`.
fn find(s: &[u8], what: &[u8]) -> Option<usize> {
    s.windows(what.len()).position(|w| w == what)
}

/// `_clean_value`: the value of a setting as written (`raw`, stripped), without its quotes
/// and without a comma, semicolon or comment after it.
fn clean_value(raw: &[u8]) -> &[u8] {
    if let Some(&quote @ (b'\'' | b'"')) = raw.first() {
        let mut i = 1;
        // The closing quote (`\"` does not close "...").
        while i < raw.len() && raw[i] != quote {
            i += if raw[i] == b'\\' && quote == b'"' {
                2
            } else {
                1
            };
        }
        if i < raw.len() && nothing_more(&raw[i + 1..]) {
            return &raw[1..i];
        }
    }
    let mut value = raw;
    for comment in [b" #", b"\t#"] {
        if let Some(at) = find(value, comment) {
            // Its start is not a space, so only the end is stripped.
            value = strip(&value[..at]).0;
        }
    }
    while let [rest @ .., b','] = value {
        value = rest;
    }
    value
}

/// `_AFTER_QUOTED` (`^\s*[,;]?\s*(?:(?:#|//).*)?$`): what may follow a quoted value. By
/// hand, as the pattern takes time quadratic in a run of spaces.
fn nothing_more(rest: &[u8]) -> bool {
    let mut rest = strip(rest).0;
    if let [b',' | b';', after @ ..] = rest {
        rest = strip(after).0;
    }
    rest.is_empty() || rest.starts_with(b"#") || rest.starts_with(b"//")
}

/// `_names_a_secret`: whether a setting `key` under `parent` holds a secret. A key that says
/// nothing alone (`key`, `value`) takes its meaning from the one above it.
fn names_a_secret(key: &[u8], parent: &[u8]) -> bool {
    // Spring's dotted keys: app.api.key, token.url.
    let key: Vec<u8> = key
        .iter()
        .map(|&b| if b == b'.' { b'_' } else { b })
        .collect();
    let p = &*PATTERNS;
    if found(&p.key_skip, &key) {
        return false;
    }
    if found(&p.key, &key) {
        return true;
    }
    if parent.is_empty()
        || !(key.eq_ignore_ascii_case(b"key") || key.eq_ignore_ascii_case(b"value"))
    {
        return false;
    }
    let joined = [parent, b"_", &key].concat();
    found(&p.key, &joined) && !found(&p.key_skip, &joined)
}

/// `json.loads(text)` of a text (in surrogatepass form); None where it is not JSON. A text
/// has no encoding to detect: a byte order mark or a NUL is refused, as Python refuses it.
/// Nested deeper than the parser goes, it is read line by line too (0.6.0 stopped).
fn parse_json(text: &[u8]) -> Option<Node> {
    if text.starts_with(b"\xef\xbb\xbf") || text.contains(&0) {
        return None;
    }
    json::parse(text).ok().map(|node| node.collapse_dups())
}

/// The values of a file, once each, in the order they are found.
#[derive(Default)]
struct Found {
    seen: HashSet<Vec<u8>>,
    list: Vec<Vec<u8>>,
}

impl Found {
    fn insert(&mut self, value: Vec<u8>) {
        if self.seen.insert(value.clone()) {
            self.list.push(value);
        }
    }

    fn extend(&mut self, values: impl Iterator<Item = Vec<u8>>) {
        values.for_each(|value| self.insert(value));
    }
}

/// `_harvest_json`.
fn harvest_json(node: &Node, parent: &[u8], out: &mut Found) {
    match node {
        Node::Object(pairs) => {
            for (key, value) in pairs {
                let Node::Str(value) = value else {
                    harvest_json(value, key, out);
                    continue;
                };
                out.extend(groups(&PATTERNS.url, value).map(<[u8]>::to_vec));
                if !value.is_empty() && !value.contains(&b' ') && names_a_secret(key, parent) {
                    out.insert(value.clone());
                }
            }
        }
        Node::Array(items) => items.iter().for_each(|v| harvest_json(v, parent, out)),
        _ => {}
    }
}

/// `_pgpass_values_text`: the password field of each `host:port:db:user:password` line.
fn harvest_pgpass(text: &[u8], out: &mut Found) {
    for line in py_splitlines(text) {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let (mut fields, mut current, mut escaped) = (0, Vec::new(), false);
        for &b in line {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
                continue;
            } else if b == b':' && fields < 4 {
                fields += 1;
                current.clear();
                continue;
            }
            current.push(b);
        }
        if fields == 4 {
            out.insert(current);
        }
    }
}

/// The settings of a file, line by line: `KEY=value` and `key: value`, YAML's nesting, TOML
/// and INI sections, and the passwords in URLs.
fn harvest_settings(text: &[u8], out: &mut Found) {
    let p = &*PATTERNS;
    // (indent, key) of the YAML mappings a line is inside, and the [section] it is in.
    let mut parents: Vec<(usize, &[u8])> = Vec::new();
    let mut section: &[u8] = b"";
    for line in py_splitlines(text) {
        let (stripped, indent) = strip(line);
        if stripped.is_empty()
            || [&b"#"[..], b";", b"//"]
                .iter()
                .any(|c| stripped.starts_with(c))
        {
            continue;
        }
        out.extend(groups(&p.url, line).map(<[u8]>::to_vec));
        if let Some((a, b)) = p
            .section
            .match_at(line, 0)
            .ok()
            .flatten()
            .and_then(|m| m.get(1))
        {
            section = line[a..b].rsplit(|&b| b == b'.').next().unwrap_or_default();
            parents.clear();
            continue;
        }
        let Some(m) = p.assign.match_at(line, 0).ok().flatten() else {
            continue;
        };
        let Some((a, b)) = m.get(1) else { continue };
        let key = &line[a..b];
        while parents.last().is_some_and(|(at, _)| *at >= indent) {
            parents.pop();
        }
        let value = clean_value(strip(&line[m.end()..]).0);
        let parent = parents.last().map_or(section, |(_, key)| *key);
        if value.is_empty() {
            // "key:" opens a mapping.
            parents.push((indent, key));
        } else if !b"{[|>&*".contains(&value[0])
            && !value.contains(&b' ')
            && names_a_secret(key, parent)
        {
            out.insert(value.to_vec());
        }
    }
}

/// The secret values in one file's text, as raw bytes: the values of settings whose name
/// says they are secret, passwords in URLs, and those of a .pgpass or .netrc. `name` is the
/// file's name. Placeholders, plain words and values under four characters are left out. In
/// the order they are found, once each.
pub fn harvest_text(name: &[u8], text: &[u8]) -> Vec<Vec<u8>> {
    let text = &decode_surrogateescape(text);
    let mut out = Found::default();
    let is_json = name.len() >= 5 && name[name.len() - 5..].eq_ignore_ascii_case(b".json");
    let parsed = if is_json { parse_json(text) } else { None };
    if let Some(node) = parsed {
        harvest_json(&node, b"", &mut out);
    } else {
        if name == b".pgpass" {
            harvest_pgpass(text, &mut out);
        } else if name == b".netrc" || name == b"_netrc" {
            out.extend(groups(&PATTERNS.netrc, text).map(<[u8]>::to_vec));
        }
        harvest_settings(text, &mut out);
    }
    kept(&out)
}

/// The found values that are worth hiding, as raw bytes.
fn kept(out: &Found) -> Vec<Vec<u8>> {
    out.list
        .iter()
        .filter(|v| {
            py_len(v) >= MIN_LEN && !found(&PATTERNS.placeholder, v) && !found(&PATTERNS.plain, v)
        })
        .filter_map(|v| raw(v))
        .collect()
}

/// The bytes a text stands for. None for one with a surrogate that stands for no byte (from
/// a JSON escape): no file or request holds it, and 0.6.0 stopped at it.
fn raw(text: &[u8]) -> Option<Vec<u8>> {
    let bytes = py_utf8(text);
    let whole = bytes != text || std::str::from_utf8(text).is_ok();
    whole.then_some(bytes)
}

/// The folders a harvest list names: a path per line (`~` allowed), `#` comments
/// (`harvest_folders`). Err for a `~` that names no home folder.
pub fn listed_folders(list: &str) -> Result<Vec<PathBuf>, String> {
    py_splitlines_str(list)
        .into_iter()
        .map(|line| py_strip(line.split('#').next().unwrap_or_default()))
        .filter(|line| !line.is_empty())
        .map(|line| crate::py::expanduser(line).map(PathBuf::from))
        .collect()
}

/// What [`harvest_folders`] found.
pub struct Harvest {
    /// The values, as raw bytes, once each, in the order they were found.
    pub values: Vec<Vec<u8>>,
    /// How many files were read.
    pub files: usize,
    /// Why the scan is not complete; empty when it is.
    pub gaps: BTreeSet<Gap>,
    /// Where, the first [`MAX_PLACES`]: for the user's own eyes, never the root helper's.
    pub places: Vec<(Gap, PathBuf)>,
    pub folders: Folders,
}

/// The most places a scan names.
const MAX_PLACES: usize = 20;

/// The gaps of a scan, and where they are.
#[derive(Default)]
struct Gaps {
    kinds: BTreeSet<Gap>,
    places: Vec<(Gap, PathBuf)>,
}

impl Gaps {
    fn at(&mut self, gap: Gap, path: &Path) {
        self.kinds.insert(gap);
        if self.places.len() < MAX_PLACES {
            self.places.push((gap, path.to_path_buf()));
        }
    }
}

/// The values in `home`'s .pgpass and .netrc, and in every matching file under `folders`; with
/// `auto`, those of [`mod@auto`] too.
pub fn harvest_folders(folders: &[PathBuf], home: &Path, auto: bool) -> Harvest {
    let mut walk = Walk {
        files: Vec::new(),
        entries: MAX_ENTRIES,
        gaps: Gaps::default(),
    };
    for name in [".pgpass", ".netrc"] {
        walk.files.push(home.join(name));
    }
    #[cfg(windows)]
    walk.files.push(home.join("_netrc"));
    // Where each listed folder's files start.
    let mut starts = Vec::with_capacity(folders.len());
    for top in folders {
        starts.push(walk.files.len());
        walk.folder(top);
    }
    let listed = walk.files.len();
    let mut logins: Vec<Option<String>> = Vec::new();
    if auto {
        let known: HashSet<PathBuf> = walk.files.iter().cloned().collect();
        let more = auto::files(home, &mut walk.entries, &mut walk.gaps);
        // A tool's login file is read as such even when a listed folder has it.
        for (path, login) in more {
            if login.is_some() || !known.contains(&path) {
                walk.files.push(path);
                logins.push(login);
            }
        }
    }
    let mut gave = vec![false; folders.len()];
    let (mut found, mut files, mut bytes, mut gaps) = (Found::default(), 0, 0, walk.gaps);
    for (n, path) in walk.files.iter().enumerate() {
        if bytes > MAX_BYTES {
            gaps.at(Gap::Walk, path);
            break;
        }
        let by_itself = n >= listed;
        let text = match read(path) {
            Ok(Some(text)) => text,
            Ok(None) => continue,
            // Another account's: nobody listed it, so it is no reason to keep old values for ever.
            Err(Gap::File) if by_itself && auto::closed(path) => continue,
            Err(gap) => {
                gaps.at(gap, path);
                continue;
            }
        };
        files += 1;
        let name = path.file_name().unwrap_or_default();
        let name = decode_surrogateescape(name.as_encoded_bytes());
        let mut values = match by_itself {
            true => auto::values(logins[n - listed].as_deref(), &name, &text),
            false => harvest_text(&name, &text),
        };
        let folder = starts.partition_point(|&start| start <= n);
        if folder > 0 && !by_itself && !values.is_empty() {
            gave[folder - 1] = true;
        }
        if values.len() > FILE_VALUES {
            gaps.at(Gap::FileValues, path);
            values.truncate(FILE_VALUES);
        }
        for value in values {
            if value.len() > MAX_VALUE {
                gaps.at(Gap::Long, path);
                continue;
            }
            bytes += value.len() + 1;
            found.insert(value);
        }
    }
    Harvest {
        values: found.list,
        files,
        gaps: gaps.kinds,
        places: gaps.places,
        folders: Folders {
            gave: gave.iter().filter(|gave| **gave).count(),
            listed: folders.len(),
        },
    }
}

/// The files to read, as they are found.
struct Walk {
    files: Vec<PathBuf>,
    /// How many more entries may be looked at.
    entries: usize,
    gaps: Gaps,
}

impl Walk {
    /// The matching files under `top`, each folder's own before its folders' (`os.walk`).
    /// Links are passed over, but `top` may be one.
    fn folder(&mut self, top: &Path) {
        let mut todo = vec![(top.to_path_buf(), 0)];
        while let Some((dir, depth)) = todo.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) => {
                    // A folder below that has just gone is no gap.
                    if depth == 0 || !gone(&e) {
                        self.gaps.at(Gap::Folder, &dir);
                    }
                    continue;
                }
            };
            let first = todo.len();
            let mut empty = true;
            for entry in entries {
                empty = false;
                let Ok(entry) = entry else {
                    self.gaps.at(Gap::Folder, &dir);
                    break;
                };
                if self.entries == 0 {
                    self.gaps.at(Gap::Walk, &dir);
                    return;
                }
                self.entries -= 1;
                let kind = match entry.file_type() {
                    Ok(kind) => kind,
                    Err(e) => {
                        if !gone(&e) {
                            self.gaps.at(Gap::File, &entry.path());
                        }
                        continue;
                    }
                };
                let name = entry.file_name();
                if kind.is_dir() {
                    if depth < MAX_DEPTH && !skipped_folder(&name) {
                        todo.push((dir.join(name), depth + 1));
                    }
                } else if kind.is_file() && wanted_file(&name) {
                    if self.files.len() == MAX_FILES {
                        self.gaps.at(Gap::Walk, &dir);
                        return;
                    }
                    self.files.push(dir.join(name));
                }
            }
            if empty && depth == 0 {
                self.gaps.at(Gap::Empty, &dir);
            }
            // The first folder found is walked first.
            todo[first..].reverse();
        }
    }
}

/// Whether `e` says there is nothing (of that kind) at the path.
fn gone(e: &std::io::Error) -> bool {
    crate::os::gone(e)
}

fn skipped_folder(name: &OsStr) -> bool {
    name.as_encoded_bytes().starts_with(b".") || SKIP_DIRS.iter().any(|skip| name == *skip)
}

fn wanted_file(name: &OsStr) -> bool {
    let name = decode_surrogateescape(name.as_encoded_bytes());
    found(&PATTERNS.files, &name) && !found(&PATTERNS.skip_files, &name)
}

/// The bytes of the regular file `path`, not through a link. None for anything else, which
/// is not opened, or never waited for; Err for a file that is over [`MAX_FILE`] bytes or
/// cannot be read.
fn read(path: &Path) -> Result<Option<Vec<u8>>, Gap> {
    let missing = |e: std::io::Error| if gone(&e) { Ok(None) } else { Err(Gap::File) };
    match std::fs::symlink_metadata(path) {
        // Not read, so what it gave before must stay on the list.
        Ok(meta) if crate::os::is_elsewhere(&meta) => return Err(Gap::File),
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Ok(None),
        Err(e) => return missing(e),
    }
    let file = crate::os::reading(&mut OpenOptions::new(), false).open(path);
    let file = match file {
        Ok(file) => file,
        Err(e) => return missing(e),
    };
    let meta = file.metadata().map_err(|_| Gap::File)?;
    if !meta.is_file() {
        return Ok(None);
    }
    let mut data = Vec::new();
    if meta.len() <= MAX_FILE {
        let read = file.take(MAX_FILE + 1).read_to_end(&mut data);
        read.map_err(|_| Gap::File)?;
    }
    match meta.len().max(data.len() as u64) > MAX_FILE {
        true => Err(Gap::Size),
        false => Ok(Some(data)),
    }
}

/// The lines of `data` as Python's `splitlines()` cuts its text, but for empty ones after a
/// `\r\n`: found one at a time, so a list of nothing but line ends takes no memory. (A line
/// end's bytes are one wherever they are: none can be inside another character.)
pub fn lines(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = data;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let end = (0..rest.len()).find_map(|i| match rest[i..] {
            [b'\n'..=b'\r' | 0x1c..=0x1e, ..] => Some((i, 1)),
            [0xc2, 0x85, ..] => Some((i, 2)),
            [0xe2, 0x80, 0xa8 | 0xa9, ..] => Some((i, 3)),
            _ => None,
        });
        let (at, len) = end.unwrap_or((rest.len(), 0));
        let line = &rest[..at];
        rest = &rest[at + len..];
        Some(line)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_as_pythons() {
        for data in [
            &b""[..],
            b"a",
            b"a\n",
            b"a\r\nb\rc\x0bd\x0ce\x1cf\x1dg\x1eh\x1fi",
            b"a\xc2\x85b\xe2\x80\xa8c\xe2\x80\xa9d\xe2\x80\xaae",
            b"\xe1\x80\xc2\x85x\xf0\x9f\xe2\x80\xa8y\xc2",
            b"\n\nx\n\n",
        ] {
            let ours: Vec<&[u8]> = lines(data).filter(|l| !l.is_empty()).collect();
            let text = decode_surrogateescape(data);
            let theirs: Vec<Vec<u8>> = py_splitlines(&text)
                .into_iter()
                .filter(|l| !l.is_empty())
                .map(py_utf8)
                .collect();
            assert_eq!(ours, theirs, "{data:?}");
        }
    }

    /// The walk stops at its bound on entries, and says so; at the most files, it stops.
    #[test]
    fn the_walk_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        for n in 0..10 {
            std::fs::write(dir.path().join(format!("{n}.env")), "").unwrap();
        }
        let walked = |entries: usize, files: usize| {
            let mut walk = Walk {
                files: vec![PathBuf::new(); files],
                entries,
                gaps: Gaps::default(),
            };
            walk.folder(dir.path());
            (
                walk.files.len() - files,
                walk.gaps.kinds.contains(&Gap::Walk),
            )
        };
        assert_eq!(walked(10, 0), (10, false));
        assert_eq!(walked(9, 0), (9, true));
        assert_eq!(walked(100, MAX_FILES - 3), (3, true));
    }

    /// Long runs of spaces, quotes and brackets take no more than a moment.
    #[test]
    fn a_hostile_line_is_read_in_time() {
        let long = |c: &str| c.repeat((MAX_FILE as usize - 64) / c.len());
        let started = std::time::Instant::now();
        for text in [
            format!("token=x{}y", long(" ")),
            format!("token=\"x\"{}y", long(" ")),
            format!("token=\"{}", long("\\\"")),
            format!("{}token", long(" ")),
            format!("export{}", long(" ")),
            format!("[a{}x", long("]")),
            format!("[{}", long("a")),
            long("a://b:"),
            long("password "),
            long("{\"a\":["),
        ] {
            for name in [&b".env"[..], b".netrc", b".pgpass", b"config.json"] {
                harvest_text(name, text.as_bytes());
            }
        }
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(20), "took {took:?}");
    }

    #[test]
    fn a_surrogate_that_is_no_byte_is_left_out() {
        let found = harvest_text(
            b"config.json",
            br#"{"token": "ab12\ud800cd", "salt": "ab12\udcffcd"}"#,
        );
        assert_eq!(found.len(), 1);
        assert!(found[0] == b"ab12\xffcd", "another value");
    }

    /// A scan's result line comes back as it was, and so does a status; output cut anywhere
    /// has none.
    #[test]
    fn result_lines() {
        let all: BTreeSet<Gap> = Gap::ALL.iter().map(|(gap, ..)| *gap).collect();
        let folders = Folders {
            gave: 2,
            listed: 13,
        };
        for gaps in [BTreeSet::new(), BTreeSet::from([Gap::File]), all] {
            for values in [&b""[..], b"one\n", b"one\ntwo\n"] {
                let output = [values, result_line(&gaps, folders).as_bytes()].concat();
                assert!(split_result(&output) == Some((values, gaps.clone(), folders)));
                for cut in 0..output.len() {
                    assert!(split_result(&output[..cut]).is_none(), "cut at {cut}");
                }
            }
            for (full, folders) in [(false, None), (true, Some(folders))] {
                let status = Status {
                    gaps: gaps.clone(),
                    full,
                    folders,
                };
                let back = Status::parse(&status.text());
                assert_eq!(
                    (back.gaps, back.full, back.folders),
                    (gaps.clone(), full, folders)
                );
            }
        }
        for bad in [
            "\0harvest done:x 1 1\n",
            "a\0harvest done: 1 1\n",
            "\0harvest done:\n",
        ] {
            assert!(split_result(bad.as_bytes()).is_none(), "{bad:?}");
        }
        for bad in [
            "\0harvest done: 1 \n",
            "\0harvest done: +1 1\n",
            "\0harvest done: 1 1 1\n",
        ] {
            assert!(split_result(bad.as_bytes()).is_none(), "{bad:?}");
        }
        let odd = Status::parse(b"gaps zz\nfolders x\n\xff\nfuller\n");
        assert!(odd.gaps.is_empty() && !odd.full && odd.folders.is_none());
    }

    #[test]
    fn a_folder_that_gives_no_more() {
        let last = Folders { gave: 2, listed: 3 };
        for (gave, listed, lost) in [
            (2, 3, false),
            (1, 3, true),
            (0, 4, true),
            (1, 2, false),
            (3, 3, false),
        ] {
            assert_eq!(
                Folders { gave, listed }.lost_one_since(last),
                lost,
                "{gave} {listed}"
            );
        }
    }
}
