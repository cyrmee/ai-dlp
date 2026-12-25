//! What the scan engine needs besides the body ([`aidlp_scan::ScanInput`]), read from
//! 0.6.0's files the way core/ai_dlp.py reads them:
//! - the listed values: secrets.txt and harvested.txt (`SecretList`);
//! - the fingerprints of values marked as not secret: allow.txt (`AllowList`);
//! - options.conf (`Options`): the personal-data settings, the engine's limits, reveal;
//! - the gitleaks rules: gitleaks.toml (`Gitleaks.current_config`);
//! - the marker key, `<state>/marker.key` (`marker_key()`);
//! - the marker labels (`MARKER_LABELS`), which grow with the engine's replies.
//!
//! As in 0.6.0 each file is read again when it changes, at the next request that needs it
//! (the e2e suite edits secrets.txt under a running proxy). A read is keyed on the file's
//! modification time, size and inode ([`FileStamp`]), and a file changed within the last
//! second is read again at every request ([`settled`]): a write that lands within the
//! mtime's granularity, or a truncate-then-write caught in the middle, is never kept. The
//! marker key is read once. The CA is read again the same way (`crate::ca::CaWatch`).
//!
//! Texts handed to the engine are in surrogatepass form (aidlp_scan::text): a file read
//! with Python's `errors="surrogateescape"` is converted with `decode_surrogateescape`.

use crate::config::Config;
use crate::log;
use crate::pytext::{first_word, py_repr, py_splitlines, py_splitlines_str, py_strip};
use aidlp_scan::pypatterns as pp;
use aidlp_scan::pyre::Rx;
use aidlp_scan::text::{decode_surrogateescape, py_len};
use rustls::crypto::CryptoProvider;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

/// What one request's scan is given, as the engine takes it.
#[derive(Clone, Debug)]
pub struct Snapshot {
    /// The listed values, longest first (`known`).
    pub known: Vec<Vec<u8>>,
    pub allow: HashSet<String>,
    /// Personal-data rules on (sorted), and email domains exempt (`pii_settings`).
    pub pii_enabled: Vec<String>,
    pub email_allow: Vec<String>,
    /// `Gitleaks.current_config()`.
    pub gitleaks_config: Option<String>,
    pub config_stamp: String,
    /// `sorted(MARKER_LABELS)`.
    pub labels: Vec<String>,
    /// `rust_scan_limits(options)`: (the most engine threads, the memory budget in bytes).
    pub limits: (usize, usize),
}

pub struct Inputs {
    secrets: SecretList,
    harvested: SecretList,
    allow: AllowList,
    options: Options,
    gitleaks: GitleaksConfig,
    marker_key: Vec<u8>,
    labels: Mutex<BTreeSet<String>>,
}

impl Inputs {
    /// The inputs of `config`'s files. The marker key is read (or made) now.
    pub fn new(config: &Config, provider: &CryptoProvider) -> Inputs {
        let marker_key = marker_key(&config.state_dir, provider);
        Inputs {
            secrets: SecretList::new(config.secrets_file.clone()),
            harvested: SecretList::new(config.harvested_file.clone()),
            allow: AllowList::new(config.allow_file.clone()),
            options: Options::new(config.options_file.clone()),
            gitleaks: GitleaksConfig::new(config.gitleaks_config.clone()),
            marker_key,
            labels: Mutex::new(pp::MARKER_LABELS.iter().map(|s| s.to_string()).collect()),
        }
    }

    pub fn marker_key(&self) -> &[u8] {
        &self.marker_key
    }

    /// `SecretList(SECRETS_FILE, HARVESTED_FILE).current()`: the listed values, longest
    /// first. Reads the files again when they changed (blocking).
    pub fn known(&self) -> Vec<Vec<u8>> {
        let own = self.secrets.current();
        let extra = self.harvested.current();
        if extra.is_empty() {
            return own.to_vec();
        }
        let all: BTreeSet<&Vec<u8>> = own.iter().chain(extra.iter()).collect();
        longest_first(all.into_iter().cloned().collect())
    }

    /// The current options (`Options.get`), read again when a file changed (blocking).
    pub fn options(&self) -> Arc<HashMap<String, String>> {
        self.options.current()
    }

    /// `rust_scan_limits(options)` as of now (blocking: it may read options.conf).
    pub fn limits(&self) -> (usize, usize) {
        rust_scan_limits(&self.options(), cpu_count(), total_ram())
    }

    /// Everything a scan needs, as of now (blocking: it may read files).
    pub fn snapshot(&self) -> Snapshot {
        let known = self.known();
        let allow = self.allow.current().as_ref().clone();
        let options = self.options();
        let (pii_enabled, email_allow) = pii_settings(&options);
        let (gitleaks_config, config_stamp) = self.gitleaks.current();
        let labels = self
            .labels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect();
        Snapshot {
            known,
            allow,
            pii_enabled,
            email_allow,
            gitleaks_config,
            config_stamp,
            labels,
            limits: rust_scan_limits(&options, cpu_count(), total_ram()),
        }
    }

    /// `MARKER_LABELS` as it is now, sorted.
    pub fn labels(&self) -> Vec<String> {
        let all = self.labels.lock().unwrap_or_else(|e| e.into_inner());
        all.iter().cloned().collect()
    }

    /// `MARKER_LABELS.update(reply["labels"])`.
    pub fn add_labels(&self, labels: &[String]) {
        let mut all = self.labels.lock().unwrap_or_else(|e| e.into_inner());
        all.extend(labels.iter().cloned());
    }
}

/// What a read of a file is keyed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileStamp {
    mtime: SystemTime,
    len: u64,
    dev: u64,
    ino: u64,
}

/// A file's stamp, or None when it cannot be read (missing or not reachable).
pub(crate) fn stamp(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    let (dev, ino) = crate::sys::file_id(&meta);
    Some(FileStamp {
        mtime: meta.modified().ok()?,
        len: meta.len(),
        dev,
        ino,
    })
}

/// How long after a change a file is read again at every request.
const UNSETTLED: std::time::Duration = std::time::Duration::from_secs(1);

/// Whether a read of a file with this stamp may be kept: it last changed more than
/// UNSETTLED ago (or it is missing). A later write in the same mtime tick could otherwise
/// leave a stale read in place.
pub(crate) fn settled(stamp: &Option<FileStamp>) -> bool {
    stamp.is_none_or(|s| {
        SystemTime::now()
            .duration_since(s.mtime)
            .is_ok_and(|age| age >= UNSETTLED)
    })
}

/// A cached read: its file's stamp, whether it may be kept, and what was read.
struct Cached<T> {
    stamp: Option<FileStamp>,
    keep: bool,
    value: Arc<T>,
}

impl<T> Cached<T> {
    fn new(stamp: Option<FileStamp>, value: T) -> Cached<T> {
        Cached {
            keep: settled(&stamp),
            stamp,
            value: Arc::new(value),
        }
    }

    /// The value, if it was read at this stamp and may be kept.
    fn hit(this: &Option<Cached<T>>, stamp: &Option<FileStamp>) -> Option<Arc<T>> {
        this.as_ref()
            .filter(|c| c.keep && c.stamp == *stamp)
            .map(|c| c.value.clone())
    }
}

/// Sorted longest first (in characters), as `sorted(..., key=len, reverse=True)`; values of
/// one length in byte order (Python's order there is a set's, so arbitrary).
fn longest_first(mut values: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    values.sort_by(|a, b| py_len(b).cmp(&py_len(a)).then_with(|| a.cmp(b)));
    values
}

/// One list of values (`SecretList`): the lines of at least MIN_LEN characters, longest
/// first, read again when the file changes. A missing file is an empty list.
struct SecretList {
    path: PathBuf,
    state: Mutex<Option<Cached<Vec<Vec<u8>>>>>,
}

impl SecretList {
    fn new(path: PathBuf) -> SecretList {
        SecretList {
            path,
            state: Mutex::new(None),
        }
    }

    fn current(&self) -> Arc<Vec<Vec<u8>>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let before = || {
            state
                .as_ref()
                .map_or_else(|| Arc::new(Vec::new()), |c| c.value.clone())
        };
        let now = match std::fs::metadata(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                *state = Some(Cached::new(None, Vec::new()));
                return Arc::new(Vec::new());
            }
            // 0.6.0 raises here; keep what was read before.
            Err(_) => return before(),
            Ok(_) => stamp(&self.path),
        };
        if let Some(values) = Cached::hit(&state, &now) {
            return values;
        }
        let raw = match std::fs::read(&self.path) {
            Ok(raw) => raw,
            Err(e) => {
                log::line(format_args!(
                    "ai-dlp: cannot read {}: {e}; keeping the values read before",
                    self.path.display()
                ));
                return before();
            }
        };
        let text = decode_surrogateescape(&raw);
        let min = pp::MIN_LEN as usize;
        let set: BTreeSet<&[u8]> = py_splitlines(&text)
            .into_iter()
            .filter(|l| py_len(l) >= min)
            .collect();
        let values = longest_first(set.into_iter().map(<[u8]>::to_vec).collect());
        // A file read again only because it changed recently, and found the same, is not
        // logged again.
        let same = state
            .as_ref()
            .is_some_and(|c| c.stamp == now && *c.value == values);
        *state = Some(Cached::new(now, values));
        let values = state.as_ref().map(|c| c.value.clone()).unwrap_or_default();
        if same {
            return values;
        }
        // Log contract (tests/e2e/README.md): "loaded N known secret(s) from secrets.txt".
        log::line(format_args!(
            "ai-dlp: loaded {} known secret(s) from {}",
            values.len(),
            self.path
                .file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default()
        ));
        values
    }
}

/// Fingerprints of values marked as not secret (`AllowList`): the 64-hex-digit first word
/// of each line of allow.txt, lowercased. Read again when the file changes.
struct AllowList {
    path: PathBuf,
    state: Mutex<Option<Cached<HashSet<String>>>>,
}

impl AllowList {
    fn new(path: PathBuf) -> AllowList {
        AllowList {
            path,
            state: Mutex::new(None),
        }
    }

    fn current(&self) -> Arc<HashSet<String>> {
        let at = stamp(&self.path);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(values) = Cached::hit(&state, &at) {
            return values;
        }
        let mut values = HashSet::new();
        if let Ok(raw) = std::fs::read(&self.path) {
            let text = String::from_utf8_lossy(&raw);
            for line in py_splitlines(text.as_bytes()) {
                let line = std::str::from_utf8(line).unwrap_or_default();
                if let Some(word) = first_word(line)
                    && word.len() == 64
                    && word.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    values.insert(word.to_ascii_lowercase());
                }
            }
        }
        let cached = Cached::new(at, values);
        let values = cached.value.clone();
        *state = Some(cached);
        values
    }
}

/// options.conf (`Options`): `key = value` lines, `#` comments, keys and values stripped
/// and lowercased. Read again when the file changes. Its problems ([`option_problems`]) are
/// logged once per change, as 0.6.0's `Options.get` logs them when it reads it again.
struct Options {
    path: PathBuf,
    state: Mutex<Option<Cached<HashMap<String, String>>>>,
    /// The file's stamp and problems when they were last logged.
    logged: Mutex<Option<(Option<FileStamp>, Vec<String>)>>,
}

impl Options {
    fn new(path: PathBuf) -> Options {
        Options {
            path,
            state: Mutex::new(None),
            logged: Mutex::new(None),
        }
    }

    /// A file's `key = value` pairs in order (`Options._read`); none when it cannot be
    /// read.
    fn read(path: &Path) -> Vec<(String, String)> {
        match std::fs::read(path) {
            Ok(raw) => parse_options_ordered(&String::from_utf8_lossy(&raw)),
            Err(_) => Vec::new(),
        }
    }

    fn current(&self) -> Arc<HashMap<String, String>> {
        self.current_logging(&mut |line| log::line(format_args!("{line}")))
    }

    /// [`Options::current`], with the problem lines given to `log`.
    fn current_logging(&self, log: &mut dyn FnMut(String)) -> Arc<HashMap<String, String>> {
        let at = stamp(&self.path);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(values) = Cached::hit(&state, &at) {
            return values;
        }
        let own = Options::read(&self.path);
        self.log_problems(at, &own, log);
        let values: HashMap<String, String> = own.into_iter().collect();
        let cached = Cached::new(at, values);
        let values = cached.value.clone();
        *state = Some(cached);
        values
    }

    /// Logs the problems of the file as read now (`own`, at `stamp`), unless the
    /// same stamp and problems were logged last: a file read again while it is unsettled
    /// is logged once, a rewrite within its mtime tick again.
    fn log_problems(
        &self,
        stamp: Option<FileStamp>,
        own: &[(String, String)],
        log: &mut dyn FnMut(String),
    ) {
        let problems = option_problems(own);
        let mut logged = self.logged.lock().unwrap_or_else(|e| e.into_inner());
        if logged
            .as_ref()
            .is_some_and(|(s, p)| *s == stamp && *p == problems)
        {
            return;
        }
        for problem in &problems {
            log(format!("ai-dlp: {}: {problem}", self.path.display()));
        }
        *logged = Some((stamp, problems));
    }
}

/// One options.conf text as 0.6.0's `Options._read` reads it into a dict: `key = value`
/// lines (split at the first `=`), `#` comments, keys and values stripped and lowercased
/// (Python's `str.strip`, `str.lower`), in dict order: a key keeps the position of its
/// first line and takes the value of its last.
pub fn parse_options_ordered(text: &str) -> Vec<(String, String)> {
    let mut values: Vec<(String, String)> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for line in py_splitlines_str(text) {
        let line = line.split('#').next().unwrap_or_default();
        if let Some((k, v)) = line.split_once('=') {
            let (k, v) = (py_strip(k).to_lowercase(), py_strip(v).to_lowercase());
            match at.get(&k) {
                Some(&i) => values[i].1 = v,
                None => {
                    at.insert(k.clone(), values.len());
                    values.push((k, v));
                }
            }
        }
    }
    values
}

/// What a valid value of option `key` looks like (`_known_option`), or None when the key
/// is unknown.
fn known_option(key: &str) -> Option<&'static str> {
    let pii = key
        .strip_prefix("pii-")
        .is_some_and(|c| pp::PII_CATEGORIES.iter().any(|(name, _)| *name == c));
    match key {
        "reveal" | "containers" => Some("on|off"),
        _ if pii => Some("on|off"),
        "email-allow" => Some("a comma-separated list of domains"),
        "scan-workers" => Some("auto, or a number of worker processes from 0 to 16"),
        "scan-engine" => Some("auto, rust or python"),
        "scan-memory" => Some("auto, or a size from 64M to 16G"),
        "keep-requests" => Some("a number of requests from 0 to 1000"),
        _ => None,
    }
}

/// Whether `value` is a list of domains as `email-allow` takes it (`_DOMAIN_LIST_RX`, from
/// core/rules, through the scan engine's translation of Python's `re`).
fn domain_list(value: &str) -> bool {
    static RX: std::sync::OnceLock<Rx> = std::sync::OnceLock::new();
    let rx = RX.get_or_init(|| Rx::pat(&pp::_DOMAIN_LIST_RX).expect("_DOMAIN_LIST_RX compiles"));
    matches!(rx.match_at(value.as_bytes(), 0), Ok(Some(_)))
}

/// 0.6.0's `option_problems(values)` (core/ai_dlp.py): an unknown key, or a known one
/// with a value it does not take, each as 0.6.0 words it (`{value!r}` as Python's `repr`),
/// in the order of `values`.
pub fn option_problems(values: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (key, value) in values {
        let Some(want) = known_option(key) else {
            out.push(format!("unknown option {} (ignored)", py_repr(key)));
            continue;
        };
        let v = value.as_str();
        let message = if want == "on|off" {
            (!pp::_ON_OFF.contains(&v)).then(|| "expected on or off".to_string())
        } else {
            let bad = match key.as_str() {
                "email-allow" => !domain_list(v),
                "scan-workers" => {
                    !(v == "auto" || small_number(v) && v.parse::<u32>().is_ok_and(|n| n <= 16))
                }
                "scan-engine" => !matches!(v, "auto" | "rust" | "python"),
                "scan-memory" => v != "auto" && parse_size(v).is_none(),
                "keep-requests" => !is_keep(v),
                _ => false,
            };
            bad.then(|| format!("expected {want}"))
        };
        if let Some(message) = message {
            out.push(format!("option {key} = {}: {message}", py_repr(v)));
        }
    }
    out
}

/// Whether `value` is a number of stored requests: 0 to 1000, in digits.
pub fn is_keep(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4
        && value.bytes().all(|b| b.is_ascii_digit())
        && value
            .parse()
            .is_ok_and(|n: usize| n <= crate::store::KEEP_MAX)
}

/// `pii_settings(options)`: (the personal-data rules on, sorted; the email domains not
/// redacted, from `email-allow`).
pub fn pii_settings(options: &HashMap<String, String>) -> (Vec<String>, Vec<String>) {
    let get = |k: &str| options.get(k).map(String::as_str).unwrap_or("");
    let mut enabled = BTreeSet::new();
    for (category, (rule, default)) in pp::PII_CATEGORIES {
        let value = get(&format!("pii-{category}"));
        if matches!(value, "on" | "true" | "yes" | "1")
            || (*default && !matches!(value, "off" | "false" | "no" | "0"))
        {
            enabled.insert(rule.to_string());
        }
    }
    let email_allow = get("email-allow")
        .replace(';', ",")
        .split(',')
        .filter(|d| !py_strip(d).is_empty())
        .map(|d| py_strip(d).trim_start_matches(['@', '.']).to_string())
        .collect();
    (enabled.into_iter().collect(), email_allow)
}

/// `_small_number`: 1 or 2 ASCII digits.
fn small_number(value: &str) -> bool {
    !value.is_empty() && value.len() <= 2 && value.bytes().all(|b| b.is_ascii_digit())
}

/// `parse_size`: "512M", "2G" (no leading zero, at most 9 digits) in bytes, within
/// SCAN_MEMORY_MIN..=SCAN_MEMORY_MAX; None otherwise.
pub fn parse_size(value: &str) -> Option<usize> {
    let mut chars = value.chars();
    let unit = chars.next_back()?.to_uppercase().collect::<String>();
    let digits = chars.as_str();
    let shift = match unit.as_str() {
        "M" => 20,
        "G" => 30,
        _ => return None,
    };
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || digits.starts_with('0')
        || digits.len() > 9
    {
        return None;
    }
    let size = digits.parse::<u64>().ok()? << shift;
    (pp::SCAN_MEMORY_MIN as u64..=pp::SCAN_MEMORY_MAX as u64)
        .contains(&size)
        .then_some(size as usize)
}

/// `rust_scan_limits(options, cpu_count, total_ram)`: (the most engine threads, the memory
/// budget in bytes). scan-workers auto is one thread per core up to MAX_THREADS_CAP, N is
/// N (at least 1); scan-memory auto is an eighth of the memory, SCAN_MEMORY_AUTO_MIN to
/// SCAN_MEMORY_AUTO_MAX. A value that is not valid counts as auto.
pub fn rust_scan_limits(
    options: &HashMap<String, String>,
    cpu_count: usize,
    total_ram: u64,
) -> (usize, usize) {
    let cap = pp::MAX_THREADS_CAP as usize;
    let workers = options.get("scan-workers").map_or("auto", String::as_str);
    let threads = match workers.parse::<usize>() {
        Ok(n) if small_number(workers) && n <= cap => n.max(1),
        _ => cpu_count.min(cap).max(1),
    };
    let budget = parse_size(options.get("scan-memory").map_or("auto", String::as_str))
        .unwrap_or_else(|| {
            (total_ram / 8).clamp(
                pp::SCAN_MEMORY_AUTO_MIN as u64,
                pp::SCAN_MEMORY_AUTO_MAX as u64,
            ) as usize
        });
    (threads, budget)
}

/// `os.cpu_count()`, as the threads this process may use.
pub fn cpu_count() -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get())
}

/// `total_ram()`: the machine's memory in bytes (MemTotal, the value sysconf's
/// SC_PHYS_PAGES pages add up to), 8 GiB where it cannot be read.
pub fn total_ram() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| {
            let line = text.lines().find(|l| l.starts_with("MemTotal:"))?;
            let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
            Some(kb * 1024)
        })
        .filter(|n| *n > 0)
        .unwrap_or(8 << 30)
}

/// The gitleaks rules (`Gitleaks.current_config`): gitleaks.toml, when it is there, and a
/// stamp that changes whenever it does.
struct GitleaksConfig {
    config: PathBuf,
}

impl GitleaksConfig {
    fn new(config: PathBuf) -> GitleaksConfig {
        GitleaksConfig { config }
    }

    /// (the config path gitleaks is given, the stamp).
    fn current(&self) -> (Option<String>, String) {
        let at = stamp(&self.config);
        let path = at.map(|_| self.config.to_string_lossy().into_owned());
        (path, stamp_text(at))
    }
}

/// The rules' stamp for the engine's gitleaks cache: the modification time, with the size
/// and inode too, so a rewrite within one mtime tick also changes it.
fn stamp_text(stamp: Option<FileStamp>) -> String {
    match stamp {
        Some(s) => {
            let secs = match s.mtime.duration_since(SystemTime::UNIX_EPOCH) {
                Ok(d) => d.as_secs_f64(),
                Err(e) => -e.duration().as_secs_f64(),
            };
            format!("{secs:?}/{}/{}:{}", s.len, s.dev, s.ino)
        }
        None => "None".to_string(),
    }
}

/// `marker_key()`: `<state>/marker.key`, made with 32 random bytes when missing. A key that
/// cannot be read or made, or is shorter than 32 bytes, is replaced by a random one for
/// this run (logged: marker ids then change on restart).
fn marker_key(state_dir: &Path, provider: &CryptoProvider) -> Vec<u8> {
    let random = || {
        let mut key = vec![0u8; aidlp_scan::engine::MIN_MARKER_KEY];
        // The provider's secure random (aws-lc); it does not fail in practice.
        provider
            .secure_random
            .fill(&mut key)
            .expect("the system's random generator");
        key
    };
    let path = state_dir.join("marker.key");
    let key = match std::fs::read(&path) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let made = (|| {
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                let mut f = crate::sys::private(&mut options, 0o600).open(&path)?;
                f.write_all(&random())?;
                drop(f);
                std::fs::read(&path)
            })();
            made.unwrap_or_else(|e| {
                log::line(format_args!(
                    "ai-dlp: could not create {} ({e}); marker ids will change on restart",
                    path.display()
                ));
                Vec::new()
            })
        }
        Err(e) => {
            log::line(format_args!(
                "ai-dlp: could not read {} ({e}); marker ids will change on restart",
                path.display()
            ));
            Vec::new()
        }
    };
    if key.len() >= aidlp_scan::engine::MIN_MARKER_KEY {
        key
    } else {
        random()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn scratch(name: &str) -> crate::test_support::Scratch {
        crate::test_support::Scratch::new(&format!("aidlp-inputs-{name}"))
    }

    #[test]
    fn splitlines_like_python() {
        let s = |t: &str| {
            py_splitlines(t.as_bytes())
                .into_iter()
                .map(|l| String::from_utf8(l.to_vec()).unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(s("a\nb\r\nc\rd"), ["a", "b", "c", "d"]);
        assert_eq!(s("a\n\nb\n"), ["a", "", "b"]);
        assert_eq!(
            s("a\x0bb\x0cc\x1cd\x1de\x1ef"),
            ["a", "b", "c", "d", "e", "f"]
        );
        assert_eq!(s("a\u{85}b\u{2028}c\u{2029}d"), ["a", "b", "c", "d"]);
        assert_eq!(s(""), Vec::<String>::new());
        assert_eq!(s("\n"), [""]);
        assert_eq!(s("a\tb c\x1f"), ["a\tb c\x1f"]);
    }

    #[test]
    fn listed_values_like_0_6_0() {
        let dir = scratch("secrets");
        let file = dir.join("secrets.txt");
        // Short lines are dropped; duplicates once; longest first; a byte that is not
        // UTF-8 is kept as Python's surrogate escape; lines are not stripped.
        std::fs::write(&file, b"abc\nlonger-value\nabcd\nabcd\n \xff value\r\n").unwrap();
        let list = SecretList::new(file.clone());
        let got = list.current();
        assert_eq!(
            got.as_slice(),
            [
                b"longer-value".to_vec(),
                b" \xed\xb3\xbf value".to_vec(),
                b"abcd".to_vec(),
            ]
        );
        // Changed within the last second: read again at every call.
        assert!(!Arc::ptr_eq(&got, &list.current()));
        // Settled (an old mtime): kept; changed: read again.
        set_mtime(
            &file,
            SystemTime::now() - std::time::Duration::from_secs(60),
        );
        let got = list.current();
        assert!(Arc::ptr_eq(&got, &list.current()));
        std::fs::write(&file, b"another-one\n").unwrap();
        set_mtime(
            &file,
            SystemTime::now() - std::time::Duration::from_secs(30),
        );
        assert_eq!(list.current().as_slice(), [b"another-one".to_vec()]);
        std::fs::remove_file(&file).unwrap();
        assert!(list.current().is_empty());
    }

    fn set_mtime(file: &Path, when: SystemTime) {
        std::fs::File::options()
            .write(true)
            .open(file)
            .unwrap()
            .set_modified(when)
            .unwrap();
    }

    /// A writer that truncates the file, then writes it: a read that lands in between sees
    /// an empty file. With a coarse mtime the full file can then carry the very same mtime;
    /// it is still read, because the size differs, and while the mtime is recent the file
    /// is read again whatever its stamp.
    #[test]
    fn truncate_then_write_is_never_kept() {
        let dir = scratch("truncate");
        let file = dir.join("secrets.txt");
        let list = SecretList::new(file.clone());
        let tick = SystemTime::now();
        // The reader comes between the truncate and the write.
        std::fs::write(&file, b"").unwrap();
        set_mtime(&file, tick);
        assert!(list.current().is_empty());
        std::fs::write(&file, b"first-value\n").unwrap();
        set_mtime(&file, tick);
        assert_eq!(list.current().as_slice(), [b"first-value".to_vec()]);
        // Same size and same mtime, other content (a rewrite within the tick): read again
        // while the mtime is recent.
        std::fs::write(&file, b"other-value\n").unwrap();
        set_mtime(&file, tick);
        assert_eq!(list.current().as_slice(), [b"other-value".to_vec()]);
        // The same for a file replaced by another (a new inode), and for options.conf.
        let options = Options::new(dir.join("options.conf"));
        std::fs::write(dir.join("options.conf"), "").unwrap();
        set_mtime(&dir.join("options.conf"), tick);
        assert!(options.current().is_empty());
        std::fs::write(dir.join("new.conf"), "pii-email = off\n").unwrap();
        set_mtime(&dir.join("new.conf"), tick);
        std::fs::rename(dir.join("new.conf"), dir.join("options.conf")).unwrap();
        assert_eq!(
            options.current().get("pii-email").map(String::as_str),
            Some("off")
        );
    }

    #[test]
    fn options_in_python_dict_order() {
        let got = parse_options_ordered("b = 1\nA = x # c\nno equals\n b= 2\r\n=v\nc = a=b\n");
        let want: Vec<(String, String)> = [("b", "2"), ("a", "x"), ("", "v"), ("c", "a=b")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn option_problems_like_0_6_0() {
        let problems = |text: &str| option_problems(&parse_options_ordered(text));
        assert!(problems("reveal = on\npii-names = 1\nscan-workers = 16\nscan-memory = 2g\nemail-allow = a.org; b.org\n").is_empty());
        assert_eq!(
            problems(
                "Reveal = Maybe\nscan-wrkers = 2\nscan-workers = 017\nscan-memory = 63M\nscan-engine = pypy\nemail-allow = @x.org\npii-bogus = on\n"
            ),
            [
                "option reveal = 'maybe': expected on or off",
                "unknown option 'scan-wrkers' (ignored)",
                "option scan-workers = '017': expected auto, or a number of worker processes from 0 to 16",
                "option scan-memory = '63m': expected auto, or a size from 64M to 16G",
                "option scan-engine = 'pypy': expected auto, rust or python",
                "option email-allow = '@x.org': expected a comma-separated list of domains",
                "unknown option 'pii-bogus' (ignored)",
            ]
        );
        // Full-width and Arabic-Indic digits are not a number of workers.
        assert_eq!(
            problems("scan-workers = \u{ff11}\u{ff16}\nscan-workers2 = x\n").len(),
            2
        );
        assert_eq!(
            problems("scan-workers = \u{663}\n"),
            [
                "option scan-workers = '\u{663}': expected auto, or a number of worker processes from 0 to 16"
            ]
        );
    }

    /// 0.6.0's `Options.get` logs the local file's problems each time it reads it again;
    /// here once per change of that file (not at every read while it is unsettled).
    #[test]
    fn options_problems_are_logged_once_per_change() {
        let dir = scratch("options-log");
        let local = dir.join("options.conf");
        let o = Options::new(local.clone());
        let read = |o: &Options| {
            let mut logged = Vec::new();
            o.current_logging(&mut |line| logged.push(line));
            logged
        };
        let old = SystemTime::now() - std::time::Duration::from_secs(60);
        // No file: nothing to say.
        assert!(read(&o).is_empty());
        std::fs::write(&local, "reveal = maybe\nfoo = 1\n").unwrap();
        set_mtime(&local, old);
        let shown = local.display();
        assert_eq!(
            read(&o),
            [
                format!("ai-dlp: {shown}: option reveal = 'maybe': expected on or off"),
                format!("ai-dlp: {shown}: unknown option 'foo' (ignored)"),
            ]
        );
        assert!(read(&o).is_empty());
        // A change of the file, read again at every call while it is recent: logged
        // once.
        std::fs::write(&local, "reveal = nope\n").unwrap();
        let tick = SystemTime::now();
        set_mtime(&local, tick);
        assert_eq!(
            read(&o),
            [format!(
                "ai-dlp: {shown}: option reveal = 'nope': expected on or off"
            )]
        );
        assert!(read(&o).is_empty());
        assert!(read(&o).is_empty());
        // Rewritten within the same tick to the same size: its new problem is logged.
        std::fs::write(&local, "reveal = nah!\n").unwrap();
        set_mtime(&local, tick);
        assert_eq!(
            read(&o),
            [format!(
                "ai-dlp: {shown}: option reveal = 'nah!': expected on or off"
            )]
        );
        assert!(read(&o).is_empty());
        // Fixed: nothing more.
        std::fs::write(&local, "reveal = on\n").unwrap();
        assert!(read(&o).is_empty());
    }

    #[test]
    fn allow_list_like_0_6_0() {
        let dir = scratch("allow");
        let hex = "AB".repeat(32);
        std::fs::write(
            dir.join("allow.txt"),
            format!(
                "{hex}  # a comment\nnot-hex\n{}\n  {}\n",
                "1".repeat(63),
                "c".repeat(64)
            ),
        )
        .unwrap();
        let list = AllowList::new(dir.join("allow.txt"));
        let got = list.current();
        let want: HashSet<String> = ["ab".repeat(32), "c".repeat(64)].into_iter().collect();
        assert_eq!(*got, want);
    }

    #[test]
    fn options_and_pii_like_0_6_0() {
        let dir = scratch("options");
        std::fs::write(
            dir.join("options.conf"),
            "PII-Email = OFF # off\n pii-names=on\nscan-workers = 3\nnoequals\nemail-allow = @Example.org; .b.org,, @ \n",
        )
        .unwrap();
        let o = Options::new(dir.join("options.conf"));
        let values = o.current();
        assert_eq!(values.get("pii-email").map(String::as_str), Some("off"));
        assert_eq!(values.get("scan-workers").map(String::as_str), Some("3"));
        assert!(!values.contains_key("noequals"));
        let (enabled, email_allow) = pii_settings(&values);
        assert!(!enabled.contains(&"email-address".to_string()));
        assert!(enabled.contains(&"person-name".to_string()));
        assert!(enabled.contains(&"credit-card".to_string()));
        let mut sorted = enabled.clone();
        sorted.sort();
        assert_eq!(enabled, sorted);
        assert_eq!(email_allow, ["example.org", "b.org", ""]);
        // The defaults: every category on by default, names off.
        let (enabled, email_allow) = pii_settings(&HashMap::new());
        let defaults: Vec<String> = pp::PII_CATEGORIES
            .iter()
            .filter(|(_, (_, on))| *on)
            .map(|(_, (rule, _))| rule.to_string())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(enabled, defaults);
        assert!(email_allow.is_empty());
    }

    #[test]
    fn scan_limits_like_0_6_0() {
        let gib = 1u64 << 30;
        let mib = 1usize << 20;
        assert_eq!(rust_scan_limits(&opts(&[]), 8, 16 * gib), (8, 1 << 30));
        assert_eq!(rust_scan_limits(&opts(&[]), 64, gib), (16, 256 * mib));
        assert_eq!(rust_scan_limits(&opts(&[]), 4, 4 * gib), (4, 512 * mib));
        let o = opts(&[("scan-workers", "0"), ("scan-memory", "512m")]);
        assert_eq!(rust_scan_limits(&o, 8, 16 * gib), (1, 512 * mib));
        let o = opts(&[("scan-workers", "17"), ("scan-memory", "2g")]);
        assert_eq!(rust_scan_limits(&o, 8, 16 * gib), (8, 2 << 30));
        let o = opts(&[("scan-workers", "16"), ("scan-memory", "32m")]);
        assert_eq!(rust_scan_limits(&o, 2, 16 * gib), (16, 1 << 30));
        for bad in [
            "",
            "m",
            "0512m",
            "64k",
            "1234567890m",
            "17g",
            "+64m",
            "64 m",
        ] {
            assert_eq!(parse_size(bad), None, "{bad:?}");
        }
        assert_eq!(parse_size("64M"), Some(64 * mib));
        assert_eq!(parse_size("16g"), Some(16 << 30));
    }

    #[test]
    fn gitleaks_rules_and_their_stamp() {
        let dir = scratch("gitleaks");
        let config = dir.join("gitleaks.toml");
        let g = GitleaksConfig::new(config.clone());
        assert_eq!(g.current(), (None, "None".to_string()));
        std::fs::write(&config, "title = \"rules\"\n").unwrap();
        let (path, stamp) = g.current();
        assert_eq!(path.as_deref(), config.to_str());
        std::fs::write(&config, "title = \"other rules\"\n").unwrap();
        assert_ne!(g.current().1, stamp);
    }

    #[test]
    fn marker_key_is_read_or_made() {
        let dir = scratch("key");
        let provider = crate::ca::provider();
        let made = marker_key(&dir, &provider);
        assert_eq!(made.len(), 32);
        assert_eq!(std::fs::read(dir.join("marker.key")).unwrap(), made);
        assert_eq!(
            marker_key(&dir, &provider),
            made,
            "read back, not made again"
        );
        std::fs::write(dir.join("marker.key"), [5u8; 40]).unwrap();
        assert_eq!(marker_key(&dir, &provider), vec![5u8; 40]);
        // Too short: a random key for this run; the file is left alone.
        std::fs::write(dir.join("marker.key"), [5u8; 8]).unwrap();
        let short = marker_key(&dir, &provider);
        assert_eq!(short.len(), 32);
        assert_ne!(short, vec![5u8; 32]);
        assert_eq!(std::fs::read(dir.join("marker.key")).unwrap(), [5u8; 8]);
    }
}
