//! The settings checks:
//! - `ai-dlp check-config` (0.6.0: linux/ai-dlp runs `aidlp_tool.py check-config
//!   /etc/ai-dlp --harvest $HARVEST_CONF`, aidlp_tool.py `config_problems`): every problem
//!   in options.conf, domains.txt, the CA's coverage, allow.txt, gitleaks.toml and the
//!   harvest list, as `  WARN|FAIL  <message>` lines, or `  PASS  settings are valid`;
//!   exit 1 when there is any problem.
//! - `ai-dlp pii` (aidlp_tool.py `cmd_pii` on /etc/ai-dlp/options.conf): each personal-data
//!   category on or off, and the email domains never redacted.
//!
//! Both read the files the proxy reads ([`UserPaths`]: `AI_DLP_OPTIONS`, `AI_DLP_DOMAINS`,
//! `AI_DLP_CA`, `AI_DLP_ALLOW`, `AI_DLP_GITLEAKS_CONFIG`, each defaulting under
//! `AI_DLP_CONFIG_DIR`, /etc/ai-dlp), where 0.6.0's wrapper hard-codes /etc/ai-dlp: the
//! same files unless a variable is set. Where 0.6.0 stops with a traceback (a file it
//! cannot read), the command prints one `ai-dlp: ...` line on stderr instead, with the same
//! exit code (1).

use crate::out::Out;
use crate::paths::UserPaths;
use crate::py;
use crate::pytoml::{
    self, LoadError, py_eq_opt, repr_opt, rule_tables, sort_key, truthy, type_name,
};
use aidlp_scan::pypatterns::PII_CATEGORIES;
use proxy::domains::Lists;
use proxy::inputs::{option_problems, parse_options_ordered, pii_settings};
use proxy::pytext::{first_word, py_splitlines_str, py_strip};
use std::collections::HashMap;
use std::path::Path;

/// A check's verdict, as 0.6.0's tool prints it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Pass,
    Warn,
    Fail,
    Skip,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Pass => "PASS",
            Level::Warn => "WARN",
            Level::Fail => "FAIL",
            Level::Skip => "SKIP",
        }
    }
}

/// `ai-dlp check-config`.
pub fn check_config(paths: &UserPaths) -> i32 {
    let problems = match config_problems(paths) {
        Ok(problems) => problems,
        Err(why) => {
            // 0.6.0: a traceback, exit 1.
            eprintln!("ai-dlp: {why}");
            return 1;
        }
    };
    let mut out = Out::stdout();
    for (level, message) in &problems {
        out.line(format!("  {}  {message}", level.as_str()));
    }
    if problems.is_empty() {
        out.line("  PASS  settings are valid");
    }
    out.exit_code(if problems.is_empty() { 0 } else { 1 })
}

/// 0.6.0's `config_problems(conf, harvest)`: [`all_problems`], or Err (one line) where 0.6.0
/// raises.
pub fn config_problems(paths: &UserPaths) -> Result<Vec<(Level, String)>, String> {
    let (problems, unread) = all_problems(paths);
    match unread.into_iter().next() {
        Some(why) => Err(why),
        None => Ok(problems),
    }
}

/// (level, message) for every problem in the settings files (`paths.options`, `domains`,
/// `ca`, `allow`, `gitleaks_config`), and in the harvest list (`paths.harvest_conf`, which
/// the wrapper always passes); the level is WARN or FAIL. And one line for each file 0.6.0
/// would stop at: domains.txt, allow.txt or the harvest list exists but cannot be read, or a
/// harvest line's `~` names no home folder.
pub fn all_problems(paths: &UserPaths) -> (Vec<(Level, String)>, Vec<String>) {
    let mut out = Vec::new();
    // options.conf: read as `Options._read` reads it, nothing when it cannot be read.
    let options = &paths.options;
    if exists(options) {
        let values = std::fs::read(options)
            .map(|raw| parse_options_ordered(&String::from_utf8_lossy(&raw)))
            .unwrap_or_default();
        let shown = py::path(options);
        for problem in option_problems(&values) {
            out.push((Level::Warn, format!("{shown}: {problem}")));
        }
    }
    let domains = domain_problems(&paths.domains, &paths.ca, &mut out);
    let allow = allow_problems(&paths.allow, &mut out);
    if exists(&paths.gitleaks_config) {
        gitleaks_problems(&paths.gitleaks_config, &mut out);
    }
    let harvest = harvest_problems(&paths.harvest_conf, &mut out);
    let unread = [domains, allow, harvest];
    (out, unread.into_iter().filter_map(Result::err).collect())
}

/// allow.txt's lines that are not fingerprints.
fn allow_problems(allow: &Path, out: &mut Vec<(Level, String)>) -> Result<(), String> {
    if !exists(allow) {
        return Ok(());
    }
    let text = read_text(allow)?;
    let shown = py::path(allow);
    for (n, line) in py_splitlines_str(&text).into_iter().enumerate() {
        let first = first_word(line.split('#').next().unwrap_or_default());
        if first.is_some_and(|word| !is_fingerprint(word)) {
            out.push((
                Level::Warn,
                format!(
                    "{shown}:{}: not a fingerprint (add values with ai-dlp allow), ignored",
                    n + 1
                ),
            ));
        }
    }
    Ok(())
}

/// The harvest list's lines that are not folders.
fn harvest_problems(harvest: &Path, out: &mut Vec<(Level, String)>) -> Result<(), String> {
    if !exists(harvest) {
        return Ok(());
    }
    let text = read_text(harvest)?;
    let shown = py::path(harvest);
    for line in py_splitlines_str(&text) {
        let line = py_strip(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let folder = py::expanduser(line).map_err(|e| format!("{shown}: {line}: {e}"))?;
        if !Path::new(&folder).is_dir() {
            out.push((
                Level::Warn,
                format!("{shown}: {line} is not a folder (skipped when harvesting)"),
            ));
        }
    }
    Ok(())
}

/// domains.txt's problems: entries that are not domain names (the inspected list's, then
/// the relay list's, each once, cut to 80 characters), no domain listed, and the listed
/// domains the CA in `ca` does not cover (the first 8).
fn domain_problems(
    domains: &Path,
    ca: &Path,
    out: &mut Vec<(Level, String)>,
) -> Result<(), String> {
    let shown = py::path(domains);
    if !exists(domains) {
        out.push((
            Level::Warn,
            format!("{shown} is missing: only the built-in Anthropic domains are inspected"),
        ));
        return Ok(());
    }
    let text = read_text(domains)?;
    let (mut bad, mut bad_relay) = (Vec::new(), Vec::new());
    let lists = Lists::parse(&text, |entry, relay| {
        let list: &mut Vec<String> = if relay { &mut bad_relay } else { &mut bad };
        list.push(entry.to_string());
    });
    let mut seen = std::collections::HashSet::new();
    for entry in bad.into_iter().chain(bad_relay) {
        if seen.insert(entry.clone()) {
            out.push((
                Level::Warn,
                format!(
                    "{shown}: not a domain name, ignored: {}",
                    py::repr(py::chars(&entry, 80))
                ),
            ));
        }
    }
    // `parse_domains(text) + parse_relay(text)`: a domain listed both ways is here twice.
    let listed: Vec<&String> = lists.inspect.iter().chain(&lists.relay).collect();
    if listed.is_empty() {
        out.push((
            Level::Fail,
            format!("{shown}: no domains listed: nothing is inspected"),
        ));
    }
    let permitted = if exists(ca) {
        proxy::ca::permitted_names_of(ca).unwrap_or(None)
    } else {
        None
    };
    if let Some(permitted) = permitted {
        let missing: Vec<&str> = listed
            .iter()
            .filter(|d| !proxy::ca::covered(d, Some(&permitted)))
            .map(|d| d.as_str())
            .collect();
        if !missing.is_empty() {
            out.push((
                Level::Warn,
                format!(
                    "the CA does not cover {}: not inspected until the installer is run again",
                    missing[..missing.len().min(8)].join(", ")
                ),
            ));
        }
    }
    Ok(())
}

/// gitleaks.toml's problems, as 0.6.0 finds them with `tomllib`: a rule without an id or
/// without a regex or path (FAIL), an id defined twice (WARN, in sorted order where
/// 0.6.0's set order varies), and a file that is not valid TOML or cannot be read (FAIL,
/// the parser's or the OS's message cut to 120 characters). One that could not be parsed at
/// all is a FAIL that says so. Ids and rules are judged by Python's truthiness and equality
/// (`1 == 1.0 == true`).
fn gitleaks_problems(rules: &Path, out: &mut Vec<(Level, String)>) {
    rules_problems(rules, std::fs::read(rules), out);
}

/// [`gitleaks_problems`] for what was `read` of the file `rules`, or is to be written there.
pub(crate) fn rules_problems(
    rules: &Path,
    read: std::io::Result<Vec<u8>>,
    out: &mut Vec<(Level, String)>,
) {
    let shown = py::path(rules);
    let fail_toml = |why: String| {
        (
            Level::Fail,
            format!(
                "{shown}: {}: gitleaks fails and only ai-dlp's built-in rules run",
                LoadError::Invalid(why).verdict()
            ),
        )
    };
    let raw = match read {
        Ok(raw) => raw,
        Err(e) => return out.push(fail_toml(py::os_error(&e, rules))),
    };
    let text = match pytoml::read_text(&raw) {
        Ok(text) => text,
        Err(why) => return out.push(fail_toml(why)),
    };
    let doc = match pytoml::loads(&text) {
        Ok(doc) => doc,
        Err(LoadError::Invalid(why)) => return out.push(fail_toml(why)),
        // Nothing is known about the file, so nothing is said about gitleaks.
        Err(unchecked) => {
            return out.push((Level::Fail, format!("{shown}: {}", unchecked.verdict())));
        }
    };
    let rules_list = match rule_tables(&doc) {
        Ok(list) => list,
        Err(why) => return out.push(fail_toml(why)),
    };
    let ids: Vec<Option<&toml::Value>> = rules_list.iter().map(|r| r.get("id")).collect();
    for rule in &rules_list {
        let has = |key: &str| rule.get(key).is_some_and(truthy);
        if !has("id") || !(has("regex") || has("path")) {
            out.push((
                Level::Fail,
                format!("{shown}: a rule without an id or a regex: gitleaks will refuse the file"),
            ));
        }
    }
    // `{i for i in ids if ids.count(i) > 1}`: a set keeps the first of equal values, and
    // an unhashable one (a list or table) raises when it is added.
    let mut dups: Vec<Option<&toml::Value>> = Vec::new();
    for id in &ids {
        if ids.iter().filter(|other| py_eq_opt(**other, *id)).count() < 2 {
            continue;
        }
        if let Some(v @ (toml::Value::Array(_) | toml::Value::Table(_))) = id {
            return out.push(fail_toml(format!("unhashable type: '{}'", type_name(v))));
        }
        if !dups.iter().any(|d| py_eq_opt(*d, *id)) {
            dups.push(*id);
        }
    }
    dups.sort_by_key(|d| sort_key(*d));
    for id in dups {
        out.push((
            Level::Warn,
            format!("{shown}: rule id {} is defined twice", repr_opt(id)),
        ));
    }
}

/// `re.fullmatch(r"[0-9a-fA-F]{64}", word)`: an allow.txt fingerprint.
fn is_fingerprint(word: &str) -> bool {
    word.len() == 64 && word.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `Path.exists()`: the path, links followed, can be stat'ed.
fn exists(path: &Path) -> bool {
    std::fs::metadata(path).is_ok()
}

/// `path.read_text(encoding="utf-8", errors="replace")`, or the line 0.6.0's traceback
/// would end with.
fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read(path)
        .map(|raw| String::from_utf8_lossy(&raw).into_owned())
        .map_err(|e| format!("cannot read the settings: {}", py::os_error(&e, path)))
}

/// What each personal-data category redacts (aidlp_tool.py `cmd_pii`).
pub(super) fn pii_what(category: &str) -> &'static str {
    match category {
        "phone" => "Ethiopian mobile numbers (09.., 07.., +251)",
        "email" => "email addresses",
        "card" => "card numbers (Luhn-checked)",
        "iban" => "IBANs (check digits)",
        "tin" => "TIN after a TIN label",
        "bank-account" => "account numbers after an account label",
        "passport" => "passport numbers after a passport label",
        "names" => "names after a person-name label (full_name: ...)",
        _ => "",
    }
}

/// 0.6.0's `Options(path)` as its first `get` reads it: the file's options (none when it
/// cannot be read), its problems named on stderr (`ai-dlp: <path>: <problem>`).
pub fn read_options(options: &Path) -> HashMap<String, String> {
    let values = option_lines(options);
    let shown = py::path(options);
    for problem in option_problems(&values) {
        eprintln!("ai-dlp: {shown}: {problem}");
    }
    values.into_iter().collect()
}

/// An options file's options, none when it cannot be read.
fn option_lines(options: &Path) -> Vec<(String, String)> {
    std::fs::read(options)
        .map(|raw| parse_options_ordered(&String::from_utf8_lossy(&raw)))
        .unwrap_or_default()
}

/// The options in effect, as the proxy takes them: options.conf's, the last line of each.
pub fn options_in_effect(paths: &UserPaths) -> HashMap<String, String> {
    option_lines(&paths.options).into_iter().collect()
}

/// `ai-dlp pii` (no arguments): the categories in effect ([`options_in_effect`]), each
/// `  {category:<13} {on |off}  {what}`, then the email domains never redacted. The local
/// file's problems are named on stderr ([`read_options`]).
pub fn pii(paths: &UserPaths) -> i32 {
    read_options(&paths.options);
    let (enabled, allow) = pii_settings(&options_in_effect(paths));
    let mut out = Out::stdout();
    for (category, (rule, default)) in PII_CATEGORIES {
        let state = if enabled.iter().any(|r| r == rule) {
            "on "
        } else {
            "off"
        };
        let note = if *default { "" } else { "  (off by default)" };
        out.line(format!(
            "  {} {state}  {}{note}",
            String::from_utf8_lossy(&py::ljust(category, 13)),
            pii_what(category)
        ));
    }
    let allow = if allow.is_empty() {
        "(none; ai-dlp pii email-allow DOMAIN,...)".to_string()
    } else {
        allow.join(", ")
    };
    out.line(format!("  email addresses never redacted at: {allow}"));
    out.exit_code(0)
}
