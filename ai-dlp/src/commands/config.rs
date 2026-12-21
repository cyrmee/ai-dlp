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
use aidlp_scan::pypatterns::PII_CATEGORIES;
use proxy::domains::Lists;
use proxy::inputs::{option_problems, parse_options_ordered, pii_settings};
use proxy::pytext::{first_word, py_splitlines_str, py_strip};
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

/// 0.6.0's `config_problems(conf, harvest)`: (level, message) for every problem in the
/// settings files (`paths.options`, `domains`, `ca`, `allow`, `gitleaks_config`), and in
/// the harvest list (`paths.harvest_conf`, which the wrapper always passes); the level is
/// WARN or FAIL. Err
/// (one line) where 0.6.0 raises: domains.txt, allow.txt or the harvest list exists but
/// cannot be read, or a harvest line's `~` names no home folder.
pub fn config_problems(paths: &UserPaths) -> Result<Vec<(Level, String)>, String> {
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
    domain_problems(&paths.domains, &paths.ca, &mut out)?;
    let allow = &paths.allow;
    if exists(allow) {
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
    }
    if exists(&paths.gitleaks_config) {
        gitleaks_problems(&paths.gitleaks_config, &mut out);
    }
    let harvest = &paths.harvest_conf;
    if exists(harvest) {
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
    }
    Ok(out)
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
/// the parser's or the OS's message cut to 120 characters). Ids and rules are judged by
/// Python's truthiness and equality (`1 == 1.0 == true`).
fn gitleaks_problems(rules: &Path, out: &mut Vec<(Level, String)>) {
    let shown = py::path(rules);
    let fail_toml = |why: String| {
        (
            Level::Fail,
            format!(
                "{shown}: not valid TOML ({}): gitleaks fails and only ai-dlp's built-in \
                 rules run",
                String::from_utf8_lossy(py::chars(&why, 120))
            ),
        )
    };
    let raw = match std::fs::read(rules) {
        Ok(raw) => raw,
        Err(e) => return out.push(fail_toml(py::os_error(&e, rules))),
    };
    // `read_text(encoding="utf-8")`: strict UTF-8, then universal newlines (`\r\n` and a
    // lone `\r` read as `\n`). A byte order mark stays a character, which tomllib refuses.
    let text = match std::str::from_utf8(&raw) {
        Ok(text) => text.replace("\r\n", "\n").replace('\r', "\n"),
        Err(e) => return out.push(fail_toml(utf8_error(&raw, &e))),
    };
    if text.starts_with('\u{feff}') {
        return out.push(fail_toml(
            "Invalid statement (at line 1, column 1)".to_string(),
        ));
    }
    let doc = match text.parse::<toml::Table>() {
        Ok(doc) => doc,
        Err(e) => return out.push(fail_toml(toml_error(&text, &e))),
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

/// `doc.get("rules", [])` taken as a list of rules (dicts), or the error Python raises
/// when it is not one: iterating a number is a TypeError, and `.get` on anything but a
/// dict (a table's keys and a string's characters are strings) an AttributeError.
fn rule_tables(doc: &toml::Table) -> Result<Vec<&toml::Table>, String> {
    let no_get = |name: &str| format!("'{name}' object has no attribute 'get'");
    match doc.get("rules") {
        None => Ok(Vec::new()),
        Some(toml::Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                toml::Value::Table(t) => Ok(t),
                other => Err(no_get(type_name(other))),
            })
            .collect(),
        Some(toml::Value::Table(t)) if t.is_empty() => Ok(Vec::new()),
        Some(toml::Value::String(s)) if s.is_empty() => Ok(Vec::new()),
        Some(toml::Value::Table(_) | toml::Value::String(_)) => Err(no_get("str")),
        Some(other) => Err(format!("'{}' object is not iterable", type_name(other))),
    }
}

/// The Python type `tomllib` gives a TOML value, by its name in Python's messages.
fn type_name(v: &toml::Value) -> &'static str {
    match v {
        toml::Value::String(_) => "str",
        toml::Value::Integer(_) => "int",
        toml::Value::Float(_) => "float",
        toml::Value::Boolean(_) => "bool",
        toml::Value::Array(_) => "list",
        toml::Value::Table(_) => "dict",
        toml::Value::Datetime(d) => match (d.date, d.time) {
            (Some(_), Some(_)) => "datetime.datetime",
            (Some(_), None) => "datetime.date",
            _ => "datetime.time",
        },
    }
}

/// Python's `bool(v)`: empty strings, lists and tables, zero and false are false; dates
/// and times are true.
fn truthy(v: &toml::Value) -> bool {
    match v {
        toml::Value::String(s) => !s.is_empty(),
        toml::Value::Integer(i) => *i != 0,
        toml::Value::Float(f) => *f != 0.0,
        toml::Value::Boolean(b) => *b,
        toml::Value::Array(a) => !a.is_empty(),
        toml::Value::Table(t) => !t.is_empty(),
        toml::Value::Datetime(_) => true,
    }
}

/// A number as Python compares it: bools are 0 and 1.
enum Num {
    Int(i64),
    Float(f64),
}

fn num(v: &toml::Value) -> Option<Num> {
    match v {
        toml::Value::Integer(i) => Some(Num::Int(*i)),
        toml::Value::Boolean(b) => Some(Num::Int(*b as i64)),
        toml::Value::Float(f) => Some(Num::Float(*f)),
        _ => None,
    }
}

/// Python's `a == b` for the values `tomllib` makes (None for a missing id).
fn py_eq_opt(a: Option<&toml::Value>, b: Option<&toml::Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => py_eq(a, b),
        _ => false,
    }
}

fn py_eq(a: &toml::Value, b: &toml::Value) -> bool {
    use toml::Value as V;
    if let (Some(x), Some(y)) = (num(a), num(b)) {
        return match (x, y) {
            (Num::Int(x), Num::Int(y)) => x == y,
            (Num::Float(x), Num::Float(y)) => x == y,
            (Num::Int(i), Num::Float(f)) | (Num::Float(f), Num::Int(i)) => {
                f.fract() == 0.0 && f.abs() < 1e19 && f as i128 == i as i128
            }
        };
    }
    match (a, b) {
        (V::String(x), V::String(y)) => x == y,
        (V::Array(x), V::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| py_eq(x, y))
        }
        (V::Table(x), V::Table(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| py_eq(v, w)))
        }
        (V::Datetime(x), V::Datetime(y)) => datetime_eq(x, y),
        _ => false,
    }
}

/// Python's equality of the `datetime`, `date` and `time` objects `tomllib` makes: a
/// date is never equal to a datetime, a naive datetime never to an aware one, and aware
/// ones are equal when they name the same instant.
fn datetime_eq(x: &toml::value::Datetime, y: &toml::value::Datetime) -> bool {
    let micros = |t: &toml::value::Time| {
        ((t.hour as i64 * 60 + t.minute as i64) * 60 + t.second as i64) * 1_000_000
            + (t.nanosecond / 1000) as i64
    };
    let offset = |o: &Option<toml::value::Offset>| match o {
        None => None,
        Some(toml::value::Offset::Z) => Some(0i64),
        Some(toml::value::Offset::Custom { minutes }) => Some(*minutes as i64),
    };
    let days = |d: &toml::value::Date| days_from_civil(d.year as i64, d.month as i64, d.day as i64);
    match ((x.date, x.time), (y.date, y.time)) {
        ((Some(xd), Some(xt)), (Some(yd), Some(yt))) => {
            match (offset(&x.offset), offset(&y.offset)) {
                (None, None) => xd == yd && micros(&xt) == micros(&yt),
                (Some(xo), Some(yo)) => {
                    let at = |d, t, o: i64| days(d) * 86_400_000_000 + micros(t) - o * 60_000_000;
                    at(&xd, &xt, xo) == at(&yd, &yt, yo)
                }
                _ => false,
            }
        }
        ((Some(xd), None), (Some(yd), None)) => xd == yd,
        ((None, Some(xt)), (None, Some(yt))) => micros(&xt) == micros(&yt),
        _ => false,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The order duplicate ids are listed in: None, numbers, strings (by code point), dates
/// and times, each group by value.
fn sort_key(v: Option<&toml::Value>) -> (u8, String, i128, String) {
    match v {
        None => (0, String::new(), 0, String::new()),
        Some(v) => match num(v) {
            Some(Num::Int(i)) => (1, String::new(), i as i128 * 1_000_000, String::new()),
            Some(Num::Float(f)) => (1, String::new(), (f * 1e6) as i128, repr(v)),
            None => match v {
                toml::Value::String(s) => (2, s.clone(), 0, String::new()),
                _ => (3, String::new(), 0, repr(v)),
            },
        },
    }
}

fn repr_opt(v: Option<&toml::Value>) -> String {
    v.map_or_else(|| "None".to_string(), repr)
}

/// Python's `repr()` of a value `tomllib` makes.
fn repr(v: &toml::Value) -> String {
    match v {
        toml::Value::String(s) => py::repr(s),
        toml::Value::Integer(i) => i.to_string(),
        toml::Value::Float(f) => float_repr(*f),
        toml::Value::Boolean(b) => if *b { "True" } else { "False" }.to_string(),
        toml::Value::Array(items) => {
            let items: Vec<String> = items.iter().map(repr).collect();
            format!("[{}]", items.join(", "))
        }
        toml::Value::Table(t) => {
            let items: Vec<String> = t
                .iter()
                .map(|(k, v)| format!("{}: {}", py::repr(k), repr(v)))
                .collect();
            format!("{{{}}}", items.join(", "))
        }
        toml::Value::Datetime(d) => datetime_repr(d),
    }
}

/// Python's `repr(float)`: the shortest digits that read back the same, in positional
/// form from 1e-4 up to 1e16 (with `.0` for a whole number), otherwise as `1e+16`.
fn float_repr(f: f64) -> String {
    if f.is_nan() {
        return "nan".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    let sci = format!("{f:e}");
    let (mantissa, exp) = sci.split_once('e').expect("{:e} has an exponent");
    let exp: i32 = exp.parse().expect("an exponent");
    let (sign, mantissa) = match mantissa.strip_prefix('-') {
        Some(m) => ("-", m),
        None => ("", mantissa),
    };
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    if !(-5 < exp && exp < 16) {
        let mut m = digits[..1].to_string();
        if digits.len() > 1 {
            m = format!("{m}.{}", &digits[1..]);
        }
        let e_sign = if exp < 0 { '-' } else { '+' };
        return format!("{sign}{m}e{e_sign}{:02}", exp.abs());
    }
    let point = exp + 1;
    let body = if point <= 0 {
        format!("0.{}{digits}", "0".repeat((-point) as usize))
    } else if point as usize >= digits.len() {
        format!("{digits}{}.0", "0".repeat(point as usize - digits.len()))
    } else {
        format!(
            "{}.{}",
            &digits[..point as usize],
            &digits[point as usize..]
        )
    };
    format!("{sign}{body}")
}

/// Python's `repr()` of the `datetime`, `date` or `time` `tomllib` makes (microseconds:
/// tomllib keeps 6 digits of a fraction).
fn datetime_repr(d: &toml::value::Datetime) -> String {
    let time_fields = |t: &toml::value::Time| {
        let mut f = vec![
            t.hour as u32,
            t.minute as u32,
            t.second as u32,
            t.nanosecond / 1000,
        ];
        for _ in 0..2 {
            if f.last() == Some(&0) {
                f.pop();
            }
        }
        f.iter().map(u32::to_string).collect::<Vec<_>>()
    };
    let tz = |o: &toml::value::Offset| match o {
        toml::value::Offset::Z | toml::value::Offset::Custom { minutes: 0 } => {
            "datetime.timezone.utc".to_string()
        }
        toml::value::Offset::Custom { minutes } => {
            let secs = *minutes as i64 * 60;
            let (days, secs) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
            let delta = match (days, secs) {
                (0, s) => format!("seconds={s}"),
                (d, 0) => format!("days={d}"),
                (d, s) => format!("days={d}, seconds={s}"),
            };
            format!("datetime.timezone(datetime.timedelta({delta}))")
        }
    };
    match (d.date, d.time) {
        (Some(date), Some(time)) => {
            let mut f = vec![
                date.year.to_string(),
                date.month.to_string(),
                date.day.to_string(),
            ];
            let mut t = time_fields(&time);
            // A datetime drops a zero second and microsecond, never the minute.
            while t.len() < 2 {
                t.push("0".to_string());
            }
            f.extend(t);
            if let Some(o) = &d.offset {
                f.push(format!("tzinfo={}", tz(o)));
            }
            format!("datetime.datetime({})", f.join(", "))
        }
        (Some(date), None) => format!("datetime.date({}, {}, {})", date.year, date.month, date.day),
        (_, Some(time)) => {
            let mut t = time_fields(&time);
            while t.len() < 2 {
                t.push("0".to_string());
            }
            format!("datetime.time({})", t.join(", "))
        }
        (None, None) => "None".to_string(),
    }
}

/// Python's `UnicodeDecodeError` text for `raw`, which is not UTF-8.
/// The bad sequence is the start byte and the continuation bytes that fit it (Rust's
/// `error_len`, or what is left at the end): one byte is named by its value, more by their
/// positions (`bytes in position 1-2`).
pub fn utf8_error(raw: &[u8], e: &std::str::Utf8Error) -> String {
    let at = e.valid_up_to();
    let (len, reason) = match e.error_len() {
        None => (raw.len() - at, "unexpected end of data"),
        Some(n) if matches!(raw[at], 0x80..=0xc1 | 0xf5..=0xff) => (n, "invalid start byte"),
        Some(n) => (n, "invalid continuation byte"),
    };
    if len > 1 {
        format!(
            "'utf-8' codec can't decode bytes in position {at}-{}: {reason}",
            at + len - 1
        )
    } else {
        format!(
            "'utf-8' codec can't decode byte 0x{:02x} in position {at}: {reason}",
            raw[at]
        )
    }
}

/// A TOML parser error on one line, as `tomllib` words its own: the message, then where
/// (`(at line L, column C)`).
fn toml_error(text: &str, e: &toml::de::Error) -> String {
    let message = e
        .message()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("; ");
    match e.span() {
        Some(span) => {
            let before = &text[..span.start.min(text.len())];
            let line = before.matches('\n').count() + 1;
            let column = before
                .rsplit('\n')
                .next()
                .unwrap_or_default()
                .chars()
                .count()
                + 1;
            format!("{message} (at line {line}, column {column})")
        }
        None => message,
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
fn pii_what(category: &str) -> &'static str {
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

/// `ai-dlp pii` (no arguments): the categories of `options` (`UserPaths::options` alone, as
/// 0.6.0's `Options(path)` without the team policy), each `  {category:<13} {on |off}
/// {what}`, then the email domains never redacted. Its option problems go to stderr, as
/// 0.6.0's `Options.get` logs them (`ai-dlp: <path>: <problem>`).
pub fn pii(options: &Path) -> i32 {
    let values = std::fs::read(options)
        .map(|raw| parse_options_ordered(&String::from_utf8_lossy(&raw)))
        .unwrap_or_default();
    let shown = py::path(options);
    for problem in option_problems(&values) {
        eprintln!("ai-dlp: {shown}: {problem}");
    }
    let (enabled, allow) = pii_settings(&values.into_iter().collect());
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

/// `ai-dlp pii` with arguments: setting a category or `email-allow` elevates
/// `set-option`, which comes with the option setters (phase 4 Task 9).
pub fn pii_set(_args: &[std::ffi::OsString]) -> i32 {
    eprintln!("ai-dlp: pii: setting a category or email-allow is not in this build yet");
    2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn float_repr_like_python() {
        let cases = [
            (1.0, "1.0"),
            (2.5, "2.5"),
            (-0.0, "-0.0"),
            (0.1, "0.1"),
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.5e300, "1.5e+300"),
            (123456.789, "123456.789"),
            (f64::INFINITY, "inf"),
        ];
        for (f, want) in cases {
            assert_eq!(float_repr(f), want, "{f}");
        }
    }

    #[test]
    fn datetime_repr_like_python() {
        let parse = |s: &str| -> toml::value::Datetime { s.parse().unwrap() };
        assert_eq!(
            datetime_repr(&parse("2020-01-02T03:04:00")),
            "datetime.datetime(2020, 1, 2, 3, 4)"
        );
        assert_eq!(
            datetime_repr(&parse("2020-01-02T03:04:05.5Z")),
            "datetime.datetime(2020, 1, 2, 3, 4, 5, 500000, tzinfo=datetime.timezone.utc)"
        );
        assert_eq!(
            datetime_repr(&parse("2020-01-02T00:00:00-01:00")),
            "datetime.datetime(2020, 1, 2, 0, 0, tzinfo=datetime.timezone(datetime.timedelta(days=-1, seconds=82800)))"
        );
        assert_eq!(
            datetime_repr(&parse("2020-01-02")),
            "datetime.date(2020, 1, 2)"
        );
        assert_eq!(datetime_repr(&parse("07:32:00")), "datetime.time(7, 32)");
        assert!(datetime_eq(
            &parse("2020-01-02T01:00:00+01:00"),
            &parse("2020-01-02T00:00:00Z")
        ));
        assert!(!datetime_eq(
            &parse("2020-01-02T00:00:00"),
            &parse("2020-01-02T00:00:00Z")
        ));
    }

    #[test]
    fn utf8_errors_as_python_words_them() {
        let msg = |raw: &[u8]| utf8_error(raw, &std::str::from_utf8(raw).unwrap_err());
        assert_eq!(
            msg(b"ab\xff"),
            "'utf-8' codec can't decode byte 0xff in position 2: invalid start byte"
        );
        assert_eq!(
            msg(b"\xe2\x28\xa1"),
            "'utf-8' codec can't decode byte 0xe2 in position 0: invalid continuation byte"
        );
        assert_eq!(
            msg(b"a\xe2\x82"),
            "'utf-8' codec can't decode bytes in position 1-2: unexpected end of data"
        );
        assert_eq!(
            msg(b"\xe2\x82("),
            "'utf-8' codec can't decode bytes in position 0-1: invalid continuation byte"
        );
        assert_eq!(
            msg(b"\xf0\x9f\x98x"),
            "'utf-8' codec can't decode bytes in position 0-2: invalid continuation byte"
        );
        assert_eq!(
            msg(b"ab\xe2"),
            "'utf-8' codec can't decode byte 0xe2 in position 2: unexpected end of data"
        );
        assert_eq!(
            msg(b"\xed\xa0\x80"),
            "'utf-8' codec can't decode byte 0xed in position 0: invalid continuation byte"
        );
    }
}
