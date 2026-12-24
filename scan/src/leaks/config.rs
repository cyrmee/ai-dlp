//! gitleaks' rules files (config/config.go): the rules of a file, and gitleaks' own where it
//! extends them. Read as gitleaks reads them, or not at all: a file with something this does not
//! know is an error, and the caller then has gitleaks itself scan.

use super::goregex;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use toml::{Table, Value};

/// gitleaks 8.30.1's rules.
const DEFAULT: &str = include_str!("../../../core/gitleaks/default.toml");

/// What a rule or everything is let through for.
#[derive(Debug)]
pub struct Allow {
    /// All of its checks must hold, not one of them.
    pub and: bool,
    pub target: Target,
    pub regexes: Option<Regex>,
    pub stopwords: Option<AhoCorasick>,
    /// It has a check on commits or paths: a text has neither, so this one never holds.
    pub elsewhere: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Target {
    Secret,
    Match,
    Line,
}

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    /// Compiled at the first text that has one of its keywords.
    pub regex: Lazy,
    pub entropy: f64,
    pub secret_group: usize,
    pub allow: Vec<Allow>,
    /// Its id says it is a generic one: a finding gives way to a better rule's.
    pub generic: bool,
}

#[derive(Debug)]
pub struct Lazy {
    pattern: String,
    regex: OnceLock<Regex>,
}

impl Lazy {
    pub fn get(&self) -> &Regex {
        self.regex.get_or_init(|| {
            goregex::compile(&self.pattern).expect("it was compiled when the rules were read")
        })
    }
}

#[derive(Debug)]
pub struct Rules {
    pub rules: Vec<Rule>,
    /// The rules that look at every text.
    pub always: Vec<usize>,
    /// The keywords (in lower case), and the rules of each.
    pub keywords: AhoCorasick,
    pub of_keyword: Vec<Vec<usize>>,
    pub allow: Vec<Allow>,
}

/// A rule as a file has it: what is not there is None or empty.
#[derive(Clone, Default)]
struct Entry {
    regex: Option<String>,
    path: Option<String>,
    entropy: f64,
    secret_group: usize,
    keywords: Vec<String>,
    allow: Vec<Entries>,
    skip: bool,
    /// Its regex is gitleaks' own, which the tests compile.
    known: bool,
}

/// An allowlist as a file has it.
type Entries = Table;

type Result<T> = std::result::Result<T, String>;

impl Rules {
    /// The rules of the file `text`; None: gitleaks' own.
    pub fn read(text: Option<&str>) -> Result<Rules> {
        let mut own = file(DEFAULT)?;
        own.rules.values_mut().for_each(|rule| rule.known = true);
        let all = match text {
            None => own,
            Some(text) => {
                let mut theirs = file(text)?;
                if theirs.extends {
                    extend(&mut theirs, own);
                }
                theirs
            }
        };
        build(all)
    }
}

struct File {
    rules: BTreeMap<String, Entry>,
    allow: Vec<Entries>,
    extends: bool,
    disabled: Vec<String>,
}

/// The file's tables with their keys in lower case, as gitleaks' reader makes them.
fn lower(table: Table) -> Table {
    let value = |v: Value| match v {
        Value::Table(t) => Value::Table(lower(t)),
        Value::Array(a) => Value::Array(
            a.into_iter()
                .map(|v| match v {
                    Value::Table(t) => Value::Table(lower(t)),
                    v => v,
                })
                .collect(),
        ),
        v => v,
    };
    table
        .into_iter()
        .map(|(k, v)| (k.to_lowercase(), value(v)))
        .collect()
}

fn string(table: &Table, key: &str) -> Result<Option<String>> {
    match table.get(key) {
        None => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("{key} is not a text")),
    }
}

fn strings(table: &Table, key: &str) -> Result<Vec<String>> {
    match table.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(all)) => all
            .iter()
            .map(|v| v.as_str().map(str::to_string))
            .collect::<Option<_>>()
            .ok_or(format!("{key} is not a list of texts")),
        Some(_) => Err(format!("{key} is not a list")),
    }
}

/// `[[key]]`, or `[old]`, its older form.
fn tables(table: &Table, key: &str, old: &str) -> Result<Vec<Table>> {
    let mut all = match table.get(key) {
        None => Vec::new(),
        Some(Value::Array(all)) => all
            .iter()
            .map(|v| v.as_table().cloned())
            .collect::<Option<_>>()
            .ok_or(format!("{key} is not a list of tables"))?,
        Some(_) => return Err(format!("{key} is not a list")),
    };
    match table.get(old) {
        None => {}
        Some(Value::Table(one)) if all.is_empty() => all.push(one.clone()),
        Some(_) => return Err(format!("{old} beside {key}")),
    }
    Ok(all)
}

fn file(text: &str) -> Result<File> {
    let doc: Table = text
        .parse()
        .map_err(|e: toml::de::Error| e.message().to_string())?;
    let doc = lower(doc);
    let mut rules = BTreeMap::new();
    for rule in tables(&doc, "rules", "")? {
        let id = string(&rule, "id")?.ok_or("a rule without an id")?;
        if rule.contains_key("required") {
            return Err(format!("{id}: `required` is not supported"));
        }
        let entry = Entry {
            regex: string(&rule, "regex")?,
            path: string(&rule, "path")?,
            entropy: match rule.get("entropy") {
                None => 0.0,
                Some(Value::Float(f)) => *f,
                Some(Value::Integer(i)) => *i as f64,
                Some(_) => return Err(format!("{id}: entropy is not a number")),
            },
            secret_group: match rule.get("secretgroup") {
                None => 0,
                Some(Value::Integer(i)) if *i >= 0 => *i as usize,
                Some(_) => return Err(format!("{id}: secretGroup is not a number")),
            },
            keywords: strings(&rule, "keywords")?,
            allow: tables(&rule, "allowlists", "allowlist")?,
            skip: match rule.get("skipreport") {
                None => false,
                Some(Value::Boolean(b)) => *b,
                Some(_) => return Err(format!("{id}: skipReport is not true or false")),
            },
            known: false,
        };
        if entry.regex.is_none() && entry.path.is_none() {
            return Err(format!("{id}: neither a regex nor a path"));
        }
        rules.insert(id, entry); // the last one of an id, as in gitleaks
    }
    let extend = match doc.get("extend") {
        None => Table::new(),
        Some(Value::Table(t)) => t.clone(),
        Some(_) => return Err("extend is not a table".into()),
    };
    if string(&extend, "path")?.is_some() || string(&extend, "url")?.is_some() {
        return Err("extending another file is not supported".into());
    }
    let mut allow = Vec::new();
    for one in tables(&doc, "allowlists", "allowlist")? {
        let only = strings(&one, "targetrules")?;
        if only.is_empty() {
            allow.push(one);
        } else {
            return Err("targetRules is not supported".into());
        }
    }
    Ok(File {
        rules,
        allow,
        extends: extend.get("usedefault") == Some(&Value::Boolean(true)),
        disabled: strings(&extend, "disabledrules")?,
    })
}

/// Adds gitleaks' own rules to `file`'s; a rule both have is its own with the file's changes.
fn extend(file: &mut File, own: File) {
    for (id, mut base) in own.rules {
        if file.disabled.contains(&id) {
            continue;
        }
        if let Some(theirs) = file.rules.remove(&id) {
            if theirs.entropy != 0.0 {
                base.entropy = theirs.entropy;
            }
            if theirs.secret_group != 0 {
                base.secret_group = theirs.secret_group;
            }
            base.known = theirs.regex.is_none() && theirs.secret_group == 0;
            base.regex = theirs.regex.or(base.regex);
            base.path = theirs.path.or(base.path);
            base.keywords.extend(theirs.keywords);
            base.allow.extend(theirs.allow);
        }
        file.rules.insert(id, base);
    }
    file.allow.extend(own.allow);
}

fn allowlist(entry: &Table) -> Result<Allow> {
    let and = match string(entry, "condition")?
        .unwrap_or_default()
        .to_lowercase()
        .as_str()
    {
        "and" | "&&" => true,
        "" | "or" | "||" => false,
        other => return Err(format!("an allowlist's condition {other:?}")),
    };
    let target = match string(entry, "regextarget")?.as_deref() {
        None | Some("secret") => Target::Secret,
        Some("match") => Target::Match,
        Some("line") => Target::Line,
        Some(other) => return Err(format!("an allowlist's regexTarget {other:?}")),
    };
    let regexes = strings(entry, "regexes")?;
    for regex in &regexes {
        goregex::compile(regex)?;
    }
    let stopwords: Vec<String> = strings(entry, "stopwords")?
        .iter()
        .map(|w| w.to_lowercase())
        .collect();
    let elsewhere = !strings(entry, "paths")?.is_empty() || !strings(entry, "commits")?.is_empty();
    if regexes.is_empty() && stopwords.is_empty() && !elsewhere {
        return Err("an allowlist with no check".into());
    }
    Ok(Allow {
        and,
        target,
        // As one expression, as gitleaks joins them: a flag of one is on in those after it.
        regexes: (!regexes.is_empty())
            .then(|| goregex::compile(&format!("(?:{})", regexes.join("|"))))
            .transpose()?,
        stopwords: (!stopwords.is_empty())
            .then(|| AhoCorasick::new(&stopwords).map_err(|e| e.to_string()))
            .transpose()?,
        elsewhere,
    })
}

fn build(file: File) -> Result<Rules> {
    let (mut rules, mut always) = (Vec::new(), Vec::new());
    let mut words: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (id, entry) in file.rules {
        let what = |e: String| format!("{id}: {e}");
        // A text has no path: a rule for some files finds nothing in it, unless its path
        // matches none at all.
        if let Some(path) = &entry.path {
            if !goregex::compile(path).map_err(what)?.is_match("") {
                continue;
            }
        }
        let Some(pattern) = entry.regex else { continue };
        if !entry.known {
            let regex = goregex::compile(&pattern).map_err(what)?;
            if entry.secret_group >= regex.captures_len() {
                return Err(format!("{id}: no group {}", entry.secret_group));
            }
        }
        if entry.skip {
            continue;
        }
        let n = rules.len();
        if entry.keywords.is_empty() {
            always.push(n);
        }
        for word in entry.keywords {
            let of = words.entry(word.to_lowercase()).or_default();
            if of.last() != Some(&n) {
                of.push(n);
            }
        }
        let allow = entry.allow.iter().map(allowlist);
        rules.push(Rule {
            generic: id.to_lowercase().contains("generic"),
            regex: Lazy {
                pattern,
                regex: OnceLock::new(),
            },
            entropy: entry.entropy,
            secret_group: entry.secret_group,
            allow: allow.collect::<Result<_>>().map_err(what)?,
            id,
        });
    }
    if let Some(all) = words.remove("") {
        // An empty keyword is in every text.
        always.extend(all);
        always.sort_unstable();
        always.dedup();
    }
    let keywords = AhoCorasickBuilder::new()
        .kind(Some(aho_corasick::AhoCorasickKind::DFA))
        .build(words.keys())
        .map_err(|e| e.to_string())?;
    Ok(Rules {
        rules,
        always,
        keywords,
        of_keyword: words.into_values().collect(),
        allow: file.allow.iter().map(allowlist).collect::<Result<_>>()?,
    })
}
