//! A policy document (0.6.0: aidlp_team.py `validate_policy`): what it may hold, and what is
//! wrong with one. Any problem refuses the whole policy.

use super::shown;
use crate::events::{get, int};
use crate::pytoml::{self, LoadError, py_eq, truthy, type_name};
use crate::{isodate, py};
use aidlp_scan::extract::py_lower;
use aidlp_scan::json::{self, Node};
use aidlp_scan::pypatterns::PII_CATEGORIES;
use proxy::domains::valid_domain;
use proxy::inputs::option_problems;
use std::collections::HashMap;
use std::io;
use std::path::Path;

/// The longest rules text, in bytes (`MAX_RULES_BYTES`).
pub const MAX_RULES_BYTES: usize = 200_000;
/// The most allowed values (`MAX_ALLOW`).
pub const MAX_ALLOW: usize = 5_000;

/// The fields a policy may have.
const FIELDS: &[&str] = &[
    "version", "serial", "expires", "domains", "options", "allow", "rules", "comment",
];

/// A policy, normalised: domains lowercased, sorted and once each, options lowercased, each
/// allowed value once.
#[derive(Clone, Default, PartialEq)]
pub struct Policy {
    pub serial: u64,
    /// As the document has it (None: not there, or null).
    pub expires: Option<Node>,
    pub domains: Vec<String>,
    pub options: Vec<(String, String)>,
    /// Values never redacted. They are never shown: not in a problem, a log or `Debug`.
    pub allow: Vec<String>,
    pub rules: String,
}

/// Without the allowed values and the rules' text: how much of each.
impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policy")
            .field("serial", &self.serial)
            .field("domains", &self.domains)
            .field("options", &self.options)
            .field("allow", &format_args!("{} value(s)", self.allow.len()))
            .field("rules", &format_args!("{} byte(s)", self.rules.len()))
            .finish_non_exhaustive()
    }
}

impl Policy {
    /// The object 0.6.0 writes to policy.json, its keys in 0.6.0's order.
    pub fn to_node(&self) -> Node {
        let text = |s: &String| Node::Str(s.clone().into_bytes());
        let list = |all: &[String]| Node::Array(all.iter().map(text).collect());
        let options = self
            .options
            .iter()
            .map(|(k, v)| (k.clone().into_bytes(), text(v)))
            .collect();
        Node::Object(vec![
            (b"serial".to_vec(), Node::Int(self.serial.to_string())),
            (
                b"expires".to_vec(),
                self.expires.clone().unwrap_or(Node::Null),
            ),
            (b"domains".to_vec(), list(&self.domains)),
            (b"options".to_vec(), Node::Object(options)),
            (b"allow".to_vec(), list(&self.allow)),
            (b"rules".to_vec(), text(&self.rules)),
        ])
    }

    /// `N domain(s), N option(s), N allowed value(s), extra rules|no extra rules`.
    pub fn counts(&self) -> String {
        format!(
            "{} domain(s), {} option(s), {} allowed value(s), {}",
            self.domains.len(),
            self.options.len(),
            self.allow.len(),
            if self.rules.is_empty() {
                "no extra rules"
            } else {
                "extra rules"
            }
        )
    }
}

/// `json.loads(raw)`, with Python's dicts (a repeated key keeps its last value). Err says
/// where it stops being JSON, and holds none of the text.
pub fn parse(raw: &[u8]) -> Result<Node, String> {
    json::parse(raw)
        .map(|doc| doc.collapse_dups())
        .map_err(|_| json::explain_error(raw).unwrap_or_else(|| "not valid JSON".to_string()))
}

/// The policy in `doc` (from [`parse`]) and its problems, in 0.6.0's order and words.
/// `base_ids`: the ids of ai-dlp's own rules ([`base_rule_ids`]), which a policy's rules may
/// not use; when they are not known, a policy with rules of its own has a problem. One
/// without needs no ids, so a broken gitleaks.toml never blocks a policy that, say, only
/// turns an option off. "Expired" is by today's local date.
pub fn validate(doc: Option<&Node>, base_ids: &BaseIds) -> (Policy, Vec<String>) {
    let mut problems = Vec::new();
    let mut policy = Policy::default();
    let Some(doc @ Node::Object(fields)) = doc.filter(|d| is_version_1(d)) else {
        problems.push("not an ai-dlp policy (needs \"version\": 1)".to_string());
        return (policy, problems);
    };
    match get(doc, "serial") {
        Some(n @ Node::Int(_)) if int(n).is_some_and(|n| 0 < n && n < 1 << 53) => {
            policy.serial = int(n).and_then(|n| n.try_into().ok()).unwrap_or_default();
        }
        _ => problems.push("serial: a positive whole number, raised with every change".to_string()),
    }
    policy.expires = get(doc, "expires").filter(|e| **e != Node::Null).cloned();
    if let Some(expires) = &policy.expires {
        let until = match expires {
            Node::Str(s) => isodate::from_iso(s),
            _ => None,
        };
        match until {
            None => problems.push("expires: a date, YYYY-MM-DD".to_string()),
            Some(until) if until < isodate::today() => {
                problems.push(format!("expired on {}", until.iso()));
            }
            Some(_) => {}
        }
    }
    let mut unknown: Vec<&[u8]> = fields
        .iter()
        .map(|(k, _)| k.as_slice())
        .filter(|k| !FIELDS.iter().any(|f| f.as_bytes() == *k))
        .collect();
    if !unknown.is_empty() {
        // By code point, which is the order of the bytes.
        unknown.sort_unstable();
        problems.push(format!(
            "unknown fields: {}",
            shown(unknown.join(&b", "[..]))
        ));
    }
    policy.domains = domains(get(doc, "domains"), &mut problems);
    policy.options = options(get(doc, "options"), &mut problems);
    policy.allow = allow(get(doc, "allow"), &mut problems);
    match get(doc, "rules") {
        None => {}
        Some(Node::Str(s)) if s.len() <= MAX_RULES_BYTES && std::str::from_utf8(s).is_ok() => {
            policy.rules = String::from_utf8_lossy(s).into_owned();
        }
        // A text with a lone surrogate, which no file can hold, is refused here; 0.6.0 stops
        // with a traceback.
        Some(_) => problems.push(format!(
            "rules: a TOML string of at most {MAX_RULES_BYTES} bytes"
        )),
    }
    let known: &[toml::Value] = base_ids.as_deref().unwrap_or_default();
    if !policy.rules.is_empty()
        && let Err(why) = rules(&policy.rules, known, &mut problems)
    {
        problems.push(format!("rules: {}", why.verdict()));
    }
    if !policy.rules.is_empty()
        && let Err(why) = base_ids
    {
        problems.push(format!("rules: {why}"));
    }
    (policy, problems)
}

/// `doc.get("version") == 1`: Python's 1, 1.0 and True are equal.
fn is_version_1(doc: &Node) -> bool {
    match get(doc, "version") {
        Some(Node::Float(f)) => *f == 1.0,
        Some(v) => int(v) == Some(1),
        None => false,
    }
}

fn domains(value: Option<&Node>, problems: &mut Vec<String>) -> Vec<String> {
    let list = match value {
        None => return Vec::new(),
        Some(Node::Array(list)) if list.len() <= 200 => list,
        Some(_) => {
            problems.push("domains: a list of at most 200 domain names".to_string());
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for item in list {
        let name = match item {
            Node::Str(s) => py_lower(s),
            _ => Vec::new(),
        };
        let end = name.iter().rposition(|&b| b != b'.').map_or(0, |n| n + 1);
        let name = &name[..end];
        match std::str::from_utf8(name) {
            Ok(name) if valid_domain(name) => out.push(name.to_string()),
            _ => problems.push(format!(
                "domains: not a domain name: {}",
                shown(py::chars(&py::repr(name), 80))
            )),
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn options(value: Option<&Node>, problems: &mut Vec<String>) -> Vec<(String, String)> {
    let pairs = match value {
        None => return Vec::new(),
        Some(Node::Object(pairs)) if pairs.iter().all(|(_, v)| matches!(v, Node::Str(_))) => pairs,
        Some(_) => {
            problems.push("options: an object of strings".to_string());
            return Vec::new();
        }
    };
    let mut out: Vec<(String, String)> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for (k, v) in pairs {
        let Node::Str(v) = v else { continue };
        // A lone surrogate makes any option a problem, so its escape is only ever shown.
        let (k, v) = (shown(py_lower(k)), shown(py_lower(v)));
        match at.get(&k) {
            Some(&n) => out[n].1 = v,
            None => {
                at.insert(k.clone(), out.len());
                out.push((k, v));
            }
        }
    }
    for (key, value) in &out {
        let settable = key == "email-allow"
            || key
                .strip_prefix("pii-")
                .is_some_and(|c| PII_CATEGORIES.iter().any(|(name, _)| *name == c));
        if key == "reveal" {
            if value != "off" {
                problems.push("options: a policy may only set reveal to off".to_string());
            }
        } else if !settable {
            problems.push(format!(
                "options: {} cannot be set by a policy",
                py::repr(key)
            ));
        }
    }
    problems.extend(
        option_problems(&out)
            .into_iter()
            .map(|p| format!("options: {p}")),
    );
    out
}

/// The allowed values, each once. A value with a lone surrogate is refused with the others:
/// 0.6.0 passes it here, and its sync then stops with a traceback writing it.
fn allow(value: Option<&Node>, problems: &mut Vec<String>) -> Vec<String> {
    let one_line = |v: &Node| {
        let Node::Str(s) = v else { return None };
        let fits = (1..=512).contains(&py::len(s)) && !s.iter().any(|b| b"\r\n".contains(b));
        let text = std::str::from_utf8(s).ok()?;
        fits.then(|| text.to_string())
    };
    let values: Option<Vec<String>> = match value {
        None => return Vec::new(),
        Some(Node::Array(list)) if list.len() <= MAX_ALLOW => list.iter().map(one_line).collect(),
        Some(_) => None,
    };
    let Some(mut values) = values else {
        problems.push(format!(
            "allow: a list of at most {MAX_ALLOW} one-line values (512 characters at most)"
        ));
        return Vec::new();
    };
    let mut seen = std::collections::HashSet::new();
    values.retain(|v| seen.insert(v.clone()));
    values
}

/// The problems of the rules text; Err where Python raises (not TOML, or not tables) or the
/// text could not be checked, with what was found before it kept.
fn rules(
    text: &str,
    base_ids: &[toml::Value],
    problems: &mut Vec<String>,
) -> Result<(), LoadError> {
    let doc = pytoml::loads(text)?;
    if doc.keys().any(|k| k != "rules") {
        problems.push("rules: only [[rules]] tables (no [extend], title or allowlist)".to_string());
    }
    for rule in pytoml::rule_items(&doc)? {
        let rule = rule?;
        let has = |key: &str| rule.get(key).filter(|v| truthy(v));
        match has("id") {
            Some(id) if has("regex").or(has("path")).is_some() => {
                if matches!(id, toml::Value::Array(_) | toml::Value::Table(_)) {
                    return Err(format!("unhashable type: '{}'", type_name(id)).into());
                }
                if base_ids.iter().any(|base| py_eq(base, id)) {
                    problems.push(format!(
                        "rules: id {} is already one of ai-dlp's rules",
                        pytoml::repr(id)
                    ));
                }
            }
            _ => problems.push("rules: every rule needs an id and a regex".to_string()),
        }
    }
    Ok(())
}

/// The ids of ai-dlp's own rules, or why they are not known.
pub type BaseIds = Result<Vec<toml::Value>, String>;

/// The ids of ai-dlp's own rules, from `read`, the caller's read of gitleaks.toml at `path`.
/// None when there is no such file, as in 0.6.0. Err when it is there and cannot be read, or
/// is not a rules file: a policy's rule could then take the id of one of ai-dlp's unseen, so
/// no policy with rules is accepted (0.6.0 takes such a file as having no ids). A rule without an id
/// counts for nothing: no policy rule can equal it.
pub fn base_rule_ids(read: io::Result<Vec<u8>>, path: &Path) -> BaseIds {
    let missing = |e: &io::Error| {
        matches!(
            e.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        )
    };
    let ids = match read {
        Ok(raw) => ids_in(&raw),
        Err(e) if missing(&e) => return Ok(Vec::new()),
        Err(e) if e.raw_os_error().is_some() => Err(py::os_error(&e, path)),
        Err(e) => Err(e.to_string()),
    };
    ids.map_err(|why| {
        format!(
            "cannot check their ids against {}: {}",
            py::path(path),
            shown(py::chars(&why, 300))
        )
    })
}

/// [`base_rule_ids`] of the file `path`, for the user commands (root reads it with
/// `admin::read_private`).
pub fn read_base_rule_ids(path: &Path) -> BaseIds {
    base_rule_ids(std::fs::read(path), path)
}

fn ids_in(gitleaks_toml: &[u8]) -> BaseIds {
    let doc = pytoml::loads(&pytoml::read_text(gitleaks_toml)?).map_err(|e| e.to_string())?;
    let ids: Vec<toml::Value> = pytoml::rule_tables(&doc)?
        .iter()
        .filter_map(|rule| rule.get("id").cloned())
        .collect();
    // Python cannot put a list or a table in a set.
    match ids
        .iter()
        .find(|id| matches!(id, toml::Value::Array(_) | toml::Value::Table(_)))
    {
        Some(id) => Err(format!("unhashable type: '{}'", type_name(id))),
        None => Ok(ids),
    }
}
