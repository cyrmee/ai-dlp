//! Reads core/rules/*.json (format 1) into `Val`s, with the checks of ai_dlp.py's
//! load_rules(): a missing or unreadable file, bad JSON, another format, an unknown tag or a
//! malformed value, or a name defined twice fails the build with the file named.
//!
//! Each file is {"format": 1, "items": [{"name": NAME, "value": TYPED}, ...]}, TYPED being
//! one of {"str": s}, {"bytes": base64}, {"int": n}, {"float": repr}, {"bool": b},
//! {"none": null}, {"pattern": {"text": TYPED str or bytes, "flags": int}},
//! {"tuple"|"list"|"set"|"frozenset": [TYPED, ...]} or {"dict": [[TYPED, TYPED], ...]}.
//! What this reader cannot check: that a pattern compiles (Python does, at load), and JSON
//! objects with a key given twice (serde_json keeps the last; Python refuses the file).

use std::path::Path;

use serde_json::Value;

use crate::emit::{Kind, Val};

/// The rules files, in load order.
pub const FILES: [&str; 2] = ["patterns.json", "constants.json"];

/// Every rule (name, value), patterns.json's then constants.json's, in file order.
pub fn load(dir: &Path) -> Result<Vec<(String, Val)>, String> {
    let mut out: Vec<(String, Val)> = Vec::new();
    for file in FILES {
        let path = dir.join(file);
        let bad = |reason: String| format!("ai-dlp rules file {}: {reason}", path.display());
        let bytes = std::fs::read(&path).map_err(|e| bad(format!("cannot be read: {e}")))?;
        let doc: Value =
            serde_json::from_slice(&bytes).map_err(|e| bad(format!("not valid JSON: {e}")))?;
        let shape = || bad(r#"not an object {"format": 1, "items": [...]}"#.into());
        let doc = doc.as_object().ok_or_else(shape)?;
        match doc.get("format") {
            Some(Value::Number(n)) if n.as_i64() == Some(1) => {}
            other => {
                return Err(bad(format!(
                    "format {}, this ai-dlp reads format 1",
                    json(other)
                )))
            }
        }
        let items = match doc.get("items") {
            Some(Value::Array(items)) if doc.len() == 2 => items,
            _ => return Err(shape()),
        };
        for item in items {
            let (name, value) = match item.as_object() {
                Some(o) if o.len() == 2 => match (o.get("name"), o.get("value")) {
                    (Some(Value::String(n)), Some(v)) => (n, v),
                    _ => {
                        return Err(bad(format!(
                            r#"an item that is not {{"name": ..., "value": ...}}: {item}"#
                        )))
                    }
                },
                _ => {
                    return Err(bad(format!(
                        r#"an item that is not {{"name": ..., "value": ...}}: {item}"#
                    )))
                }
            };
            if !rule_name(name) {
                return Err(bad(format!("{name:?} is not an ALL_CAPS name")));
            }
            if out.iter().any(|(n, _)| n == name) {
                return Err(bad(format!("{name} is defined twice")));
            }
            let v = value_of(value).map_err(|e| bad(format!("{name}: {e}")))?;
            out.push((name.clone(), v));
        }
    }
    Ok(out)
}

fn json(v: Option<&Value>) -> String {
    v.map_or("null".into(), |v| v.to_string())
}

/// `_?[A-Z][A-Z0-9_]*`, the whole name.
fn rule_name(name: &str) -> bool {
    let rest = name.strip_prefix('_').unwrap_or(name);
    let mut chars = rest.chars();
    matches!(chars.next(), Some('A'..='Z'))
        && chars.all(|c| matches!(c, 'A'..='Z' | '0'..='9' | '_'))
}

/// The value of one TYPED item (ai_dlp.py's _rule_value).
fn value_of(t: &Value) -> Result<Val, String> {
    let (tag, v) = match t.as_object() {
        Some(o) if o.len() == 1 => o.iter().next().unwrap(),
        _ => return Err(format!("a value must be an object with one tag, not {t}")),
    };
    let tag = tag.as_str();
    Ok(match (tag, v) {
        ("str", Value::String(s)) => Val::Str(s.clone()),
        ("bytes", Value::String(s)) => {
            Val::Bytes(base64(s).ok_or("a bytes value that is not base64")?)
        }
        ("int", Value::Number(n)) if n.is_i64() => Val::Int(n.as_i64().unwrap().into()),
        ("int", Value::Number(n)) if n.is_u64() => Val::Int(n.as_u64().unwrap().into()),
        ("float", Value::String(s)) => Val::Float(
            s.parse()
                .map_err(|_| format!("a float value Rust cannot read: {s:?}"))?,
        ),
        ("bool", Value::Bool(b)) => Val::Bool(*b),
        ("none", Value::Null) => Val::None,
        ("pattern", Value::Object(o)) if o.len() == 2 && o.contains_key("text") => {
            match o.get("flags") {
                Some(Value::Number(f)) if f.is_i64() => {
                    let text = value_of(&o["text"])?;
                    if !matches!(text, Val::Str(_) | Val::Bytes(_)) {
                        return Err("a pattern's text must be a str or bytes value".into());
                    }
                    Val::Pattern {
                        text: Box::new(text),
                        flags: f.as_i64().unwrap(),
                    }
                }
                _ => return Err(format!("a pattern value of the wrong form: {v}")),
            }
        }
        ("tuple" | "list" | "set" | "frozenset", Value::Array(a)) => {
            let items = a.iter().map(value_of).collect::<Result<Vec<_>, _>>()?;
            let kind = match tag {
                "tuple" => Kind::Tuple,
                "list" => Kind::List,
                "set" => Kind::Set,
                _ => Kind::FrozenSet,
            };
            if matches!(kind, Kind::Set | Kind::FrozenSet) {
                if !items.iter().all(Val::hashable) {
                    return Err(format!("a {tag} of unhashable items"));
                }
                // A Python set: the first of equal items stays.
                let mut set: Vec<Val> = Vec::new();
                for x in items {
                    if !set.iter().any(|y| y.py_eq(&x)) {
                        set.push(x);
                    }
                }
                Val::Seq(kind, set)
            } else {
                Val::Seq(kind, items)
            }
        }
        ("dict", Value::Array(a)) => {
            let mut out: Vec<(Val, Val)> = Vec::new();
            for kv in a {
                let [k, x] = kv.as_array().map(Vec::as_slice).unwrap_or_default() else {
                    return Err("a dict must be a list of [key, value] pairs".into());
                };
                let (k, x) = (value_of(k)?, value_of(x)?);
                if !k.hashable() {
                    return Err("a dict with an unhashable key".into());
                }
                // A Python dict: a key given again keeps its place and takes the new value.
                match out.iter_mut().find(|(j, _)| j.py_eq(&k)) {
                    Some(slot) => slot.1 = x,
                    None => out.push((k, x)),
                }
            }
            Val::Dict(out)
        }
        (
            "str" | "bytes" | "int" | "float" | "bool" | "none" | "pattern" | "tuple" | "list"
            | "set" | "frozenset" | "dict",
            _,
        ) => return Err(format!("a {tag} value of the wrong form: {v}")),
        _ => return Err(format!("unknown tag {tag:?}")),
    })
}

/// Standard base64 with padding, as Python's b64decode(validate=True) reads it; None if not.
fn base64(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let pad = b.iter().rev().take_while(|&&c| c == b'=').count();
    if !b.len().is_multiple_of(4) || pad > 2 || b[..b.len() - pad].contains(&b'=') {
        return None;
    }
    let sextet = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for quad in b.chunks(4) {
        let mut n = 0u32;
        let mut used = 0;
        for &c in quad {
            n <<= 6;
            if c != b'=' {
                n |= sextet(c)? as u32;
                used += 1;
            }
        }
        // 4 characters: 3 bytes; 3 (one '='): 2; 2 (two '='): 1.
        out.extend_from_slice(&n.to_be_bytes()[1..used]);
    }
    Some(out)
}
