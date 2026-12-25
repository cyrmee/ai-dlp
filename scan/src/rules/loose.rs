//! The loose patterns of core/ai_dlp.py: `audit_hits` and everything under it
//! (`audit_texts`, `audit_strings`, `audit_text` with every `_AUDIT_*` pattern, `_token_like`,
//! `_stands_alone`, `_named_value_ok`, `_prose_value_ok`, `_audit_value_ok`, `_entropy`,
//! and `_audit_cached`).
//!
//! Python's windows in characters (`key[-40:]`, `text[start:start + 24]`) are taken with
//! `back_chars` / `py_prefix`; spans are byte offsets of the text, which stand next to each
//! other exactly as the character indexes do. The text is prepared once for all its matches
//! (`Prepared`); a value is matched on its own slice, which is as long as the match was.

use crate::cache::Lru;
use crate::extract::{
    b64_text, back_chars, py_lower, py_prefix, py_strip, texts_of, Notes, ScanError,
};
use crate::json::{self, JsonError, Node};
use crate::pypatterns as pp;
use crate::pyre::{Prepared, Rx};
use crate::text::{py_chars, py_len, py_utf8, unquote, unquote_plus};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use super::AUDIT_CACHE_MAX;

/// Byte cap of the audit cache (the Python one counts entries only).
pub const AUDIT_CACHE_BYTES: usize = 8 << 20;

macro_rules! rx {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Rx {
            static R: OnceLock<Rx> = OnceLock::new();
            R.get_or_init(|| Rx::pat(&$pat).expect("the pattern compiles"))
        }
    };
}

rx!(assign, pp::_AUDIT_ASSIGN);
rx!(key_skip, pp::_AUDIT_KEY_SKIP);
rx!(cli, pp::_AUDIT_CLI);
rx!(basic, pp::_AUDIT_BASIC);
rx!(token, pp::_AUDIT_TOKEN);
rx!(wordish, pp::_WORDISH);
rx!(name_prefix, pp::_AUDIT_NAME_PREFIX);
rx!(token_skip, pp::_AUDIT_TOKEN_SKIP);
rx!(uuidish, pp::_AUDIT_UUIDISH);
rx!(codeish, pp::_AUDIT_CODEISH);
rx!(words, pp::_AUDIT_WORDS);
rx!(template, pp::_AUDIT_TEMPLATE);
rx!(path, pp::_AUDIT_PATH);
rx!(not_secret, pp::_AUDIT_NOT_SECRET);
rx!(phrase, pp::_AUDIT_PHRASE);
rx!(yaml_block, pp::_AUDIT_YAML_BLOCK);
rx!(next_line, pp::_AUDIT_NEXT_LINE);
rx!(cookie, pp::_AUDIT_COOKIE);
rx!(cookie_pair, pp::_COOKIE_PAIR);
rx!(cookie_name, pp::_COOKIE_NAME);
rx!(bearer, pp::_AUDIT_BEARER);
rx!(flag, pp::_AUDIT_FLAG);
rx!(xml, pp::_AUDIT_XML);
rx!(xml_attr, pp::_AUDIT_XML_ATTR);
rx!(prose, pp::_AUDIT_PROSE);
rx!(prose_unit_after, pp::_PROSE_UNIT_AFTER);
rx!(prose_part, pp::_PROSE_PART);
rx!(varref, pp::_FALLBACK_VARREF);
rx!(pw_placeholders, pp::_FALLBACK_PW_PLACEHOLDERS);
rx!(marker, pp::MARKER_RX);
rx!(b64_cred, pp::_B64_CRED);

/// One result of `audit_text`: (rule, value, hint). The hint names where the value was
/// found, never the value; it is a text (surrogatepass form), as it may hold a lone surrogate
/// from the setting's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: &'static str,
    pub value: Vec<u8>,
    pub hint: Vec<u8>,
}

const PASSWORD_LIKE: &str = "password-like";
const TOKEN_LIKE: &str = "token-like";

// ---------------------------------------------------------------- small helpers

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(hay, needle).is_some()
}

/// `s.rstrip(chars)` for ASCII `chars`.
fn rstrip<'a>(s: &'a [u8], chars: &[u8]) -> &'a [u8] {
    let mut end = s.len();
    while end > 0 && chars.contains(&s[end - 1]) {
        end -= 1;
    }
    &s[..end]
}

/// `s[-n:]`.
fn tail(s: &[u8], n: usize) -> &[u8] {
    &s[back_chars(s, s.len(), n)..]
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

// ---------------------------------------------------------------- the checks

/// `_entropy(value)`: `-sum(n / len * log2(n / len))` over the counts of `Counter(value)`, in
/// the order the characters first appear. Python's `sum` of floats adds with Neumaier's
/// compensation (CPython 3.12+), and starts from the first term.
pub fn entropy(value: &[u8]) -> f64 {
    let mut index: HashMap<u32, usize> = HashMap::new();
    let mut counts: Vec<usize> = Vec::new();
    let mut len = 0usize;
    for (_, c) in py_chars(value) {
        len += 1;
        let i = *index.entry(c.code()).or_insert_with(|| {
            counts.push(0);
            counts.len() - 1
        });
        counts[i] += 1;
    }
    let mut terms = counts.iter().map(|&n| {
        let p = n as f64 / len as f64;
        p * p.log2()
    });
    let Some(first) = terms.next() else {
        return 0.0;
    };
    let (mut sum, mut c) = (first, 0.0f64);
    for x in terms {
        let t = sum + x;
        if sum.abs() >= x.abs() {
            c += (sum - t) + x;
        } else {
            c += (x - t) + sum;
        }
        sum = t;
    }
    if c != 0.0 && c.is_finite() {
        sum += c;
    }
    -sum
}

/// `_token_like(value)`: a long random-looking string: mixed case and digits, high entropy,
/// no structure.
pub(super) fn token_like(value: &[u8]) -> Result<bool, ScanError> {
    if token_skip().match_at(value, 0)?.is_some() || uuidish().search_at(value, 0)?.is_some() {
        return Ok(false);
    }
    let (mut upper, mut lower, mut digits) = (0usize, 0usize, 0usize);
    for (_, c) in py_chars(value) {
        upper += c.is_upper() as usize;
        lower += c.is_lower() as usize;
        digits += c.is_digit() as usize;
    }
    if !(upper >= 2 && lower >= 2 && digits >= 2 && entropy(value) >= 4.2) {
        return Ok(false);
    }
    let wordish_len: usize = wordish()
        .find_iter(value)?
        .iter()
        .map(|&(a, b)| py_len(&value[a..b]))
        .sum();
    Ok((wordish_len as f64) <= (py_len(value) as f64) * 0.3)
}

/// `_stands_alone(text, start, end)`: the run of text around the token, up to white space,
/// quotes or brackets, is the token itself (or `name=token` / `name: token`). The run ends
/// at ASCII characters only, so the walk is the same on bytes.
fn stands_alone(text: &[u8], start: usize, end: usize) -> Result<bool, ScanError> {
    let run_end = pp::_AUDIT_RUN_END.as_bytes();
    let mut a = start;
    while a > 0 && !run_end.contains(&text[a - 1]) {
        a -= 1;
    }
    let mut b = end;
    while b < text.len() && !run_end.contains(&text[b]) {
        b += 1;
    }
    let (before, after) = (&text[a..start], &text[end..b]);
    // A name is ASCII and at most 65 characters with its "=" or ":".
    let named =
        before.is_empty() || (before.len() <= 65 && name_prefix().fullmatch(before)?.is_some());
    Ok(named && matches!(after, b"" | b"." | b":"))
}

/// `_audit_value_ok(value)`: is this assignment value worth reporting (not a placeholder,
/// reference or code)?
fn audit_value_ok(value: &[u8]) -> Result<bool, ScanError> {
    if contains(value, b"[REDACTED") || marker().search_at(value, 0)?.is_some() {
        return Ok(false);
    }
    if path().match_at(value, 0)?.is_some() {
        let mut any = false;
        for seg in value.split(|&b| b == b'/') {
            if !seg.is_empty() && token_like(seg)? {
                any = true;
                break;
            }
        }
        if !any {
            return Ok(false);
        }
    }
    Ok(!(pw_placeholders().match_at(value, 0)?.is_some()
        || varref().match_at(value, 0)?.is_some()
        || codeish().match_at(value, 0)?.is_some()
        || words().match_at(value, 0)?.is_some()
        || not_a_secret_value(value)?))
}

/// `not_a_secret_value(value)`: algorithm and encoding names, versions, dates, code and SQL
/// placeholders (`_NOT_SECRET_ALTS`).
pub fn not_a_secret_value(value: &[u8]) -> Result<bool, ScanError> {
    Ok(not_secret().match_at(value, 0)?.is_some())
}

/// `_named_value_ok(value)`.
fn named_value_ok(value: &[u8]) -> Result<bool, ScanError> {
    Ok(template().match_at(value, 0)?.is_none() && audit_value_ok(value)?)
}

/// `_prose_value_ok(value, after)`: what follows "is" in a sentence is often a description.
fn prose_value_ok(value: &[u8], after: &[u8]) -> Result<bool, ScanError> {
    if py_len(value) < 6 || !named_value_ok(value)? {
        return Ok(false);
    }
    if py_chars(value).all(|(_, c)| c.is_digit()) {
        return Ok(py_len(value) >= 8 && prose_unit_after().match_at(after, 0)?.is_none());
    }
    // `_PROSE_PART.split(value)`
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut last = 0;
    for (a, b) in prose_part().find_iter(value)? {
        parts.push(&value[last..a]);
        last = b;
    }
    parts.push(&value[last..]);
    if parts.len() <= 1 {
        return Ok(true);
    }
    let describes = parts.iter().any(|p| {
        let mut s = *p;
        while let [first, rest @ ..] = s {
            if first.is_ascii_digit() {
                s = rest;
            } else {
                break;
            }
        }
        while let [rest @ .., last] = s {
            if last.is_ascii_digit() {
                s = rest;
            } else {
                break;
            }
        }
        let lowered = py_lower(s);
        pp::_PROSE_DESCRIBES.iter().any(|w| w.as_bytes() == lowered)
    });
    Ok(!describes)
}

// ---------------------------------------------------------------- audit_text

fn finding(rule: &'static str, value: &[u8], hint: Vec<u8>) -> Finding {
    Finding {
        rule,
        value: value.to_vec(),
        hint,
    }
}

/// `audit_text(text)`: (rule, value, hint) for everything in the text that still looks like a
/// secret, in Python's order (one pattern after the other).
pub fn audit_text(text: &[u8]) -> Result<Vec<Finding>, ScanError> {
    let prep = Prepared::text(text);
    let mut out = Vec::new();
    let group = |m: &crate::pyre::Caps, i: usize| {
        let (a, b) = m.get(i).expect("the group took part");
        &text[a..b]
    };

    for m in assign().captures_iter_in(&prep)? {
        let (k0, _) = m.get(1).expect("group 1");
        if text[..k0].ends_with(b":") && text[..k0 - 1].ends_with(b"[REDACTED") {
            continue; // the rule name inside one of ai-dlp's own markers
        }
        let (key, raw) = (group(&m, 1), group(&m, 2));
        let value = rstrip(raw, b",;)]}");
        let loose = rstrip(raw, b",;");
        if varref().match_at(loose, 0)?.is_some() || template().match_at(loose, 0)?.is_some() {
            continue; // ${DB_SECRET}, {self.token}, {{ .Values.key }}: the brace is part of it
        }
        if super::shapes::is_line_number(key, value)? {
            continue; // password.rs:12:… in the output of grep
        }
        if py_len(value) >= 6 && key_skip().search_at(key, 0)?.is_none() && audit_value_ok(value)? {
            out.push(finding(
                PASSWORD_LIKE,
                value,
                cat(&[tail(key, 40), "= …".as_bytes()]),
            ));
        }
    }
    for m in cli().captures_iter_in(&prep)? {
        let value = group(&m, 1);
        if audit_value_ok(value)? {
            let (s0, _) = m.span();
            let (s1, _) = m.get(1).expect("group 1");
            let before = py_strip(&text[s0..s1]);
            out.push(finding(
                PASSWORD_LIKE,
                value,
                cat(&[tail(before, 30), " …".as_bytes()]),
            ));
        }
    }
    for m in basic().captures_iter_in(&prep)? {
        let value = group(&m, 1);
        if audit_value_ok(value)? {
            out.push(finding(
                PASSWORD_LIKE,
                value,
                "--user name: …".as_bytes().to_vec(),
            ));
        }
    }
    for m in bearer().captures_iter_in(&prep)? {
        let value = group(&m, 1);
        if named_value_ok(value)? {
            out.push(finding(
                TOKEN_LIKE,
                value,
                "Authorization: Bearer …".as_bytes().to_vec(),
            ));
        }
    }
    for m in flag().captures_iter_in(&prep)? {
        let value = rstrip(group(&m, 1), b",;)");
        if py_len(value) >= 6 && named_value_ok(value)? {
            // m.group(0).split("=")[0].split()[0][:30]
            let (s0, e0) = m.span();
            let name = text[s0..e0].split(|&b| b == b'=').next().unwrap_or(&[]);
            let end = py_chars(name)
                .find(|(_, c)| c.is_space())
                .map_or(name.len(), |(i, _)| i);
            out.push(finding(
                PASSWORD_LIKE,
                value,
                cat(&[py_prefix(&name[..end], 30), " …".as_bytes()]),
            ));
        }
    }
    for rx in [xml(), xml_attr()] {
        for m in rx.captures_iter_in(&prep)? {
            let (key, value) = (group(&m, 1), group(&m, 2));
            if key_skip().search_at(key, 0)?.is_none() && named_value_ok(value)? {
                out.push(finding(
                    PASSWORD_LIKE,
                    value,
                    cat(&[b"<", tail(key, 40), "> …".as_bytes()]),
                ));
            }
        }
    }
    for m in prose().captures_iter_in(&prep)? {
        let (v0, v1) = m.get(2).expect("group 2");
        let value = rstrip(&text[v0..v1], b".,;:!?)");
        let after = py_prefix(&text[v0 + value.len()..], 24);
        if prose_value_ok(value, after)? {
            let name = py_lower(group(&m, 1));
            out.push(finding(
                PASSWORD_LIKE,
                value,
                cat(&[b"the ", &name, " is …".as_bytes()]),
            ));
        }
    }
    for m in phrase().captures_iter_in(&prep)? {
        let (key, words) = (group(&m, 1), group(&m, 3));
        let everyday = words
            .split(|b| b.is_ascii_whitespace())
            .filter(|w| !w.is_empty())
            .any(|w| pp::_PHRASE_EVERYDAY.iter().any(|e| e.as_bytes() == w));
        if key_skip().search_at(key, 0)?.is_none() && !everyday {
            out.push(finding(
                PASSWORD_LIKE,
                words,
                cat(&[tail(key, 40), "= … (a phrase)".as_bytes()]),
            ));
        }
    }
    for m in yaml_block().captures_iter_in(&prep)? {
        let (key, value) = (group(&m, 2), group(&m, 3));
        if key_skip().search_at(key, 0)?.is_none() && audit_value_ok(value)? {
            out.push(finding(
                PASSWORD_LIKE,
                value,
                cat(&[tail(key, 40), ": (block) …".as_bytes()]),
            ));
        }
    }
    for m in next_line().captures_iter_in(&prep)? {
        let value = group(&m, 1);
        if audit_value_ok(value)?
            && !value.ends_with(b":")
            && py_chars(value).any(|(_, c)| c.is_digit())
            && py_chars(value).any(|(_, c)| c.is_alpha())
        {
            out.push(finding(
                PASSWORD_LIKE,
                value,
                "the line after Password: …".as_bytes().to_vec(),
            ));
        }
    }
    for m in cookie().captures_iter_in(&prep)? {
        let header = group(&m, 1);
        for pair in cookie_pair().captures_iter(header)? {
            let (name, value) = (group_of(header, &pair, 1), group_of(header, &pair, 2));
            if cookie_name().search_at(name, 0)?.is_some() && audit_value_ok(value)? {
                out.push(finding(
                    TOKEN_LIKE,
                    value,
                    cat(&[b"cookie ", py_prefix(name, 40), "= …".as_bytes()]),
                ));
            }
        }
    }
    for m in token().captures_iter_in(&prep)? {
        let (a, b) = m.get(1).expect("group 1");
        let tok = &text[a..b];
        if pp::_SSH_PUBLIC_BLOB
            .iter()
            .any(|p| tok.starts_with(p.as_bytes()))
            || (py_len(tok) == 43 && text[..a].ends_with(pp::_FINGERPRINT_BEFORE.as_bytes()))
        {
            continue; // an SSH public key or a key fingerprint: public
        }
        if token_like(tok)? && stands_alone(text, a, b)? {
            // readable text that was encoded (a sentence), not a random key
            if let Some(decoded) = b64_text(tok) {
                if contains(py_strip(&decoded), b" ") && b64_cred().match_at(&decoded, 0)?.is_none()
                {
                    continue;
                }
            }
            out.push(finding(
                TOKEN_LIKE,
                tok,
                format!("random-looking string of {} characters", py_len(tok)).into_bytes(),
            ));
        }
    }
    Ok(out)
}

fn group_of<'a>(s: &'a [u8], m: &crate::pyre::Caps, i: usize) -> &'a [u8] {
    let (a, b) = m.get(i).expect("the group took part");
    &s[a..b]
}

// ---------------------------------------------------------------- fields

/// Under these keys a request holds a conversation: messages, and the tool calls in them.
const CONVERSATION: [&[u8]; 7] = [
    b"messages",
    b"contents",
    b"content",
    b"parts",
    b"system",
    b"tool_calls",
    b"functionCall",
];
/// And under these when the object names a model or a tool, or answers a tool's call.
const TOOL_INPUT: [&[u8]; 4] = [b"input", b"args", b"arguments", b"parameters"];
const TOOL_NAMES: [&[u8]; 4] = [b"model", b"name", b"call_id", b"tool_use_id"];

/// The fields of a conversation whose name says that they hold a secret, and whose value looks
/// like one: `{"type": "tool_use", "input": {"password": "..."}}`. In a text `password: ...` is
/// found by [`audit_text`]; a field's name and value never stand in one text. Only in a
/// conversation: a password that a site is sent to log in with is a field of its own, and must
/// arrive. (`tools`, which describes parameters called `password`, is none either.)
fn field_findings(node: &Node, inside: bool, out: &mut Vec<Finding>) -> Result<(), ScanError> {
    match node {
        Node::Array(items) => items
            .iter()
            .try_for_each(|item| field_findings(item, inside, out)),
        Node::Object(pairs) => {
            let named = || {
                pairs
                    .iter()
                    .any(|(k, _)| TOOL_NAMES.contains(&k.as_slice()))
            };
            for (key, value) in pairs {
                match value {
                    Node::Str(value) if inside => {
                        if let Some(found) = field_finding(key, value)? {
                            out.push(found);
                        }
                    }
                    _ => {
                        let key = key.as_slice();
                        let opens =
                            CONVERSATION.contains(&key) || (TOOL_INPUT.contains(&key) && named());
                        field_findings(value, inside || opens, out)?;
                    }
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Whether `key` is a name [`assign`] takes for a secret's.
fn names_a_secret(key: &[u8]) -> Result<bool, ScanError> {
    if key.len() > 200 || key_skip().search_at(key, 0)?.is_some() {
        return Ok(false);
    }
    // The pattern wants a value: any will do.
    let probe = cat(&[key, b"=xxxxxx"]);
    Ok(assign()
        .captures_iter(&probe)?
        .iter()
        .any(|m| m.get(1).is_some_and(|(a, b)| a == 0 && b == key.len())))
}

fn field_finding(key: &[u8], value: &[u8]) -> Result<Option<Finding>, ScanError> {
    let value = py_strip(value);
    let len = py_len(value);
    if !(6..=200).contains(&len) || !names_a_secret(key)? {
        return Ok(None);
    }
    let spaces = py_chars(value).filter(|(_, c)| c.is_space()).count();
    let secret = match spaces {
        0 => varref().match_at(value, 0)?.is_none() && named_value_ok(value)?,
        // A passphrase, as `password: "..."` in a text; or one with digits in it. Anything else
        // with spaces is a sentence about the secret.
        1..=7 => {
            let quoted = cat(&[key, b": \"", value, b"\""]);
            let phrase = audit_text(&quoted)?.iter().any(|f| f.value == value);
            let lowered = py_lower(key);
            let its_name = [&b"password"[..], b"passwd", b"passphrase", b"pwd"]
                .iter()
                .any(|name| lowered.ends_with(name));
            phrase
                || (its_name
                    && !contains(value, b"[REDACTED")
                    && py_chars(value).any(|(_, c)| c.is_digit()))
        }
        _ => false,
    };
    Ok(secret.then(|| {
        finding(
            PASSWORD_LIKE,
            value,
            cat(&[tail(key, 40), " (a field) …".as_bytes()]),
        )
    }))
}

// ---------------------------------------------------------------- audit_texts

/// `audit_strings(obj, out, key)`: the strings of a parsed request worth auditing: not ids,
/// signatures or media data. A list holds its key down; only an object's keys are keys.
fn audit_strings(node: &Node, key: Option<&[u8]>, out: &mut Vec<Vec<u8>>) {
    match node {
        Node::Str(s) => {
            let skipped =
                key.is_some_and(|k| pp::AUDIT_SKIP_KEYS.iter().any(|s| s.as_bytes() == k));
            if !skipped && py_len(s) >= 6 {
                out.push(s.clone());
            }
        }
        Node::Object(pairs) => {
            for (k, v) in pairs {
                audit_strings(v, Some(k), out);
            }
        }
        Node::Array(items) => {
            for v in items {
                audit_strings(v, key, out);
            }
        }
        Node::Null | Node::Bool(_) | Node::Int(_) | Node::Float(_) => {}
    }
}

/// `body.decode("utf-8", errors="replace")`.
fn decode_replace(body: &[u8]) -> Vec<u8> {
    String::from_utf8_lossy(body).into_owned().into_bytes()
}

/// `audit_texts(body, content_type)`: the texts of a request body the loose patterns look at.
///
/// Python's `except Exception` around `texts_of` is mirrored: only a `Raises` error is
/// caught (the plain view follows); a `Refused` one always propagates.
pub fn audit_texts(body: &[u8], ctype: &[u8]) -> Result<Vec<Vec<u8>>, ScanError> {
    Ok(audit_views(body, ctype)?.0)
}

/// [`audit_texts`], and what [`field_findings`] finds in a JSON body.
fn audit_views(body: &[u8], ctype: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<Finding>), ScanError> {
    match json::parse(body) {
        Ok(doc) => {
            let mut fields = Vec::new();
            field_findings(&doc, false, &mut fields)?;
            let mut texts = Vec::new();
            audit_strings(&doc.collapse_dups(), None, &mut texts);
            return Ok((texts, fields));
        }
        Err(JsonError::TooDeep) => {
            return Err(ScanError::refused(
                "JSON nests too deeply to be scanned here",
            ))
        }
        Err(JsonError::NotJson) => {}
    }
    let lowered = py_lower(ctype);
    if contains(&lowered, b"x-www-form-urlencoded") {
        let text = decode_replace(body);
        let fields: Vec<&[u8]> = text.split(|&b| b == b'&').collect();
        let mut out: Vec<Vec<u8>> = fields.iter().map(|f| unquote_plus(f)).collect();
        for f in &fields {
            if let Some(i) = f.iter().position(|&b| b == b'=') {
                out.push(unquote_plus(&f[i + 1..]));
            }
        }
        return Ok((out, Vec::new()));
    }
    let mut multipart_raised = false;
    if lowered.starts_with(b"multipart/") {
        match texts_of(body, ctype, None, &mut Notes::new()) {
            Ok(texts) => return Ok((texts, Vec::new())),
            Err(e) if e.is_raise() => multipart_raised = true,
            Err(e) => return Err(e),
        }
    }
    if std::str::from_utf8(body).is_err() {
        // binary: the readable views the rules scan as well. A multipart body that raised
        // raises again.
        if multipart_raised {
            return Ok((vec![decode_replace(body)], Vec::new()));
        }
        return match texts_of(body, ctype, None, &mut Notes::new()) {
            Ok(texts) => Ok((texts, Vec::new())),
            Err(e) if e.is_raise() => Ok((vec![decode_replace(body)], Vec::new())),
            Err(e) => Err(e),
        };
    }
    // Anything else as it is, plus its %XX-decoded view ("+" stays).
    let mut views = vec![body.to_vec()];
    if body.contains(&b'%') {
        let decoded = unquote(body);
        if decoded != body {
            views.push(decoded);
        }
    }
    Ok((views, Vec::new()))
}

// ---------------------------------------------------------------- audit_hits

type Cached = Arc<Vec<Finding>>;

fn audit_cache() -> &'static Lru<[u8; 32], Cached> {
    static C: OnceLock<Lru<[u8; 32], Cached>> = OnceLock::new();
    C.get_or_init(|| {
        Lru::new(AUDIT_CACHE_MAX, AUDIT_CACHE_BYTES, |_, found| {
            found
                .iter()
                .map(|f| f.value.len() + f.hint.len() + 64)
                .sum::<usize>()
                + 64
        })
    })
}

/// (entries, bytes) of the loose-pattern cache.
pub fn cache_stats() -> Vec<(&'static str, usize, usize)> {
    vec![("audit", audit_cache().len(), audit_cache().bytes())]
}

/// Forget the audit cache (tests).
pub fn clear_audit_cache() {
    audit_cache().clear();
}

/// `_audit_cached(text)`, keyed by the hash of `_utf8(text)` like Python's. A failed scan is
/// not cached.
fn audit_cached(text: &[u8]) -> Result<Cached, ScanError> {
    let key: [u8; 32] = Sha256::digest(py_utf8(text)).into();
    if let Some(hit) = audit_cache().get(&key) {
        return Ok(hit);
    }
    let found = Arc::new(audit_text(text)?);
    audit_cache().insert(key, found.clone());
    Ok(found)
}

/// `audit_hits(body, content_type)`: ((rule, value), hint) for everything in a request that
/// looks like a secret to the loose patterns, in the order Python's dict holds them; the
/// first hint of a (rule, value) stays.
pub fn audit_hits(
    body: &[u8],
    ctype: &[u8],
) -> Result<Vec<((String, Vec<u8>), Vec<u8>)>, ScanError> {
    let mut seen: HashSet<(&'static str, Vec<u8>)> = HashSet::new();
    let mut out = Vec::new();
    let mut take = |f: &Finding| {
        if seen.insert((f.rule, f.value.clone())) {
            out.push(((f.rule.to_string(), f.value.clone()), f.hint.clone()));
        }
    };
    let (texts, fields) = audit_views(body, ctype)?;
    for text in texts {
        audit_cached(&text)?.iter().for_each(&mut take);
    }
    fields.iter().for_each(&mut take);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hits(body: &str, ctype: &str) -> Vec<(String, String, String)> {
        audit_hits(body.as_bytes(), ctype.as_bytes())
            .unwrap()
            .into_iter()
            .map(|((r, v), h)| {
                (
                    r,
                    String::from_utf8(v).unwrap(),
                    String::from_utf8(h).unwrap(),
                )
            })
            .collect()
    }

    /// Values made here, so that nothing in this file is one.
    #[test]
    fn a_password_in_a_field_of_a_conversation() {
        let value = ["Tr0ub", "4dor", "9x!q"].concat();
        let phrase = ["Blue", " horse ", "42 fence"].concat();
        let p = ["pass", "word"].concat();
        let found = |doc: serde_json::Value, value: &str| {
            let hits = hits(&doc.to_string(), "application/json");
            hits.iter().any(|(_, v, _)| v == value)
        };
        let call = |input: serde_json::Value| {
            serde_json::json!({"model": "m", "messages": [{"role": "assistant", "content": [
                {"type": "tool_use", "id": "t1", "name": "login", "input": input}]}]})
        };
        for key in [
            &p[..],
            "db_password",
            "apiKey",
            "client-secret",
            "access_token",
        ] {
            assert!(
                found(call(serde_json::json!({ key: value })), &value),
                "{key}"
            );
            assert!(
                found(call(serde_json::json!({"a": [{ key: value }]})), &value),
                "{key}"
            );
        }
        assert!(found(call(serde_json::json!({ &p[..]: phrase })), &phrase));
        let quoted = format!("{value}\"'x");
        assert!(found(call(serde_json::json!({ &p[..]: quoted })), &quoted));
        // The other services' tool calls, and Claude Code's own events.
        for doc in [
            serde_json::json!({"contents": [{"parts": [{"functionCall": {"name": "f", "args": { &p[..]: value }}}]}]}),
            serde_json::json!({"model": "m", "input": [{"type": "custom", "x": { &p[..]: value }}]}),
            serde_json::json!({"events": [{"payload": {"message": {"content": [{"input": { &p[..]: value }}]}}}]}),
        ] {
            assert!(found(doc.clone(), &value), "{doc}");
        }
        // A login, also through GraphQL, and a tool's description: as they are.
        for doc in [
            serde_json::json!({"username": "bob", &p[..]: value}),
            serde_json::json!({"operationName": "Login", "variables": {"input": { &p[..]: value }}}),
            serde_json::json!({"tools": [{"name": "f", "input_schema": {"properties": {"x": { &p[..]: value }}}}]}),
        ] {
            assert!(!found(doc.clone(), &value), "{doc}");
        }
        // What is no secret in a text is none in a field.
        for (key, value) in [
            (&p[..], "${DB_PASS}"),
            (&p[..], "changeme"),
            (&p[..], "getPassword()"),
            (&p[..], "string"),
            (&p[..], "Ask the user for it first"),
            ("password_policy", "min-12-chars"),
            ("max_tokens", "4096-8192"),
            ("key", "Control+Shift+7"),
            ("secret_name", "prod/db-7"),
        ] {
            let doc = call(serde_json::json!({ key: value }));
            assert!(!found(doc, value), "{key}: {value}");
        }
    }

    #[test]
    fn entropy_of_small_strings() {
        assert_eq!(entropy(b"aaaa"), 0.0);
        assert_eq!(entropy(b"abab"), 1.0);
        assert_eq!(entropy(b"abcd"), 2.0);
    }

    #[test]
    fn an_assignment_and_its_hint() {
        let got = hits("db_password = hunter2xy\nmax_tokens = 123456", "text/plain");
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].1, "hunter2xy");
        assert_eq!(got[0].2, "db_password= …");
    }

    #[test]
    fn skip_keys_hold_down_through_lists() {
        let body = r#"{"id": ["password=hunter2xyz"], "x": ["password=correct9horse"]}"#;
        let got = hits(body, "");
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].1, "correct9horse");
    }

    #[test]
    fn a_later_duplicate_key_wins() {
        let body = r#"{"x": "password=aaaaaa11", "x": "token=bbbbbb22", "id": "pwd=cccccc33", "id": "pwd=dddddd44"}"#;
        let got = hits(body, "");
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].1, "bbbbbb22");
    }

    #[test]
    fn refusals_are_never_caught() {
        // a multipart body whose header Rust does not read: an error, not a plain view
        let e = audit_hits(
            b"--b\r\n\r\npassword=hunter2xyz\r\n--b--\r\n",
            b"multipart/mixed; boundary=(c)b",
        )
        .unwrap_err();
        assert!(!e.is_raise(), "{e:?}");
        // a header that makes Python raise is outside the grammar too: refused, never a plain view
        let e = audit_hits(
            &[b"--b\r\n\r\npass".as_slice(), b"word=x7Kd9wQ2\r\n"].concat(),
            b"multipart/mixed; boundary=b; a*=\"''\"",
        )
        .unwrap_err();
        assert!(!e.is_raise(), "{e:?}");
        // a Raises error is the only kind the multipart fallback catches
        assert!(ScanError::raises("x").is_raise() && !ScanError::refused("x").is_raise());
    }

    #[test]
    fn a_failed_scan_is_not_cached() {
        let setting = ["pass", "word=", "Zq81xy9wKd"].concat();
        let mut text = [setting.as_bytes(), b" \xed\xb2\x80 "].concat();
        text.extend_from_slice("\u{10F800}".as_bytes());
        let key = |t: &[u8]| -> [u8; 32] { Sha256::digest(py_utf8(t)).into() };
        assert!(audit_cached(&text).is_err());
        assert!(audit_cache().get(&key(&text)).is_none());
        assert!(audit_cached(&text).is_err());
        let ok = [setting.as_bytes(), b" x"].concat();
        assert!(audit_cached(&ok).is_ok());
        assert!(audit_cache().get(&key(&ok)).is_some());
    }
}
