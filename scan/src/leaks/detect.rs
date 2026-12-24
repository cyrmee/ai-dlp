//! What gitleaks does with a text (detect/detect.go): each rule whose keyword is in it is run on
//! it, and again on each decoding of it; a match is dropped when its secret is too regular, or
//! when an allowlist lets it through.

use super::codec::Decoded;
use super::config::{Allow, Rules, Target};
use std::borrow::Cow;

/// A finding: its rule, the secret, and the match it stands in. When it was found by decoding,
/// `encoded` is the place in the text that it was decoded from (which may reach far around it).
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub rule: String,
    pub secret: String,
    pub matched: String,
    pub encoded: Option<(usize, usize)>,
}

/// gitleaks reads this much at once, and up to `PEEK` more to end at an empty line.
const READ: usize = 100_000;
const PEEK: usize = 25_000;
const DECODE_DEPTH: usize = 5;
const ALLOW_COMMENT: &str = "gitleaks:allow";

struct Hit {
    generic: bool,
    line: usize,
    finding: Finding,
}

impl Rules {
    /// Every finding in `text`.
    pub fn detect(&self, text: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        let mut start = 0;
        while start < text.len() {
            let end = fragment_end(text, start);
            for mut finding in self.fragment(&text[start..end]) {
                if let Some((a, b)) = &mut finding.encoded {
                    (*a, *b) = (*a + start, *b + start);
                }
                out.push(finding);
            }
            start = end;
        }
        out
    }

    fn fragment(&self, raw: &str) -> Vec<Finding> {
        let mut hits: Vec<Hit> = Vec::new();
        let mut lines = None;
        let mut decoded = Decoded::default();
        let mut text = Cow::Borrowed(raw);
        for depth in 0..=DECODE_DEPTH {
            for rule in self.wanted(&text) {
                self.run(rule, raw, &text, &decoded, &mut lines, &mut hits);
            }
            if depth == DECODE_DEPTH {
                break;
            }
            match decoded.decode(&text) {
                Some(next) => text = Cow::Owned(next),
                None => break,
            }
        }
        // A generic rule's finding gives way to a better one's of the same line.
        let better = |hit: &Hit| {
            hit.generic
                && hits.iter().any(|other| {
                    !other.generic
                        && other.line == hit.line
                        && other.finding.secret.contains(&hit.finding.secret)
                })
        };
        let keep: Vec<bool> = hits.iter().map(|hit| !better(hit)).collect();
        hits.into_iter()
            .zip(keep)
            .filter_map(|(hit, keep)| keep.then_some(hit.finding))
            .collect()
    }

    /// The rules to run on `text`: those without a keyword, and those with one that is in it.
    fn wanted(&self, text: &str) -> Vec<usize> {
        let mut wanted = vec![false; self.rules.len()];
        for &rule in &self.always {
            wanted[rule] = true;
        }
        for found in self.keywords.find_overlapping_iter(lowered(text).as_ref()) {
            for &rule in &self.of_keyword[found.pattern().as_usize()] {
                wanted[rule] = true;
            }
        }
        (0..wanted.len()).filter(|&n| wanted[n]).collect()
    }

    fn run(
        &self,
        n: usize,
        raw: &str,
        text: &str,
        decoded: &Decoded,
        lines: &mut Option<Vec<usize>>,
        hits: &mut Vec<Hit>,
    ) {
        let rule = &self.rules[n];
        let regex = rule.regex.get();
        for found in regex.find_iter(text) {
            let matched = found.as_str().trim_matches('\n');
            let (place, decoded_line) = if decoded.is_empty() {
                let start = found.start();
                ((start, start + matched.len()), None)
            } else {
                match decoded.place(text, (found.start(), found.end())) {
                    Some((place, line)) => (place, Some(line)),
                    None => continue, // an earlier pass found it
                }
            };
            let place = (place.0.min(raw.len()), place.1.min(raw.len()));
            let lines =
                lines.get_or_insert_with(|| memchr::memchr_iter(b'\n', raw.as_bytes()).collect());
            let (line, span) = line_of(raw, lines, place);
            let whole = slice(raw, span);
            if whole.contains(ALLOW_COMMENT) {
                continue;
            }
            // The groups are those of the match read once more, by itself.
            let mut secret = matched;
            let groups = (regex.captures_len() > 1).then(|| regex.captures(matched));
            if let Some(groups) = groups.flatten() {
                let group = |n: usize| groups.get(n).map_or("", |g| g.as_str());
                if rule.secret_group > 0 {
                    secret = group(rule.secret_group);
                } else if let Some(first) = (1..groups.len()).map(group).find(|g| !g.is_empty()) {
                    secret = first;
                }
            }
            if rule.entropy != 0.0 && entropy(secret) <= rule.entropy {
                continue;
            }
            let line_now = decoded_line.unwrap_or(whole);
            let lets = |allow: &Allow| allow.lets(secret, matched, line_now);
            if self.allow.iter().any(lets) || rule.allow.iter().any(lets) {
                continue;
            }
            hits.push(Hit {
                generic: rule.generic,
                line,
                finding: Finding {
                    rule: rule.id.clone(),
                    secret: secret.to_string(),
                    matched: matched.to_string(),
                    encoded: decoded_line.is_some().then_some(place),
                },
            });
        }
    }
}

impl Allow {
    fn lets(&self, secret: &str, matched: &str, line: &str) -> bool {
        let target = match self.target {
            Target::Secret => secret,
            Target::Match => matched,
            Target::Line => line,
        };
        let regex = || {
            let regexes = self.regexes.as_ref();
            regexes.is_some_and(|r| !target.is_empty() && r.is_match(target))
        };
        let word = || {
            let words = self.stopwords.as_ref();
            words.is_some_and(|w| w.is_match(lowered(secret).as_ref()))
        };
        if self.and {
            !self.elsewhere
                && (self.regexes.is_none() || regex())
                && (self.stopwords.is_none() || word())
        } else {
            regex() || word()
        }
    }
}

/// `text` in lower case, character by character.
fn lowered(text: &str) -> Cow<'_, str> {
    if !text.bytes().any(|b| b.is_ascii_uppercase() || b >= 0x80) {
        return Cow::Borrowed(text);
    }
    if text.is_ascii() {
        return Cow::Owned(text.to_ascii_lowercase());
    }
    let mut out = String::with_capacity(text.len());
    for run in text
        .as_bytes()
        .chunk_by(|a, b| a.is_ascii() == b.is_ascii())
    {
        let from = run.as_ptr() as usize - text.as_ptr() as usize;
        let run = &text[from..from + run.len()];
        if run.is_ascii() {
            let at = out.len();
            out.push_str(run);
            out[at..].make_ascii_lowercase();
        } else {
            out.extend(run.chars().map(|c| c.to_lowercase().next().unwrap_or(c)));
        }
    }
    Cow::Owned(out)
}

fn slice(text: &str, span: (usize, usize)) -> &str {
    let mut a = span.0;
    let mut b = span.1.max(a);
    while !text.is_char_boundary(a) {
        a -= 1;
    }
    while !text.is_char_boundary(b) {
        b += 1;
    }
    &text[a..b]
}

/// Where what is read at once from `start` ends: past `READ` bytes, at the next empty line if
/// one comes within `PEEK`.
fn fragment_end(text: &str, start: usize) -> usize {
    let bytes = &text.as_bytes()[start..];
    if bytes.len() <= READ {
        return text.len();
    }
    let blank = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r');
    // It ends in blank space with two line ends already.
    let tail = bytes[..READ].iter().rev().take_while(|b| blank(b));
    let mut end = READ;
    if tail.filter(|b| **b == b'\n').count() < 2 {
        let mut newlines = usize::from(bytes[READ - 1] == b'\n');
        while end < bytes.len() && end - READ < PEEK && newlines < 2 {
            match bytes[end] {
                b'\n' => newlines += 1,
                b if blank(&b) => {}
                _ => newlines = 0,
            }
            end += 1;
        }
    }
    let mut end = start + end;
    while !text.is_char_boundary(end) {
        end += 1;
    }
    end
}

/// The line of the match at `place` (from 0), and the stretch gitleaks calls its line: from the
/// line end before it; for a match after the last line end, from the start of the text.
fn line_of(raw: &str, lines: &[usize], place: (usize, usize)) -> (usize, (usize, usize)) {
    let (start, end) = place;
    let one = [raw.len()];
    let lines = if lines.is_empty() { &one } else { lines };
    let first = lines.partition_point(|&at| at <= start);
    if first == lines.len() {
        let bytes = &raw.as_bytes()[end..];
        let rest = memchr::memchr2(b'\n', b'\r', bytes).unwrap_or(bytes.len());
        return (lines.len(), (0, end + rest));
    }
    let from = first.checked_sub(1).map_or(0, |n| lines[n]);
    let last = lines.partition_point(|&at| at < end);
    let to = lines.get(last).unwrap_or(&lines[first]);
    (first, (from, end.max(*to)))
}

/// Bits per character, over the length in bytes.
fn entropy(text: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    for c in text.chars() {
        *counts.entry(c).or_insert(0u32) += 1;
    }
    let one = 1.0 / text.len() as f64;
    -counts
        .values()
        .map(|&n| {
            let f = f64::from(n) * one;
            f * f.log2()
        })
        .sum::<f64>()
}
