//! Go's regular expressions (package regexp, RE2 syntax) for the regex crate: the same matches,
//! leftmost first. What differs is rewritten: Go's `\d`, `\w`, `\s` and `\b` are ASCII, a `{` that
//! starts no repetition stands for itself, and in a class `[`, `&`, `~` do too. What is not
//! known here is an error, and the caller then leaves the rules to gitleaks.

use regex::{Regex, RegexBuilder};

/// Each match runs on a cache of its own, which may grow to this. `generic-api-key` needs all of
/// it: with 256 KiB it takes 5 times as long, with 2 MiB (the crate's default) a fifth less. How
/// many there are is limited by who scans (gitleaks.rs, `GITLEAKS_PARALLEL`).
const CACHE: usize = 1 << 20;

pub fn compile(pattern: &str) -> Result<Regex, String> {
    let rust = translate(pattern)?;
    RegexBuilder::new(&rust)
        .size_limit(64 << 20)
        .dfa_size_limit(CACHE)
        .build()
        .map_err(|e| format!("{pattern:?}: {e}"))
}

/// Go's `\B`: neither side is an ASCII word character, or both are. (Between an ASCII one and
/// another letter it holds too, where Go's does not.)
const NO_BOUNDARY: &str = r"(?:(?-u:\b{start-half}\b{end-half})|\B)";

const DIGIT: &str = "0-9";
const WORD: &str = "0-9A-Za-z_";
const SPACE: &str = r"\t\n\x0C\r ";

/// The ranges of `\d`, `\w` or `\s`, and whether it is the negated form.
fn perl_class(c: char) -> Option<(&'static str, bool)> {
    Some(match c {
        'd' => (DIGIT, false),
        'D' => (DIGIT, true),
        'w' => (WORD, false),
        'W' => (WORD, true),
        's' => (SPACE, false),
        'S' => (SPACE, true),
        _ => return None,
    })
}

pub fn translate(pattern: &str) -> Result<String, String> {
    let unknown = |what: &str| Err(format!("{pattern:?}: {what} is not supported"));
    let p: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '\\' => {
                let Some(&c) = p.get(i + 1) else {
                    return unknown("a trailing backslash");
                };
                i += 2;
                match c {
                    'b' => out.push_str(r"(?-u:\b)"),
                    'B' => out.push_str(NO_BOUNDARY),
                    'A' | 'z' => out.extend(['\\', c]),
                    _ => match perl_class(c) {
                        Some((ranges, false)) => out.push_str(&format!("[{ranges}]")),
                        Some((ranges, true)) => out.push_str(&format!("[^{ranges}]")),
                        None => {
                            let (c, next) = escaped(&p, i - 1)
                                .ok_or_else(|| format!("{pattern:?}: \\{c} is not supported"))?;
                            out.push_str(&literal(c));
                            i = next;
                        }
                    },
                }
            }
            '[' => {
                i = class(&p, i, &mut out).ok_or_else(|| format!("{pattern:?}: a class"))?;
            }
            '{' => match repetition(&p, i) {
                Some(end) => {
                    out.extend(&p[i..end]);
                    i = end;
                }
                None => {
                    out.push_str(r"\{");
                    i += 1;
                }
            },
            '(' if p.get(i + 1) == Some(&'?') => {
                // (?flags) (?flags:...) (?P<name>...) (?<name>...)
                let end = p[i..].iter().position(|c| matches!(c, ')' | ':' | '>'));
                let Some(end) = end.map(|n| i + n + 1) else {
                    return unknown("an open group");
                };
                let head: String = p[i + 2..end].iter().collect();
                let named = head.starts_with("P<") || head.starts_with('<');
                let flags = head
                    .chars()
                    .all(|c| matches!(c, 'i' | 'm' | 's' | 'U' | '-' | ')' | ':'));
                if !named && !flags || head.starts_with("<=") || head.starts_with("<!") {
                    return unknown("a group");
                }
                out.push_str("(?");
                out.push_str(&head);
                i = end;
            }
            c => {
                // The rest means the same; a character that is not ASCII is itself.
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(out)
}

/// The character of the escape whose letter is at `at`, and what follows it.
fn escaped(p: &[char], at: usize) -> Option<(char, usize)> {
    let c = *p.get(at)?;
    let known = match c {
        'n' => '\n',
        't' => '\t',
        'r' => '\r',
        'f' => '\x0C',
        'v' => '\x0B',
        'a' => '\x07',
        'x' => {
            let (hex, next): (String, usize) = if p.get(at + 1) == Some(&'{') {
                let end = at + 2 + p[at + 2..].iter().position(|c| *c == '}')?;
                (p[at + 2..end].iter().collect(), end + 1)
            } else {
                (p.get(at + 1..at + 3)?.iter().collect(), at + 3)
            };
            return Some((char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?, next));
        }
        c if c.is_ascii() && !c.is_ascii_alphanumeric() => c,
        _ => return None,
    };
    Some((known, at + 1))
}

fn literal(c: char) -> String {
    match c {
        c if c.is_ascii_graphic() && !c.is_ascii_alphanumeric() => {
            format!("\\x{:02X}", c as u32)
        }
        c if c.is_ascii_control() => format!("\\x{:02X}", c as u32),
        c => c.to_string(),
    }
}

/// `{n}`, `{n,}` or `{n,m}` at `at`: where it ends.
fn repetition(p: &[char], at: usize) -> Option<usize> {
    let end = at + p[at..].iter().position(|c| *c == '}')?;
    let inner: String = p[at + 1..end].iter().collect();
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let ok = match inner.split_once(',') {
        None => number(&inner),
        Some((a, b)) => number(a) && (b.is_empty() || number(b)),
    };
    ok.then_some(end + 1)
}

/// The class at `at`, every character of it escaped; where it ends.
fn class(p: &[char], at: usize, out: &mut String) -> Option<usize> {
    let mut i = at + 1;
    out.push('[');
    if p.get(i) == Some(&'^') {
        out.push('^');
        i += 1;
    }
    let mut first = true;
    loop {
        let c = *p.get(i)?;
        if c == ']' && !first {
            out.push(']');
            return Some(i + 1);
        }
        first = false;
        if c == '[' && p.get(i + 1) == Some(&':') {
            let end = i + p[i..].windows(2).position(|w| w == [':', ']'])? + 2;
            out.extend(&p[i..end]);
            i = end;
            continue;
        }
        let class = (c == '\\').then(|| perl_class(*p.get(i + 1)?));
        if let Some((ranges, not)) = class.flatten() {
            match not {
                false => out.push_str(ranges),
                true => out.push_str(&format!("[^{ranges}]")),
            }
            i += 2;
            continue;
        }
        let one = |i: usize| match p.get(i)? {
            '\\' => escaped(p, i + 1),
            c => Some((*c, i + 1)),
        };
        let (low, next) = one(i)?;
        out.push_str(&literal(low));
        i = next;
        if p.get(i) == Some(&'-') && p.get(i + 1).is_some_and(|c| *c != ']') {
            let (high, next) = one(i + 1)?;
            out.push('-');
            out.push_str(&literal(high));
            i = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_go_means() {
        for (pattern, text, want) in [
            (r"\d+", "٣42", "42"),
            (r"\w+", "é_a1é", "_a1"),
            (r"a\sb", "a\u{a0}b a\u{b}b a\tb", "a\tb"),
            (r"\bkey\b", "ékeyé", "key"),
            (r"^\{\d{0,2}}$", "{12}", "{12}"),
            (r"{x}", "a{x}", "{x}"),
            (
                r"import[ \t]+{[ \t\w,]+}",
                "import { a, b }",
                "import { a, b }",
            ),
            (r"[[&~\]\-a]+", "x[&~]-a", "[&~]-a"),
            (r"[\w .-/]+", "|a b./", "a b./"),
            (r"[^\s]+", " é ", "é"),
            (r"\x60\/\_", "`/_", "`/_"),
            (r"(?i)a(?-i:b)|C", "aB c", "c"),
            (r"(?P<x>a|ab)c?", "abc", "a"),
            (r"[[:alpha:]\d]+", "-a1", "a1"),
            (r"[\S]+", " a ", "a"),
            (r"\<a", "<a", "<a"),
            (r"'(?:\B|x)", "a'b ' ", "'"),
            (r"b\Bc", "bbc", "bc"),
            (r"é\B", "éé ", "é"),
        ] {
            let re = compile(pattern).unwrap();
            assert_eq!(re.find(text).map(|m| m.as_str()), Some(want), "{pattern}");
        }
    }

    #[test]
    fn what_is_not_known_is_an_error() {
        for pattern in [
            r"\Qa\E", r"\C", r"(?=a)", r"(?<!a)b", r"a\", "[a", r"(?x)a", r"\1",
        ] {
            assert!(translate(pattern).is_err(), "{pattern}");
        }
    }
}
