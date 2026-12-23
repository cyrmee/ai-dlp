//! The decoding passes of gitleaks (detect/codec): `%67`, `\u0067` and `U+0067`, hex and base64
//! that hold ASCII text are decoded in place, pass after pass, and a match in decoded text is
//! mapped back to where it was encoded.

use super::goregex;
use regex::Regex;
use std::borrow::Cow;
use std::sync::OnceLock;

type Span = (usize, usize);

fn overlaps(a: Span, b: Span) -> bool {
    b.0 <= a.1 && b.1 >= a.0
}

fn merge(a: Span, b: Span) -> Span {
    (a.0.min(b.0), a.1.max(b.1))
}

/// A stretch that was decoded in one pass.
#[derive(Debug)]
struct Segment {
    /// In the text as it came.
    original: Span,
    /// In the text the pass started from.
    encoded: Span,
    /// In the text it made.
    decoded: Span,
}

/// The passes so far.
#[derive(Default, Debug)]
pub struct Decoded {
    passes: Vec<Vec<Segment>>,
}

#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Kind {
    // The first wins where two touch.
    Base64,
    Hex,
    Unicode,
    Percent,
}

fn encodings() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        goregex::compile(concat!(
            r"(%[0-9A-Fa-f]{2}(?:.*%[0-9A-Fa-f]{2})?)",
            r"|((?:(?:U\+[a-fA-F0-9]{4}(?:\s|$))+|(?i)(?:\\{1,2}u[a-fA-F0-9]{4})+))",
            r"|([0-9A-Fa-f]{32,})",
            r"|([\w\/+-]{16,}={0,2})",
        ))
        .expect("the pattern compiles")
    })
}

impl Decoded {
    pub fn is_empty(&self) -> bool {
        self.passes.is_empty()
    }

    /// One more pass over `text`, the text of the last one; None when nothing in it is encoded.
    pub fn decode(&mut self, text: &str) -> Option<String> {
        let mut out = String::with_capacity(text.len());
        let mut done = 0;
        let mut segments = Vec::new();
        for (kind, span) in matches(text) {
            let Some(value) = decode_one(kind, &text[span.0..span.1]) else {
                continue;
            };
            out.push_str(&text[done..span.0]);
            let start = out.len();
            out.push_str(&value);
            done = span.1;
            segments.push(Segment {
                original: to_original(&self.passes, span),
                encoded: span,
                decoded: (start, out.len()),
            });
        }
        if segments.is_empty() {
            return None;
        }
        out.push_str(&text[done..]);
        self.passes.push(segments);
        Some(out)
    }

    /// For a match at `span` of the last pass's text: where it was in the text as it came, and
    /// the line it is on now. None when it touches nothing that this pass decoded (an earlier
    /// one found it).
    pub fn place<'t>(&self, text: &'t str, span: Span) -> Option<(Span, &'t str)> {
        let last = self.passes.last()?;
        let from = last.partition_point(|s| s.decoded.1 < span.0);
        let touched = &last[from..];
        let touched = &touched[..touched.partition_point(|s| s.decoded.0 <= span.1)];
        let all = touched.iter().map(|s| s.decoded).reduce(merge)?;
        let bytes = text.as_bytes();
        let start = memchr::memrchr(b'\n', &bytes[..=all.0.min(bytes.len() - 1)]).unwrap_or(0);
        let end = memchr::memchr(b'\n', &bytes[all.1..]).map_or(bytes.len(), |n| all.1 + n);
        // `touched` is what overlaps, so mapping through the whole pass is the same.
        Some((to_original(&self.passes, span), &text[start..end]))
    }
}

/// `span` of the text of the last of `passes`, in the text as it came.
fn to_original(passes: &[Vec<Segment>], span: Span) -> Span {
    let Some((last, before)) = passes.split_last() else {
        return span;
    };
    let mut encoded: Option<Span> = None;
    let from = last.partition_point(|s| s.decoded.1 < span.0);
    for s in last[from..].iter().take_while(|s| s.decoded.0 <= span.1) {
        if s.decoded.0 <= span.0 && span.1 <= s.decoded.1 {
            return s.original;
        }
        // How far the span reaches over the segment's ends is as far around where it was encoded.
        let over = merge(s.decoded, span);
        let start = (s.encoded.0 + over.0).saturating_sub(s.decoded.0);
        let around = (start, s.encoded.1 + over.1 - s.decoded.1);
        encoded = Some(encoded.map_or(around, |e| merge(e, around)));
    }
    match encoded {
        None => span,
        Some(encoded) => to_original(before, encoded),
    }
}

fn matches(text: &str) -> Vec<(Kind, Span)> {
    let kinds = [Kind::Percent, Kind::Unicode, Kind::Hex, Kind::Base64];
    let all: Vec<(Kind, Span)> = encodings()
        .captures_iter(text)
        .filter_map(|m| {
            let (n, kind) = (1..).zip(kinds).find(|(n, _)| m.get(*n).is_some())?;
            let at = m.get(n)?;
            Some((kind, (at.start(), at.end())))
        })
        .collect();
    // Of two that touch, the one that wins; the other waits for the next pass.
    let beaten = |i: usize, by: Option<usize>| {
        by.and_then(|j| all.get(j))
            .is_some_and(|b| overlaps(all[i].1, b.1) && b.0 > all[i].0)
    };
    (0..all.len())
        .filter(|&i| !beaten(i, i.checked_sub(1)) && !beaten(i, Some(i + 1)))
        .map(|i| all[i])
        .collect()
}

/// What stands encoded in `s`; None when it is no readable text.
fn decode_one(kind: Kind, s: &str) -> Option<Cow<'_, str>> {
    let digit = |s: &str| s.bytes().any(|b| b.is_ascii_digit());
    let bytes = match kind {
        Kind::Percent => return percent(s).map(Cow::Owned),
        Kind::Unicode => return Some(Cow::Owned(unicode(s))),
        Kind::Hex => {
            if !digit(s) {
                return None;
            }
            let (pairs, []) = s.as_bytes().as_chunks::<2>() else {
                return None;
            };
            pairs
                .iter()
                .map(|[a, b]| Some(nibble(*a)? << 4 | nibble(*b)?))
                .collect::<Option<_>>()?
        }
        Kind::Base64 => {
            if !digit(s) && !s.bytes().any(|b| b"+/-_".contains(&b)) {
                return None;
            }
            let standard = base64(s, b"+/", true).filter(|v| readable(v));
            standard.or_else(|| base64(s, b"-_", false))?
        }
    };
    if bytes.is_empty() || !readable(&bytes) {
        return None;
    }
    String::from_utf8(bytes).ok().map(Cow::Owned)
}

fn readable(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| (9..0x7F).contains(b))
}

fn nibble(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

fn percent(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        // (The last escape needs a character after it, as in gitleaks.)
        let byte = (b[i] == b'%' && i + 2 < b.len())
            .then(|| Some(nibble(b[i + 1])? << 4 | nibble(b[i + 2])?));
        if let Some(byte) = byte.flatten() {
            if !readable(&[byte]) {
                return None;
            }
            out.push(byte);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    // An escape is replaced by ASCII, so this is still UTF-8.
    String::from_utf8(out).ok()
}

/// `U+0067 U+0068 `, or `\u0067\\u0068`: the matched run holds nothing else.
fn unicode(s: &str) -> String {
    let codes: Vec<&str> = match s.starts_with("U+") {
        true => s.split_ascii_whitespace().map(|w| &w[2..]).collect(),
        false => s
            .split('\\')
            .filter(|w| !w.is_empty())
            .map(|w| &w[1..])
            .collect(),
    };
    codes
        .iter()
        .map(|hex| {
            let code = u32::from_str_radix(hex, 16).unwrap_or(0);
            char::from_u32(code).unwrap_or('\u{FFFD}')
        })
        .collect()
}

/// Go's base64: `last` are the alphabet's last two characters. Bits left over are not looked at.
fn base64(s: &str, last: &[u8; 2], padded: bool) -> Option<Vec<u8>> {
    let mut data = s.as_bytes();
    if padded {
        if !data.len().is_multiple_of(4) {
            return None;
        }
        for _ in 0..2 {
            data = data.strip_suffix(b"=").unwrap_or(data);
        }
    }
    if data.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 2);
    for four in data.chunks(4) {
        let mut bits = 0u32;
        for &b in four {
            let value = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b if b == last[0] => 62,
                b if b == last[1] => 63,
                _ => return None,
            };
            bits = bits << 6 | u32::from(value);
        }
        bits <<= 6 * (4 - four.len());
        out.extend_from_slice(&bits.to_be_bytes()[1..four.len()]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(text: &str) -> Vec<String> {
        let mut decoded = Decoded::default();
        let mut texts = vec![text.to_string()];
        while let Some(next) = decoded.decode(texts.last().unwrap()) {
            texts.push(next);
        }
        texts.split_off(1)
    }

    #[test]
    fn each_encoding() {
        assert_eq!(all("a%62c%64 e%"), ["abcd e%"]);
        assert_eq!(all("x \\u0061\\\\U0062 y"), ["x ab y"]);
        assert_eq!(all("U+0061 U+0062 c"), ["abc"]);
        assert_eq!(
            all("k=6162636465666768696a6b6c6d6e6f7071 "),
            ["k=abcdefghijklmnopq "]
        );
        // "the value 34 is here", and that encoded again.
        let once = "dGhlIHZhbHVlIDM0IGlzIGhlcmU=";
        assert_eq!(all(once), ["the value 34 is here"]);
        assert_eq!(
            all("ZEdobElIWmhiSFZsSURNMElHbHpJR2hsY21VPQ=="),
            [once, "the value 34 is here"]
        );
        // Without a digit or a sign it is not tried.
        assert!(all("dGhlIHZhbHVlIGlzIGhlcmU=").is_empty());
        for plain in [
            "%0",
            "%00%41",
            "abcdefghijklmnopqrstuvwx",
            "\\u00",
            "1234567890abcdef",
        ] {
            assert!(all(plain).is_empty(), "{plain}");
        }
    }

    #[test]
    fn places_in_the_text_as_it_came() {
        let text = "one\ntwo \\u0061\\u0062 three %63%64\nfour";
        let mut decoded = Decoded::default();
        let now = decoded.decode(text).unwrap();
        assert_eq!(now, "one\ntwo ab three cd\nfour");
        let place = |what: &str| {
            let at = now.find(what).unwrap();
            decoded.place(&now, (at, at + what.len()))
        };
        let (span, line) = place("ab").unwrap();
        assert_eq!(&text[span.0..span.1], "\\u0061\\u0062");
        assert_eq!(line, "\ntwo ab three cd");
        // From the first to the last, and what is between.
        let (span, _) = place("b three c").unwrap();
        assert_eq!(&text[span.0..span.1], "\\u0061\\u0062 three %63%64");
        let (span, _) = place("two a").unwrap();
        assert_eq!(&text[span.0..span.1], "two \\u0061\\u0062");
        assert!(place("one").is_none());
    }
}
