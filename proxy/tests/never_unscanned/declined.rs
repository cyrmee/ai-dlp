//! The bodies the engine declines, and what 0.6.0's Python engine redacted in them.
//!
//! # The inputs
//!
//! Every input is made here, at run time, from a case's class, seed and parameters
//! ([`CASES`]); nothing secret-shaped is written in the repository. The same case always
//! gives the same bytes: the only randomness is [`Gen`], splitmix64 seeded with the case's
//! seed (the e2e suite's tests/e2e/src/gen.rs generator, copied). One input is three
//! files: the body, its Content-Type and the listed values (secrets.txt), plus the
//! machine's marker key ([`marker_key`], also from a seed).
//!
//! The classes are the spec's "Declined" cases:
//! - `deep-json`: JSON nested `depth` levels (the engine stops at 500), with texts holding
//!   secrets at the top, the middle and the bottom;
//! - `deep-multipart`: multipart nested `depth` levels (the engine stops at 150), with text
//!   parts holding secrets at each third level, and with `b64` a base64 part holding a
//!   password line at the bottom;
//! - `content-type`: a multipart body whose Content-Type is outside the engine's narrow
//!   grammar (`form`: a quoted boundary with a backslash escape, an RFC 2231 parameter, or
//!   a comment);
//! - `surrogate`: JSON whose text holds an escaped lone surrogate next to a character in
//!   U+10F800-U+10FFFF (the engine's regex mapping of lone surrogates);
//! - `matcher-cap`: `values` listed values of 40 characters (above the value matcher's
//!   cap), some of them in the body.
//!
//! # Recording and checking
//!
//! scan/tests/declined_cases.sh runs `write_inputs` (below) to write the inputs to a folder,
//! then scan/tests/declined_cases.py in the parity image (Python 3.12, 0.6.0's
//! core/ai_dlp.py), which runs each through 0.6.0's request path: `redact()` with gitleaks,
//! and `_fallback_redact` if that raises. For each value Python found and that is no
//! longer in its output, the fixture holds its rule, its fingerprint under the marker key,
//! and where it is in the body (or -1 when it is not there as it is, a value inside base64
//! say). It holds a keyed digest of each input, never the input.
//!
//! The inputs are made in Rust only and read by Python (rather than made by the same
//! algorithm on both sides) so there is one generator: Python's string and JSON escaping
//! differ from Rust's in enough corners (surrogates above all) that two copies would be the
//! more fragile choice. The digest in the fixture proves the test checks the input Python
//! saw.

use super::harness::*;
use std::path::Path;

/// A deterministic generator (splitmix64), as tests/e2e/src/gen.rs.
pub struct Gen {
    state: u64,
}

const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const DIGITS: &[u8] = b"0123456789";
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

impl Gen {
    pub fn new(seed: u64) -> Gen {
        Gen {
            state: seed ^ 0x005e_ed0f_a1d1_5c0d,
        }
    }

    pub fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick(&mut self, set: &[u8], n: usize) -> String {
        (0..n).map(|_| set[self.below(set.len())] as char).collect()
    }

    /// Random characters from `set`, with at least 8 distinct ones.
    fn varied(&mut self, set: &[u8], n: usize) -> String {
        loop {
            let s = self.pick(set, n);
            let mut seen: Vec<char> = s.chars().collect();
            seen.sort_unstable();
            seen.dedup();
            if seen.len() >= 8.min(n) {
                return s;
            }
        }
    }

    fn word(&mut self, n: usize) -> String {
        self.pick(LOWER, n)
    }

    fn password(&mut self) -> String {
        let mut p = String::new();
        p += &self.pick(UPPER, 3);
        p += &self.pick(LOWER, 5);
        p += &self.pick(DIGITS, 3);
        p += &self.pick(b"!#%*+-_", 2);
        p += &self.pick(LOWER, 3);
        p
    }

    /// A text holding one secret of kind `kind % 7`, and the values it plants.
    fn secret(&mut self, kind: usize) -> (String, Vec<String>) {
        match kind % 7 {
            0 => {
                let v = format!("{}{}", ["AK", "IA"].concat(), self.varied(BASE32, 16));
                (format!("the access key is {v} for now"), vec![v])
            }
            1 => {
                let alnum = [UPPER, LOWER, DIGITS].concat();
                let v = format!("{}{}", ["gh", "p_"].concat(), self.varied(&alnum, 36));
                (format!("token {v} works"), vec![v])
            }
            2 => {
                let p = self.password();
                (format!("{} = {p}", ["pass", "word"].concat()), vec![p])
            }
            3 => {
                let (user, pw, host) = (self.word(6), self.password(), self.word(7));
                let url = format!(
                    "{}://{user}:{pw}@db.{host}.internal:5432/{}",
                    ["post", "gres"].concat(),
                    self.word(5)
                );
                (format!("connect to {url} please"), vec![pw])
            }
            4 => {
                let v = format!("{}.{}@{}mail.com", self.word(5), self.word(7), self.word(6));
                (format!("write to {v} soon"), vec![v])
            }
            5 => {
                let v = format!("{}9{}", ["+2", "51"].concat(), self.varied(DIGITS, 8));
                (format!("call {v} tomorrow"), vec![v])
            }
            _ => {
                let mut v = self.pick(&DIGITS[1..], 1);
                v += &self.pick(DIGITS, 10);
                v.push(verhoeff(&v));
                (format!("my fayda number is {v} ok"), vec![v])
            }
        }
    }
}

const VERHOEFF_D: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 8, 7, 6, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];
const VERHOEFF_INV: [u8; 10] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

fn verhoeff(digits: &str) -> char {
    let mut c = 0u8;
    for (i, ch) in digits.bytes().rev().enumerate() {
        c = VERHOEFF_D[c as usize][VERHOEFF_P[(i + 1) % 8][(ch - b'0') as usize] as usize];
    }
    (b'0' + VERHOEFF_INV[c as usize]) as char
}

/// One declined input.
pub struct Case {
    pub name: String,
    pub content_type: String,
    pub body: Vec<u8>,
    /// secrets.txt, one value a line.
    pub known: Vec<String>,
    /// Every value planted in the body (the fixture's `at = -1` values are among them).
    pub planted: Vec<String>,
}

/// The cases: (class, seed, parameter). The parameter is the depth, the Content-Type form
/// or the number of listed values, as the class reads it.
pub const CASES: &[(&str, u64, u64)] = &[
    ("deep-json", 1, 520),
    ("deep-json", 2, 640),
    ("deep-json", 3, 900),
    ("deep-multipart", 1, 160),
    ("deep-multipart", 2, 200),
    ("content-type", 1, 0),
    ("content-type", 2, 1),
    ("content-type", 3, 2),
    ("surrogate", 1, 0),
    ("surrogate", 2, 1),
    ("surrogate", 3, 2),
    ("matcher-cap", 1, 56_000),
];

/// The marker key of the recording and of the test: 32 bytes from seed 0xdec1.
pub fn marker_key() -> Vec<u8> {
    let mut g = Gen::new(0xdec1);
    (0..4).flat_map(|_| g.next().to_le_bytes()).collect()
}

/// A JSON string's inside for an ASCII text (no escapes are needed in what is made here
/// but quotes and backslashes).
fn js(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn cases() -> Vec<Case> {
    CASES
        .iter()
        .map(|&(class, seed, param)| case(class, seed, param))
        .collect()
}

pub fn case(class: &str, seed: u64, param: u64) -> Case {
    let mut g = Gen::new(seed.wrapping_mul(1_000_003) ^ class.len() as u64);
    let mut planted = Vec::new();
    let mut known = Vec::new();
    let (content_type, body) = match class {
        "deep-json" => {
            let depth = param as usize;
            let mut inner = format!("\"{}\"", js(&plant(&mut g, 0, &mut planted)));
            for level in (0..depth).rev() {
                let note = match level {
                    0 => plant(&mut g, 1, &mut planted),
                    l if l == depth / 2 => plant(&mut g, 2, &mut planted),
                    l if l == depth / 3 => plant(&mut g, 3, &mut planted),
                    l if l % 97 == 5 => plant(&mut g, 4 + level % 3, &mut planted),
                    _ => format!("level {level} {}", g.word(4)),
                };
                inner = match level % 2 {
                    0 => format!("[\"{}\",{inner}]", js(&note)),
                    _ => format!("{{\"note\":\"{}\",\"next\":{inner}}}", js(&note)),
                };
            }
            let body = format!(
                "{{\"model\":\"m\",\"messages\":[{{\"role\":\"user\",\"content\":\"{}\"}}],\
                 \"tools\":{inner}}}",
                js(&plant(&mut g, 5, &mut planted))
            );
            ("application/json".to_string(), body.into_bytes())
        }
        "deep-multipart" => {
            let depth = param as usize;
            let b64 = seed.is_multiple_of(2);
            let boundary = |i: usize, g: &mut Gen| format!("b{i}x{}", g.word(6));
            let bounds: Vec<_> = (0..=depth).map(|i| boundary(i, &mut g)).collect();
            let mut inner = format!(
                "--{b}\r\nContent-Type: text/plain\r\n\r\n{}\r\n",
                plant(&mut g, 0, &mut planted),
                b = bounds[depth]
            );
            if b64 {
                let line = plant(&mut g, 2, &mut planted);
                inner += &format!(
                    "--{b}\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: \
                     base64\r\n\r\n{}\r\n",
                    base64(line.as_bytes()),
                    b = bounds[depth]
                );
            }
            inner += &format!("--{}--\r\n", bounds[depth]);
            for level in (0..depth).rev() {
                let text = match level % 3 {
                    0 => plant(&mut g, 1 + level / 3, &mut planted),
                    _ => format!("level {level} {}", g.word(5)),
                };
                inner = format!(
                    "--{b}\r\nContent-Type: text/plain\r\n\r\n{text}\r\n--{b}\r\n\
                     Content-Type: multipart/mixed; boundary={next}\r\n\r\n{inner}\r\n--{b}--\r\n",
                    b = bounds[level],
                    next = bounds[level + 1]
                );
            }
            (
                format!("multipart/mixed; boundary={}", bounds[0]),
                inner.into_bytes(),
            )
        }
        "content-type" => {
            let b = format!("cut{}", g.word(8));
            let (ctype, boundary) = match param {
                // a quoted boundary with a backslash escape: the boundary is b with a quote
                0 => (
                    format!("multipart/form-data; boundary=\"{b}\\\"q\""),
                    format!("{b}\"q"),
                ),
                // an RFC 2231 parameter beside the boundary
                1 => (
                    format!("multipart/form-data; boundary={b}; title*=us-ascii'en'x%20y"),
                    b.clone(),
                ),
                // a comment
                _ => (
                    format!("multipart/form-data (sent by a test); boundary={b}"),
                    b.clone(),
                ),
            };
            let mut body = String::new();
            for (i, kind) in [0usize, 1, 2, 4, 6].into_iter().enumerate() {
                body += &format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\n{}\r\n",
                    plant(&mut g, kind + seed as usize, &mut planted)
                );
            }
            body += &format!("--{boundary}--\r\n");
            (ctype, body.into_bytes())
        }
        "surrogate" => {
            // U+10F800..U+10FFFF, by the seed and parameter
            let high =
                char::from_u32(0x10F800 + (param as u32 * 0x2A7 + seed as u32) % 0x800).unwrap();
            let one = plant(&mut g, 0, &mut planted);
            let two = plant(&mut g, 2 + param as usize, &mut planted);
            let three = plant(&mut g, 1, &mut planted);
            let body = format!(
                "{{\"messages\":[{{\"role\":\"user\",\"content\":\"{} \\udc80 {high} {}\"}},\
                 {{\"role\":\"user\",\"content\":\"{}\"}}]}}",
                js(&one),
                js(&two),
                js(&three)
            );
            ("application/json".to_string(), body.into_bytes())
        }
        "matcher-cap" => {
            let alnum = [UPPER, LOWER, DIGITS].concat();
            for _ in 0..param {
                known.push(g.varied(&alnum, 40));
            }
            let mut text = String::new();
            for i in 0..10 {
                let v = known[(i * 4999 + 17) % known.len()].clone();
                text += &format!("value {i} is {v}. ");
                planted.push(v);
            }
            text += &plant(&mut g, 0, &mut planted);
            text += " and ";
            text += &plant(&mut g, 2, &mut planted);
            let body = format!(
                "{{\"messages\":[{{\"role\":\"user\",\"content\":\"{}\"}}]}}",
                js(&text)
            );
            ("application/json".to_string(), body.into_bytes())
        }
        other => panic!("no class {other}"),
    };
    Case {
        name: format!("{class}-{seed}"),
        content_type,
        body,
        known,
        planted,
    }
}

/// A text holding a secret of kind `kind`; its values go to `planted`.
fn plant(g: &mut Gen, kind: usize, planted: &mut Vec<String>) -> String {
    let (text, values) = g.secret(kind);
    planted.extend(values);
    text
}

/// Standard base64 with padding.
fn base64(data: &[u8]) -> String {
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, &b| n << 8 | b as u32) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            out.push(match i <= chunk.len() {
                true => B64[(n >> (18 - 6 * i) & 63) as usize] as char,
                false => '=',
            });
        }
    }
    out
}

/// secrets.txt of a case.
fn known_file(case: &Case) -> Vec<u8> {
    case.known
        .iter()
        .flat_map(|v| format!("{v}\n").into_bytes())
        .collect()
}

/// The keyed digest the fixture holds for an input: HMAC-SHA256 under the marker key of the
/// Content-Type, a newline, secrets.txt, a newline, and the body.
fn input_digest(case: &Case) -> String {
    let mut all = case.content_type.as_bytes().to_vec();
    all.push(b'\n');
    all.extend(known_file(case));
    all.push(b'\n');
    all.extend_from_slice(&case.body);
    aidlp_scan::marker::fingerprint(&marker_key(), &all)
}

/// Writes the inputs for scan/tests/declined_cases.py into $AIDLP_DECLINED_OUT: per case
/// `<name>.body`, `<name>.ctype`, `<name>.known`, and `marker.key`.
#[test]
#[ignore = "run by scan/tests/declined_cases.sh"]
fn write_inputs() {
    let Some(out) = std::env::var_os("AIDLP_DECLINED_OUT") else {
        return;
    };
    let out = Path::new(&out);
    std::fs::create_dir_all(out).unwrap();
    std::fs::write(out.join("marker.key"), marker_key()).unwrap();
    for case in cases() {
        std::fs::write(out.join(format!("{}.body", case.name)), &case.body).unwrap();
        std::fs::write(out.join(format!("{}.ctype", case.name)), &case.content_type).unwrap();
        std::fs::write(out.join(format!("{}.known", case.name)), known_file(&case)).unwrap();
    }
}

/// The ways `value` could still be read in `output`: as it is or in one of its encodings
/// (JSON-escaped, percent-encoded), in the percent-decoded output, or in readable base64.
fn still_there(output: &[u8], value: &[u8]) -> bool {
    if aidlp_scan::replace::encodings(value)
        .iter()
        .any(|form| contains(output, form))
    {
        return true;
    }
    let mut views = vec![aidlp_scan::text::unquote_plus(output)];
    if let Ok(pairs) = aidlp_scan::extract::decoded_pairs(output) {
        views.extend(pairs.iter().map(|(_, decoded, _)| decoded.clone()));
    }
    views.iter().any(|v| contains(v, value))
}

/// A field of a fixture object.
fn field<'a>(node: &'a aidlp_scan::json::Node, name: &str) -> &'a aidlp_scan::json::Node {
    match node {
        aidlp_scan::json::Node::Object(pairs) => {
            &pairs
                .iter()
                .find(|(k, _)| k == name.as_bytes())
                .unwrap_or_else(|| panic!("no {name}"))
                .1
        }
        _ => panic!("not an object"),
    }
}

fn text(node: &aidlp_scan::json::Node) -> String {
    match node {
        aidlp_scan::json::Node::Str(s) => String::from_utf8(s.clone()).unwrap(),
        _ => panic!("not a string"),
    }
}

fn int(node: &aidlp_scan::json::Node) -> i64 {
    match node {
        aidlp_scan::json::Node::Int(s) => s.parse().unwrap(),
        _ => panic!("not an int"),
    }
}

/// Every value 0.6.0's Python engine redacted in a declined input, the Rust proxy redacts
/// too: no form of it is in what the proxy would send.
#[tokio::test(flavor = "multi_thread")]
async fn declined_redacts_at_least_what_python_did() {
    use aidlp_scan::json::Node;
    let fixture = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/declined-python.json"
    ))
    .expect("tests/fixtures/declined-python.json (scan/tests/declined_cases.sh)");
    let fixture = aidlp_scan::json::parse(&fixture).unwrap();
    let Node::Array(recorded) = field(&fixture, "cases") else {
        panic!("cases")
    };
    let key = marker_key();
    let all = cases();
    assert_eq!(recorded.len(), all.len(), "a recording for every case");
    let mut total = 0;
    for (case, rec) in all.iter().zip(recorded) {
        assert_eq!(text(field(rec, "name")), case.name);
        assert_eq!(
            text(field(rec, "input_digest")),
            input_digest(case),
            "{}: the input is not the one Python saw",
            case.name
        );
        let w = World::new(&format!("declined-{}", case.name), "");
        std::fs::write(w.dir.join("marker.key"), &key).unwrap();
        std::fs::write(w.dir.join("secrets.txt"), known_file(case)).unwrap();
        let child = w.proxy(&[]);
        let path = format!("/{}", case.name);
        let (status, output) = w
            .send(
                &child,
                true,
                &path,
                &case.body,
                &[
                    ("content-type", case.content_type.as_str()),
                    ("x-ai-dlp-echo", "1"),
                ],
            )
            .await
            .unwrap();
        assert_eq!(status, 200, "{}: {}", case.name, child.log());
        let events = events_for(&w, &path);
        assert!(
            events[0].contains("Rust scan engine declined ("),
            "{}: not declined by the engine: {}",
            case.name,
            events[0]
        );
        // In place, as Python redacted them: neither the removal note nor the declined
        // path's removal wording.
        assert!(
            events[0].contains("\"Rust scan engine declined (")
                && events[0].contains(
                    "; scanned by the Python engine\", \"the Rust proxy has no Python engine: \
                 scanned in every readable form with all rules\""
                ),
            "{}: not redacted in place: {}",
            case.name,
            events[0]
        );
        assert!(
            !contains(&output, b"request content removed by ai-dlp"),
            "{}: the body was replaced",
            case.name
        );
        let Node::Array(redacted) = field(rec, "redacted") else {
            panic!("redacted")
        };
        eprintln!(
            "{}: Python redacted {} value(s); the proxy {}",
            case.name,
            redacted.len(),
            match contains(&output, b"request content removed by ai-dlp") {
                true => "replaced the body by the removal note",
                false => "redacted in place",
            }
        );
        for r in redacted {
            let fp = text(field(r, "fp"));
            let at = int(field(r, "at"));
            let value: Vec<u8> = if at >= 0 {
                let (at, len) = (at as usize, int(field(r, "len")) as usize);
                case.body[at..at + len].to_vec()
            } else {
                case.planted
                    .iter()
                    .map(|v| v.as_bytes().to_vec())
                    .find(|v| aidlp_scan::marker::fingerprint(&key, v) == fp)
                    .unwrap_or_else(|| {
                        panic!("{}: a value Python redacted is not found", case.name)
                    })
            };
            assert_eq!(
                aidlp_scan::marker::fingerprint(&key, &value),
                fp,
                "{}",
                case.name
            );
            assert!(
                !still_there(&output, &value),
                "{}: a value Python redacted ({}) is left in the output",
                case.name,
                text(field(r, "rule"))
            );
            total += 1;
        }
    }
    assert!(total > 0);
}
