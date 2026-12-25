//! The engine's Rust API (`aidlp_scan::engine`), as the phase-2 proxy calls it: no Python.
//! Values that look like secrets are generated at run time, never written here.

use std::collections::HashSet;

// From the crate root, as the proxy imports them.
use aidlp_scan::{Engine, EngineConfig, Redacted, ScanError, ScanInput};

/// The start of every marker the engine writes (split, so that this file holds no marker).
const MARKER: &str = concat!("[", "REDACTED", ":");

/// xorshift64: the same values on every run.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// An AWS access key id: "AKIA" and 16 characters of the base32 alphabet (A-Z, 2-7).
fn generated_aws_key() -> String {
    let alphabet: Vec<u8> = (b'A'..=b'Z').chain(b'2'..=b'7').collect();
    let mut rng = Seeded(0x9e37_79b9_7f4a_7c15);
    let tail: String = (0..16)
        .map(|_| alphabet[(rng.next() % alphabet.len() as u64) as usize] as char)
        .collect();
    format!("AKIA{tail}")
}

/// An engine whose gitleaks fails: requests are scanned with the built-in rules, as the proxy
/// does when gitleaks fails (Python's ScanError). The "gitleaks" is this test program, which
/// rejects gitleaks' options (`--no-banner`) and exits 101. (A gitleaks that
/// cannot start at all is another case: the engine declines the request.)
fn engine() -> Engine {
    let me = std::env::current_exe().expect("the test program's path");
    Engine::new(EngineConfig {
        marker_key: vec![7; 32],
        gitleaks_cmd: vec![me.display().to_string()],
        max_threads: 2,
        memory_budget: 256 << 20,
        ..EngineConfig::default()
    })
    .expect("engine")
}

struct Owned {
    known: Vec<Vec<u8>>,
    learned: Vec<(String, Vec<u8>)>,
    allow: HashSet<String>,
    pii_enabled: Vec<String>,
    email_allow: Vec<String>,
    media_text: Vec<(Vec<u8>, Vec<u8>)>,
    labels: Vec<String>,
    ocr_notes: Vec<Vec<u8>>,
}

impl Owned {
    fn new() -> Owned {
        Owned {
            known: Vec::new(),
            learned: Vec::new(),
            allow: HashSet::new(),
            pii_enabled: Vec::new(),
            email_allow: Vec::new(),
            media_text: Vec::new(),
            labels: Vec::new(),
            ocr_notes: Vec::new(),
        }
    }

    fn input<'a>(&'a self, body: &'a [u8], content_type: &'a [u8]) -> ScanInput<'a> {
        ScanInput {
            body,
            content_type,
            known: &self.known,
            learned: &self.learned,
            allow: &self.allow,
            pii_enabled: &self.pii_enabled,
            email_allow: &self.email_allow,
            media_text: &self.media_text,
            gitleaks_config: None,
            config_stamp: "",
            labels: &self.labels,
            ocr_notes: &self.ocr_notes,
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn redacts_a_generated_aws_key() {
    let key = generated_aws_key();
    assert_eq!(key.len(), 20);
    let body = format!("{{\"note\":\"deploy with {key} today\"}}");
    let owned = Owned::new();
    let out: Redacted = engine()
        .redact(&owned.input(body.as_bytes(), b"application/json"))
        .unwrap_or_else(|e| panic!("redact: {e:?}"));
    assert!(
        !contains(&out.cleaned, key.as_bytes()),
        "the key is still in the body"
    );
    assert!(
        contains(&out.cleaned, MARKER.as_bytes()),
        "no marker in the body"
    );
    assert!(out.counts.values().sum::<u64>() >= 1, "nothing counted");
    assert!(
        out.found.iter().any(|(_, v)| v == key.as_bytes()),
        "the key is not among the findings"
    );
}

/// A type after a name like `token` is no password: neither found, nor hidden when an earlier
/// version learned it, nor a reason to drop the text it stands in. A password beside it is.
#[test]
fn code_is_left_alone_and_passwords_are_not() {
    let kind = ["Vec", "<u8", ">"].concat();
    let word = ["Tr0ub", "4dor", "9x"].concat();
    let text = format!(
        "struct S {{ token: {kind}, id: u8 }}\npass{}={word}\n",
        "word"
    );
    let mut owned = Owned::new();
    owned.learned = vec![("password-like".into(), kind.clone().into_bytes())];
    let out = engine()
        .redact(&owned.input(text.as_bytes(), b"text/plain"))
        .unwrap_or_else(|e| panic!("redact: {e:?}"));
    let cleaned = String::from_utf8(out.cleaned).unwrap();
    assert!(cleaned.starts_with(&format!("struct S {{ token: {kind}, id: u8 }}\n")));
    assert!(!cleaned.contains(&word) && cleaned.contains(MARKER));
    assert!(out.found.iter().all(|(_, v)| v != kind.as_bytes()));
    // The same value on the user's own list is always hidden.
    owned.known = vec![kind.clone().into_bytes()];
    let out = engine()
        .redact(&owned.input(text.as_bytes(), b"text/plain"))
        .unwrap_or_else(|e| panic!("redact: {e:?}"));
    assert!(!contains(&out.cleaned, kind.as_bytes()));
}

#[test]
fn declines_json_deeper_than_500() {
    let nested = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    let owned = Owned::new();
    let e = engine();
    let body = nested(501);
    match e.redact(&owned.input(body.as_bytes(), b"application/json")) {
        Err(ScanError::Declined(m)) => assert!(
            m.contains("JSON") && m.contains("deep"),
            "declined, but not for its depth: {m}"
        ),
        Err(e) => panic!("expected Declined, got {e:?}"),
        Ok(_) => panic!("expected Declined, got a reply"),
    }
    // 500 deep is still scanned (Python's json.loads reads it too), and passes unchanged.
    let body = nested(500);
    let out = e
        .redact(&owned.input(body.as_bytes(), b"application/json"))
        .unwrap_or_else(|e| panic!("500 deep: {e:?}"));
    assert_eq!(out.cleaned, body.into_bytes());
}

#[test]
fn short_marker_key_is_refused() {
    for len in [0, 1, 31] {
        let got = Engine::new(EngineConfig {
            marker_key: vec![7; len],
            max_threads: 1,
            ..EngineConfig::default()
        });
        match got {
            Err(ScanError::Failed(m)) => assert!(m.contains("marker key"), "{len} bytes: {m}"),
            Err(e) => panic!("{len} bytes: expected Failed, got {e:?}"),
            Ok(_) => panic!("a marker key of {len} bytes was accepted"),
        }
    }
    let ok = Engine::new(EngineConfig {
        marker_key: vec![7; 32],
        max_threads: 1,
        ..EngineConfig::default()
    });
    assert!(ok.is_ok(), "a 32-byte key was refused");
}

#[test]
fn plain_text_passes_unchanged() {
    let body = b"nothing to see here, just a plain sentence.\n";
    let owned = Owned::new();
    let out = engine()
        .redact(&owned.input(body, b"text/plain"))
        .unwrap_or_else(|e| panic!("redact: {e:?}"));
    assert_eq!(out.cleaned, body.to_vec());
    assert!(out.counts.is_empty() && out.found.is_empty() && out.loose.is_empty());
}

#[test]
fn a_gitleaks_that_cannot_start_declines() {
    let dir = tempfile::tempdir().expect("temp dir");
    let e = Engine::new(EngineConfig {
        marker_key: vec![7; 32],
        gitleaks_cmd: vec![dir.path().join("none").display().to_string()],
        max_threads: 1,
        ..EngineConfig::default()
    })
    .expect("engine");
    let owned = Owned::new();
    match e.redact(&owned.input(b"some text", b"text/plain")) {
        Err(ScanError::Declined(m)) => assert!(m.contains("could not be started"), "{m}"),
        other => panic!("expected Declined, got {other:?}"),
    }
}

#[test]
fn configure_takes_new_limits() {
    let e = engine();
    e.configure(1, 64 << 20).expect("configure");
    let owned = Owned::new();
    let out = e
        .redact(&owned.input(b"still plain", b"text/plain"))
        .expect("redact after configure");
    assert_eq!(out.cleaned, b"still plain".to_vec());
}

// ---- binary messages ----

/// One protobuf field of bytes: its tag, its length, and the bytes.
fn field(number: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![number << 3 | 2];
    let mut n = value.len();
    while n > 127 {
        out.push((n & 127) as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
    out.extend_from_slice(value);
    out
}

/// The fields of a protobuf message of byte fields, or None when its lengths do not fit.
fn fields(mut data: &[u8]) -> Option<Vec<(u8, Vec<u8>)>> {
    let mut out = Vec::new();
    while let Some((&tag, rest)) = data.split_first() {
        let (mut n, mut shift, mut at) = (0usize, 0, 0);
        loop {
            let b = *rest.get(at)?;
            n |= usize::from(b & 127) << shift;
            (shift, at) = (shift + 7, at + 1);
            if b < 128 {
                break;
            }
        }
        if tag & 7 != 2 {
            return None;
        }
        out.push((tag >> 3, rest.get(at..at + n)?.to_vec()));
        data = &rest[at + n..];
    }
    Some(out)
}

/// The byte after a password is the next field's tag, which can look like a letter, as can its
/// length: the password ends where its field does, and the next field stays as it was. Also
/// when the values taken from such a message are learned, and it is sent again.
#[test]
fn the_field_after_a_password_is_left_alone() {
    let engine = engine();
    let id = b"0b9d1c1e-1111-4222-8333-abcdefabcdef";
    for tag in [2u8, 3, 4, 5, 6, 7, 8, 11, 12, 15] {
        for length in [8, 10, 16] {
            let password = &generated_aws_key()[4..4 + length].to_lowercase();
            let text = format!("db_host=localhost\ndb_{}={password}", "pwd");
            let inner = [field(1, text.as_bytes()), field(tag, id)].concat();
            let message = [field(1, id), field(4, &inner), field(6, id)].concat();
            let mut framed = vec![0];
            framed.extend((message.len() as u32).to_be_bytes());
            framed.extend_from_slice(&message);
            let mut owned = Owned::new();
            for (ctype, body, head) in [
                ("application/proto", &message, 0),
                ("application/connect+proto", &framed, 5),
            ] {
                for _ in 0..2 {
                    let got = engine.redact(&owned.input(body, ctype.as_bytes())).unwrap();
                    let at = format!("{ctype}, field {tag}, {length}");
                    assert_eq!(got.cleaned[..head], body[..head], "{at}");
                    let outer = fields(&got.cleaned[head..]).expect(&at);
                    assert_eq!(outer[0], (1, id.to_vec()), "{at}");
                    assert_eq!(outer[2], (6, id.to_vec()), "{at}");
                    let inner = fields(&outer[1].1).expect(&at);
                    assert_eq!(inner[1], (tag, id.to_vec()), "{at}");
                    let said = String::from_utf8(inner[0].1.clone()).unwrap();
                    assert!(said.starts_with("db_host=localhost\ndb_"), "{at}");
                    assert!(!said.contains(password.as_str()), "{at}");
                    assert_eq!(got.found.len(), 1, "{at}");
                    assert_eq!(got.found[0].1, password.as_bytes(), "{at}");
                    // What the installed version took for the password, and learned.
                    owned.learned = got.found;
                    let mut grabbed = password.as_bytes().to_vec();
                    grabbed.extend(field(tag, id));
                    owned
                        .learned
                        .push(("password-assignment".to_string(), grabbed));
                }
            }
        }
    }
}

/// claude.ai's page sends a message as protobuf, each text behind its length. A secret in it
/// gives way to a mask of its own length: the message can still be read, and the service
/// takes it. (0.6.0 wrote a marker there, and the service refused the message.)
#[test]
fn a_binary_message_keeps_its_lengths() {
    let engine = engine();
    let aws = generated_aws_key();
    let password: String = generated_aws_key()[4..].to_lowercase();
    let listed = "a listed \u{e9} value";
    let long = "x".repeat(300);
    let text = format!(
        "host=localhost\ndb_{}={password}\nkey {aws} and {listed}\n{long}",
        "pwd"
    );
    let message = |text: &str| {
        let inner = [field(1, text.as_bytes()), field(3, b"after")].concat();
        [field(1, b"conversation"), field(2, &inner)].concat()
    };
    let body = message(&text);
    let mut owned = Owned::new();
    owned.known.push(listed.as_bytes().to_vec());
    for ctype in [
        "application/proto",
        "application/connect+proto",
        "",
        "application/octet-stream",
    ] {
        let out = engine
            .redact(&owned.input(&body, ctype.as_bytes()))
            .unwrap()
            .cleaned;
        assert_eq!(out.len(), body.len(), "{ctype}");
        let outer = fields(&out).expect("the message can be read");
        assert_eq!(outer[0], (1, b"conversation".to_vec()));
        let inner = fields(&outer[1].1).expect("and the one in it");
        assert_eq!(inner[1], (3, b"after".to_vec()));
        let said = String::from_utf8(inner[0].1.clone()).unwrap();
        for value in [&aws, &password, &listed.to_string()] {
            assert!(!said.contains(value.as_str()), "{ctype}: a value is left");
        }
        assert!(said.starts_with("host=localhost\n") && said.contains(&long));
        assert!(
            said.contains(concat!("[", "REDACTED", "]")),
            "{ctype}: {said}"
        );
        assert!(!said.contains(MARKER), "{ctype}");
        // The message once more, as a page that shows it would send it: nothing changes.
        let again = engine.redact(&owned.input(&out, ctype.as_bytes())).unwrap();
        assert_eq!(again.cleaned.len(), out.len(), "{ctype}");
    }
    // Texts and JSON get markers, as before.
    for (ctype, body) in [
        ("text/plain", text.clone()),
        ("", text.clone()),
        ("application/json", format!("{{\"a\": \"key {aws}\"}}")),
        ("application/json+protobuf", format!("[\"key {aws}\"]")),
    ] {
        let out = engine
            .redact(&owned.input(body.as_bytes(), ctype.as_bytes()))
            .unwrap()
            .cleaned;
        let out = String::from_utf8(out).unwrap();
        assert!(
            out.contains(MARKER) && !out.contains(&aws),
            "{ctype}: {out}"
        );
    }
}

/// An engine keeps the listed and learned values ready from one request to the next. Whatever
/// changes in between (a value more or less, found again and so moved, marked as not a secret,
/// another account's list), it answers as one that has seen nothing before.
#[test]
fn kept_lists_answer_as_new_ones() {
    let mut state = 7u64;
    let mut below = move |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) as usize % n
    };
    let key = [7; 32];
    let digits = |n: usize| (0..12).map(move |i| (b'1' + ((n + i * 5) % 9) as u8) as char);
    let values: Vec<Vec<u8>> = (0..60)
        .map(|n| match n % 6 {
            0 => format!("Zq{n}x"),
            1 => format!("Kw{n}-Rt7mVb"),
            // One that holds the one before it, one with a quote, a number.
            2 => format!("Kw{}-Rt7mVb-more", n - 1),
            3 => format!("Pa\"ss{n}\\Yy8"),
            4 => digits(n).collect(),
            _ => format!("ሰላም{n}ቤት"),
        })
        .map(String::into_bytes)
        .collect();
    let rules = ["password-like", "token-like", "generic-api-key"];
    let mut accounts = [Owned::new(), Owned::new()];
    let kept = engine();
    let mut redacted = 0;
    for round in 0..400 {
        let owned = &mut accounts[usize::from(below(5) == 0)];
        let value = values[below(values.len())].clone();
        match below(8) {
            0 => owned.known.push(value),
            1 if !owned.known.is_empty() => {
                owned.known.remove(below(owned.known.len()));
            }
            2 if !owned.learned.is_empty() => {
                owned.learned.remove(below(owned.learned.len()));
            }
            3 if !owned.learned.is_empty() => {
                let pair = owned.learned.remove(below(owned.learned.len()));
                owned.learned.push(pair);
            }
            4 => {
                let mark = aidlp_scan::marker::fingerprint(&key, &value);
                if !owned.allow.remove(&mark) {
                    owned.allow.insert(mark);
                }
            }
            5 | 6 => {
                let pair = (rules[below(3)].to_string(), value);
                if !owned.learned.contains(&pair) {
                    owned.learned.push(pair);
                }
            }
            _ => {}
        }
        let mut text = format!("round {} pass{}=Wv{}Hq8z ", below(40), "word", below(4));
        for _ in 0..below(6) {
            text += &String::from_utf8_lossy(&values[below(values.len())]);
            text += [" ", "", ", "][below(3)];
        }
        let json = serde_json::json!({ "a": text, "b": [text.len()] }).to_string();
        let (body, kind): (&str, &[u8]) = match below(4) {
            0 => (&text, b"text/plain"),
            _ => (&json, b"application/json"),
        };
        let input = owned.input(body.as_bytes(), kind);
        let (got, want) = (
            kept.redact(&input).unwrap(),
            engine().redact(&input).unwrap(),
        );
        assert_eq!(
            String::from_utf8_lossy(&got.cleaned),
            String::from_utf8_lossy(&want.cleaned),
            "round {round}"
        );
        assert_eq!(got.counts, want.counts, "round {round}");
        assert_eq!(got.found, want.found, "round {round}");
        assert_eq!(got.notes, want.notes, "round {round}");
        for value in &owned.known {
            // A short one, or a number, counts only where it stands alone.
            let short = String::from_utf8_lossy(value).chars().count() < 8;
            let anywhere = !short && !value.iter().all(u8::is_ascii_digit);
            let there = contains(&got.cleaned, value);
            assert!(!(anywhere && there), "round {round}");
        }
        redacted += usize::from(!got.counts.is_empty());
    }
    assert!(redacted > 200, "{redacted} of 400 had something in them");
}

/// Hundreds of learned values, of which some come and go with each request, as when each finds a
/// new secret: the changes are kept apart from the list until there are many (redact.rs `Listed`),
/// and the answers are those of an engine that has seen nothing before.
#[test]
fn a_long_list_that_changes_answers_as_a_new_one() {
    let value = |n: usize| match n % 4 {
        0 => format!("Kw{n}-Rt7mVb"),
        1 => format!("Kw{}-Rt7mVb-more", n - 1),
        2 => format!("a/b+{n}=Q\"w"),
        _ => format!("ሰላም{n}ቤት"),
    };
    let pair = |n: usize| ("password-like".to_string(), value(n).into_bytes());
    let mut owned = Owned::new();
    owned.known = vec![b"Zz-listed-9x".to_vec()];
    owned.learned = (0..400).map(pair).collect();
    let kept = engine();
    let mut next = 400;
    for round in 0..60 {
        // Now and then more than is kept apart.
        let some = if round % 15 == 14 { 300 } else { 1 + round % 7 };
        owned.learned.extend((next..next + some).map(pair));
        next += some;
        owned.learned.drain(..some / 2);
        let gone = value((next - owned.learned.len()).saturating_sub(1));
        let old = String::from_utf8(owned.learned[round].1.clone()).unwrap();
        let text = format!("{round} {old} {} {gone} Zz-listed-9x", value(next - 1));
        let body = serde_json::json!({ "a": text }).to_string();
        let input = owned.input(body.as_bytes(), b"application/json");
        let (got, want) = (
            kept.redact(&input).unwrap(),
            engine().redact(&input).unwrap(),
        );
        let shown = |r: &Redacted| String::from_utf8_lossy(&r.cleaned).into_owned();
        assert_eq!(shown(&got), shown(&want), "round {round}");
        assert!(!shown(&want).contains("Zz-listed-9x"));
        assert_eq!(got.counts, want.counts, "round {round}");
        assert_eq!(got.found, want.found, "round {round}");
    }
}

/// As many learned values as there may be, all of them long (encoded files that held a secret):
/// the engine scans, and hides those that are there. It once declined every request then.
#[test]
fn a_full_list_of_long_values_is_no_reason_to_decline() {
    let long = |n: usize| format!("{n:05}").repeat(400).into_bytes();
    let mut owned = Owned::new();
    owned.learned = (0..5000)
        .map(|n| ("token-like".to_string(), long(n)))
        .collect();
    let there = String::from_utf8(long(4321)).unwrap();
    let body = serde_json::json!({"messages": [{"role": "user", "content": format!("see {there} and more")}]});
    let body = body.to_string();
    let out = engine()
        .redact(&owned.input(body.as_bytes(), b"application/json"))
        .expect("scanned");
    assert!(!contains(&out.cleaned, there.as_bytes()));
    let text = String::from_utf8(out.cleaned).unwrap();
    assert!(
        text.contains("see [") && text.contains("] and more"),
        "{text}"
    );
}
