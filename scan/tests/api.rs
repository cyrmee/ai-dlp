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
/// rejects gitleaks' options (`--no-banner`) and exits 101, on every OS. (A gitleaks that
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
