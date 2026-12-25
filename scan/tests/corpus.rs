//! The labelled detection corpus, tests/corpus/cases.toml: every `secret` case must lose the
//! values it names, every `clean` case must come back unchanged. With ai-dlp's own rules for
//! gitleaks (core/gitleaks.toml), and gitleaks' rules built in (src/leaks), then by the program:
//! `AI_DLP_GITLEAKS`, else `gitleaks` on PATH; without one that half is skipped (an error under
//! `AIDLP_E2E_STRICT=1`, as in CI).
//!
//! The values are made here, from each case's id: the same in every run, and never real.

use aidlp_scan::checks::{iban_ok, luhn_ok, verhoeff_ok};
use aidlp_scan::rules::entropy;
use aidlp_scan::{Engine, EngineConfig, ScanInput};
use std::collections::{HashMap, HashSet};
use std::path::Path;

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";

struct Fakes {
    state: u64,
    made: HashMap<String, String>,
}

impl Fakes {
    fn new(id: &str) -> Fakes {
        let state = id.bytes().fold(0xcbf2_9ce4_8422_2325, |x: u64, b| {
            (x ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
        });
        Fakes {
            state: state | 1,
            made: HashMap::new(),
        }
    }

    /// A number below `n` (xorshift).
    fn below(&mut self, n: usize) -> usize {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        ((self.state >> 11) % n as u64) as usize
    }

    fn some(&mut self, n: usize, from: &str) -> String {
        let from = from.as_bytes();
        (0..n)
            .map(|_| from[self.below(from.len())] as char)
            .collect()
    }

    fn any(&mut self, n: usize) -> String {
        self.some(n, &format!("{LOWER}{UPPER}{DIGITS}"))
    }

    fn one<'a>(&mut self, of: &[&'a str]) -> &'a str {
        of[self.below(of.len())]
    }

    /// The first of what `make` makes that `ok` takes.
    fn until(&mut self, make: impl Fn(&mut Fakes) -> String, ok: impl Fn(&[u8]) -> bool) -> String {
        loop {
            let value = make(self);
            if ok(value.as_bytes()) {
                return value;
            }
        }
    }

    fn fayda(&mut self, n: usize) -> String {
        self.until(
            |f| f.some(1, "123456789") + &f.some(n - 1, DIGITS),
            verhoeff_ok,
        )
    }

    fn card(&mut self, start: &str, n: usize) -> String {
        self.until(
            |f| start.to_string() + &f.some(n - start.len(), DIGITS),
            luhn_ok,
        )
    }

    fn aws_key(&mut self) -> String {
        // gitleaks leaves out keys of low entropy, rare among random ones.
        let make = |f: &mut Fakes| ["AK", "IA", &f.some(16, &format!("{UPPER}234567"))].concat();
        self.until(make, |key| entropy(key) >= 3.3)
    }

    fn value(&mut self, name: &str) -> String {
        if let Some(value) = self.made.get(name) {
            return value.clone();
        }
        let fours = |s: String| {
            let parts: Vec<&str> = (0..s.len()).step_by(4).map(|i| &s[i..i + 4]).collect();
            parts.join(" ")
        };
        let more = format!("{LOWER}{UPPER}{DIGITS}+/");
        let url = format!("{LOWER}{UPPER}{DIGITS}_-");
        // Prefixes in pieces: no scanner takes this file for one that holds a token.
        let value = match name.trim_end_matches(|c: char| c.is_ascii_digit()) {
            "aws_key" => self.aws_key(),
            "github_pat" => ["gh", "p_", &self.any(36)].concat(),
            "gitlab_pat" => ["gl", "pat-", &self.any(20)].concat(),
            "slack_token" => {
                let (a, b) = (self.some(11, DIGITS), self.some(12, DIGITS));
                ["xo", "xb-", &a, "-", &b, "-", &self.any(24)].concat()
            }
            "anthropic_key" => ["sk-", "ant-api03-", &self.some(93, &url), "AA"].concat(),
            "openai_key" => ["sk-", "proj-", &self.some(48, &url)].concat(),
            "stripe_key" => ["sk", "_live_", &self.any(24)].concat(),
            "jwt" => {
                let claims = format!(
                    "{{\"sub\": \"{}\", \"n\": \"{}\"}}",
                    self.any(8),
                    self.any(6)
                );
                let head = base64(b"{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
                let parts = [&head, &base64(claims.as_bytes())].map(|p| p.replace('=', ""));
                format!("{}.{}", parts.join("."), self.some(43, &url))
            }
            "private_key" => {
                let lines: Vec<_> = (0..6).map(|_| self.some(64, &more)).collect();
                let line = |what: &str| ["-----", what, " RSA PRIVATE", " KEY-----"].concat();
                format!("{}\n{}\n{}", line("BEGIN"), lines.join("\n"), line("END"))
            }
            "password" => self.some(6, LOWER) + &self.some(4, DIGITS) + &self.some(4, UPPER),
            "symbol_password" => format!("{}$){};,", self.any(5), self.any(4)),
            "basic_auth" => base64(format!("deploy:{}", self.any(18)).as_bytes()),
            "b64_aws_file" => {
                let key = self.aws_key();
                base64(format!("[default]\naws_access_key_id = {key}\n").as_bytes())
            }
            "fin" => self.fayda(12),
            "fan_grouped" => fours(self.fayda(16)),
            "rid" => self.some(29, DIGITS),
            "phone_local" => format!("09{}", self.some(8, DIGITS)),
            "phone_intl" => {
                let mut part = |n| self.some(n, DIGITS);
                format!("+251 9{} {} {}", part(2), part(3), part(3))
            }
            "email" => {
                let mut part = |n| self.some(n, LOWER);
                format!("{}.{}@mail-{}.et", part(6), part(5), part(4))
            }
            "card_visa" => fours(self.card("4", 16)),
            "card_amex" => self.card("37", 15),
            "iban" => {
                let account = format!("37040044{}", self.some(10, DIGITS));
                let all = (0..100).map(|n| format!("DE{n:02}{account}"));
                let mut good = all.filter(|v| iban_ok(v.as_bytes()));
                good.next().expect("one of them has the right check digits")
            }
            "tin" => format!("0{}", self.some(9, DIGITS)),
            "bank_account" => format!("1{:03}{}", 0, self.some(9, DIGITS)),
            "passport" => format!("EP{}", self.some(7, DIGITS)),
            "passphrase" => {
                let mut words = vec![
                    "correct", "horse", "battery", "staple", "lantern", "orbit", "velvet",
                    "canyon", "maple", "thunder", "pebble", "quartz", "harbor", "saddle", "ember",
                    "walnut",
                ];
                let five: Vec<_> = (0..5)
                    .map(|_| words.remove(self.below(words.len())))
                    .collect();
                five.join(" ")
            }
            // Named as a credential, but not random-looking: only its context gives it away.
            "weak_secret" => {
                let mut letters = "abcdefghjkmnpqrstuvwxyz".to_string();
                let word: String = (0..8)
                    .map(|_| letters.remove(self.below(letters.len())))
                    .collect();
                word + &self.some(4, DIGITS)
            }
            // A word, a separator and a number: what people really pick.
            "word_year" => {
                let word = self.one(&["Summer", "Winter", "Welcome", "Monday", "Orange", "Falcon"]);
                format!("{word}-{}!", 2019 + self.below(13))
            }
            "word_number" => {
                let word = self.one(&["Welcome", "Coffee", "Dragon", "Guitar", "Planet"]);
                format!("{word}_{}", self.some(3, DIGITS))
            }
            "long_pin" => self.some(1, "123456789") + &self.some(7, DIGITS),
            "session_hex" => self.some(32, "0123456789abcdef"),
            // Public, so never redacted: an SSH public key and a key's fingerprint.
            "ssh_pubkey" => ["AAAAC3NzaC1lZDI1NTE5", "AAAAI", &self.some(43, &more)].concat(),
            "ssh_fingerprint" => self.some(43, &more),
            // Look-alikes: a number with a wrong Fayda check digit, and one with the shape of a
            // card that fails both checks, also in its groups that could be a Fayda number.
            "build_number" => self.until(
                |f| format!("2026{}", f.some(8, DIGITS)),
                |d| !verhoeff_ok(d),
            ),
            "not_a_card" => fours(self.until(
                |f| format!("4{}", f.some(15, DIGITS)),
                |d| !(luhn_ok(d) || [d, &d[..12], &d[4..]].into_iter().any(verhoeff_ok)),
            )),
            _ => panic!("unknown placeholder <fake:{name}>"),
        };
        self.made.insert(name.to_string(), value.clone());
        value
    }

    /// `text` with a value for each `<fake:name>`.
    fn fill(&mut self, text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some((before, after)) = rest.split_once("<fake:") {
            let (name, after) = after.split_once('>').expect("a whole placeholder");
            out.push_str(before);
            out.push_str(&self.value(name));
            rest = after;
        }
        out + rest
    }
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for three in data.chunks(3) {
        let at = |i: usize| u32::from(three.get(i).copied().unwrap_or(0));
        let bits = at(0) << 16 | at(1) << 8 | at(2);
        for i in 0..4 {
            match i <= three.len() {
                true => out.push(ALPHABET[(bits >> (18 - 6 * i) & 63) as usize] as char),
                false => out.push('='),
            }
        }
    }
    out
}

/// The real gitleaks, if there is one.
fn gitleaks() -> Option<String> {
    let program = std::env::var("AI_DLP_GITLEAKS").unwrap_or_else(|_| "gitleaks".into());
    let runs = std::process::Command::new(&program).arg("version").output();
    if runs.is_ok_and(|ran| ran.status.success()) {
        return Some(program);
    }
    let strict = std::env::var_os("AIDLP_E2E_STRICT").is_some_and(|v| v == "1");
    assert!(!strict, "AIDLP_E2E_STRICT=1: no gitleaks");
    eprintln!("skipped: no gitleaks");
    None
}

#[test]
fn every_case_of_the_corpus() {
    // The program is never started: there is none of that name.
    every_case("no-such-gitleaks".into(), true);
}

#[test]
fn every_case_of_the_corpus_with_the_program() {
    if let Some(gitleaks) = gitleaks() {
        every_case(gitleaks, false);
    }
}

fn every_case(gitleaks: String, builtin_rules: bool) {
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let read = |file: &str| std::fs::read_to_string(checkout.join(file)).unwrap();
    let cases: toml::Table = read("tests/corpus/cases.toml").parse().unwrap();
    let cases = cases["case"].as_array().unwrap();
    let config = checkout.join("core/gitleaks.toml");
    let engine = Engine::new(EngineConfig {
        marker_key: vec![7; 32],
        gitleaks_cmd: vec![gitleaks],
        builtin_rules,
        ..EngineConfig::default()
    })
    .unwrap();
    let personal: Vec<_> = aidlp_scan::pypatterns::PII_DEFAULT
        .iter()
        .map(|rule| rule.to_string())
        .collect();
    let allow = HashSet::new();
    let (mut ids, mut kinds, mut wrong) = (HashSet::new(), [0, 0], Vec::new());
    for case in cases {
        let field = |name: &str| case[name].as_str().unwrap();
        let id = field("id");
        assert!(ids.insert(id), "{id} is there twice");
        let mut fakes = Fakes::new(id);
        let text = fakes.fill(field("text"));
        let body = serde_json::json!({"messages": [{"role": "user", "content": text}]}).to_string();
        let done = engine
            .redact(&ScanInput {
                body: body.as_bytes(),
                content_type: b"application/json",
                known: &[],
                learned: &[],
                allow: &allow,
                pii_enabled: &personal,
                email_allow: &[],
                media_text: &[],
                gitleaks_config: config.to_str(),
                config_stamp: "corpus",
                labels: &[],
                ocr_notes: &[],
            })
            .unwrap_or_else(|e| panic!("{id}: {e:?}"));
        assert!(done.notes.is_empty(), "{id}: not a full scan");
        let sent: serde_json::Value = serde_json::from_slice(&done.cleaned).unwrap();
        let sent = sent["messages"][0]["content"].as_str().unwrap();
        let rules: Vec<_> = done.counts.keys().collect();
        if field("kind") == "secret" {
            kinds[0] += 1;
            for name in case["expect"].as_array().unwrap() {
                let name = name.as_str().unwrap();
                let value = fakes.value(name);
                // A case that cannot fail is a broken one.
                assert!(text.contains(&value), "{id} has no {name}");
                if sent.contains(&value) {
                    wrong.push(format!("{id}: {name} was let through (found: {rules:?})"));
                }
            }
        } else {
            kinds[1] += 1;
            if sent != text {
                wrong.push(format!("{id}: changed by {rules:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(kinds[0] >= 48 && kinds[1] >= 39, "{kinds:?} cases");
}
