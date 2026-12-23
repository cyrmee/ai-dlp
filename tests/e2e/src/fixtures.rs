//! The saved engine results: `fixtures/engine-cases.bin`.
//!
//! More than 1,000 scan cases (tests/scan_cases.py: the detection corpus, the seeded
//! fuzzer, multipart and media bodies, every redact() call of the unit-test suite), each
//! with what ai-dlp 0.6.0 answered when they were sent through it in file order, in one
//! world: the sha256 of the echoed (redacted) body and the action of its event. The Rust
//! proxy must answer every case the same way.
//!
//! The file is a sequence of records, each a `u32` length (little-endian) followed by
//! that many bytes of JSON: `{id, content_type, body_b64, secrets: [..], expect: {sha256,
//! events_action}}`. The whole file is XORed with a keystream: block `n` (32 bytes) is
//! SHA-256 of `"ai-dlp e2e fixture"` followed by `n` as a `u64` little-endian. That
//! keeps secret scanners from matching the fake keys inside; it is not secrecy.
//! tests/e2e/tools/export_cases.py writes the same format (with `expect` empty).
//!
//! [`Replay`] sends cases through a world the way the recorder and the test both do.
//!
//! Recording environment: see [`RECORDED_ON`] and [`REPLAYED_ON_REFERENCE_STACK`]. The
//! answers depend on the Python the addon runs on (`unicodedata` through `str.isalnum`, `re`,
//! `email`, `binascii`), on mitmproxy and on gitleaks, so a re-recording names its stack there.

use crate::client::{Req, Version};
use crate::upstream::{FakeUpstream, Reply};
use crate::world::World;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The stack the expected answers were recorded on (2026-12-18, `record_engine_cases`, the
/// inputs exported by Python 3.14.10): this development machine's Arch Linux packages.
pub const RECORDED_ON: &str = "Python 3.14.10, mitmproxy 12.3.1, gitleaks 8.30.1 (Arch Linux)";

/// The reference stack (CI's `e2e` job; packaging/runtime.env's PYTHON_VERSION,
/// MITMPROXY_VERSION and GITLEAKS_VERSION), where the fixture was replayed unchanged
/// (container/run-unprivileged.sh, 2026-12-18 with Ubuntu's Python 3.12.3, 2026-12-19 with the
/// packaged Python, uv's 3.12.15): every one of the 1,008 cases gave the recorded answer, so
/// it was not recorded again.
pub const REPLAYED_ON_REFERENCE_STACK: &str =
    "Python 3.12.15 (uv 0.13.0), mitmproxy 12.2.3, gitleaks 8.30.1 (release binary), ubuntu:24.04";

/// What a case's keystream blocks are made from (followed by the block number).
pub const KEYSTREAM_LABEL: &[u8] = b"ai-dlp e2e fixture";

/// Cases of tests/scan_cases.py that are not in the fixture, and why (the exporter's
/// NEEDS_OCR). Every other case answered the same in every replay, with and without the
/// OCR tools on PATH; none was left out for answering differently from run to run.
pub const LEFT_OUT: &[(&str, &str)] = &[
    (
        "suite:OCRTests.test_listed_secret_in_an_image_removes_the_image:0",
        "needs tesseract: the listed value is only in the image's pixels",
    ),
    (
        "suite:OCRTests.test_secret_in_a_pdf_text_layer_removes_the_pdf:0",
        "needs the OCR tools: 0.6.0 reads a PDF's text layer only when tesseract is there",
    ),
    (
        "suite:OCRTests.test_secret_in_an_image_found_by_ocr_removes_the_image:0",
        "needs tesseract: the key is only in the image's pixels",
    ),
];

/// The host every case is sent to (listed by default), and the path.
pub const HOST: &str = "api.anthropic.com";
pub const PATH: &str = "/v1/messages";

/// What 0.6.0 answered for a case. Both empty: not recorded yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Expect {
    /// sha256 (lowercase hex) of the echoed body: the body as it would have left.
    pub sha256: String,
    /// The `action` of the case's event in events.jsonl (`redacted`, `allowed`).
    pub events_action: String,
}

impl Expect {
    pub fn is_recorded(&self) -> bool {
        !self.sha256.is_empty() && !self.events_action.is_empty()
    }
}

/// One scan case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineCase {
    /// Where it comes from, e.g. `fuzz:51:17` or `corpus:aws-key-in-prose`.
    pub id: String,
    /// The request's content-type (empty: none is sent).
    pub content_type: String,
    pub body: Vec<u8>,
    /// The listed secrets (secrets.txt) while this case is sent.
    pub secrets: Vec<String>,
    pub expect: Expect,
}

/// The committed fixture.
pub fn path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/engine-cases.bin")
}

/// The committed fixture's cases, in file order.
pub fn load() -> Vec<EngineCase> {
    load_from(&path())
}

/// Writes the committed fixture.
pub fn save(cases: &[EngineCase]) {
    save_to(&path(), cases)
}

pub fn load_from(file: &Path) -> Vec<EngineCase> {
    let data = fs::read(file).unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
    decode(&data).unwrap_or_else(|e| panic!("{}: {e}", file.display()))
}

/// Writes `cases` to `file` (through a temporary file, so a crash leaves the old one).
pub fn save_to(file: &Path, cases: &[EngineCase]) {
    let tmp = file.with_extension("bin.tmp");
    fs::write(&tmp, encode(cases)).unwrap_or_else(|e| panic!("write {}: {e}", tmp.display()));
    fs::rename(&tmp, file).unwrap_or_else(|e| panic!("rename to {}: {e}", file.display()));
}

pub fn encode(cases: &[EngineCase]) -> Vec<u8> {
    let mut out = Vec::new();
    for c in cases {
        let record = serde_json::json!({
            "id": c.id,
            "content_type": c.content_type,
            "body_b64": b64_encode(&c.body),
            "secrets": c.secrets,
            "expect": {"sha256": c.expect.sha256, "events_action": c.expect.events_action},
        });
        let json = serde_json::to_vec(&record).expect("a case as JSON");
        let len = u32::try_from(json.len()).expect("a record under 4 GB");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&json);
    }
    xor_keystream(&mut out);
    out
}

pub fn decode(data: &[u8]) -> Result<Vec<EngineCase>, String> {
    let mut data = data.to_vec();
    xor_keystream(&mut data);
    let mut cases = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let n = cases.len();
        let head = data
            .get(at..at + 4)
            .ok_or_else(|| format!("record {n}: truncated length"))?;
        let len = u32::from_le_bytes(head.try_into().unwrap()) as usize;
        let json = data
            .get(at + 4..at + 4 + len)
            .ok_or_else(|| format!("record {n}: truncated (length {len})"))?;
        at += 4 + len;
        let v: serde_json::Value =
            serde_json::from_slice(json).map_err(|e| format!("record {n}: not JSON: {e}"))?;
        let text = |v: &serde_json::Value, key: &str| -> Result<String, String> {
            v.get(key)
                .and_then(|s| s.as_str())
                .map(str::to_string)
                .ok_or_else(|| format!("record {n}: no string {key:?}"))
        };
        let secrets = v
            .get("secrets")
            .and_then(|s| s.as_array())
            .ok_or_else(|| format!("record {n}: no list \"secrets\""))?
            .iter()
            .map(|s| s.as_str().map(str::to_string))
            .collect::<Option<Vec<String>>>()
            .ok_or_else(|| format!("record {n}: a secret is not a string"))?;
        let expect = v
            .get("expect")
            .ok_or_else(|| format!("record {n}: no \"expect\""))?;
        cases.push(EngineCase {
            id: text(&v, "id")?,
            content_type: text(&v, "content_type")?,
            body: b64_decode(&text(&v, "body_b64")?)
                .ok_or_else(|| format!("record {n}: body_b64 is not base64"))?,
            secrets,
            expect: Expect {
                sha256: text(expect, "sha256")?,
                events_action: text(expect, "events_action")?,
            },
        });
    }
    Ok(cases)
}

/// XORs `data` with the keystream (its own inverse).
fn xor_keystream(data: &mut [u8]) {
    for (n, chunk) in data.chunks_mut(32).enumerate() {
        let mut h = Sha256::new();
        h.update(KEYSTREAM_LABEL);
        h.update((n as u64).to_le_bytes());
        let block = h.finalize();
        for (b, k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= k;
        }
    }
}

/// sha256 of `data`, lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (Python's base64.b64encode).
fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The inverse of `b64_encode`; None for anything else.
fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let value = |b: u8| B64.iter().position(|&a| a == b).map(|v| v as u32);
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (i, quad) in bytes.chunks(4).enumerate() {
        let last = i == bytes.len() / 4 - 1;
        let pad = quad.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for &b in &quad[..4 - pad] {
            n = n << 6 | value(b)?;
        }
        n <<= 6 * pad as u32;
        let got = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&got[..3 - pad]);
    }
    Some(out)
}

/// How long a case's secrets reload may take to show in proxy.log after its answer.
pub const RELOAD_WAIT: Duration = Duration::from_secs(5);

/// What one case got.
#[derive(Clone, Debug)]
pub struct Answer {
    /// What the proxy answered, or what went wrong (never the body or the secrets).
    pub got: Result<Expect, String>,
    /// Whether secrets.txt was reloaded exactly once for this case (see `Replay::run`).
    /// Err names the case. Not checked (Ok) when the case got no answer at all.
    pub reload: Result<(), String>,
}

/// Sends cases through a world one by one, as the recorder did: `secrets.txt` set to the
/// case's secrets, then the body with the echo header (`x-ai-dlp-echo: 1`), which the
/// proxy answers itself with the redacted body.
pub struct Replay<'a> {
    world: &'a World,
    upstream: FakeUpstream,
    /// How far events.jsonl and proxy.log have been read.
    events_at: u64,
    log_at: u64,
}

impl<'a> Replay<'a> {
    pub fn new(world: &'a World) -> Replay<'a> {
        // Without the addon the request reaches this upstream (and gets its answer).
        let upstream = FakeUpstream::start(
            Ipv4Addr::new(127, 0, 0, 2),
            &[HOST],
            world.upstream_ca(),
            Reply::Json(br#"{"ok":true}"#.to_vec()),
        );
        let len = |p: PathBuf| fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        Replay {
            world,
            upstream,
            events_at: len(world.paths().log.join("events.jsonl")),
            log_at: len(world.paths().log.join("proxy.log")),
        }
    }

    /// Sends `case`: what the proxy answered, and whether the case's own secrets were
    /// reloaded for it.
    ///
    /// The reload check: `set_secrets` moves secrets.txt's mtime forward, and the proxy
    /// logs "loaded N known secret(s) from secrets.txt" when it sees the change. This
    /// checks that exactly one such line was logged between sending this case and
    /// sending the next (waiting up to `RELOAD_WAIT` after the answer for the log). The
    /// reload therefore came with this case's request and no other, and it read this
    /// case's file. That it was in effect for this request's scan rests on 0.6.0 itself:
    /// it checks the mtime at the start of each scanned request, before the scan
    /// (core/ai_dlp.py: request() -> _scan() -> self.secrets.current()), and passes the
    /// values it loaded to that scan.
    pub fn run(&mut self, case: &EngineCase) -> Answer {
        self.world.set_secrets(&case.secrets);
        let mut headers = vec![("host".to_string(), HOST.to_string())];
        if !case.content_type.is_empty() {
            headers.push(("content-type".into(), case.content_type.clone()));
        }
        headers.push(("x-ai-dlp-echo".into(), "1".into()));
        let req = Req {
            method: "POST".into(),
            path: PATH.into(),
            headers,
            body: case.body.clone(),
            version: Version::HTTP_11,
            split_at: Vec::new(),
        };
        let resp = self
            .world
            .client()
            .try_send(Some(HOST), self.upstream.addr(), req);
        // To compare two builds' answers byte by byte (the cases are made up: no real secret).
        if let (Some(dir), Ok(resp)) = (std::env::var_os("AIDLP_E2E_ANSWERS_DIR"), &resp) {
            let file = std::path::Path::new(&dir).join(case.id.replace([':', '/'], "_"));
            std::fs::write(file, &resp.body).expect("AIDLP_E2E_ANSWERS_DIR is a folder");
        }
        // The event is written before the echo is answered: no wait needed.
        let events = self.new_events();
        let got = answer(resp, &events);
        // A case that got no event was never scanned (no proxy, or no addon): there is
        // no reload to wait for.
        let reload = if events.is_empty() {
            self.new_reloads();
            Ok(())
        } else {
            let end = Instant::now() + RELOAD_WAIT;
            let mut n = self.new_reloads();
            while n == 0 && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(20));
                n += self.new_reloads();
            }
            match n {
                1 => Ok(()),
                0 => Err(format!("secrets reload not seen for case {}", case.id)),
                n => Err(format!("secrets reloaded {n} times for case {}", case.id)),
            }
        };
        Answer { got, reload }
    }

    /// The events.jsonl lines written since the last look.
    fn new_events(&mut self) -> Vec<serde_json::Value> {
        new_lines(
            &self.world.paths().log.join("events.jsonl"),
            &mut self.events_at,
        )
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or(serde_json::Value::Null))
        .collect()
    }

    /// The secrets reloads proxy.log shows since the last look.
    fn new_reloads(&mut self) -> usize {
        new_lines(&self.world.paths().log.join("proxy.log"), &mut self.log_at)
            .iter()
            .filter(|l| l.contains("known secret(s) from secrets.txt"))
            .count()
    }
}

/// What the response and the case's new events say (the error names no body).
fn answer(
    resp: Result<crate::client::Resp, String>,
    events: &[serde_json::Value],
) -> Result<Expect, String> {
    let resp = resp.map_err(|e| format!("request failed: {e}"))?;
    if resp.status != 200 {
        return Err(format!("status {}", resp.status));
    }
    let [event] = events else {
        return Err(format!("{} new events (expected 1)", events.len()));
    };
    let action = event["action"]
        .as_str()
        .ok_or("the event has no action")?
        .to_string();
    Ok(Expect {
        sha256: sha256_hex(&resp.body),
        events_action: action,
    })
}

/// The whole lines added to `file` since `*at` (moved past them; a partial last line is
/// read next time). A file now shorter than `*at` was rotated: read from its start.
fn new_lines(file: &Path, at: &mut u64) -> Vec<String> {
    let Ok(mut f) = fs::File::open(file) else {
        return Vec::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len < *at {
        *at = 0;
    }
    let mut bytes = Vec::new();
    f.seek(SeekFrom::Start(*at))
        .and_then(|_| f.read_to_end(&mut bytes))
        .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
    let whole = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    *at += whole as u64;
    String::from_utf8_lossy(&bytes[..whole])
        .lines()
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(id: &str, body: &[u8]) -> EngineCase {
        EngineCase {
            id: id.into(),
            content_type: "application/json".into(),
            body: body.to_vec(),
            secrets: vec!["one".into(), "two words".into()],
            expect: Expect {
                sha256: sha256_hex(body),
                events_action: "allowed".into(),
            },
        }
    }

    #[test]
    fn fixture_format_round_trips() {
        let cases: Vec<EngineCase> = (0..40)
            .map(|i| case(&format!("c{i}"), &vec![i as u8; i]))
            .collect();
        let data = encode(&cases);
        assert_eq!(decode(&data).unwrap(), cases);
        // XORed: the JSON is not readable in the file.
        assert!(!data.windows(4).any(|w| w == b"\"id\""));
    }

    #[test]
    fn base64_matches_the_standard() {
        for (plain, coded) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"\xff\xfe\x00", "//4A"),
        ] {
            assert_eq!(b64_encode(plain), coded);
            assert_eq!(b64_decode(coded).as_deref(), Some(plain));
        }
        assert_eq!(b64_decode("Zg="), None);
        assert_eq!(b64_decode("Zg==Zg=="), None);
        assert_eq!(b64_decode("Z!=="), None);
    }

    #[test]
    fn keystream_block_zero_is_sha256_of_the_label_and_counter() {
        let mut data = [0u8; 33];
        xor_keystream(&mut data);
        let mut h = Sha256::new();
        h.update(b"ai-dlp e2e fixture");
        h.update(0u64.to_le_bytes());
        assert_eq!(&data[..32], h.finalize().as_slice());
        let mut h = Sha256::new();
        h.update(b"ai-dlp e2e fixture");
        h.update(1u64.to_le_bytes());
        assert_eq!(data[32], h.finalize()[0]);
    }
}
