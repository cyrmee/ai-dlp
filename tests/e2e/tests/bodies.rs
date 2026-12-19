//! Request bodies: compressed, form, multipart, listed values, the echo header, and
//! personal numbers with and without a valid check digit.
//!
//! Recorded against 0.6.0 (mitmproxy 12). mitmproxy decodes gzip, deflate, br and zstd;
//! the scanned body is re-encoded with the same encoding and `content-encoding` is kept.

use aidlp_e2e::client::{Req, Resp};
use aidlp_e2e::gen::{verhoeff_ok, Gen};
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::target_or_skip;
use aidlp_e2e::upstream::{FakeUpstream, Recorded, Reply};
use aidlp_e2e::world::{World, WorldConfig};
use std::io::{Read, Write};
use std::net::Ipv4Addr;

const HOST: &str = "api.anthropic.com";

/// A world, and an upstream for the listed host that answers 200.
fn setup(kind: TargetKind) -> (World, FakeUpstream) {
    let world = World::start(kind, WorldConfig::default());
    let up = FakeUpstream::start(
        Ipv4Addr::new(127, 0, 0, 2),
        &[HOST],
        world.upstream_ca(),
        Reply::Json(br#"{"ok":true}"#.to_vec()),
    );
    (world, up)
}

fn send(world: &World, up: &FakeUpstream, req: Req) -> Resp {
    world.client().send(Some(HOST), up.addr(), req)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn json_with(text: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"messages": [{"role": "user", "content": text}]}))
        .unwrap()
}

fn assert_redacted(got: &[u8], secret: &str) {
    assert!(
        !contains(got, secret.as_bytes()),
        "the upstream got the key: nothing redacted it"
    );
    assert!(
        contains(got, b"[REDACTED:"),
        "no redaction marker in the upstream body"
    );
}

fn header<'a>(r: &'a Recorded, name: &str) -> Option<&'a str> {
    r.headers.get(name).map(|v| v.to_str().unwrap())
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}
fn gunzip(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .read_to_end(&mut out)
        .expect("the upstream body is not valid gzip");
    out
}
fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}
fn inflate(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(data)
        .read_to_end(&mut out)
        .expect("the upstream body is not valid deflate");
    out
}
fn brotli_enc(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
        w.write_all(data).unwrap();
    }
    out
}
fn brotli_dec(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    brotli::Decompressor::new(data, 4096)
        .read_to_end(&mut out)
        .expect("the upstream body is not valid brotli");
    out
}
fn zstd_enc(data: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
}
fn zstd_dec(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ruzstd::decoding::StreamingDecoder::new(data)
        .expect("the upstream body is not valid zstd")
        .read_to_end(&mut out)
        .expect("the upstream body is not valid zstd");
    out
}

/// Sends `encode(json with a key)` as `content-encoding: <enc>`; the upstream must get a
/// body that decodes to JSON without the key, still labelled `<enc>`.
fn encoded_body_is_redacted(
    kind: TargetKind,
    enc: &str,
    encode: fn(&[u8]) -> Vec<u8>,
    decode: fn(&[u8]) -> Vec<u8>,
) {
    let (world, up) = setup(kind);
    let key = Gen::new(11).aws_key();
    let plain = json_with(&format!("key {key} here"));
    let req =
        Req::post_json(HOST, "/v1/messages", encode(&plain)).with_header("content-encoding", enc);

    let resp = send(&world, &up, req);

    assert_eq!(resp.status, 200);
    let got = up.requests();
    assert_eq!(got.len(), 1);
    // 0.6.0: the body is re-encoded and the header is kept as sent.
    let ce = header(&got[0], "content-encoding");
    let body = if ce.is_some() {
        decode(&got[0].body)
    } else {
        got[0].body.clone()
    };
    assert_redacted(&body, &key);
    serde_json::from_slice::<serde_json::Value>(&body).expect("the decoded body is JSON");
    assert_eq!(
        ce,
        Some(enc),
        "content-encoding as received by the upstream"
    );
}

#[test]
fn gzip_body_is_decoded_and_redacted() {
    encoded_body_is_redacted(target_or_skip!(), "gzip", gzip, gunzip);
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn gzip_body_is_decoded_and_redacted_fails_without_addon() {
    World::expect_fails_without_addon("the upstream got the key", |k| {
        encoded_body_is_redacted(k, "gzip", gzip, gunzip)
    });
}

#[test]
fn deflate_body_is_decoded_and_redacted() {
    encoded_body_is_redacted(target_or_skip!(), "deflate", deflate, inflate);
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn deflate_body_is_decoded_and_redacted_fails_without_addon() {
    World::expect_fails_without_addon("the upstream got the key", |k| {
        encoded_body_is_redacted(k, "deflate", deflate, inflate)
    });
}

#[test]
fn br_body_is_decoded_and_redacted() {
    encoded_body_is_redacted(target_or_skip!(), "br", brotli_enc, brotli_dec);
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn br_body_is_decoded_and_redacted_fails_without_addon() {
    World::expect_fails_without_addon("the upstream got the key", |k| {
        encoded_body_is_redacted(k, "br", brotli_enc, brotli_dec)
    });
}

#[test]
fn zstd_body_is_decoded_and_redacted() {
    encoded_body_is_redacted(target_or_skip!(), "zstd", zstd_enc, zstd_dec);
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn zstd_body_is_decoded_and_redacted_fails_without_addon() {
    World::expect_fails_without_addon("the upstream got the key", |k| {
        encoded_body_is_redacted(k, "zstd", zstd_enc, zstd_dec)
    });
}

/// mitmproxy cannot decode `x-unknown`, so the whole body is replaced by a note when its
/// readable bytes hold a secret, and `content-encoding` is dropped.
fn unknown_content_encoding_with_secret_is_replaced_by_note_run(kind: TargetKind) {
    const NOTE: &[u8] = b"[REDACTED: request content removed by ai-dlp, it contained a secret]";
    let (world, up) = setup(kind);
    let key = Gen::new(12).aws_key();
    // 0.6.0 sets the replacement body without updating content-length: the upstream gets
    // the note cut to, or waiting for, the original length. The request is therefore made
    // exactly as long as the note, the one size where the note arrives whole.
    let mut body = format!("key {key} ").into_bytes();
    body.resize(NOTE.len(), b' ');
    let req =
        Req::post_json(HOST, "/v1/messages", body).with_header("content-encoding", "x-unknown");

    let resp = send(&world, &up, req);

    assert_eq!(resp.status, 200);
    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert_eq!(
        got[0].body, NOTE,
        "the upstream got the key: the body was not replaced by the note"
    );
    assert_eq!(header(&got[0], "content-encoding"), None);
}

#[test]
fn unknown_content_encoding_with_secret_is_replaced_by_note() {
    unknown_content_encoding_with_secret_is_replaced_by_note_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn unknown_content_encoding_with_secret_is_replaced_by_note_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        unknown_content_encoding_with_secret_is_replaced_by_note_run,
    );
}

fn form_body_is_redacted_run(kind: TargetKind) {
    let (world, up) = setup(kind);
    let key = Gen::new(13).aws_key();
    let body = format!("note=hello&token={key}&keep=plain").into_bytes();
    let mut req = Req::post_json(HOST, "/v1/form", body);
    req.headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
    let req = req.with_header("content-type", "application/x-www-form-urlencoded");

    let resp = send(&world, &up, req);

    assert_eq!(resp.status, 200);
    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert_redacted(&got[0].body, &key);
    let text = String::from_utf8(got[0].body.clone()).expect("a form body stays text");
    assert!(
        text.starts_with("note=hello&token=") && text.ends_with("&keep=plain"),
        "the form keeps its shape: {text}"
    );
}

#[test]
fn form_body_is_redacted() {
    form_body_is_redacted_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn form_body_is_redacted_fails_without_addon() {
    World::expect_fails_without_addon("the upstream got the key", form_body_is_redacted_run);
}

fn multipart_part_with_secret_is_redacted_run(kind: TargetKind) {
    let (world, up) = setup(kind);
    let key = Gen::new(14).aws_key();
    let boundary = "e2eboundary7";
    let body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"n.txt\"\r\n\
         Content-Type: text/plain\r\n\r\nkey {key} here\r\n--{boundary}--\r\n"
    )
    .into_bytes();
    let mut req = Req::post_json(HOST, "/v1/upload", body);
    req.headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
    let req = req.with_header(
        "content-type",
        &format!("multipart/form-data; boundary={boundary}"),
    );

    let resp = send(&world, &up, req);

    assert_eq!(resp.status, 200);
    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert_redacted(&got[0].body, &key);
    let text = String::from_utf8_lossy(&got[0].body);
    assert!(
        text.contains("name=\"title\""),
        "the other part is kept: {text}"
    );
    assert!(text.contains("hello"), "the other part is kept: {text}");
    assert!(
        text.contains("filename=\"n.txt\""),
        "the file part is kept: {text}"
    );
}

#[test]
fn multipart_part_with_secret_is_redacted() {
    multipart_part_with_secret_is_redacted_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn multipart_part_with_secret_is_redacted_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        multipart_part_with_secret_is_redacted_run,
    );
}

fn listed_secret_value_is_redacted_run(kind: TargetKind) {
    let (world, up) = setup(kind);
    // Not shaped like any known secret: only the list can catch it.
    let mut g = Gen::new(15);
    let value = format!(
        "{}-{}-{}",
        g.random_word(6),
        g.random_word(6),
        g.random_word(5)
    );
    assert!(value.len() >= 10);
    world.set_secrets(std::slice::from_ref(&value));
    let req = Req::post_json(HOST, "/v1/messages", json_with(&format!("use {value} now")));

    let resp = send(&world, &up, req);

    assert_eq!(resp.status, 200);
    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert_redacted(&got[0].body, &value);
}

#[test]
fn listed_secret_value_is_redacted() {
    listed_secret_value_is_redacted_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn listed_secret_value_is_redacted_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        listed_secret_value_is_redacted_run,
    );
}

/// With the echo header the proxy answers itself with the redacted body; nothing is
/// forwarded. The upstream is asked nothing.
fn echo_header_is_answered_locally_run(kind: TargetKind) {
    let (world, up) = setup(kind);
    let key = Gen::new(16).aws_key();
    let req = Req::post_json(HOST, "/v1/messages", json_with(&format!("key {key} here")))
        .with_header("x-ai-dlp-echo", "1");

    let resp = send(&world, &up, req);

    assert_eq!(
        up.requests().len(),
        0,
        "the echo request must not be forwarded"
    );
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.headers
            .get("content-type")
            .map(|v| v.to_str().unwrap()),
        Some("application/octet-stream")
    );
    assert_redacted(&resp.body, &key);
    let v: serde_json::Value =
        serde_json::from_slice(&resp.body).expect("the echo is the JSON body");
    assert_eq!(v["messages"][0]["role"], "user");

    // Settle: one ordinary request after it. Exactly that one reaches the upstream, so the
    // echoed request was not forwarded late either.
    let plain = json_with("hello after the echo");
    let resp = send(
        &world,
        &up,
        Req::post_json(HOST, "/v1/messages", plain.clone()),
    );
    assert_eq!(resp.status, 200);
    let got = up.requests();
    assert_eq!(
        got.len(),
        1,
        "after the echo and one ordinary request, the upstream must have got that one only"
    );
    assert_eq!(got[0].body, plain, "the upstream got the ordinary request");
}

#[test]
fn echo_header_is_answered_locally() {
    echo_header_is_answered_locally_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn echo_header_is_answered_locally_fails_without_addon() {
    World::expect_fails_without_addon(
        "the echo request must not be forwarded",
        echo_header_is_answered_locally_run,
    );
}

/// A FIN (12 digits, valid check digit) is redacted; a 12-digit order number with a wrong
/// check digit is not.
fn fayda_number_is_redacted_and_order_number_is_not_run(kind: TargetKind) {
    let (world, up) = setup(kind);
    let mut g = Gen::new(17);
    let fin = g.fayda_fin();
    // Same digits but the last one changed, so the check digit is wrong.
    let mut order = fin.clone();
    let last = order.pop().unwrap();
    order.push(if last == '7' { '3' } else { '7' });
    assert!(verhoeff_ok(&fin) && !verhoeff_ok(&order));
    let text = format!("FIN {fin} and order number {order}");
    let req = Req::post_json(HOST, "/v1/messages", json_with(&text));

    let resp = send(&world, &up, req);

    assert_eq!(resp.status, 200);
    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert_redacted(&got[0].body, &fin);
    assert!(
        contains(&got[0].body, order.as_bytes()),
        "the order number must be left alone"
    );
}

#[test]
fn fayda_number_is_redacted_and_order_number_is_not() {
    fayda_number_is_redacted_and_order_number_is_not_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn fayda_number_is_redacted_and_order_number_is_not_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        fayda_number_is_redacted_and_order_number_is_not_run,
    );
}

/// The note must arrive whole whatever the original body size. 0.6.0 keeps the old
/// content-length (core/ai_dlp.py, the undecodable-encoding branch), so this runs on the
/// rust target only. Listed in README.md under KNOWN_0_6_0_BUGS.
#[test]
fn unknown_content_encoding_note_has_correct_framing() {
    const NOTE: &[u8] = b"[REDACTED: request content removed by ai-dlp, it contained a secret]";
    let kind = target_or_skip!();
    if kind != TargetKind::Rust {
        aidlp_e2e::target::skip_expected("0.6.0 bug: note path keeps the old content-length");
        return;
    }
    let (world, up) = setup(kind);
    let key = Gen::new(18).aws_key();
    let mut body = format!("key {key} ").into_bytes();
    body.resize(4096, b'x');
    let req =
        Req::post_json(HOST, "/v1/messages", body).with_header("content-encoding", "x-unknown");

    let resp = world
        .client()
        .try_send_trusting_within(
            std::time::Duration::from_secs(10),
            &[world.ca_pem().to_string()],
            Some(HOST),
            up.addr(),
            req,
        )
        .expect("the client gets a response within 10 s");

    assert_eq!(resp.status, 200);
    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].body, NOTE, "the upstream gets exactly the note");
    if let Some(cl) = header(&got[0], "content-length") {
        assert_eq!(cl, NOTE.len().to_string());
    }
}

/// Runs a Rust-only test: on the python targets it skips, naming the 0.6.0 bug.
fn rust_only(kind: TargetKind, bug: &str) -> bool {
    if kind != TargetKind::Rust {
        aidlp_e2e::target::skip_expected(&format!("0.6.0 bug: {bug}"));
        return false;
    }
    true
}

/// Sends `body` labelled `content-encoding: <enc>` and returns the response, or the error.
fn send_encoded(world: &World, up: &FakeUpstream, enc: &str, body: Vec<u8>) -> Resp {
    let req = Req::post_json(HOST, "/v1/messages", body).with_header("content-encoding", enc);
    world
        .client()
        .try_send_trusting_within(
            std::time::Duration::from_secs(20),
            &[world.ca_pem().to_string()],
            Some(HOST),
            up.addr(),
            req,
        )
        .expect("the client gets a response within 20 s")
}

/// A compressed body with plain text after the end of its stream: the decoder stops at the
/// end, so 0.6.0 never sees the text, and forwards it. The Rust proxy refuses the request
/// (400) and the upstream gets nothing. KNOWN_0_6_0_BUGS.
fn trailing_data_is_refused(kind: TargetKind, enc: &str, encode: fn(&[u8]) -> Vec<u8>) {
    if !rust_only(
        kind,
        "data after the end of a compressed body is forwarded unscanned",
    ) {
        return;
    }
    let (world, up) = setup(kind);
    let key = Gen::new(19).aws_key();
    let mut body = encode(&json_with("hello"));
    body.extend_from_slice(format!(" key {key} here").as_bytes());

    let resp = send_encoded(&world, &up, enc, body);

    assert_eq!(
        up.requests().len(),
        0,
        "the upstream got the key: data after the {enc} stream was forwarded"
    );
    assert_eq!(resp.status, 400);
}

#[test]
fn gzip_trailing_data_is_refused() {
    trailing_data_is_refused(target_or_skip!(), "gzip", gzip);
}

#[test]
fn deflate_trailing_data_is_refused() {
    trailing_data_is_refused(target_or_skip!(), "deflate", deflate);
}

#[test]
fn br_trailing_data_is_refused() {
    trailing_data_is_refused(target_or_skip!(), "br", brotli_enc);
}

/// A zstd skippable frame (magic 0x184D2A50) carrying a key, then the real frame: the
/// decoder skips the frame, so 0.6.0 forwards it unscanned. The Rust proxy refuses the
/// request. KNOWN_0_6_0_BUGS.
#[test]
fn zstd_skippable_frame_is_refused() {
    let kind = target_or_skip!();
    if !rust_only(kind, "a zstd skippable frame is forwarded unscanned") {
        return;
    }
    let (world, up) = setup(kind);
    let key = Gen::new(20).aws_key();
    let hidden = format!("key {key} here");
    let mut body = vec![0x50, 0x2a, 0x4d, 0x18];
    body.extend_from_slice(&(hidden.len() as u32).to_le_bytes());
    body.extend_from_slice(hidden.as_bytes());
    body.extend(zstd_enc(&json_with("hello")));

    let resp = send_encoded(&world, &up, "zstd", body);

    assert_eq!(
        up.requests().len(),
        0,
        "the upstream got the key: a zstd skippable frame was forwarded"
    );
    assert_eq!(resp.status, 400);
}

/// A gzip body in two members, the key cut across them: 0.6.0 decodes the first member
/// only and forwards the body as sent. The Rust proxy decodes every member, redacts the
/// key, and sends the result as one member. KNOWN_0_6_0_BUGS.
#[test]
fn second_gzip_member_is_scanned() {
    let kind = target_or_skip!();
    if !rust_only(kind, "only the first gzip member is scanned") {
        return;
    }
    let (world, up) = setup(kind);
    let key = Gen::new(21).aws_key();
    let plain = json_with(&format!("key {key} here"));
    let at = plain.windows(4).position(|w| w == b"key ").unwrap() + 4 + 8;
    let mut body = gzip(&plain[..at]);
    body.extend(gzip(&plain[at..]));

    let resp = send_encoded(&world, &up, "gzip", body);

    assert_eq!(resp.status, 200);
    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert_eq!(header(&got[0], "content-encoding"), Some("gzip"));
    let mut sent = Vec::new();
    flate2::read::MultiGzDecoder::new(&got[0].body[..])
        .read_to_end(&mut sent)
        .expect("the upstream body is gzip");
    assert_redacted(&sent, &key);
    serde_json::from_slice::<serde_json::Value>(&sent).expect("the decoded body is JSON");
}

/// Base64 as a content-encoding: mitmproxy decodes it through Python's codecs, so 0.6.0
/// scans and redacts it. The Rust proxy scans it too, and replaces a body with a finding
/// by the removal note. Either way the key never reaches the upstream.
fn base64_content_encoding_is_scanned_run(kind: TargetKind) {
    let (world, up) = setup(kind);
    let key = Gen::new(22).aws_key();
    let body = b64_encode(&json_with(&format!("key {key} here")));

    let resp = send_encoded(&world, &up, "base64", body);

    assert_eq!(resp.status, 200);
    let got = up.requests();
    assert_eq!(got.len(), 1);
    let sent = match header(&got[0], "content-encoding") {
        Some("base64") => b64_decode(&got[0].body),
        _ => got[0].body.clone(),
    };
    assert_redacted(&sent, &key);
}

#[test]
fn base64_content_encoding_is_scanned() {
    base64_content_encoding_is_scanned_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn base64_content_encoding_is_scanned_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        base64_content_encoding_is_scanned_run,
    );
}

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding, one line (as `base64.b64encode`).
fn b64_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, &b| (n << 8) | b as u32) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[((n >> (18 - 6 * i)) & 63) as usize]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

/// Base64 back to bytes, skipping anything outside the alphabet (newlines, padding).
fn b64_decode(text: &[u8]) -> Vec<u8> {
    let (mut out, mut n, mut bits) = (Vec::new(), 0u32, 0);
    for &c in text {
        let Some(v) = B64.iter().position(|&b| b == c) else {
            continue;
        };
        n = (n << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
            n &= (1 << bits) - 1;
        }
    }
    out
}

/// Sends `body` as `content-encoding: <enc>` and checks that the upstream never saw `key`
/// in the bytes it received (whatever the proxy forwarded instead).
fn key_never_arrives(world: &World, up: &FakeUpstream, enc: &str, body: Vec<u8>, key: &str) {
    let before = up.requests().len();
    let resp = send_encoded(world, up, enc, body);
    for r in &up.requests()[before..] {
        assert!(
            !contains(&r.body, key.as_bytes()),
            "the upstream got the key: {enc} sent with it outside the content (status {})",
            resp.status
        );
    }
}

/// gzip's FNAME, FCOMMENT and FEXTRA header fields are not content: the decoder skips them,
/// and 0.6.0 forwards the body as it came when the content needs no redaction, with them.
/// The Rust proxy forwards only what it decoded and scanned. KNOWN_0_6_0_BUGS.
#[test]
fn gzip_header_fields_never_reach_the_upstream() {
    let kind = target_or_skip!();
    if !rust_only(kind, "gzip header fields are forwarded unscanned") {
        return;
    }
    let (world, up) = setup(kind);
    let key = Gen::new(23).aws_key();
    let plain = json_with("hello");
    let finish = |b: flate2::GzBuilder| {
        let mut e = b.write(Vec::new(), flate2::Compression::default());
        e.write_all(&plain).unwrap();
        e.finish().unwrap()
    };
    let with_name = finish(flate2::GzBuilder::new().filename(key.as_bytes()));
    let with_comment = finish(flate2::GzBuilder::new().comment(key.as_bytes()));
    let with_extra = finish(flate2::GzBuilder::new().extra(key.as_bytes()));
    // A second member whose header holds it.
    let mut second = gzip(b"");
    second.extend(&with_name);
    for body in [with_name, with_comment, with_extra, second] {
        key_never_arrives(&world, &up, "gzip", body, &key);
    }
}

/// Writes bits least significant first, as brotli reads them.
struct Bits {
    out: Vec<u8>,
    n: u32,
}

impl Bits {
    fn put(&mut self, value: u32, bits: u32) {
        for i in 0..bits {
            if self.n.is_multiple_of(8) {
                self.out.push(0);
            }
            if value >> i & 1 == 1 {
                *self.out.last_mut().unwrap() |= 1 << (self.n % 8);
            }
            self.n += 1;
        }
    }

    fn align(&mut self) {
        self.n = self.n.div_ceil(8) * 8;
    }

    fn bytes(&mut self, data: &[u8]) {
        assert_eq!(self.n % 8, 0);
        self.out.extend_from_slice(data);
        self.n += 8 * data.len() as u32;
    }
}

/// A brotli stream (RFC 7932) of a metadata meta-block holding `metadata`, then `content`
/// as one uncompressed meta-block, then the empty last one.
fn brotli_with_metadata(metadata: &[u8], content: &[u8]) -> Vec<u8> {
    assert!((1..=256).contains(&metadata.len()) && (1..=65536).contains(&content.len()));
    let mut b = Bits {
        out: Vec::new(),
        n: 0,
    };
    // WBITS 16.
    b.put(0, 1);
    // Metadata: ISLAST 0, MNIBBLES 0 (code 3), reserved 0, MSKIPBYTES 1, MSKIPLEN - 1.
    b.put(0, 1);
    b.put(3, 2);
    b.put(0, 1);
    b.put(1, 2);
    b.put(metadata.len() as u32 - 1, 8);
    b.align();
    b.bytes(metadata);
    // Uncompressed: ISLAST 0, MNIBBLES 4 (code 0), MLEN - 1, ISUNCOMPRESSED 1.
    b.put(0, 1);
    b.put(0, 2);
    b.put(content.len() as u32 - 1, 16);
    b.put(1, 1);
    b.align();
    b.bytes(content);
    // ISLAST 1, ISLASTEMPTY 1.
    b.put(1, 1);
    b.put(1, 1);
    b.out
}

/// A brotli metadata meta-block is not content: the decoder skips it, and 0.6.0 forwards
/// the body as it came when the content needs no redaction, with it. KNOWN_0_6_0_BUGS.
#[test]
fn brotli_metadata_never_reaches_the_upstream() {
    let kind = target_or_skip!();
    if !rust_only(kind, "brotli metadata is forwarded unscanned") {
        return;
    }
    let (world, up) = setup(kind);
    let key = Gen::new(24).aws_key();
    let plain = json_with("hello");
    let body = brotli_with_metadata(format!("key {key} here").as_bytes(), &plain);
    assert_eq!(
        brotli_dec(&body),
        plain,
        "the crafted stream decodes to the content"
    );
    key_never_arrives(&world, &up, "br", body, &key);
}

/// Compressed bodies that decode only in part, or with a bad checksum: 0.6.0 cannot decode
/// them, scans their readable bytes (which cannot see compressed content) and forwards
/// them as they came; a truncated gzip it decodes as far as it goes. The Rust proxy refuses
/// every one (400). KNOWN_0_6_0_BUGS.
#[test]
fn broken_compressed_bodies_are_refused() {
    let kind = target_or_skip!();
    if !rust_only(
        kind,
        "a body that decodes in part is forwarded with what was not decoded",
    ) {
        return;
    }
    let (world, up) = setup(kind);
    let key = Gen::new(25).aws_key();
    let plain = json_with(&format!("key {key} here"));
    let gz = gzip(&plain);
    let mut bad_crc = gz.clone();
    let at = bad_crc.len() - 8;
    bad_crc[at] ^= 0xff;
    let truncated_gz = gz[..gz.len() - 8].to_vec();
    let mut bad_adler = deflate(&plain);
    *bad_adler.last_mut().unwrap() ^= 1;
    let mut flushed = Vec::with_capacity(plain.len() + 64);
    let mut c = flate2::Compress::new(flate2::Compression::default(), false);
    c.compress_vec(&plain, &mut flushed, flate2::FlushCompress::Sync)
        .unwrap();
    let mut flushed_junk = flushed.clone();
    flushed_junk.extend_from_slice(b"\xff\xfe junk");
    let br = brotli_enc(&plain);
    let truncated_br = br[..br.len() - 3].to_vec();
    for (what, enc, body) in [
        ("gzip with a bad CRC", "gzip", bad_crc),
        ("gzip without its trailer", "gzip", truncated_gz),
        ("zlib with a bad Adler-32", "deflate", bad_adler),
        ("deflate with no final block", "deflate", flushed),
        (
            "deflate with no final block, then junk",
            "deflate",
            flushed_junk,
        ),
        ("truncated br", "br", truncated_br),
    ] {
        let before = up.requests().len();
        let resp = send_encoded(&world, &up, enc, body);
        assert_eq!(
            up.requests().len(),
            before,
            "the upstream got the key: {what} was forwarded (status {})",
            resp.status
        );
        assert_eq!(resp.status, 400, "{what}");
    }
}

/// Base64 that goes on after its padding: Python 3.12's non-strict decoder stops at the
/// `=` that completes a 4-character group, so 0.6.0 scans the first part only and forwards
/// the body as it came. The Rust proxy refuses
/// it (400). KNOWN_0_6_0_BUGS.
#[test]
fn base64_after_padding_is_refused() {
    let kind = target_or_skip!();
    if !rust_only(kind, "base64 after the first pad is forwarded unscanned") {
        return;
    }
    let (world, up) = setup(kind);
    let key = Gen::new(26).aws_key();
    let mut body = b64_encode(b"hi");
    body.extend(b64_encode(&json_with(&format!("key {key} here"))));

    let resp = send_encoded(&world, &up, "base64", body);

    assert_eq!(
        up.requests().len(),
        0,
        "the upstream got the key: base64 after the pad was forwarded"
    );
    assert_eq!(resp.status, 400);
}
