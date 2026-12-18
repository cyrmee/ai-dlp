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
