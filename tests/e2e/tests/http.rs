//! HTTP versions, bodies in pieces, streamed responses, a dead upstream, load and a
//! large body.
//!
//! Recorded against 0.6.0 (mitmproxy 12.3): the upstream gets the client's HTTP version
//! (h1 for h1, h2 for h2); a dead upstream makes the proxy answer CONNECT with 502 at
//! once; responses are streamed (the addon sets it; mitmdump alone buffers them).

use aidlp_e2e::client::{Req, Resp, Version};
use aidlp_e2e::gen::Gen;
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::target_or_skip;
use aidlp_e2e::upstream::{FakeUpstream, Recorded, Reply};
use aidlp_e2e::world::{World, WorldConfig};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::time::{Duration, Instant};

const HOST: &str = "api.anthropic.com";

/// A world, and an upstream for the listed host with this reply.
fn setup(kind: TargetKind, reply: Reply) -> (World, FakeUpstream) {
    let world = World::start(kind, WorldConfig::default());
    let up = FakeUpstream::start(
        Ipv4Addr::new(127, 0, 0, 2),
        &[HOST],
        world.upstream_ca(),
        reply,
    );
    (world, up)
}

fn ok_reply() -> Reply {
    Reply::Json(br#"{"ok":true}"#.to_vec())
}

fn send(world: &World, up: &FakeUpstream, req: Req) -> Resp {
    world.client().send(Some(HOST), up.addr(), req)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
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

/// One request over HTTP/1.1 and one over h2. Both are redacted; the client gets the
/// version it asked for, and the upstream gets the version mitmproxy picks for it.
fn h1_and_h2_both_redact_run(kind: TargetKind) {
    let (world, up) = setup(kind, ok_reply());
    let mut g = Gen::new(40);
    let cases = [
        (Version::HTTP_11, g.aws_key()),
        (Version::HTTP_2, g.aws_key()),
    ];

    for (version, key) in &cases {
        let req = Req::post_json(HOST, "/v1/messages", json_with(&format!("key {key} here")))
            .with_version(*version);
        let resp = send(&world, &up, req);
        assert_eq!(resp.status, 200);
        assert_eq!(
            resp.version, *version,
            "the client gets the version it asked for"
        );
    }

    let got = up.requests();
    assert_eq!(got.len(), 2);
    for (r, (_, key)) in got.iter().zip(&cases) {
        assert_redacted(&r.body, key);
    }
    // 0.6.0 (mitmproxy 12, upstream_cert=false): the upstream connection uses the
    // client's version.
    assert_eq!(
        got[0].version,
        Version::HTTP_11,
        "upstream version for an h1 client"
    );
    assert_eq!(
        got[1].version,
        Version::HTTP_2,
        "upstream version for an h2 client"
    );
}

#[test]
fn h1_and_h2_both_redact() {
    h1_and_h2_both_redact_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn h1_and_h2_both_redact_fails_without_addon() {
    World::expect_fails_without_addon("the upstream got the key", h1_and_h2_both_redact_run);
}

/// The body goes in 3 pieces (h2: 3 DATA frames; HTTP/1.1: 3 chunks), the key cut
/// between the second and the third. The proxy must scan the whole body, not the pieces.
fn split_body_is_redacted(kind: TargetKind, version: Version, seed: u64) {
    let (world, up) = setup(kind, ok_reply());
    let key = Gen::new(seed).aws_key();
    let body = json_with(&format!("key {key} here"));
    let at = find(&body, key.as_bytes()).expect("the key is in the body");
    let cut = 10; // inside the 20-character key
    let req = Req::post_json(HOST, "/v1/messages", body)
        .with_version(version)
        .split_at(&[at / 2, at + cut]);
    let pieces = req.pieces();
    assert_eq!(pieces.len(), 3);
    assert!(
        pieces.iter().all(|p| !contains(p, key.as_bytes())),
        "no piece holds the whole key"
    );
    assert!(pieces[1].ends_with(&key.as_bytes()[..cut]));
    assert!(pieces[2].starts_with(&key.as_bytes()[cut..]));

    let resp = send(&world, &up, req);

    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, version);
    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert_redacted(&got[0].body, &key);
    serde_json::from_slice::<serde_json::Value>(&got[0].body).expect("the body is still JSON");
}

fn h2_body_split_across_frames_is_redacted_run(kind: TargetKind) {
    split_body_is_redacted(kind, Version::HTTP_2, 41);
}
#[test]
fn h2_body_split_across_frames_is_redacted() {
    h2_body_split_across_frames_is_redacted_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn h2_body_split_across_frames_is_redacted_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        h2_body_split_across_frames_is_redacted_run,
    );
}

fn chunked_h1_body_split_is_redacted_run(kind: TargetKind) {
    split_body_is_redacted(kind, Version::HTTP_11, 42);
}
#[test]
fn chunked_h1_body_split_is_redacted() {
    chunked_h1_body_split_is_redacted_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn chunked_h1_body_split_is_redacted_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        chunked_h1_body_split_is_redacted_run,
    );
}

/// 5 server-sent events, 400 ms apart (1.6 s from first to last): the client must get the
/// first at least 1 s before the last, so the proxy passed them on as they came instead of buffering the response.
/// (mitmdump buffers responses by default: 0.6.0 streams them from its responseheaders hook.)
fn sse_response_is_streamed_run(kind: TargetKind) {
    let chunks: Vec<Vec<u8>> = (0..5)
        .map(|i| format!("event: tick\ndata: {{\"n\":{i}}}\n\n").into_bytes())
        .collect();
    let (world, up) = setup(
        kind,
        Reply::Sse {
            chunks: chunks.clone(),
            gap: Duration::from_millis(400),
        },
    );

    let resp = send(
        &world,
        &up,
        Req::post_json(HOST, "/v1/messages", json_with("hi")),
    );

    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.headers
            .get("content-type")
            .map(|v| v.to_str().unwrap()),
        Some("text/event-stream")
    );
    assert_eq!(
        resp.body,
        chunks.concat(),
        "the events arrive whole and in order"
    );
    let first = resp.body_frames.first().expect("a body").0;
    let last = resp.body_frames.last().expect("a body").0;
    assert!(
        last - first >= Duration::from_secs(1),
        "the response was buffered: first and last bytes arrived {:?} apart ({} pieces: {:?})",
        last - first,
        resp.body_frames.len(),
        resp.body_frames
    );
}

#[test]
fn sse_response_is_streamed() {
    sse_response_is_streamed_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn sse_response_is_streamed_fails_without_addon() {
    World::expect_fails_without_addon("the response was buffered", sse_response_is_streamed_run);
}

/// Responses are never scanned: a key in the answer reaches the client as sent.
#[test]
fn response_body_is_not_modified() {
    let kind = target_or_skip!();
    let key = Gen::new(43).aws_key();
    let answer = serde_json::to_vec(&serde_json::json!({
        "content": [{"type": "text", "text": format!("your key is {key}")}]
    }))
    .unwrap();
    let (world, up) = setup(kind, Reply::Json(answer.clone()));

    let resp = send(
        &world,
        &up,
        Req::post_json(HOST, "/v1/messages", json_with("hi")),
    );

    assert_eq!(resp.status, 200);
    assert!(
        resp.body == answer,
        "the response body was changed on the way ({} bytes sent, {} received)",
        answer.len(),
        resp.body.len()
    );
    assert_eq!(up.requests().len(), 1);
}

/// A port where nothing listens (bound, then closed) on a loopback address.
fn closed_port(ip: Ipv4Addr) -> SocketAddr {
    let listener = TcpListener::bind((ip, 0)).expect("bind a port to close");
    listener.local_addr().unwrap()
}

/// A request to an upstream that refuses connections fails within 10 s (an error or a
/// 502, not a hang), and the proxy still serves the next request.
#[test]
fn upstream_down_fails_fast_and_proxy_survives() {
    let kind = target_or_skip!();
    let (world, up) = setup(kind, ok_reply());
    let dead = closed_port(Ipv4Addr::new(127, 0, 0, 3));
    let limit = Duration::from_secs(10);

    let started = Instant::now();
    let outcome = world.client().try_send_trusting_within(
        limit,
        &[world.ca_pem().to_string()],
        Some(HOST),
        dead,
        Req::post_json(HOST, "/v1/messages", json_with("hi")),
    );
    let took = started.elapsed();

    eprintln!("dead upstream, after {took:?}: {outcome:?}");
    assert!(took < limit, "no answer within {limit:?}");
    match &outcome {
        Ok(resp) => assert_eq!(resp.status, 502, "a response for a dead upstream"),
        Err(e) => assert!(
            !e.starts_with("timed out"),
            "no answer within {limit:?}: {e}"
        ),
    }

    let resp = send(
        &world,
        &up,
        Req::post_json(HOST, "/v1/messages", json_with("hi")),
    );
    assert_eq!(resp.status, 200, "the proxy serves the next request");
    assert_eq!(up.requests().len(), 1);
}

/// 32 requests at once, each with its own key and `x-id`, half over HTTP/1.1, half over
/// h2: each reaches the upstream with its own body and no key.
fn concurrent_requests_each_get_their_own_redacted_body_run(kind: TargetKind) {
    const N: usize = 32;
    let (world, up) = setup(kind, ok_reply());
    let keys = (0..N)
        .map(|i| Gen::new(200 + i as u64).aws_key())
        .collect::<Vec<_>>();
    let client = world.client();

    std::thread::scope(|s| {
        let sent: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, key)| {
                let client = client.clone();
                let addr = up.addr();
                s.spawn(move || {
                    let version = if i % 2 == 0 {
                        Version::HTTP_11
                    } else {
                        Version::HTTP_2
                    };
                    let text = format!("request {i} carries key {key} here");
                    let req = Req::post_json(HOST, "/v1/messages", json_with(&text))
                        .with_header("x-id", &i.to_string())
                        .with_version(version);
                    client.send(Some(HOST), addr, req).status
                })
            })
            .collect();
        for (i, t) in sent.into_iter().enumerate() {
            assert_eq!(
                t.join().expect("request thread"),
                200,
                "status of request {i}"
            );
        }
    });

    let got = up.requests();
    assert_eq!(got.len(), N);
    let mut seen = [false; N];
    for r in &got {
        let id: usize = header(r, "x-id")
            .expect("the x-id header arrives")
            .parse()
            .expect("x-id is a number");
        assert!(!seen[id], "request {id} arrived twice");
        seen[id] = true;
        let own = format!("request {id} carries key ");
        assert!(
            contains(&r.body, own.as_bytes()),
            "request {id} arrived with another request's body"
        );
        for key in &keys {
            assert!(
                !contains(&r.body, key.as_bytes()),
                "the upstream got the key: request {id} still holds a key"
            );
        }
        assert!(
            contains(&r.body, b"[REDACTED:"),
            "no marker in request {id}"
        );
    }
    assert!(seen.iter().all(|&s| s), "every request arrived");
}

#[test]
fn concurrent_requests_each_get_their_own_redacted_body() {
    concurrent_requests_each_get_their_own_redacted_body_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn concurrent_requests_each_get_their_own_redacted_body_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        concurrent_requests_each_get_their_own_redacted_body_run,
    );
}

/// About 20 MB of JSON with keys at the start, the middle and the end: all three are
/// replaced by markers, and every other byte arrives as sent.
fn large_body_is_forwarded_redacted_run(kind: TargetKind) {
    const SIZE: usize = 20_000_000;
    let (world, up) = setup(kind, ok_reply());
    let mut g = Gen::new(44);
    let keys = [g.aws_key(), g.aws_key(), g.aws_key()];
    let sentence = "the quick brown fox jumps over the lazy dog. ";
    let filler = sentence.repeat(SIZE / 2 / sentence.len());
    // The text between the keys, in order: before the first, ..., after the last.
    let segments = [
        "key ".to_string(),
        format!(" {filler} key "),
        format!(" {filler} key "),
        " end".to_string(),
    ];
    let mut text = segments[0].clone();
    for (key, seg) in keys.iter().zip(&segments[1..]) {
        text += key;
        text += seg;
    }
    let body = json_with(&text);
    assert!(body.len() >= SIZE, "the body is {} bytes", body.len());
    let req = Req::post_json(HOST, "/v1/messages", body);

    let started = Instant::now();
    let resp = world
        .client()
        .try_send_trusting_within(
            Duration::from_secs(300),
            &[world.ca_pem().to_string()],
            Some(HOST),
            up.addr(),
            req,
        )
        .unwrap_or_else(|e| panic!("the 20 MB request failed: {e}"));
    eprintln!("20 MB request answered after {:?}", started.elapsed());

    assert_eq!(resp.status, 200);
    let got = up.requests();
    assert_eq!(got.len(), 1);
    let received = std::str::from_utf8(&got[0].body).expect("the upstream body is UTF-8");
    for (i, key) in keys.iter().enumerate() {
        assert!(
            !received.contains(key.as_str()),
            "the upstream got the key: key {i} of 3 is still there"
        );
    }
    let json: serde_json::Value =
        serde_json::from_str(received).expect("the upstream body is JSON");
    let content = json["messages"][0]["content"]
        .as_str()
        .expect("the message content is a string");
    // Each key became one marker; everything else is unchanged.
    let mut rest = content;
    for (i, seg) in segments.iter().enumerate() {
        if i > 0 {
            assert!(
                rest.starts_with("[REDACTED:"),
                "no marker where key {} was",
                i - 1
            );
            rest = &rest[rest.find(']').expect("the marker ends") + 1..];
        }
        rest = rest
            .strip_prefix(seg.as_str())
            .unwrap_or_else(|| panic!("the text after marker {i} was changed"));
    }
    assert!(
        rest.is_empty(),
        "{} unexpected bytes at the end",
        rest.len()
    );
}

#[test]
fn large_body_is_forwarded_redacted() {
    large_body_is_forwarded_redacted_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn large_body_is_forwarded_redacted_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        large_body_is_forwarded_redacted_run,
    );
}

/// The entry gate for h2 (README, "Not covered"): 16 requests as concurrent streams of ONE
/// h2 connection, each with its own key and `x-id`. Each reaches the upstream once, with
/// its own body and no key: no stream's body is mixed up with another's.
fn h2_streams_on_one_connection_each_get_their_own_redacted_body_run(kind: TargetKind) {
    const N: usize = 16;
    let (world, up) = setup(kind, ok_reply());
    let keys = (0..N)
        .map(|i| Gen::new(500 + i as u64).aws_key())
        .collect::<Vec<_>>();
    let reqs = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            let text = format!("stream {i} carries key {key} here");
            Req::post_json(HOST, "/v1/messages", json_with(&text))
                .with_header("x-id", &i.to_string())
                .with_version(Version::HTTP_2)
        })
        .collect();

    let resps = world.client().send_h2_streams(Some(HOST), up.addr(), reqs);

    assert_eq!(resps.len(), N);
    for (i, resp) in resps.iter().enumerate() {
        assert_eq!(resp.status, 200, "status of stream {i}");
        assert_eq!(resp.version, Version::HTTP_2);
        assert_eq!(resp.body, br#"{"ok":true}"#, "the answer to stream {i}");
    }
    let got = up.requests();
    assert_eq!(got.len(), N);
    let mut seen = [false; N];
    for r in &got {
        let id: usize = header(r, "x-id")
            .expect("the x-id header arrives")
            .parse()
            .expect("x-id is a number");
        assert!(!seen[id], "stream {id} arrived twice");
        seen[id] = true;
        let own = format!("stream {id} carries key ");
        assert!(
            contains(&r.body, own.as_bytes()),
            "stream {id} arrived with another stream's body"
        );
        for key in &keys {
            assert!(
                !contains(&r.body, key.as_bytes()),
                "the upstream got the key: stream {id} still holds a key"
            );
        }
        assert!(contains(&r.body, b"[REDACTED:"), "no marker in stream {id}");
        serde_json::from_slice::<serde_json::Value>(&r.body).expect("the body is still JSON");
    }
    assert!(seen.iter().all(|&s| s), "every stream arrived");
}

#[test]
fn h2_streams_on_one_connection_each_get_their_own_redacted_body() {
    h2_streams_on_one_connection_each_get_their_own_redacted_body_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn h2_streams_on_one_connection_each_get_their_own_redacted_body_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        h2_streams_on_one_connection_each_get_their_own_redacted_body_run,
    );
}
