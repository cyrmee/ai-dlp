//! WebSockets and reveal.
//!
//! Recorded against 0.6.0 (mitmproxy 12.3).
//!
//! Reveal fires only when the proxy can identify the requesting local account
//! (`client_uid(flow) == REQUESTS_UID`, found through /proc/net/tcp). In this explicit-proxy
//! tier the app's socket points at the proxy, not at the AI address, so the account is never
//! known and reveal never fills anything. The tests here pin that: markers reach the client
//! unchanged. The tests that fill markers live in the full tier (Task 10, tests/system.rs).
//!
//! The reveal tests only assert "unchanged", which would also pass without the addon, so
//! they have no no-addon twins.

use aidlp_e2e::client::{Req, WsMsg};
use aidlp_e2e::gen::Gen;
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::target_or_skip;
use aidlp_e2e::upstream::{FakeUpstream, Reply};
use aidlp_e2e::world::{World, WorldConfig};
use std::net::Ipv4Addr;
use std::time::Duration;

const HOST: &str = "api.anthropic.com";
const WAIT: Duration = Duration::from_secs(10);

fn setup(kind: TargetKind, options: &[(&str, &str)], reply: Reply) -> (World, FakeUpstream) {
    let cfg = WorldConfig {
        options: options
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        ..Default::default()
    };
    let world = World::start(kind, cfg);
    let up = FakeUpstream::start(
        Ipv4Addr::new(127, 0, 0, 2),
        &[HOST],
        world.upstream_ca(),
        reply,
    );
    (world, up)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn ws_client_text_frame_is_redacted_run(kind: TargetKind) {
    let (world, up) = setup(kind, &[], Reply::WsEcho);
    let key = Gen::new(50).aws_key();
    let mut ws = world.client().websocket(HOST, up.addr(), "/v1/realtime");
    let frame = format!("{{\"text\":\"key {key} here\"}}");

    ws.send_text(&frame);
    let echoed = ws.recv(WAIT).expect("the upstream echoes the frame");

    let WsMsg::Text(got) = echoed else {
        panic!("expected a text frame back")
    };
    // The echo is what the upstream received: it has no key, so the client's frame was
    // redacted on the way in.
    assert!(
        !got.contains(&key),
        "the upstream got the key: nothing redacted the frame"
    );
    assert!(got.contains("[REDACTED:"), "no marker in the frame: {got}");
    let events = world.events();
    assert!(
        events
            .iter()
            .any(|e| e["method"] == "WS" && e["action"] == "redacted"),
        "no WS redaction event: {events:?}"
    );
}

#[test]
fn ws_client_text_frame_is_redacted() {
    ws_client_text_frame_is_redacted_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn ws_client_text_frame_is_redacted_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        ws_client_text_frame_is_redacted_run,
    );
}

/// 0.6.0: a binary frame is scanned as audio (`audio/x-websocket-binary`), which is flagged
/// but not blocked. Observed: a plain binary frame comes back unchanged and leaves no WS
/// event: `websocket_message` records an event only when something was redacted, and passes
/// no attachments. (The brief expected an attachment entry; there is none.) No no-addon twin:
/// "unchanged and no event" also holds without the addon.
fn ws_binary_frame_is_passed_and_flagged_run(kind: TargetKind) {
    let (world, up) = setup(kind, &[], Reply::WsEcho);
    let mut ws = world.client().websocket(HOST, up.addr(), "/v1/realtime");
    let data: Vec<u8> = (0..=255u8).cycle().take(2048).collect();

    ws.send_binary(&data);
    let echoed = ws.recv(WAIT).expect("the upstream echoes the frame");

    assert_eq!(echoed, WsMsg::Binary(data), "the binary frame is unchanged");
    let events = world.events();
    assert!(
        events.iter().all(|e| e["method"] != "WS"),
        "a plain binary frame leaves no WS event: {events:?}"
    );
}

#[test]
fn ws_binary_frame_is_passed_and_flagged() {
    ws_binary_frame_is_passed_and_flagged_run(target_or_skip!());
}

fn sse_event(name: &str, data: serde_json::Value) -> Vec<u8> {
    format!("event: {name}\ndata: {data}\n\n").into_bytes()
}

/// An Anthropic-style stream: a tool_use block whose input holds `marker` (cut in two
/// fragments, as the model streams it) and a text block that mentions it.
fn stream_with(marker: &str) -> Vec<Vec<u8>> {
    use serde_json::json;
    let (a, b) = marker.split_at(marker.len() / 2);
    vec![
        sse_event(
            "message_start",
            json!({"type":"message_start","message":{"id":"msg_1","role":"assistant","content":[]}}),
        ),
        sse_event(
            "content_block_start",
            json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
        ),
        sse_event(
            "content_block_delta",
            json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":format!("the value is {marker} ok")}}),
        ),
        sse_event(
            "content_block_stop",
            json!({"type":"content_block_stop","index":0}),
        ),
        sse_event(
            "content_block_start",
            json!({"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"write","input":{}}}),
        ),
        sse_event(
            "content_block_delta",
            json!({"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":format!("{{\"line\":\"{a}")}}),
        ),
        sse_event(
            "content_block_delta",
            json!({"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":format!("{b}\"}}")}}),
        ),
        sse_event(
            "content_block_stop",
            json!({"type":"content_block_stop","index":1}),
        ),
        sse_event("message_stop", json!({"type":"message_stop"})),
    ]
}

/// Sends a request holding a password line through the proxy and returns the marker the
/// upstream received in its place.
fn obtain_marker(world: &World, up: &FakeUpstream) -> String {
    let line = Gen::new(51).password_line();
    let body = serde_json::to_vec(
        &serde_json::json!({"messages":[{"role":"user","content":format!("config:\n{line}\n")}]}),
    )
    .unwrap();
    let resp = world.client().send(
        Some(HOST),
        up.addr(),
        Req::post_json(HOST, "/v1/messages", body),
    );
    assert_eq!(resp.status, 200);
    let got = up.requests();
    let body = String::from_utf8(got.last().unwrap().body.clone()).unwrap();
    let start = body
        .find("[REDACTED:")
        .expect("a marker in the upstream body");
    let end = start + body[start..].find(']').expect("marker end") + 1;
    body[start..end].to_string()
}

/// Both the tool input and the text block still hold `marker`, byte for byte, as the client
/// received them.
fn assert_markers_untouched(world: &World, up: &FakeUpstream, marker: &str) {
    let resp = world.client().send(
        Some(HOST),
        up.addr(),
        Req::post_json(HOST, "/v1/messages", br#"{"messages":[]}"#.to_vec()),
    );
    assert_eq!(resp.status, 200);
    let text = String::from_utf8(resp.body).expect("utf-8 stream");
    let mut tool_input = String::new();
    let mut text_block = String::new();
    for line in text.lines().filter_map(|l| l.strip_prefix("data:")) {
        let v: serde_json::Value = serde_json::from_str(line.trim()).expect("data is JSON");
        match v["delta"]["type"].as_str() {
            Some("input_json_delta") => tool_input += v["delta"]["partial_json"].as_str().unwrap(),
            Some("text_delta") => text_block += v["delta"]["text"].as_str().unwrap(),
            _ => {}
        }
    }
    assert!(
        contains(tool_input.as_bytes(), marker.as_bytes()),
        "the tool input lost its marker: {tool_input}"
    );
    assert!(
        text_block.contains(marker),
        "the text block lost its marker: {text_block}"
    );
}

fn reveal_run(kind: TargetKind, options: &[(&str, &str)]) {
    // The first request (to learn the marker) gets JSON; the stream needs the marker, so
    // the upstream is started twice: one for each.
    let world = {
        World::start(
            kind,
            WorldConfig {
                options: options
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                ..Default::default()
            },
        )
    };
    let first = FakeUpstream::start(
        Ipv4Addr::new(127, 0, 0, 2),
        &[HOST],
        world.upstream_ca(),
        Reply::Json(br#"{"ok":true}"#.to_vec()),
    );
    let marker = obtain_marker(&world, &first);
    let second = FakeUpstream::start(
        Ipv4Addr::new(127, 0, 0, 3),
        &[HOST],
        world.upstream_ca(),
        Reply::Sse {
            chunks: stream_with(&marker),
            gap: Duration::from_millis(20),
        },
    );
    assert_markers_untouched(&world, &second, &marker);
}

#[test]
fn reveal_off_leaves_markers() {
    reveal_run(target_or_skip!(), &[]);
}

/// Tier-limited: reveal is on, but the proxy cannot name the requesting account in this
/// tier (see the module comment), so nothing is filled, in a tool call or in text. The
/// tests that fill a marker in a streamed tool call, and never in a text block, are in the
/// full tier (Task 10, tests/system.rs).
#[test]
fn reveal_on_without_known_account_leaves_markers() {
    reveal_run(target_or_skip!(), &[("reveal", "on")]);
}

/// Observed: a binary frame holding a key is redacted like a text frame (and recorded as a
/// WS event); only its being binary is not noted anywhere.
fn ws_binary_frame_with_key_is_redacted_run(kind: TargetKind) {
    let (world, up) = setup(kind, &[], Reply::WsEcho);
    let key = Gen::new(52).aws_key();
    let mut ws = world.client().websocket(HOST, up.addr(), "/v1/realtime");

    ws.send_binary(format!("xx key {key} yy").as_bytes());
    let Some(WsMsg::Binary(got)) = ws.recv(WAIT) else {
        panic!("expected a binary frame back")
    };

    assert!(
        !contains(&got, key.as_bytes()),
        "the upstream got the key: nothing redacted the frame"
    );
    assert!(contains(&got, b"[REDACTED:"), "no marker in the frame");
    assert!(world.events().iter().any(|e| e["method"] == "WS"));
}

#[test]
fn ws_binary_frame_with_key_is_redacted() {
    ws_binary_frame_with_key_is_redacted_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn ws_binary_frame_with_key_is_redacted_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        ws_binary_frame_with_key_is_redacted_run,
    );
}

/// Server frames are never scanned: the upstream pushes a frame holding a key of its own
/// and the client gets it byte for byte, with no WS event. No no-addon twin: this holds
/// without the addon too.
#[test]
fn ws_server_frame_is_not_scanned() {
    let key = Gen::new(53).aws_key();
    let pushed = format!("{{\"server\":\"key {key} here\"}}");
    let (world, up) = setup(target_or_skip!(), &[], Reply::WsPush(pushed.clone()));
    let mut ws = world.client().websocket(HOST, up.addr(), "/v1/realtime");

    let got = ws.recv(WAIT).expect("the upstream pushes a frame");

    assert_eq!(got, WsMsg::Text(pushed), "the server frame is untouched");
    assert!(
        world.events().iter().all(|e| e["method"] != "WS"),
        "a server frame leaves no WS event"
    );
}
