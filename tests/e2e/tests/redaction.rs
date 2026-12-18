//! Requests to listed AI hosts reach the upstream with their secrets redacted.

use aidlp_e2e::client::{Req, Version};
use aidlp_e2e::gen::Gen;
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::target_or_skip;
use aidlp_e2e::upstream::{FakeUpstream, Reply};
use aidlp_e2e::world::{World, WorldConfig};
use std::net::Ipv4Addr;

fn listed_request_secret_is_redacted(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let upstream = FakeUpstream::start(
        Ipv4Addr::new(127, 0, 0, 2),
        &["api.anthropic.com"],
        world.upstream_ca(),
        Reply::Json(br#"{"ok":true}"#.to_vec()),
    );
    let key = Gen::new(1).aws_key();
    let body =
        serde_json::json!({"messages": [{"role": "user", "content": format!("key {key} here")}]});
    let req = Req::post_json(
        "api.anthropic.com",
        "/v1/messages",
        serde_json::to_vec(&body).unwrap(),
    );

    let resp = world
        .client()
        .send(Some("api.anthropic.com"), upstream.addr(), req);

    let got = upstream.requests();
    assert_eq!(got.len(), 1, "the upstream should get exactly 1 request");
    assert!(
        !contains(&got[0].body, key.as_bytes()),
        "the upstream got the key: nothing redacted it"
    );
    assert!(
        contains(&got[0].body, b"[REDACTED:"),
        "no redaction marker in the upstream body"
    );
    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, Version::HTTP_11);
    assert_eq!(
        resp.peer_cert_issuer_cn,
        world.ca_cn(),
        "the client should see ai-dlp's certificate"
    );
    let events = world.events();
    let hits: Vec<_> = events
        .iter()
        .filter(|e| e["action"] == "redacted" && e["host"] == "api.anthropic.com")
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "expected one redacted event for api.anthropic.com, got {events:?}"
    );
}

#[test]
fn listed_request_secret_is_redacted_at_upstream() {
    listed_request_secret_is_redacted(target_or_skip!());
}

#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn listed_request_secret_is_redacted_at_upstream_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        listed_request_secret_is_redacted,
    );
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}
