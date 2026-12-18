//! The per-connection decision from the TLS server name: inspect, relay, pass through,
//! or force inspection (no name, known AI address).

use aidlp_e2e::client::Req;
use aidlp_e2e::gen::Gen;
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::target_or_skip;
use aidlp_e2e::upstream::{FakeUpstream, Reply};
use aidlp_e2e::world::{World, WorldConfig};
use std::net::Ipv4Addr;

/// Its certificate names `name` and its own address: an app that sends no server name
/// connects by address, and checks the certificate against it.
fn upstream(world: &World, last_octet: u8, name: &str) -> FakeUpstream {
    let ip = format!("127.0.0.{last_octet}");
    FakeUpstream::start(
        Ipv4Addr::new(127, 0, 0, last_octet),
        &[name, ip.as_str()],
        world.upstream_ca(),
        Reply::Json(br#"{"ok":true}"#.to_vec()),
    )
}

/// A JSON body holding one AWS-shaped key (built at run time), and the key.
fn body_with_key(seed: u64) -> (Vec<u8>, String) {
    let key = Gen::new(seed).aws_key();
    let body =
        serde_json::json!({"messages": [{"role": "user", "content": format!("key {key} here")}]});
    (serde_json::to_vec(&body).unwrap(), key)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn assert_redacted(got: &[u8], key: &str) {
    assert!(
        !contains(got, key.as_bytes()),
        "the upstream got the key: nothing redacted it"
    );
    assert!(
        contains(got, b"[REDACTED:"),
        "no redaction marker in the upstream body"
    );
}

fn unlisted_sni_is_passed_through_untouched_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world, 3, "example.org");
    let (body, _key) = body_with_key(2);
    let req = Req::post_json("example.org", "/v1/messages", body.clone());

    let resp = world.client().send_trusting(
        &[world.upstream_ca().pem().to_string()],
        Some("example.org"),
        up.addr(),
        req,
    );

    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.peer_cert_issuer_cn,
        world.upstream_ca().cn(),
        "the client should see the upstream's own certificate"
    );
    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].body, body, "the body must arrive byte-identical");
    assert_eq!(world.events(), Vec::<serde_json::Value>::new());
}

#[test]
fn unlisted_sni_is_passed_through_untouched() {
    unlisted_sni_is_passed_through_untouched_run(target_or_skip!());
}

fn subdomain_of_listed_domain_is_inspected_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world, 2, "foo.api.anthropic.com");
    let (body, key) = body_with_key(3);
    let req = Req::post_json("foo.api.anthropic.com", "/v1/messages", body);

    let resp = world
        .client()
        .send(Some("foo.api.anthropic.com"), up.addr(), req);

    assert_eq!(resp.status, 200);
    assert_eq!(resp.peer_cert_issuer_cn, world.ca_cn());
    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert_redacted(&got[0].body, &key);
}

#[test]
fn subdomain_of_listed_domain_is_inspected() {
    subdomain_of_listed_domain_is_inspected_run(target_or_skip!());
}

#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn subdomain_of_listed_domain_is_inspected_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        subdomain_of_listed_domain_is_inspected_run,
    );
}

fn lookalike_domain_is_not_inspected_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world, 3, "evilanthropic.com");
    let (body, _key) = body_with_key(4);
    let req = Req::post_json("evilanthropic.com", "/v1/messages", body.clone());

    let resp = world.client().send_trusting(
        &[world.upstream_ca().pem().to_string()],
        Some("evilanthropic.com"),
        up.addr(),
        req,
    );

    assert_eq!(resp.status, 200);
    assert_eq!(resp.peer_cert_issuer_cn, world.upstream_ca().cn());
    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].body, body);
    assert_eq!(world.events(), Vec::<serde_json::Value>::new());
}

#[test]
fn lookalike_domain_is_not_inspected() {
    lookalike_domain_is_not_inspected_run(target_or_skip!());
}

fn relay_domain_is_intercepted_but_not_scanned_run(kind: TargetKind) {
    let cfg = WorldConfig {
        relay: vec!["relay.test".to_string()],
        ..WorldConfig::default()
    };
    let world = World::start(kind, cfg);
    let up = upstream(&world, 3, "relay.test");
    let (body, _key) = body_with_key(5);
    let req = Req::post_json("relay.test", "/v1/messages", body.clone());

    let resp = world.client().send(Some("relay.test"), up.addr(), req);

    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.peer_cert_issuer_cn,
        world.ca_cn(),
        "a relayed domain is still intercepted: the client sees ai-dlp's certificate"
    );
    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].body, body, "a relayed body is not scanned");
    assert_eq!(world.events(), Vec::<serde_json::Value>::new());
}

#[test]
fn relay_domain_is_intercepted_but_not_scanned() {
    relay_domain_is_intercepted_but_not_scanned_run(target_or_skip!());
}

fn no_sni_to_known_ai_address_is_inspected_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world, 4, "api.anthropic.com");
    let client = world.client();

    // A listed request teaches the proxy that 127.0.0.4 serves an AI domain.
    let (body1, key1) = body_with_key(6);
    client.send(
        Some("api.anthropic.com"),
        up.addr(),
        Req::post_json("api.anthropic.com", "/v1/messages", body1),
    );

    let (body2, key2) = body_with_key(7);
    let resp = client.send(
        None,
        up.addr(),
        Req::post_json("api.anthropic.com", "/v1/messages", body2),
    );

    assert_eq!(resp.status, 200);
    assert_eq!(resp.peer_cert_issuer_cn, world.ca_cn());
    let got = up.requests();
    assert_eq!(got.len(), 2);
    assert_redacted(&got[0].body, &key1);
    assert_redacted(&got[1].body, &key2);
}

#[test]
fn no_sni_to_known_ai_address_is_inspected() {
    no_sni_to_known_ai_address_is_inspected_run(target_or_skip!());
}

#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn no_sni_to_known_ai_address_is_inspected_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        no_sni_to_known_ai_address_is_inspected_run,
    );
}

fn no_sni_to_unknown_address_is_passed_through_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world, 5, "api.anthropic.com");
    let (body, _key) = body_with_key(8);
    let req = Req::post_json("api.anthropic.com", "/v1/messages", body.clone());

    let resp = world.client().send_trusting(
        &[world.upstream_ca().pem().to_string()],
        None,
        up.addr(),
        req,
    );

    assert_eq!(resp.status, 200);
    assert_eq!(resp.peer_cert_issuer_cn, world.upstream_ca().cn());
    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].body, body);
    assert_eq!(world.events(), Vec::<serde_json::Value>::new());
}

#[test]
fn no_sni_to_unknown_address_is_passed_through() {
    no_sni_to_unknown_address_is_passed_through_run(target_or_skip!());
}
