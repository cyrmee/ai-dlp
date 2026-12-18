//! What the proxy records and remembers: certificate refusals, the event log, the request
//! store, learned values and the allow list.

use aidlp_e2e::client::Req;
use aidlp_e2e::gen::Gen;
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::target_or_skip;
use aidlp_e2e::upstream::{FakeUpstream, Reply};
use aidlp_e2e::world::{World, WorldConfig};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const HOST: &str = "api.anthropic.com";

fn upstream(world: &World) -> FakeUpstream {
    FakeUpstream::start(
        Ipv4Addr::LOCALHOST,
        &[HOST],
        world.upstream_ca(),
        Reply::Json(br#"{"ok":true}"#.to_vec()),
    )
}

fn json_body(text: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"messages": [{"role": "user", "content": text}]}))
        .unwrap()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn wait_for<T>(what: &str, within: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + within;
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// HMAC-SHA256 (RFC 2104), lowercase hex: how 0.6.0 fingerprints a value for allow.txt
/// (`hmac.new(marker key, value, sha256).hexdigest()`).
fn fingerprint(key: &[u8], value: &str) -> String {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |b: u8| block.map(|k| k ^ b);
    let mut inner = Sha256::new();
    inner.update(pad(0x36));
    inner.update(value.as_bytes());
    let mut outer = Sha256::new();
    outer.update(pad(0x5c));
    outer.update(inner.finalize());
    outer
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---- certificate refusals ----

fn refused_certificate_is_recorded_and_nothing_sent_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world);
    let key = Gen::new(1).aws_key();
    let req = Req::post_json(HOST, "/v1/messages", json_body(&format!("key {key}")));

    // Trusting only the upstream's CA, the client rejects the ai-dlp certificate with an alert.
    let result = world.client().try_send_trusting(
        &[world.upstream_ca().pem().to_string()],
        Some(HOST),
        up.addr(),
        req,
    );

    assert!(result.is_err(), "the client should refuse the certificate");
    assert_eq!(up.requests().len(), 0, "nothing may reach the upstream");
    let events = wait_for("a rejected event", Duration::from_secs(5), || {
        let e = world.events();
        e.iter().any(|e| e["action"] == "rejected").then_some(e)
    });
    let rejected: Vec<_> = events
        .iter()
        .filter(|e| e["action"] == "rejected")
        .collect();
    assert_eq!(rejected.len(), 1, "one rejected event expected: {events:?}");
    let e = rejected[0];
    assert_eq!(e["host"], HOST);
    assert_eq!(e["method"], "TLS");
    assert_eq!(e["path"], "");
    assert_eq!(e["bytes"], 0);
    assert!(e["time"].as_u64().is_some_and(|t| t > 1_600_000_000_000));
    assert!(
        e["reason"].as_str().is_some_and(|r| !r.is_empty()),
        "the event gives a reason: {e}"
    );
    assert_eq!(
        e["notes"][0],
        "the app refused ai-dlp's certificate (it pins certificates or does not trust the CA); nothing was sent"
    );
    // Not identified by account in this tier (see the request store test): no port.
    assert!(e.get("port").is_none(), "{e}");
}

#[test]
fn refused_certificate_is_recorded_and_nothing_sent() {
    refused_certificate_is_recorded_and_nothing_sent_run(target_or_skip!());
}

#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn refused_certificate_is_recorded_and_nothing_sent_fails_without_addon() {
    World::expect_fails_without_addon(
        "timed out waiting for a rejected event",
        refused_certificate_is_recorded_and_nothing_sent_run,
    );
}

/// `CONNECT to`, a TLS ClientHello for `sni`, the wait for the proxy's first flight, then a TCP
/// close with no TLS alert. (0.6.0 counts this as a hang-up "during the handshake". A close
/// straight after the ClientHello, before the proxy answers, is "connection closed early":
/// the app never saw the certificate, so it is not counted.)
fn hang_up_after_client_hello(proxy: SocketAddr, to: SocketAddr, sni: &str) {
    let mut tcp = TcpStream::connect(proxy).expect("connect to the proxy");
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(tcp, "CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n").unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).expect("CONNECT answer");
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"), "CONNECT refused");

    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
    let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(config), name).unwrap();
    let mut hello = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut hello).unwrap();
    }
    tcp.write_all(&hello).unwrap();
    tcp.flush().unwrap();
    // Let the proxy answer with its first flight (the certificate the app now "dislikes").
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut flight = [0u8; 1];
    tcp.read_exact(&mut flight)
        .expect("the proxy's ServerHello");
    // Drain the rest of the flight (unread data would make the close an RST), then send a
    // FIN: a clean close with no TLS alert, before the handshake finishes.
    tcp.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut sink = [0u8; 4096];
    while matches!(tcp.read(&mut sink), Ok(n) if n > 0) {}
    tcp.shutdown(std::net::Shutdown::Write).unwrap();
    drop(tcp);
}

fn three_hangups_in_two_minutes_count_as_refusal_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world);
    let rejected = || {
        world
            .events()
            .into_iter()
            .filter(|e| e["action"] == "rejected")
            .collect::<Vec<_>>()
    };

    let handled = || {
        std::fs::read_to_string(world.paths().log.join("proxy.log"))
            .unwrap_or_default()
            .matches("The client disconnected during the handshake")
            .count()
    };
    for _ in 0..2 {
        hang_up_after_client_hello(world.proxy_addr(), up.addr(), HOST);
    }
    // mitmproxy writes one "client disconnected during the handshake" line to proxy.log per
    // hang-up, as it fails the handshake; ai-dlp's counter runs right after, in the same
    // callback chain. Wait for both lines (then a short settle) before checking: two are
    // never a refusal. 0.6.0 itself logs nothing for an uncounted hang-up.
    wait_for(
        "both hang-ups to be handled",
        Duration::from_secs(10),
        || (handled() >= 2).then_some(()),
    );
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(rejected().len(), 0, "two hang-ups must not be recorded");

    hang_up_after_client_hello(world.proxy_addr(), up.addr(), HOST);
    let events = wait_for("a rejected event", Duration::from_secs(10), || {
        let r = rejected();
        (!r.is_empty()).then_some(r)
    });
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(e["host"], HOST);
    assert_eq!(e["method"], "TLS");
    assert_eq!(
        e["reason"],
        "the app hung up during the handshake 3 times in a row"
    );
    assert_eq!(up.requests().len(), 0);
}

#[test]
fn three_hangups_in_two_minutes_count_as_refusal() {
    three_hangups_in_two_minutes_count_as_refusal_run(target_or_skip!());
}

#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn three_hangups_in_two_minutes_count_as_refusal_fails_without_addon() {
    World::expect_fails_without_addon(
        "timed out waiting for a rejected event",
        three_hangups_in_two_minutes_count_as_refusal_run,
    );
}

// ---- events ----

fn event_line_never_contains_secret_values_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world);
    let mut gen = Gen::new(20);
    let keys: Vec<String> = (0..20).map(|_| gen.aws_key()).collect();
    for key in &keys {
        let req = Req::post_json(HOST, "/v1/messages", json_body(&format!("key {key} here")));
        let resp = world.client().send(Some(HOST), up.addr(), req);
        assert_eq!(resp.status, 200);
    }
    for (got, key) in up.requests().iter().zip(&keys) {
        assert!(
            !contains(&got.body, key.as_bytes()),
            "the upstream got the key: nothing redacted it"
        );
    }
    let text = std::fs::read_to_string(world.paths().log.join("events.jsonl"))
        .expect("events.jsonl exists after 20 requests");
    assert_eq!(text.lines().count(), 20, "one event per request");
    for key in &keys {
        assert!(!text.contains(key.as_str()), "an event line holds a key");
    }
    for e in world.events() {
        assert_eq!(e["action"], "redacted");
        assert_eq!(e["host"], HOST);
        assert_eq!(e["path"], "/v1/messages");
    }
}

#[test]
fn event_line_never_contains_secret_values() {
    event_line_never_contains_secret_values_run(target_or_skip!());
}

#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn event_line_never_contains_secret_values_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        event_line_never_contains_secret_values_run,
    );
}

// ---- the request store ----

// Tier-limited: 0.6.0 stores a request only when it knows which local account sent it
// (`client_uid(flow) == REQUESTS_UID`, read from the socket table). In this explicit-proxy
// tier the app's socket points at the proxy, never at the AI address, so the account is
// never identified and nothing is stored, even with keep-requests as the world sets it.
// This pins that safety property (no copy of anyone's request when the owner is unknown).
// Storing the redacted body for the right account is tested in Task 10 (full container tier).
// Absence-only test: no no-addon twin.
#[test]
fn request_store_skips_unidentified_account() {
    let kind = target_or_skip!();
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world);
    let mut gen = Gen::new(31);
    for _ in 0..3 {
        let key = gen.aws_key();
        let req = Req::post_json(HOST, "/v1/messages", json_body(&format!("key {key} here")))
            .with_header("authorization", "Bearer abc");
        let resp = world.client().send(Some(HOST), up.addr(), req);
        assert_eq!(resp.status, 200);
        let got = up.requests();
        assert!(!contains(&got.last().unwrap().body, key.as_bytes()));
    }
    // The events (written after the scan, after any store) show every request was handled.
    assert_eq!(world.events().len(), 3);
    let requests = world.paths().log.join("requests");
    let stored: Vec<_> = match std::fs::read_dir(&requests) {
        Ok(rd) => rd.flatten().map(|e| e.file_name()).collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => panic!("read {}: {e}", requests.display()),
    };
    assert_eq!(
        stored,
        Vec::<std::ffi::OsString>::new(),
        "something was stored"
    );
}

// ---- learning and the allow list ----

fn learned_value_is_redacted_later_without_a_rule_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world);
    // A password with no rule of its own once it is bare: only PGPASSWORD='...' names it.
    let line = Gen::new(41).password_line();
    let value = line.split_once(" = ").unwrap().1.to_string();
    // Control: the same shape with a value that was never learned (and no PGPASSWORD line).
    let control_value = Gen::new(42)
        .password_line()
        .split_once(" = ")
        .unwrap()
        .1
        .to_string();
    assert_ne!(control_value, value);
    let control = format!("the value is {control_value} ok");
    let first = format!("run PGPASSWORD='{value}' psql");
    let second = format!("the value is {value} ok");

    world.client().send(
        Some(HOST),
        up.addr(),
        Req::post_json(HOST, "/v1/messages", json_body(&first)),
    );
    world.client().send(
        Some(HOST),
        up.addr(),
        Req::post_json(HOST, "/v1/messages", json_body(&second)),
    );

    world.client().send(
        Some(HOST),
        up.addr(),
        Req::post_json(HOST, "/v1/messages", json_body(&control)),
    );

    let got = up.requests();
    assert_eq!(got.len(), 3);
    assert!(
        contains(&got[2].body, control_value.as_bytes()),
        "control: no rule redacts a bare value, so without learning request 2 would pass it through"
    );
    assert!(
        !contains(&got[0].body, value.as_bytes()),
        "the upstream got the key: request 1 not redacted"
    );
    assert!(
        !contains(&got[1].body, value.as_bytes()),
        "the upstream got the key: request 2 not redacted"
    );
    // Same marker: the id is a keyed fingerprint of the value.
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let marker = |body: &str| {
        let i = body.find("[REDACTED:").expect("a marker");
        body[i..i + body[i..].find(']').unwrap() + 1].to_string()
    };
    let (m1, m2) = (marker(&text(&got[0].body)), marker(&text(&got[1].body)));
    assert_eq!(m1, m2, "the learned value gets the same marker");
}

#[test]
fn learned_value_is_redacted_later_without_a_rule() {
    learned_value_is_redacted_later_without_a_rule_run(target_or_skip!());
}

#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn learned_value_is_redacted_later_without_a_rule_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        learned_value_is_redacted_later_without_a_rule_run,
    );
}

fn allow_listed_value_is_not_redacted_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world);
    let mut gen = Gen::new(51);
    let (allowed, other) = (gen.aws_key(), gen.aws_key());
    // The world's marker key is [7; 32] (WorldConfig::default).
    let fp = fingerprint(&[7; 32], &allowed);
    std::fs::write(
        world.paths().etc.join("allow.txt"),
        format!("{fp}  not a secret\n"),
    )
    .unwrap();

    let body = json_body(&format!("first {allowed} second {other}"));
    let resp = world.client().send(
        Some(HOST),
        up.addr(),
        Req::post_json(HOST, "/v1/messages", body),
    );
    assert_eq!(resp.status, 200);

    let got = up.requests();
    assert_eq!(got.len(), 1);
    assert!(
        !contains(&got[0].body, other.as_bytes()),
        "the upstream got the key: the value not on the allow list was not redacted"
    );
    assert!(
        contains(&got[0].body, allowed.as_bytes()),
        "the allow-listed value was redacted"
    );
}

#[test]
fn allow_listed_value_is_not_redacted() {
    allow_listed_value_is_not_redacted_run(target_or_skip!());
}

#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn allow_listed_value_is_not_redacted_fails_without_addon() {
    World::expect_fails_without_addon(
        "the upstream got the key",
        allow_listed_value_is_not_redacted_run,
    );
}
