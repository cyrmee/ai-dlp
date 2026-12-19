//! Live configuration: domains.txt, options.conf and secrets.txt are re-read while the
//! proxy runs (0.6.0 checks each file's mtime on the next request that needs it, no
//! restart and no timer), and images holding a secret are removed.

use aidlp_e2e::client::{Req, Resp};
use aidlp_e2e::gen::Gen;
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::target_or_skip;
use aidlp_e2e::upstream::{FakeUpstream, Reply};
use aidlp_e2e::world::{World, WorldConfig};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const HOST: &str = "api.anthropic.com";

fn upstream(world: &World, name: &str) -> FakeUpstream {
    FakeUpstream::start(
        Ipv4Addr::LOCALHOST,
        &[name],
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

fn send(world: &World, up: &FakeUpstream, body: Vec<u8>) -> Resp {
    world.client().send(
        Some(HOST),
        up.addr(),
        Req::post_json(HOST, "/v1/messages", body),
    )
}

/// Rewrites a config file and moves its mtime strictly forward, so the change is never
/// lost to the file system's timestamp granularity (0.6.0 compares mtimes).
fn rewrite(path: &Path, text: &str) {
    let before = fs::metadata(path).and_then(|m| m.modified()).ok();
    fs::write(path, text).unwrap();
    let mut when = SystemTime::now();
    if let Some(before) = before {
        when = when.max(before + Duration::from_millis(10));
    }
    fs::File::options()
        .write(true)
        .open(path)
        .and_then(|f| f.set_modified(when))
        .unwrap();
}

fn proxy_log(world: &World) -> String {
    fs::read_to_string(world.paths().log.join("proxy.log")).unwrap_or_default()
}

// ---- domains.txt ----

/// A domain added to domains.txt after start is not inspected: the CA made at install
/// time has name constraints that do not cover it, and 0.6.0 skips such entries ("never
/// broken") with a warning in proxy.log instead of presenting a certificate the client
/// would refuse. The warning line is also the proof that the file was re-read.
fn added_domain_outside_the_ca_is_skipped_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world, "newai.test");
    let key = Gen::new(21).aws_key();
    let body = json_body(&format!("key {key} here"));
    let send_new = || {
        world.client().send_trusting(
            &[world.upstream_ca().pem().to_string()],
            Some("newai.test"),
            up.addr(),
            Req::post_json("newai.test", "/v1/messages", body.clone()),
        )
    };

    // Before: not listed, passed through, nothing in the log about it.
    let resp = send_new();
    assert_eq!(resp.peer_cert_issuer_cn, world.upstream_ca().cn());
    assert!(!proxy_log(&world).contains("newai.test"));

    let file = world.paths().etc.join("domains.txt");
    let mut text = fs::read_to_string(&file).unwrap();
    text.push_str("newai.test\n");
    rewrite(&file, &text);

    // 0.6.0 reads domains.txt on the next connection and logs what it cannot cover. Retry
    // a few times (bound: 10 s) in case that connection raced the file change.
    let end = Instant::now() + Duration::from_secs(10);
    let resp = loop {
        let resp = send_new();
        if proxy_log(&world).contains("NOT inspecting newai.test") {
            break resp;
        }
        assert!(
            Instant::now() < end,
            "domains.txt was never re-read (no 'NOT inspecting' line); proxy.log:\n{}",
            proxy_log(&world)
        );
        std::thread::sleep(Duration::from_millis(200));
    };

    assert_eq!(
        resp.peer_cert_issuer_cn,
        world.upstream_ca().cn(),
        "the client should see the upstream's own certificate"
    );
    let got = up.requests();
    assert!(got.len() >= 2);
    for r in &got {
        assert_eq!(r.body, body, "the body must arrive unchanged");
    }
    assert_eq!(world.events(), Vec::<serde_json::Value>::new());
}

#[test]
fn domains_edit_adding_an_uncovered_domain_is_skipped() {
    added_domain_outside_the_ca_is_skipped_run(target_or_skip!());
}

// Asserts only that the key is NOT redacted, so mitmdump without the addon passes it too:
// no twin (it would prove nothing).

/// Removing a covered domain from domains.txt stops its inspection, live.
fn removed_domain_is_no_longer_inspected_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world, HOST);
    let key = Gen::new(22).aws_key();
    let body = json_body(&format!("key {key} here"));

    let resp = send(&world, &up, body.clone());
    assert_eq!(resp.peer_cert_issuer_cn, world.ca_cn());
    let first = up.requests();
    assert_eq!(first.len(), 1);
    assert!(
        !contains(&first[0].body, key.as_bytes()),
        "the upstream got the key: nothing redacted it"
    );

    let file = world.paths().etc.join("domains.txt");
    let text = fs::read_to_string(&file).unwrap();
    let kept: String = text
        .lines()
        .filter(|l| l.trim() != "anthropic.com")
        .map(|l| format!("{l}\n"))
        .collect();
    assert_ne!(kept, text, "anthropic.com should have been listed");
    rewrite(&file, &kept);

    // The first request after the change decides by the new list; bound the wait at 10 s.
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        // An error (the proxy still presents its own certificate, which this client
        // refuses) or the wrong issuer both mean: not yet. Retry up to the bound.
        let seen = world.client().try_send_trusting(
            &[world.upstream_ca().pem().to_string()],
            Some(HOST),
            up.addr(),
            Req::post_json(HOST, "/v1/messages", body.clone()),
        );
        if let Ok(resp) = &seen {
            if resp.peer_cert_issuer_cn == world.upstream_ca().cn() {
                break;
            }
        }
        assert!(
            Instant::now() < end,
            "the removal never took effect (last result: {:?})",
            seen.map(|r| r.peer_cert_issuer_cn)
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let got = up.requests();
    assert_eq!(got.last().unwrap().body, body, "passed through unchanged");
}

#[test]
fn domains_edit_removing_a_domain_stops_inspection() {
    removed_domain_is_no_longer_inspected_run(target_or_skip!());
}

// ---- options.conf ----

fn options_edit_takes_effect_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world, HOST);
    let email = Gen::new(23).email();
    let body = json_body(&format!("write to {email} please"));
    let mut g = Gen::new(99);
    // The emails sent after the change come from the same generator as this control,
    // which is sent before the change and must be redacted by default.
    let control = g.email();

    // Before: personal data categories are on by default.
    assert_eq!(send(&world, &up, body.clone()).status, 200);
    send(
        &world,
        &up,
        json_body(&format!("write to {control} please")),
    );
    let got = up.requests();
    assert!(
        !contains(&got[0].body, email.as_bytes()),
        "the upstream got the email: nothing redacted it"
    );
    assert!(contains(&got[0].body, b"[REDACTED:"));
    assert!(
        !contains(&got[1].body, control.as_bytes()) && contains(&got[1].body, b"[REDACTED:"),
        "the upstream got the email: nothing redacted a fresh email of the same shape"
    );

    rewrite(&world.paths().etc.join("options.conf"), "pii-email = off\n");

    // After: read at the next request (no log line to wait on for options); retry a few
    // times, bounded at 10 s. Each try sends a NEW email: 0.6.0 keeps redacting a text it
    // already redacted (a per-text result cache that ignores the options), so the same
    // body would stay redacted after the change (the safe direction: more is redacted).
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let email = g.email();
        let body = json_body(&format!("write to {email} please"));
        send(&world, &up, body.clone());
        let got = up.requests();
        if contains(&got.last().unwrap().body, email.as_bytes()) {
            assert_eq!(got.last().unwrap().body, body, "otherwise unchanged");
            break;
        }
        assert!(Instant::now() < end, "pii-email = off never took effect");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn options_edit_takes_effect_without_restart() {
    options_edit_takes_effect_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn options_edit_takes_effect_without_restart_fails_without_addon() {
    World::expect_fails_without_addon("the upstream got the email", options_edit_takes_effect_run);
}

// ---- secrets.txt ----

fn secrets_edit_takes_effect_run(kind: TargetKind) {
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world, HOST);
    // Not shaped like any known secret: only the list can catch it.
    let mut g = Gen::new(24);
    let value = format!(
        "{}-{}-{}",
        g.random_word(6),
        g.random_word(6),
        g.random_word(5)
    );
    let body = json_body(&format!("use {value} now"));

    // Before: not listed, sent as is.
    send(&world, &up, body.clone());
    assert_eq!(
        up.requests()[0].body,
        body,
        "an unlisted value is not touched"
    );

    world.set_secrets(std::slice::from_ref(&value));

    // After: reloaded when the mtime changes, at the next request (the "loaded 1 known
    // secret" proxy.log line says so); bounded at 10 s.
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        send(&world, &up, body.clone());
        let got = up.requests();
        let last = &got.last().unwrap().body;
        if !contains(last, value.as_bytes()) {
            assert!(contains(last, b"[REDACTED:"));
            break;
        }
        assert!(Instant::now() < end, "the new secret was never picked up");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn secrets_file_edit_takes_effect() {
    secrets_edit_takes_effect_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn secrets_file_edit_takes_effect_fails_without_addon() {
    // Without the addon the value is never redacted, so the wait for the redaction
    // times out.
    World::expect_fails_without_addon("never picked up", secrets_edit_takes_effect_run);
}

// ---- OCR ----

fn base64(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn have(tool: &str) -> Option<String> {
    ["/usr/bin", "/usr/local/bin", "/bin"]
        .iter()
        .map(|d| format!("{d}/{tool}"))
        .find(|p| Path::new(p).is_file())
}

/// Black monospace text on white, large, made with ImageMagick at run time.
fn render_png(magick: &str, text: &str, out: &Path) -> Result<(), String> {
    // A monospace font file from fontconfig, if there is one (else ImageMagick's default).
    let font = Command::new("fc-match")
        .args(["-f", "%{file}", "monospace"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .filter(|f| Path::new(f).is_file());
    let mut cmd = Command::new(magick);
    cmd.args(["-size", "1800x240", "xc:white", "-fill", "black"]);
    if let Some(font) = font {
        cmd.args(["-font", &font]);
    }
    cmd.args(["-pointsize", "80"])
        .args(["-gravity", "center", "-annotate", "0", text])
        .arg(out)
        .stdin(Stdio::null());
    let o = cmd.output().map_err(|e| format!("run {magick}: {e}"))?;
    if o.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{magick} failed ({}): {}",
            o.status,
            String::from_utf8_lossy(&o.stderr)
        ))
    }
}

/// Why the OCR test cannot run here, if it cannot: it then passes without checking
/// anything (see the README).
fn ocr_tools() -> Result<String, &'static str> {
    let magick = have("magick")
        .or_else(|| have("convert"))
        .ok_or("checks nothing: neither ImageMagick magick nor convert is installed")?;
    have("tesseract").ok_or("checks nothing: tesseract is not installed, so there is no OCR")?;
    Ok(magick)
}

fn image_with_secret_is_removed_run(kind: TargetKind) {
    let magick = ocr_tools().expect("checked by the caller");
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world, HOST);
    let line = Gen::new(25).password_line();
    let dir = world.paths().log.parent().unwrap().to_path_buf();
    let png = dir.join("ocr-secret.png");
    render_png(&magick, &line, &png).unwrap_or_else(|e| panic!("could not render the image: {e}"));
    let data = base64(&fs::read(&png).unwrap());
    let body = serde_json::to_vec(&serde_json::json!({"messages": [{"role": "user", "content": [
        {"type": "text", "text": "what is in this picture?"},
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": data}},
    ]}]}))
    .unwrap();

    let resp = send(&world, &up, body);

    assert_eq!(resp.status, 200);
    let got = up.requests();
    assert_eq!(got.len(), 1);
    let sent: serde_json::Value = serde_json::from_slice(&got[0].body).unwrap();
    let blocks = sent["messages"][0]["content"].as_array().unwrap();
    assert!(
        !blocks.iter().any(|b| b["type"] == "image") && !contains(&got[0].body, data.as_bytes()),
        "the upstream got the image: nothing removed it"
    );
    assert_eq!(
        blocks.len(),
        2,
        "the content should be the text and the note: {blocks:?}"
    );
    assert_eq!(blocks[0]["text"], "what is in this picture?");
    assert_eq!(blocks[1]["type"], "text");
    // `password = <value>` is found by the password rule; the note lists the rule ids.
    assert_eq!(
        blocks[1]["text"],
        "[REDACTED: image removed by ai-dlp, it contained password-assignment]"
    );
}

#[test]
fn image_with_secret_is_removed_when_tesseract_present() {
    let kind = target_or_skip!();
    if let Err(why) = ocr_tools() {
        aidlp_e2e::target::skip(why);
        return;
    }
    image_with_secret_is_removed_run(kind);
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn image_with_secret_is_removed_when_tesseract_present_fails_without_addon() {
    if let Err(why) = ocr_tools() {
        aidlp_e2e::target::skip(why);
        return;
    }
    World::expect_fails_without_addon(
        "the upstream got the image",
        image_with_secret_is_removed_run,
    );
}

// ---- 0.6.0 bug: options change does not reach a body already scanned ----

/// An options change must apply to every body, a repeated one included. 0.6.0 keeps its
/// earlier result for a text it already scanned, so the same body stays redacted.
#[test]
fn options_change_applies_to_a_repeated_body() {
    let kind = target_or_skip!();
    if kind != TargetKind::Rust {
        aidlp_e2e::target::skip_expected(
            "0.6.0 bug: options change does not reach a body already scanned (result cache)",
        );
        return;
    }
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world, HOST);
    let email = Gen::new(23).email();
    let body = json_body(&format!("write to {email} please"));

    send(&world, &up, body.clone());
    assert!(
        !contains(&up.requests()[0].body, email.as_bytes()),
        "the upstream got the email: nothing redacted it"
    );

    rewrite(&world.paths().etc.join("options.conf"), "pii-email = off\n");

    // Bound: 10 s for the new options to be read.
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        send(&world, &up, body.clone());
        if up.requests().last().unwrap().body == body {
            break;
        }
        assert!(
            Instant::now() < end,
            "the repeated body stayed redacted after pii-email = off"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

// ---- 0.6.0 bug: domains.txt read in the middle of a write is kept ----

/// A domains.txt write that lands within the file system's timestamp granularity of the
/// read before it must still be read. 0.6.0 keys its re-read on the mtime alone, so a
/// truncate-then-write (an editor saving in place, `>`) caught between the two steps in one
/// tick leaves it with no domains until the next edit, and every listed body passes
/// unscanned. Here the tick is pinned: both writes get the same mtime.
#[test]
fn domains_rewrite_in_one_mtime_tick_is_read() {
    let kind = target_or_skip!();
    if kind != TargetKind::Rust {
        aidlp_e2e::target::skip_expected(
            "0.6.0 bug: a domains.txt rewrite within one mtime tick is not read again",
        );
        return;
    }
    let world = World::start(kind, WorldConfig::default());
    let up = upstream(&world, HOST);
    let file = world.paths().etc.join("domains.txt");
    let listed = fs::read_to_string(&file).unwrap();
    assert!(listed.lines().any(|l| l.trim() == "anthropic.com"));
    let tick = SystemTime::now() - Duration::from_secs(30);
    let pin = |path: &Path| {
        fs::File::options()
            .write(true)
            .open(path)
            .and_then(|f| f.set_modified(tick))
            .unwrap()
    };
    let trusting = [
        world.ca_pem().to_string(),
        world.upstream_ca().pem().to_string(),
    ];
    let request = |body: Vec<u8>| {
        world
            .client()
            .try_send_trusting(
                &trusting,
                Some(HOST),
                up.addr(),
                Req::post_json(HOST, "/v1/messages", body),
            )
            .expect("an answer")
    };

    // The truncated file, as the proxy would see it mid-write: nothing listed.
    fs::write(&file, "").unwrap();
    pin(&file);
    let resp = request(json_body("nothing secret"));
    assert_eq!(
        resp.peer_cert_issuer_cn,
        world.upstream_ca().cn(),
        "with nothing listed the connection is passed through"
    );

    // The rest of the write, in the same tick.
    fs::write(&file, &listed).unwrap();
    pin(&file);
    let key = Gen::new(24).aws_key();
    let resp = request(json_body(&format!("key {key} here")));
    assert_eq!(
        resp.peer_cert_issuer_cn,
        world.ca_cn(),
        "the rewritten domains.txt was not read: the listed host was passed through"
    );
    let got = up.requests();
    assert!(
        !contains(&got.last().unwrap().body, key.as_bytes()),
        "the key reached the upstream"
    );
}
