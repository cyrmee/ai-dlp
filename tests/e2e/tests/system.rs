//! The full tier: the installed package in a systemd container, with the real nftables
//! redirect, and requests sent as the ordinary accounts alice (who installed it) and bob.
//!
//! Run with tests/e2e/container/run.sh IMAGE PACKAGE (it builds the programs, sets up the
//! container and runs these with `--ignored --test-threads=1`). Elsewhere they are ignored,
//! and skip when run with `--ignored` outside the container. See `aidlp_e2e::system`.
//!
//! This tier covers what the explicit-proxy tier cannot: the proxy attributes a request to
//! the local account that opened it (through /proc/net/tcp), and keeps request details,
//! reveals values and learns secrets per account.

use aidlp_e2e::client::{Client, Req, Resp};
use aidlp_e2e::cmd::{compare_golden, normalize, CmdOut, ENGINE_LINES, PLATFORM_LINES, TEAM_LINES};
use aidlp_e2e::gen::Gen;
use aidlp_e2e::sse;
use aidlp_e2e::system::{
    root_ok, wait_for, SystemWorld, FIREWALL_UNIT, INSTALLER, LISTED, OPTIONS, OTHER, PROXY_UNIT,
    REQUESTS_DIR, UNLISTED, UPSTREAM, UPSTREAM_CA_CN,
};
use aidlp_e2e::system_or_skip;
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::upstream::{FakeUpstream, Recorded, Reply};
use std::path::Path;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(10);

fn json_body(text: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"messages": [{"role": "user", "content": text}]}))
        .unwrap()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn ok_json() -> Reply {
    Reply::Json(br#"{"ok":true}"#.to_vec())
}

/// Sends `text` in a JSON body to `host` as `user`; returns the answer and what the upstream
/// received for it (the request it got last).
fn post(
    sw: &SystemWorld,
    up: &FakeUpstream,
    user: &str,
    host: &str,
    text: &str,
) -> (Resp, Recorded) {
    let before = up.requests().len();
    let resp = sw.send_ok(
        user,
        host,
        Req::post_json(host, "/v1/messages", json_body(text)),
    );
    assert_eq!(resp.status, 200, "{host} as {user}");
    let got = up.requests();
    assert_eq!(got.len(), before + 1, "the upstream got one more request");
    (resp, got.last().unwrap().clone())
}

/// The events of one host, oldest first.
fn events_for(sw: &SystemWorld, host: &str) -> Vec<serde_json::Value> {
    sw.events()
        .into_iter()
        .filter(|e| e["host"] == host)
        .collect()
}

/// Waits for `n` events of the listed host (the proxy writes them after the response).
fn wait_events(sw: &SystemWorld, n: usize) -> Vec<serde_json::Value> {
    wait_for(&format!("{n} event(s) for {LISTED}"), WAIT, || {
        let e = events_for(sw, LISTED);
        (e.len() >= n).then_some(e)
    })
}

// ---- the redirect ----

/// Every account's HTTPS to a listed name goes through the proxy and is redacted; an unlisted
/// name passes through untouched (its own certificate, the body as sent). Root is exempt
/// (system updates keep working when the proxy is down), so root's request is not inspected.
#[test]
#[ignore = "full tier: tests/e2e/container/run.sh"]
fn system_redirect_redacts_listed_and_passes_unlisted() {
    let sw = system_or_skip!();
    let up = sw.upstream(ok_json());
    let mut gen = Gen::new(1001);
    let (k1, k2, k3, k4) = (gen.aws_key(), gen.aws_key(), gen.aws_key(), gen.aws_key());

    let (alice, got) = post(&sw, &up, INSTALLER, LISTED, &format!("alice key {k1} here"));
    assert_eq!(
        alice.peer_cert_issuer_cn,
        sw.ca_cn(),
        "alice: not intercepted"
    );
    assert!(
        !contains(&got.body, k1.as_bytes()),
        "the upstream got alice's key"
    );
    assert!(
        contains(&got.body, b"[REDACTED:"),
        "no marker in alice's request"
    );

    let (bob, got) = post(&sw, &up, OTHER, LISTED, &format!("bob key {k2} here"));
    assert_eq!(bob.peer_cert_issuer_cn, sw.ca_cn(), "bob: not intercepted");
    assert!(
        !contains(&got.body, k2.as_bytes()),
        "the upstream got bob's key"
    );
    assert!(
        contains(&got.body, b"[REDACTED:"),
        "no marker in bob's request"
    );

    let (unlisted, got) = post(&sw, &up, INSTALLER, UNLISTED, &format!("key {k3} here"));
    assert_eq!(
        unlisted.peer_cert_issuer_cn, UPSTREAM_CA_CN,
        "an unlisted name must keep its own certificate"
    );
    assert!(
        contains(&got.body, k3.as_bytes()),
        "an unlisted name's body must pass untouched"
    );

    // Root's traffic is not redirected: straight to the service, its own certificate.
    let roots = vec![sw.upstream_ca().pem()];
    let root = Client::direct(roots.clone())
        .try_send_trusting_within(
            WAIT,
            &roots,
            Some(LISTED),
            UPSTREAM,
            Req::post_json(LISTED, "/v1/messages", json_body(&format!("root {k4}"))),
        )
        .expect("root reaches the service directly");
    assert_eq!(root.peer_cert_issuer_cn, UPSTREAM_CA_CN, "root is exempt");
    assert!(contains(&up.requests().last().unwrap().body, k4.as_bytes()));

    // Two events, both redacted: the unlisted name and root's request leave none. Only the
    // installer's event names the app's port (the widget's "which app"), never bob's.
    let events = wait_events(&sw, 2);
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(
        events.iter().all(|e| e["action"] == "redacted"),
        "{events:?}"
    );
    assert!(events_for(&sw, UNLISTED).is_empty());
    assert_eq!(
        events[0]["port"], alice.local_port,
        "alice's event names her port"
    );
    assert!(
        events[1].get("port").is_none(),
        "bob's event names no port: {:?}",
        events[1]
    );
}

// ---- learning ----

/// A value a rule found in alice's request is redacted later in alice's requests wherever it
/// appears, by learning; in bob's requests it is not (learning is per account), until a rule
/// finds it in a request of bob's own.
#[test]
#[ignore = "full tier: tests/e2e/container/run.sh"]
fn system_learning_is_per_account() {
    let sw = system_or_skip!();
    let up = sw.upstream(ok_json());
    // A password with no rule of its own once it is bare: only PGPASSWORD='...' names it.
    let value = Gen::new(1101)
        .password_line()
        .split_once(" = ")
        .unwrap()
        .1
        .to_string();
    let control = Gen::new(1102)
        .password_line()
        .split_once(" = ")
        .unwrap()
        .1
        .to_string();
    let named = format!("run PGPASSWORD='{value}' psql");
    let bare = format!("the value is {value} ok");

    // Control: no rule redacts a bare value of this shape, for anyone.
    let (_, got) = post(
        &sw,
        &up,
        INSTALLER,
        LISTED,
        &format!("the value is {control} ok"),
    );
    assert!(
        contains(&got.body, control.as_bytes()),
        "control: a bare value is not redacted"
    );

    let (_, got) = post(&sw, &up, INSTALLER, LISTED, &named);
    assert!(
        !contains(&got.body, value.as_bytes()),
        "the rule missed alice's password"
    );
    let rule_marker = sse::first_marker(&got.body).expect("a marker");
    let (_, got) = post(&sw, &up, INSTALLER, LISTED, &bare);
    assert!(
        !contains(&got.body, value.as_bytes()),
        "the upstream got the key: alice's learned value was not redacted in her bare request"
    );
    assert_eq!(
        sse::first_marker(&got.body).as_deref(),
        Some(rule_marker.as_str())
    );

    // Bob, the same text: alice's learned values are not his.
    let (_, got) = post(&sw, &up, OTHER, LISTED, &bare);
    assert!(
        contains(&got.body, value.as_bytes()),
        "alice's learned value was redacted in bob's request (learning must be per account)"
    );
    // The rules apply to bob too, and then he has learned it as well.
    let (_, got) = post(&sw, &up, OTHER, LISTED, &named);
    assert!(
        !contains(&got.body, value.as_bytes()),
        "the rule missed bob's password"
    );
    let (_, got) = post(
        &sw,
        &up,
        OTHER,
        LISTED,
        &format!("bob: the value is {value}"),
    );
    assert!(
        !contains(&got.body, value.as_bytes()),
        "the upstream got the key: bob's learned value was not redacted"
    );
}

// ---- the commands ----

/// One golden for the whole session: each command, what it printed (stderr lines start with
/// "! ") and its exit code when not 0.
#[derive(Default)]
struct Transcript(String);

impl Transcript {
    fn record(&mut self, command: &str, out: &CmdOut) {
        self.0 += &format!("$ {command}\n");
        for line in out.stdout.lines() {
            self.0 += &format!("{line}\n");
        }
        for line in out.stderr.lines() {
            // systemctl's own messages quote paths differently from one systemd to the next.
            let line = if line.starts_with("Removed ") || line.starts_with("Created symlink ") {
                line.replace(['\'', '"'], "")
            } else {
                line.to_string()
            };
            self.0 += &format!("! {line}\n");
        }
        if out.code != 0 {
            self.0 += &format!("(exit {})\n", out.code);
        }
    }
}

/// Runs `ai-dlp <command>` as `user` (None: root, elevating with pkexec), records it, and
/// checks it succeeded.
fn ai_dlp(
    sw: &SystemWorld,
    t: &mut Transcript,
    user: Option<&str>,
    command: &str,
    stdin: &str,
) -> CmdOut {
    let args: Vec<&str> = command.split_whitespace().collect();
    let out = sw.ai_dlp(user, &args, stdin);
    let who = user.unwrap_or("root");
    t.record(&format!("ai-dlp {command}  # as {who}"), &out);
    assert_eq!(
        out.code, 0,
        "ai-dlp {command} as {who}: {}{}",
        out.stdout, out.stderr
    );
    out
}

/// Runs a scan setting command (`command`, which sets `key` to `value`) and checks it took:
/// options.conf holds the value and the next request is redacted; on python, the proxy
/// also logged `logged` for that request.
fn apply_setting(
    sw: &SystemWorld,
    t: &mut Transcript,
    gen: &mut Gen,
    up: &FakeUpstream,
    python: bool,
    &(command, key, value, logged): &(&str, &str, &str, &str),
) {
    let cursor = sw.journal_cursor();
    ai_dlp(sw, t, None, command, "");
    assert_eq!(
        option_value(key).as_deref(),
        Some(value),
        "{command}: options.conf"
    );
    let secret_key = gen.aws_key();
    let (_, got) = post(
        sw,
        up,
        INSTALLER,
        LISTED,
        &format!("{command} {secret_key}"),
    );
    assert!(
        !contains(&got.body, secret_key.as_bytes()),
        "{command}: the upstream got the key"
    );
    if python {
        let log = sw.journal_since(&cursor);
        assert!(
            log.lines().any(|l| l.contains(logged)),
            "{command}: no {logged:?} in what the proxy logged:\n{log}"
        );
    }
}

/// The last value options.conf gives `key`, if any.
fn option_value(key: &str) -> Option<String> {
    let text = std::fs::read_to_string(OPTIONS).expect("options.conf");
    text.lines()
        .rev()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim().to_string())
}

/// Each command, then its effect on the next request (or on what the proxy logs for it).
///
/// `pii email off`, `on`, `off`, `workers`, `engine`, `scan-memory`, `add-secrets`, `allow`
/// and `reveal` run as root, as `podman exec` is: `ai-dlp` elevates with pkexec (no terminal),
/// which lets root through without asking. `status`, `pii` and `doctor` run as alice.
#[test]
#[ignore = "full tier: tests/e2e/container/run.sh"]
fn system_commands() {
    let sw = system_or_skip!();
    let kind = sw.kind();
    let mut t = Transcript::default();
    let mut gen = Gen::new(1201);
    let pid = sw.proxy_pid();
    let restarts = sw.proxy_restarts();
    let up = sw.upstream(ok_json());

    let status = ai_dlp(&sw, &mut t, Some(INSTALLER), "status", "");
    assert!(
        status.stdout.contains("routing:  active"),
        "{}",
        status.stdout
    );
    // The goldens mask the ai-dlp version: the python target must be 0.6.0.
    if kind == TargetKind::Python {
        assert!(
            status.stdout.contains("\nversion:  0.6.0\n"),
            "{}",
            status.stdout
        );
    }

    // off: routing stops; the next request goes out unscanned, with the service's own certificate.
    ai_dlp(&sw, &mut t, None, "off", "");
    assert!(!sw.unit_active(FIREWALL_UNIT));
    let key = gen.aws_key();
    let (resp, got) = post(&sw, &up, INSTALLER, LISTED, &format!("key {key}"));
    assert_eq!(
        resp.peer_cert_issuer_cn, UPSTREAM_CA_CN,
        "off: not intercepted"
    );
    assert!(
        contains(&got.body, key.as_bytes()),
        "off: the body goes out as sent"
    );

    // on: inspected again.
    ai_dlp(&sw, &mut t, None, "on", "");
    assert!(sw.unit_active(FIREWALL_UNIT) && sw.unit_active(PROXY_UNIT));
    let key = gen.aws_key();
    let (resp, got) = post(&sw, &up, INSTALLER, LISTED, &format!("key {key}"));
    assert_eq!(resp.peer_cert_issuer_cn, sw.ca_cn(), "on: intercepted");
    assert!(
        !contains(&got.body, key.as_bytes()),
        "on: the upstream got the key"
    );

    // pii email off: a (new) email address passes; on again: redacted.
    ai_dlp(&sw, &mut t, Some(INSTALLER), "pii", "");
    let email = gen.email();
    let (_, got) = post(&sw, &up, INSTALLER, LISTED, &format!("mail {email}"));
    assert!(
        !contains(&got.body, email.as_bytes()),
        "control: an email is redacted by default"
    );
    ai_dlp(&sw, &mut t, None, "pii email off", "");
    let email = gen.email();
    let (_, got) = post(&sw, &up, INSTALLER, LISTED, &format!("mail {email}"));
    assert!(
        contains(&got.body, email.as_bytes()),
        "pii email off: the email passes"
    );
    ai_dlp(&sw, &mut t, None, "pii email on", "");
    let email = gen.email();
    let (_, got) = post(&sw, &up, INSTALLER, LISTED, &format!("mail {email}"));
    assert!(
        !contains(&got.body, email.as_bytes()),
        "pii email on: redacted again"
    );

    // workers, engine, scan-memory: on every target each command succeeds, options.conf holds
    // the new value and the next request is still redacted. The design keeps all three
    // subcommands (one engine in the Rust version, which `ai-dlp engine` reports; scan-workers
    // is the most scan threads). What the proxy logs at the next request is 0.6.0's own
    // wording (its worker processes and its Rust engine), so it is checked on python only.
    let python = kind == TargetKind::Python;
    let settings = [
        // workers 1 first, so that workers 2 is a change the proxy acts on.
        (
            "workers 1",
            "scan-workers",
            "1",
            "ai-dlp: scanning with 1 worker process(es)",
        ),
        (
            "workers 2",
            "scan-workers",
            "2",
            "ai-dlp: scanning with 2 worker process(es)",
        ),
        // 2 threads: workers 2.
        (
            "engine rust",
            "scan-engine",
            "rust",
            "ai-dlp: scanning with the Rust engine (up to 2 threads, ",
        ),
        (
            "scan-memory 512M",
            "scan-memory",
            "512M",
            "ai-dlp: Rust engine limits: up to 2 threads, 512 MB for scans in progress",
        ),
        // The Python engine again, with its 2 worker processes.
        (
            "engine auto",
            "scan-engine",
            "auto",
            "ai-dlp: scanning with 2 worker process(es)",
        ),
    ];
    for setting in &settings[..2] {
        apply_setting(&sw, &mut t, &mut gen, &up, python, setting);
    }
    ai_dlp(&sw, &mut t, Some(INSTALLER), "workers", "");
    for setting in &settings[2..] {
        apply_setting(&sw, &mut t, &mut gen, &up, python, setting);
    }

    // add-secrets from a pipe: a value no rule finds is redacted from the next request on.
    let secret = format!("zx{}", gen.random_word(14));
    let (_, got) = post(&sw, &up, INSTALLER, LISTED, &format!("word {secret} end"));
    assert!(
        contains(&got.body, secret.as_bytes()),
        "control: no rule finds the value"
    );
    ai_dlp(&sw, &mut t, None, "add-secrets", &format!("{secret}\n"));
    let (_, got) = post(&sw, &up, INSTALLER, LISTED, &format!("listed {secret} now"));
    assert!(
        !contains(&got.body, secret.as_bytes()),
        "add-secrets: the upstream got the listed value"
    );
    assert!(
        contains(&got.body, b"[REDACTED:known-secret"),
        "add-secrets: no known-secret marker"
    );

    // allow from a pipe: a key the rules find passes from the next request on.
    let allowed = gen.aws_key();
    let (_, got) = post(&sw, &up, OTHER, LISTED, &format!("allow me {allowed}"));
    assert!(
        !contains(&got.body, allowed.as_bytes()),
        "control: the key is redacted"
    );
    ai_dlp(&sw, &mut t, None, "allow", &format!("{allowed}\n"));
    let (_, got) = post(&sw, &up, OTHER, LISTED, &format!("allowed now {allowed}"));
    assert!(
        contains(&got.body, allowed.as_bytes()),
        "allow: the allowed value was redacted"
    );

    // reveal on: a marker in a tool call of a (JSON) answer to alice is filled; off: not.
    let line = gen.password_line();
    let value = line.split_once(" = ").unwrap().1.to_string();
    let (_, got) = post(&sw, &up, INSTALLER, LISTED, &format!("config:\n{line}\n"));
    let marker = sse::first_marker(&got.body).expect("a marker for the password");
    drop(up);
    let answer = serde_json::json!({"content": [
        {"type": "text", "text": format!("I wrote {marker}")},
        {"type": "tool_use", "id": "toolu_1", "name": "write", "input": {"line": marker}},
    ]});
    let up = sw.upstream(Reply::Json(serde_json::to_vec(&answer).unwrap()));
    let tool_line = |resp: &Resp| -> (String, String) {
        let doc: serde_json::Value = serde_json::from_slice(&resp.body).expect("a JSON answer");
        (
            doc["content"][1]["input"]["line"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            doc["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        )
    };
    for (setting, filled) in [("on", true), ("off", false)] {
        ai_dlp(&sw, &mut t, None, &format!("reveal {setting}"), "");
        let shown = ai_dlp(&sw, &mut t, Some(INSTALLER), "status", "");
        assert!(
            shown.stdout.contains(&format!("reveal:   {setting}")),
            "{}",
            shown.stdout
        );
        let (resp, _) = post(&sw, &up, INSTALLER, LISTED, &format!("go {setting}"));
        let (tool, text) = tool_line(&resp);
        let want = if filled { &value } else { &marker };
        assert_eq!(&tool, want, "reveal {setting}: the tool call's line");
        assert_eq!(
            text,
            format!("I wrote {marker}"),
            "reveal {setting}: text is never filled"
        );
    }

    // doctor (alice, with its live test): on this container every line is deterministic,
    // the ones the unprivileged tier leaves out as host lines included.
    let doctor = sw.ai_dlp(Some(INSTALLER), &["doctor"], "");
    assert_eq!(doctor.stderr, "");
    for line in [
        "  PASS  NODE_EXTRA_CA_CERTS set in /etc/environment",
        "  PASS  CA trusted system-wide",
        "  PASS  gitleaks ",
        "  PASS  proxy service running",
        "  PASS  routing on",
        "  PASS  live test: fake secrets sent to api.anthropic.com came back redacted",
    ] {
        assert!(
            doctor.stdout.lines().any(|l| l.starts_with(line)),
            "doctor: no {line:?}:\n{}",
            doctor.stdout
        );
    }
    assert!(
        doctor.stdout.ends_with("No problems found.\n"),
        "{}",
        doctor.stdout
    );
    assert_eq!(doctor.code, 0, "{}", doctor.stdout);
    if kind == TargetKind::Python {
        assert!(
            doctor
                .stdout
                .starts_with("  PASS  ai-dlp 0.6.0 on linux, Python "),
            "{}",
            doctor.stdout
        );
    }
    let no_world = Path::new("/nonexistent-world");
    compare_golden(
        kind,
        "system-doctor",
        &normalize(&doctor.stdout, no_world),
        &[ENGINE_LINES, PLATFORM_LINES, TEAM_LINES].concat(),
    );

    // No command made the proxy crash or restart.
    assert_eq!(
        (sw.proxy_pid(), sw.proxy_restarts()),
        (pid, restarts),
        "the proxy restarted"
    );

    // The design keeps workers, engine and scan-memory, but their report lines may differ in
    // the Rust version (one engine; scan-workers is the most scan threads): the lines that
    // name a scan setting, as set-option and `ai-dlp workers` print them.
    // `ai-dlp off` ends with a line of its own there: what routing is.
    const ALLOWED_DIFFS: &[&str] = &[
        "scan-workers = ",
        "scan-engine = ",
        "scan-memory = ",
        "Routing is off: ",
    ];
    compare_golden(
        kind,
        "system-commands",
        &normalize(&t.0, no_world),
        ALLOWED_DIFFS,
    );
}

// ---- a proxy that dies ----

/// The proxy is killed (SIGKILL) while alice's request is still arriving. Nothing reaches the
/// upstream unredacted, systemd starts the proxy again within 5 s, and the next request is
/// redacted. While it is down, connections are refused (the redirect has nowhere to go).
#[test]
#[ignore = "full tier: tests/e2e/container/run.sh"]
fn system_proxy_restart_keeps_traffic_safe() {
    let sw = system_or_skip!();
    let up = sw.upstream(ok_json());
    let key = Gen::new(1301).aws_key();
    // About 6 KB in 60 pieces, 50 ms apart: 3 s to arrive. The key is in the first piece and
    // the last.
    let mut text = format!("first {key} ");
    while text.len() < 5900 {
        text.push_str("filler text that carries no secret. ");
    }
    text.push_str(&format!(" last {key}"));
    let body = json_body(&text);
    let cuts: Vec<usize> = (1..60).map(|i| i * body.len() / 60).collect();
    let req = Req::post_json(LISTED, "/v1/messages", body).split_at(&cuts);
    let old = sw.proxy_pid();
    assert_ne!(old, 0);

    let pending = sw.spawn_send(INSTALLER, LISTED, req);
    std::thread::sleep(Duration::from_secs(1));
    root_ok(&format!("systemctl kill -s KILL {PROXY_UNIT}"));
    let killed = Instant::now();

    // systemd starts it again (Restart=always, RestartSec=1), within 5 s of the kill. Polled
    // from the moment of the kill, while the killed request's client is still waiting.
    let restarted = wait_for(
        "systemd to restart the proxy",
        Duration::from_secs(10),
        || {
            let pid = sw.proxy_pid();
            (pid != 0 && pid != old && sw.unit_active(PROXY_UNIT)).then(|| killed.elapsed())
        },
    );
    assert!(
        restarted <= Duration::from_secs(5),
        "systemd restarted the proxy {restarted:?} after the kill (more than 5 s)"
    );
    // The killed request fails: an answer would mean the kill missed it.
    let outcome = pending.wait();
    assert!(
        outcome.is_err(),
        "the killed request got an answer: the kill did not hit it mid-request ({:?})",
        outcome.map(|r| r.status)
    );
    eprintln!("restarted {restarted:?} after the kill; the client got {outcome:?}");

    // The next request is redacted (retried while the proxy is not listening yet).
    let next = Gen::new(1302).aws_key();
    let resp = wait_for(
        "a request through the restarted proxy",
        Duration::from_secs(30),
        || {
            sw.send(
                INSTALLER,
                LISTED,
                Req::post_json(LISTED, "/v1/messages", json_body(&format!("next {next}"))),
            )
            .ok()
        },
    );
    eprintln!(
        "first request through the restarted proxy after {:?}",
        killed.elapsed()
    );
    assert_eq!(resp.status, 200);
    assert_eq!(resp.peer_cert_issuer_cn, sw.ca_cn());

    // Every body the upstream saw, cut off or not: no key in any of them.
    let all = up.requests_as_received();
    for r in &all {
        assert!(
            !contains(&r.body, key.as_bytes()),
            "the upstream got the key of the killed request"
        );
        assert!(
            !contains(&r.body, next.as_bytes()),
            "the upstream got the key of the next request"
        );
    }
    assert!(
        all.iter().any(|r| contains(&r.body, b"next [REDACTED:")),
        "the next request did not arrive redacted"
    );
}

// ---- reveal (moved here from tests/ws_reveal.rs: it needs a known account) ----

/// Sends a request holding a password line as `user` and returns (the marker the upstream got
/// in its place, the password).
fn marker_for(sw: &SystemWorld, user: &str, seed: u64) -> (String, String) {
    let up = sw.upstream(ok_json());
    let line = Gen::new(seed).password_line();
    let value = line.split_once(" = ").unwrap().1.to_string();
    let (_, got) = post(sw, &up, user, LISTED, &format!("config:\n{line}\n"));
    assert!(
        !contains(&got.body, value.as_bytes()),
        "the upstream got the password"
    );
    (
        sse::first_marker(&got.body).expect("a marker in the upstream body"),
        value,
    )
}

/// What `user` reads from the stream the upstream sends for `marker`: (tool input, text).
fn streamed(sw: &SystemWorld, user: &str, marker: &str) -> (String, String) {
    let up = sw.upstream(Reply::Sse {
        chunks: sse::stream_with(marker),
        gap: Duration::from_millis(20),
    });
    let resp = sw.send_ok(
        user,
        LISTED,
        Req::post_json(LISTED, "/v1/messages", br#"{"messages":[]}"#.to_vec()),
    );
    assert_eq!(resp.status, 200);
    drop(up);
    sse::tool_input_and_text(&resp.body)
}

/// Reveal on: a marker in a streamed tool call (its input cut across two deltas) is filled
/// with alice's value, and an event records it. Bob's markers are never filled: reveal works
/// for the installer's account only.
#[test]
#[ignore = "full tier: tests/e2e/container/run.sh"]
fn reveal_fills_marker_in_streamed_tool_call() {
    let sw = system_or_skip!();
    let set = sw.ai_dlp(None, &["reveal", "on"], "");
    assert_eq!(set.code, 0, "{}{}", set.stdout, set.stderr);
    let (marker, value) = marker_for(&sw, INSTALLER, 1401);

    let (tool, _) = streamed(&sw, INSTALLER, &marker);
    assert_eq!(
        tool,
        format!("{{\"line\":\"{value}\"}}"),
        "the tool input is not filled"
    );
    let reveal = wait_for("a REVEAL event", WAIT, || {
        sw.events().into_iter().find(|e| e["method"] == "REVEAL")
    });
    assert_eq!(reveal["action"], "allowed");
    assert_eq!(reveal["host"], LISTED);
    assert_eq!(
        reveal["notes"][0],
        "reveal: filled 1 redacted value(s) into tool calls the model wrote"
    );

    // Bob: his own marker, in the same kind of stream, stays a marker.
    let (bob_marker, _) = marker_for(&sw, OTHER, 1402);
    let (tool, _) = streamed(&sw, OTHER, &bob_marker);
    assert_eq!(
        tool,
        format!("{{\"line\":\"{bob_marker}\"}}"),
        "bob's marker was filled"
    );
    // And alice's marker in a stream to bob neither.
    let (tool, _) = streamed(&sw, OTHER, &marker);
    assert_eq!(
        tool,
        format!("{{\"line\":\"{marker}\"}}"),
        "alice's marker was filled for bob"
    );
    let reveals = sw
        .events()
        .into_iter()
        .filter(|e| e["method"] == "REVEAL")
        .count();
    assert_eq!(reveals, 1, "only alice's stream was filled");
}

/// Reveal on: the same marker in a text block of the stream stays a marker, byte for byte,
/// while the tool call in the same stream is filled.
#[test]
#[ignore = "full tier: tests/e2e/container/run.sh"]
fn reveal_never_fills_text_blocks() {
    let sw = system_or_skip!();
    let set = sw.ai_dlp(None, &["reveal", "on"], "");
    assert_eq!(set.code, 0, "{}{}", set.stdout, set.stderr);
    let (marker, value) = marker_for(&sw, INSTALLER, 1501);

    let (tool, text) = streamed(&sw, INSTALLER, &marker);
    assert_eq!(
        text,
        format!("the value is {marker} ok"),
        "the text block was changed"
    );
    assert!(!text.contains(&value));
    assert_eq!(
        tool,
        format!("{{\"line\":\"{value}\"}}"),
        "control: the tool call is filled"
    );
}

// ---- the request store (moved here from tests/records.rs: it needs a known account) ----

/// The newest stored request is the body the upstream received (redacted), with headers
/// filtered as 0.6.0 does: values only for harmless headers (listed secrets in them
/// redacted), every other header `[hidden]`. Only alice's requests are stored, readable by her
/// and not by bob.
#[test]
#[ignore = "full tier: tests/e2e/container/run.sh"]
fn request_store_keeps_redacted_body() {
    let sw = system_or_skip!();
    let up = sw.upstream(ok_json());
    let mut gen = Gen::new(1601);
    let (key, token, api_key) = (gen.aws_key(), gen.github_token(), gen.aws_key());
    let listed = format!("zx{}", gen.random_word(14));
    sw.set_secrets(std::slice::from_ref(&listed));
    let req = Req::post_json(
        LISTED,
        "/v1/messages",
        json_body(&format!("key {key} here")),
    )
    .with_header("authorization", &format!("Bearer {token}"))
    .with_header("x-api-key", &api_key)
    .with_header("anthropic-version", "2023-06-01")
    .with_header("user-agent", &format!("e2e/1.0 {listed}"));

    let resp = sw.send_ok(INSTALLER, LISTED, req);
    assert_eq!(resp.status, 200);
    let sent = up.requests().last().unwrap().clone();
    assert!(
        !contains(&sent.body, key.as_bytes()),
        "the upstream got the key"
    );

    let events = wait_events(&sw, 1);
    let stored = sw.stored_requests();
    assert_eq!(stored.len(), 1, "alice's request is stored");
    let (file, rec) = &stored[0];
    assert_eq!(
        rec["id"], events[0]["id"],
        "the event names the stored request"
    );
    assert_eq!(format!("{}.json", rec["id"].as_str().unwrap()), *file);
    assert_eq!(events[0]["port"], resp.local_port);
    assert_eq!(
        (&rec["method"], &rec["host"], &rec["path"]),
        (&"POST".into(), &LISTED.into(), &"/v1/messages".into())
    );
    assert_eq!(rec["truncated"], false);
    // The body as the upstream received it (stored pretty-printed).
    let stored_body: serde_json::Value =
        serde_json::from_str(rec["body"].as_str().expect("a text body")).expect("JSON body");
    let sent_body: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
    assert_eq!(
        stored_body, sent_body,
        "the stored body is not what the upstream received"
    );
    let marker = sse::first_marker(&sent.body).expect("a marker");
    let redactions = rec["redactions"].as_array().expect("redactions");
    assert_eq!(redactions.len(), 1, "{redactions:?}");
    assert_eq!(redactions[0]["marker"], marker.as_str());
    assert!(redactions[0]["fp"].as_str().is_some_and(|f| f.len() == 64));
    // Headers: harmless ones with their values, listed secrets in them redacted, the rest hidden.
    let header = |name: &str| -> String {
        rec["headers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h[0].as_str().is_some_and(|n| n.eq_ignore_ascii_case(name)))
            .and_then(|h| h[1].as_str())
            .unwrap_or_else(|| panic!("no {name} header stored: {}", rec["headers"]))
            .to_string()
    };
    assert_eq!(header("authorization"), "[hidden]");
    assert_eq!(header("x-api-key"), "[hidden]");
    assert_eq!(header("content-type"), "application/json");
    assert_eq!(header("anthropic-version"), "2023-06-01");
    assert_eq!(header("host"), LISTED);
    assert_eq!(header("user-agent"), "e2e/1.0 [REDACTED:known-secret]");
    let text = serde_json::to_string(rec).unwrap();
    for value in [&key, &token, &api_key, &listed] {
        assert!(
            !text.contains(value.as_str()),
            "the stored request holds a secret"
        );
    }
    // Readable by alice, not by bob.
    let path = Path::new(REQUESTS_DIR).join(file).display().to_string();
    assert!(
        sw.can_read(INSTALLER, &path),
        "alice cannot read her stored request"
    );
    assert!(
        !sw.can_read(OTHER, &path),
        "bob can read alice's stored request"
    );

    // Bob's request: redacted, recorded, never stored, and his event names no port or id.
    let (_, got) = post(&sw, &up, OTHER, LISTED, &format!("bob {}", gen.aws_key()));
    assert!(contains(&got.body, b"[REDACTED:"));
    let events = wait_events(&sw, 2);
    assert_eq!(sw.stored_requests().len(), 1, "bob's request was stored");
    assert!(
        events[1].get("id").is_none() && events[1].get("port").is_none(),
        "{:?}",
        events[1]
    );
}
