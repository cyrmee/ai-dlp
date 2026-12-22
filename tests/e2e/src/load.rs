//! Traffic that runs beside a full-tier test, in the Arch container (run-arch.sh):
//! - [`traffic`] (`e2e-helper traffic FILE`): one request after another with a new key in
//!   each, and what became of each, through a crash, a restart or a reboot;
//! - [`soak`] (`e2e-helper soak SECONDS PNG...`): mixed traffic for a long run by hand, with
//!   the proxy's memory and open files (`run-arch.sh soak`).

use crate::client::{Client, Req, Resp, WsMsg};
use crate::gen::Gen;
use crate::system::{
    load_upstream_ca, root_ok, unit_property, CA_PEM, E2E_DIR, LISTED, PROXY_UNIT, UNLISTED,
    UPSTREAM, UPSTREAM_CA_CN,
};
use crate::upstream::{FakeUpstream, Reply};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// What starts each text [`traffic`] sends: none may ever arrive at the service.
pub const TRAFFIC_MARK: &str = "traffic key ";
/// Where [`soak`]'s WebSocket service listens.
const WEBSOCKETS: &str = "203.0.113.11:443";

fn now_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.expect("after 1970").as_millis() as u64
}

fn new_key() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    Gen::new((now_ms() << 10) + NEXT.fetch_add(1, Relaxed)).aws_key()
}

/// The ai-dlp CA and the fake service's: a request past the proxy arrives, and shows.
fn roots() -> Vec<String> {
    [CA_PEM.to_string(), format!("{E2E_DIR}/upstream-ca.pem")]
        .iter()
        .filter_map(|file| std::fs::read_to_string(file).ok())
        .collect()
}

fn json(text: &str) -> Vec<u8> {
    let body = serde_json::json!({"messages": [{"role": "user", "content": text}]});
    body.to_string().into_bytes()
}

fn redacted(body: &[u8], key: &str) -> bool {
    let text = String::from_utf8_lossy(body);
    text.contains("[REDACTED:") && !text.contains(key)
}

/// Until killed: a request to a listed name every 50 ms, which the proxy answers itself
/// (`x-ai-dlp-echo`). A line of `file` for each, `MS OUTCOME`, where MS is when it was sent:
/// `redacted`; `direct`, when the service answered; `failed`; `changed`, anything else.
pub fn traffic(file: &str) -> ! {
    let mut log = std::fs::File::options()
        .create(true)
        .append(true)
        .open(file)
        .unwrap_or_else(|e| panic!("{file}: {e}"));
    loop {
        let (key, at, roots) = (new_key(), now_ms(), roots());
        let body = json(&format!("{TRAFFIC_MARK}{key}"));
        let req = Req::post_json(LISTED, "/v1/messages", body).with_header("x-ai-dlp-echo", "1");
        let client = Client::direct(roots.clone());
        let patience = Duration::from_secs(5);
        let outcome =
            match client.try_send_trusting_within(patience, &roots, Some(LISTED), UPSTREAM, req) {
                Err(_) => "failed",
                Ok(resp) if resp.peer_cert_issuer_cn == UPSTREAM_CA_CN => "direct",
                Ok(resp) if redacted(&resp.body, &key) => "redacted",
                Ok(_) => "changed",
            };
        writeln!(log, "{at} {outcome}").expect("the traffic file");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One line of numbers about the running proxy.
fn sample(started: Instant, state: &str) {
    let pid = unit_property(PROXY_UNIT, "MainPID");
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let number = |text: &str, name: &str| -> u64 {
        text.lines()
            .find_map(|l| {
                l.strip_prefix(name)?
                    .split_whitespace()
                    .next()?
                    .parse()
                    .ok()
            })
            .unwrap_or(0)
    };
    let group = "/sys/fs/cgroup/system.slice/ai-dlp-proxy.service";
    let stat = std::fs::read_to_string(format!("{group}/memory.stat")).unwrap_or_default();
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).map_or(0, |d| d.count());
    println!(
        "{}\t{state}\t{}\t{}\t{fds}\t{}\t{pid}",
        started.elapsed().as_secs(),
        number(&status, "VmRSS:") >> 10,
        number(&stat, "anon ") >> 20,
        number(&status, "Threads:"),
    );
}

/// Mixed traffic for `seconds`, from this account through the redirect: small requests,
/// bodies of 1 to 20 MB, WebSockets, images, and an unlisted site. The fake services run in
/// this process, so it must be root, with root's traffic routed too, and the proxy must trust
/// the fake service's CA (`run-arch.sh soak` sees to both). Every 10 s prints the proxy's memory and open files; at the
/// end, after two minutes' rest, the totals. Panics when a key got through.
pub fn soak(seconds: &str, images: &[&str]) {
    let time = Duration::from_secs(seconds.parse().expect("SECONDS"));
    let sockets: SocketAddr = WEBSOCKETS.parse().expect("an address");
    root_ok("ip addr replace 203.0.113.11/32 dev lo; systemctl stop e2e-upstream");
    let ca = load_upstream_ca();
    // The service writes what it gets into a pipe, and a thread looks for keys in it.
    let (mut arrives, log) = std::io::pipe().expect("a pipe");
    let log = std::fs::File::from(std::os::fd::OwnedFd::from(log));
    let names = [LISTED, UNLISTED];
    let reply = Reply::Json(br#"{"ok":true}"#.to_vec());
    let _http = FakeUpstream::start_logged(UPSTREAM, &names, &ca, reply, log);
    let _ws = FakeUpstream::start_at(sockets, &names, &ca, Reply::WsEcho);
    // Keys that got through, each with the text before it.
    let leaked: Arc<Mutex<Vec<String>>> = Arc::default();
    let found = leaked.clone();
    std::thread::spawn(move || {
        const KEY: usize = 20;
        let (mut data, mut kept) = (vec![0; 1 << 20], Vec::new());
        while let Ok(n @ 1..) = arrives.read(&mut data) {
            let new_from = kept.len().saturating_sub(KEY - 1);
            kept.extend_from_slice(&data[..n]);
            for (at, w) in kept.windows(KEY).enumerate().skip(new_from) {
                let whole = |b: &u8| b.is_ascii_uppercase() || b.is_ascii_digit();
                if w.starts_with(b"AKIA") && w.iter().all(whole) {
                    let around = &kept[at.saturating_sub(30)..at + KEY];
                    let text = String::from_utf8_lossy(around).into_owned();
                    found.lock().unwrap().push(format!("arrived: {text:?}"));
                }
            }
            kept.drain(..kept.len().saturating_sub(30 + KEY));
        }
    });

    let images: Vec<String> = images
        .iter()
        .map(|file| base64(&std::fs::read(file).unwrap_or_else(|e| panic!("{file}: {e}"))))
        .collect();
    let words = Gen::new(77).random_word(1 << 20);
    let filler = |bytes: usize| -> String {
        let line = |i: usize| &words[(i * 61) % (words.len() - 60)..][..60];
        (0..bytes / 61).flat_map(|i| [line(i), " "]).collect()
    };
    let stop = AtomicBool::new(false);
    let counts = ["small", "large", "websocket", "image", "unlisted", "failed"]
        .map(|name| (name, AtomicU64::new(0)));
    let count = |name: &str| {
        let (_, n) = counts.iter().find(|(is, _)| *is == name).expect("a count");
        n.fetch_add(1, Relaxed);
    };
    let send =
        |kind: &str, name: &str, body: Vec<u8>| {
            let roots = roots();
            let req = Req::post_json(name, "/v1/messages", body);
            let patience = Duration::from_secs(120);
            let answer: Result<Resp, String> = Client::direct(roots.clone())
                .try_send_trusting_within(patience, &roots, Some(name), UPSTREAM, req);
            match answer {
                Ok(resp) if resp.status == 200 => count(kind),
                other => {
                    eprintln!("{kind}: {:?}", other.map(|r| r.status));
                    count("failed");
                }
            }
        };
    // AIDLP_E2E_SOAK=KIND,...: those kinds only, to find what makes the memory grow.
    let kinds = std::env::var("AIDLP_E2E_SOAK").unwrap_or_default();
    let on = |kind: &str| kinds.is_empty() || kinds.split(',').any(|k| k == kind);
    let started = Instant::now();
    println!("seconds\tstate\trss_mb\tanon_mb\tfds\tthreads\tpid");
    sample(started, "start");
    std::thread::scope(|threads| {
        for _ in 0..4 {
            threads.spawn(|| {
                while on("small") && !stop.load(Relaxed) {
                    let text = format!("small soak {} {}", new_key(), filler(2000));
                    send("small", LISTED, json(&text));
                    std::thread::sleep(Duration::from_millis(200));
                }
            });
        }
        threads.spawn(|| {
            for megabytes in [1, 5, 2, 20, 8].iter().cycle() {
                if !on("large") || stop.load(Relaxed) {
                    return;
                }
                let text = format!("{} large soak {}", filler(megabytes * 1_000_000), new_key());
                send("large", LISTED, json(&text));
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        threads.spawn(|| {
            while on("websocket") && !stop.load(Relaxed) {
                let mut ws = Client::direct(roots()).websocket(LISTED, sockets, "/v1/live");
                for _ in 0..10 {
                    let key = new_key();
                    ws.send_text(&format!("soak {key} {}", filler(5000)));
                    ws.send_binary(filler(100_000).as_bytes());
                    for _ in 0..2 {
                        match ws.recv(Duration::from_secs(60)) {
                            Some(WsMsg::Text(text)) => {
                                if !redacted(text.as_bytes(), &key) {
                                    let start: String = text.chars().take(80).collect();
                                    let what = format!("websocket: {key} in {start:?}");
                                    leaked.lock().unwrap().push(what);
                                }
                            }
                            Some(WsMsg::Binary(_)) => {}
                            None => count("failed"),
                        }
                    }
                }
                count("websocket");
                std::thread::sleep(Duration::from_millis(500));
            }
        });
        threads.spawn(|| {
            for data in images.iter().cycle() {
                if !on("image") || stop.load(Relaxed) {
                    return;
                }
                let source =
                    serde_json::json!({"type": "base64", "media_type": "image/png", "data": data});
                // Another key each time: the same body would not be new to the proxy.
                let body = serde_json::json!({"messages": [{"role": "user", "content": [
                    {"type": "text", "text": format!("image soak {}", new_key())},
                    {"type": "image", "source": source},
                ]}]});
                send("image", LISTED, body.to_string().into_bytes());
                std::thread::sleep(Duration::from_secs(2));
            }
        });
        threads.spawn(|| {
            while on("unlisted") && !stop.load(Relaxed) {
                send("unlisted", UNLISTED, json(&filler(1_000_000)));
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        while started.elapsed() < time {
            std::thread::sleep(Duration::from_secs(10));
            sample(started, "load");
        }
        stop.store(true, Relaxed);
    });
    sample(started, "stopped");
    for _ in 0..2 {
        std::thread::sleep(Duration::from_secs(60));
        sample(started, "rest");
    }
    for (name, n) in &counts {
        println!("{name}: {}", n.load(Relaxed));
    }
    for name in ["MemoryPeak", "NRestarts"] {
        println!("{name}: {}", unit_property(PROXY_UNIT, name));
    }
    let leaked = leaked.lock().unwrap();
    assert!(leaked.is_empty(), "keys got through: {leaked:#?}");
}

/// Standard base64, padded.
pub fn base64(data: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let n = byte(0) << 16 | byte(1) << 8 | byte(2);
        for i in 0..4 {
            let digit = DIGITS[(n >> (18 - 6 * i) & 63) as usize];
            out.push(if i <= chunk.len() { digit.into() } else { '=' });
        }
    }
    out
}
