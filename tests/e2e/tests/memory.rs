//! What the proxy holds under load and at rest, and what a request costs. Only measurements, run by
//! hand: `cargo test --release --test memory -- --ignored --nocapture`.

use aidlp_e2e::client::{Req, Version};
use aidlp_e2e::gen::Gen;
use aidlp_e2e::world::{World, WorldConfig};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const HOST: &str = "api.anthropic.com";
/// The most it may hold after a minute without a request.
const AT_REST_MIB: u64 = 200;

fn rss_mib(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("the proxy runs");
    let line = status.lines().find(|l| l.starts_with("VmRSS:"));
    let kib = line.and_then(|l| l.split_whitespace().nth(1));
    kib.expect("VmRSS").parse::<u64>().expect("a number") >> 10
}

/// Six conversations that grow to some megabytes and start again, a new key in every turn.
#[test]
#[ignore = "two minutes of load"]
fn memory_comes_back_after_load() {
    let world = World::start(WorldConfig::default());
    let pid = world.proxy_pid();
    let nowhere = "127.0.0.1:9".parse().unwrap();
    println!("start: {} MiB", rss_mib(pid));
    let end = Instant::now() + Duration::from_secs(45);
    let sent = AtomicUsize::new(0);
    std::thread::scope(|threads| {
        for n in 0..6u64 {
            let (world, sent) = (&world, &sent);
            threads.spawn(move || {
                let mut gen = Gen::new(100 + n);
                let mut turns: Vec<serde_json::Value> = Vec::new();
                let mut size = 0;
                let mut line = n as usize;
                while Instant::now() < end {
                    if size > (1 + n as usize) << 20 {
                        (turns, size) = (Vec::new(), 0);
                    }
                    let mut text = format!("the key is {} now\n", gen.aws_key());
                    while text.len() < 150_000 {
                        line += 1;
                        text += &format!("    let value_{line} = compute(row[{line}], other);\n");
                    }
                    size += text.len();
                    turns.push(serde_json::json!({"role": "user", "content": text}));
                    let body = serde_json::to_vec(&serde_json::json!({"messages": turns})).unwrap();
                    let req = Req::post_json(HOST, "/v1/messages", body)
                        .with_header("x-ai-dlp-echo", "1");
                    let resp = world.client().try_send(Some(HOST), nowhere, req);
                    assert_eq!(resp.expect("an answer").status, 200);
                    sent.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
        while Instant::now() < end {
            std::thread::sleep(Duration::from_secs(9));
            println!("load: {} MiB", rss_mib(pid));
        }
    });
    println!("after {} requests: {} MiB", sent.into_inner(), rss_mib(pid));
    let mut last = 0;
    for _ in 0..8 {
        std::thread::sleep(Duration::from_secs(10));
        last = rss_mib(pid);
        println!("rest: {last} MiB");
    }
    assert!(last < AT_REST_MIB, "{last} MiB at rest");
}

/// The CPU time of the proxy so far, in milliseconds.
fn cpu_ms(pid: u32) -> u64 {
    let threads = std::fs::read_dir(format!("/proc/{pid}/task")).expect("the proxy runs");
    let of = |dir: std::fs::DirEntry| {
        let text = std::fs::read_to_string(dir.path().join("schedstat")).unwrap_or_default();
        let nanos = text.split_whitespace().next().map(str::parse::<u64>);
        nanos.and_then(Result::ok).unwrap_or(0)
    };
    threads.flatten().map(of).sum::<u64>() / 1_000_000
}

/// What the requests that are most of them cost, when thousands of values were learned.
#[test]
#[ignore = "a measurement"]
fn cpu_of_small_requests() {
    let world = World::start(WorldConfig::default());
    let pid = world.proxy_pid();
    let nowhere = "127.0.0.1:9".parse().unwrap();
    // On one connection, as apps keep theirs.
    let send = |bodies: Vec<String>| {
        let req = |body: String| {
            let req = Req::post_json(HOST, "/v1/messages", body.into_bytes());
            req.with_version(Version::HTTP_2)
                .with_header("x-ai-dlp-echo", "1")
        };
        let reqs = bodies.into_iter().map(req).collect();
        for resp in world.client().send_h2_streams(Some(HOST), nowhere, reqs) {
            assert_eq!(resp.status, 200);
        }
    };
    let mut gen = Gen::new(9);
    for learned in [0, 1000, 5000] {
        if learned > 0 {
            for _ in 0..learned / 1000 {
                let keys: Vec<String> = (0..1000).map(|_| gen.aws_key()).collect();
                send(vec![serde_json::json!({"keys": keys}).to_string()]);
            }
        }
        let mut line = format!("{learned} learned:");
        for (what, body) in [("no body", ""), ("small", r#"{"n": N}"#)] {
            send(vec![body.replace('N', "0")]);
            let before = cpu_ms(pid);
            send(
                (1..=200)
                    .map(|n| body.replace('N', &n.to_string()))
                    .collect(),
            );
            let each = (cpu_ms(pid) - before) as f64 / 200.0;
            line += &format!(" {what} {each:.2} ms;");
        }
        println!("{line}");
    }
}
