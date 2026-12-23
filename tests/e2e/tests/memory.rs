//! What the proxy holds under load and at rest. Two minutes, and only a measurement when run by
//! hand: `cargo test --release --test memory -- --ignored --nocapture`.

use aidlp_e2e::client::Req;
use aidlp_e2e::gen::Gen;
use aidlp_e2e::target_or_skip;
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
    let kind = target_or_skip!();
    let world = World::start(kind, WorldConfig::default());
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
