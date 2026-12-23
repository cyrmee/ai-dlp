//! The saved engine results: every case of fixtures/engine-cases.bin, sent in file order
//! through one fresh world, must give the body (sha256) and event action 0.6.0 gave.
//!
//! One world, in order, because 0.6.0 carries state from request to request: values it
//! learned from earlier cases, its per-text result cache, and the listed secrets (set
//! before each case, and checked per case to have been reloaded for it: see
//! `fixtures::Replay::run`). The fixture was recorded the same way by
//! `cargo run --bin record_engine_cases -- fixtures/engine-cases.bin` (see src/fixtures.rs).
//! Failures name case ids only, never a body or a secret.
//!
//! AIDLP_E2E_SCAN_ENGINE=rust|python|auto sets `scan-engine` in the world's options.conf
//! (unset: no such line, the default `auto`, which is the Python engine). With `rust`, the
//! proxy must load the scan engine module (AIDLP_E2E_LIB_DIR: a folder holding one built for
//! the proxy's Python, see container/run-unprivileged.sh's AIDLP_E2E_BUILD_SCAN=1), and the run
//! also checks that the Rust engine scanned every case: proxy.log says it started, and no
//! request was left to Python (no "declined", "failed", "busy" or "hung" note in events.jsonl).

use aidlp_e2e::fixtures::{self, Replay};
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::target_or_skip;
use aidlp_e2e::world::{World, WorldConfig};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

/// The cases the Rust version answers otherwise on purpose, each with the sha256 of its
/// answer, and the action of its event where that is another (README "Differences from 0.6.0"). Each was compared with 0.6.0's answer byte by byte:
/// - a binary body: the same bytes around it, and in place of every marker a mask as long as
///   the value;
/// - two labels 0.6.0 takes for passwords and learns (`Authorization:` and the like, on the line
///   after `password:`) stand as they were sent; everything else is the same.
///
/// To compare two builds again: AIDLP_E2E_ANSWERS_DIR (src/fixtures.rs).
const RUST_OWN: &str = include_str!("../fixtures/rust-own-cases.txt");

/// At most this many ids are listed in a failure message.
const IDS_SHOWN: usize = 40;

fn listed(ids: &[&str]) -> String {
    if ids.is_empty() {
        return "none".into();
    }
    let mut s = ids[..ids.len().min(IDS_SHOWN)].join(", ");
    if ids.len() > IDS_SHOWN {
        s += &format!(", ... ({} more)", ids.len() - IDS_SHOWN);
    }
    s
}

fn engine_cases_match_saved_results_run(kind: TargetKind) {
    let cases = fixtures::load();
    assert!(
        cases.len() > 1000,
        "the fixture holds {} cases, expected more than 1,000",
        cases.len()
    );
    let unrecorded: Vec<&str> = cases
        .iter()
        .filter(|c| !c.expect.is_recorded())
        .map(|c| c.id.as_str())
        .collect();
    assert!(
        unrecorded.is_empty(),
        "cases without saved results (run the recorder): {}",
        listed(&unrecorded)
    );
    let ids: HashSet<&str> = cases.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids.len(), cases.len(), "case ids are not unique");
    for (id, _) in fixtures::LEFT_OUT {
        assert!(
            !ids.contains(id),
            "{id} is listed as left out but is in the fixture"
        );
    }

    let own: HashMap<&str, &str> = match kind {
        TargetKind::Rust => RUST_OWN.lines().filter_map(|l| l.split_once(' ')).collect(),
        _ => HashMap::new(),
    };
    for id in own.keys() {
        assert!(ids.contains(id), "{id} is in rust-own-cases.txt only");
    }

    // The marker key is WorldConfig's default, as when the fixture was recorded.
    let engine = scan_engine();
    let mut cfg = WorldConfig::default();
    if let Some(engine) = &engine {
        cfg.options.push(("scan-engine".into(), engine.clone()));
    }
    let world = World::start(kind, cfg);
    let mut replay = Replay::new(&world);
    let started = Instant::now();
    let mut differ = Vec::new();
    let mut failed = Vec::new();
    let mut reloads = Vec::new();
    for case in &cases {
        let answer = replay.run(case);
        match answer.got {
            Ok(got) if got == case.expect && !own.contains_key(case.id.as_str()) => {}
            Ok(got)
                if own.get(case.id.as_str()).is_some_and(|own| {
                    let (sha256, action) = own.split_once(' ').unwrap_or((own, ""));
                    let action = Some(action).filter(|a| !a.is_empty());
                    got.sha256 == sha256
                        && got.events_action == action.unwrap_or(&case.expect.events_action)
                }) => {}
            Ok(got) => {
                // As a line of rust-own-cases.txt.
                eprintln!(
                    "answered otherwise: {} {} {}",
                    case.id, got.sha256, got.events_action
                );
                differ.push(case.id.as_str());
            }
            // What went wrong (a status, a count of events, a transport error): never the body.
            Err(why) => failed.push(format!("{} ({why})", case.id)),
        }
        // Checked per case, whatever the body did: the case ran with its own secrets.
        if let Err(why) = answer.reload {
            reloads.push(why);
        }
    }
    eprintln!(
        "{} cases replayed in {:.1?}",
        cases.len(),
        started.elapsed()
    );
    let failed: Vec<&str> = failed.iter().map(String::as_str).collect();
    let reloads: Vec<&str> = reloads.iter().map(String::as_str).collect();
    let mut problems = Vec::new();
    if engine.as_deref() == Some("rust") {
        problems.extend(rust_engine_problems(&world, cases.len()));
    }
    if !differ.is_empty() || !failed.is_empty() {
        problems.push(format!(
            "{} of {} cases differ from the saved 0.6.0 results: {} answered otherwise (ids: {}); \
             {} got no answer (ids: {})",
            differ.len() + failed.len(),
            cases.len(),
            differ.len(),
            listed(&differ),
            failed.len(),
            listed(&failed)
        ));
    }
    if !reloads.is_empty() {
        problems.push(format!(
            "{} cases did not run with exactly one secrets reload of their own: {}",
            reloads.len(),
            listed(&reloads)
        ));
    }
    assert!(problems.is_empty(), "{}", problems.join("; "));
}

/// AIDLP_E2E_SCAN_ENGINE, when set and not empty: `scan-engine` for the world.
fn scan_engine() -> Option<String> {
    let v = std::env::var("AIDLP_E2E_SCAN_ENGINE").ok()?;
    if v.is_empty() {
        return None;
    }
    assert!(
        matches!(v.as_str(), "rust" | "python" | "auto"),
        "AIDLP_E2E_SCAN_ENGINE={v:?}: expected rust, python or auto"
    );
    Some(v)
}

/// How every note 0.6.0 adds when the Rust engine did not scan a request starts (ai_dlp.py's
/// `rust_fallback_kind`: "declined (", "failed (" (hung too), "too busy (").
const RUST_FALLBACK_NOTE: &str = "Rust scan engine ";

/// With scan-engine = rust: what shows that the Rust engine did not scan every case. Every
/// case writes an event, so fewer events than `replayed` cases means the notes were not all
/// seen (and "none left to Python" would prove nothing).
fn rust_engine_problems(world: &World, replayed: usize) -> Vec<String> {
    let mut problems = Vec::new();
    let log = std::fs::read_to_string(world.paths().log.join("proxy.log")).unwrap_or_default();
    let started = log
        .lines()
        .filter(|l| l.contains("ai-dlp: scanning with the Rust engine ("))
        .count();
    if started == 0 {
        problems.push(format!(
            "scan-engine = rust, but proxy.log never says the Rust engine started (is \
             AIDLP_E2E_LIB_DIR a folder with a module built for this Python?)\n--- proxy.log ---\n{}",
            world.proxy_log()
        ));
    }
    let events = world.events();
    let mut left = std::collections::BTreeMap::<&str, usize>::new();
    for e in &events {
        for note in e["notes"].as_array().into_iter().flatten() {
            let note = note.as_str().unwrap_or("");
            if let Some(rest) = note.strip_prefix(RUST_FALLBACK_NOTE) {
                // The kind only ("declined", "failed", "too busy"), never the reason.
                let kind = rest.split(" (").next().unwrap_or(rest);
                *left.entry(kind).or_default() += 1;
            }
        }
    }
    let left_total: usize = left.values().sum();
    eprintln!(
        "scan-engine = rust: {} engine start line(s) in proxy.log; {} event(s); {} left to Python {:?}",
        started,
        events.len(),
        left_total,
        left
    );
    if events.len() < replayed {
        problems.push(format!(
            "events.jsonl holds {} events for {replayed} cases replayed: the Rust engine's \
             notes cannot be checked for every case",
            events.len()
        ));
    }
    if left_total > 0 {
        problems.push(format!(
            "{left_total} requests were left to Python by the Rust engine: {left:?}"
        ));
    }
    problems
}

#[test]
fn engine_cases_match_saved_results() {
    engine_cases_match_saved_results_run(target_or_skip!());
}
#[test]
#[ignore = "no-addon proof: run with --ignored"]
fn engine_cases_match_saved_results_fails_without_addon() {
    World::expect_fails_without_addon(
        "cases differ from the saved 0.6.0 results",
        engine_cases_match_saved_results_run,
    );
}
