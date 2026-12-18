//! The saved engine results: every case of fixtures/engine-cases.bin, sent in file order
//! through one fresh world, must give the body (sha256) and event action 0.6.0 gave.
//!
//! One world, in order, because 0.6.0 carries state from request to request: values it
//! learned from earlier cases, its per-text result cache, and the listed secrets (set
//! before each case). The fixture was recorded the same way by
//! `cargo run --bin record_engine_cases -- fixtures/engine-cases.bin` (see src/fixtures.rs).
//! Failures name case ids only, never a body or a secret.

use aidlp_e2e::fixtures::{self, Replay};
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::target_or_skip;
use aidlp_e2e::world::{World, WorldConfig};
use std::collections::HashSet;
use std::time::{Duration, Instant};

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

    // The marker key is WorldConfig's default, as when the fixture was recorded.
    let world = World::start(kind, WorldConfig::default());
    let mut replay = Replay::new(&world);
    let started = Instant::now();
    let mut differ = Vec::new();
    let mut failed = Vec::new();
    for case in &cases {
        match replay.run(case) {
            Ok(got) if got == case.expect => {}
            Ok(_) => differ.push(case.id.as_str()),
            // What went wrong (a status, a count of events, a transport error): never the body.
            Err(why) => failed.push(format!("{} ({why})", case.id)),
        }
    }
    eprintln!(
        "{} cases replayed in {:.1?}",
        cases.len(),
        started.elapsed()
    );
    let failed: Vec<&str> = failed.iter().map(String::as_str).collect();
    assert!(
        differ.is_empty() && failed.is_empty(),
        "{} of {} cases differ from the saved 0.6.0 results: {} answered otherwise (ids: {}); \
         {} got no answer (ids: {})",
        differ.len() + failed.len(),
        cases.len(),
        differ.len(),
        listed(&differ),
        failed.len(),
        listed(&failed)
    );

    // Every case's secrets were in effect: the proxy reloaded secrets.txt once per case
    // (logged as it happens; give the log a moment).
    let end = Instant::now() + Duration::from_secs(5);
    while replay.secrets_reloads() < cases.len() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        replay.secrets_reloads(),
        cases.len(),
        "the proxy did not reload secrets.txt exactly once per case"
    );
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
