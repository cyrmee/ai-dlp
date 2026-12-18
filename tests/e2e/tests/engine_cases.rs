//! The saved engine results: every case of fixtures/engine-cases.bin, sent in file order
//! through one fresh world, must give the body (sha256) and event action 0.6.0 gave.
//!
//! One world, in order, because 0.6.0 carries state from request to request: values it
//! learned from earlier cases, its per-text result cache, and the listed secrets (set
//! before each case, and checked per case to have been reloaded for it: see
//! `fixtures::Replay::run`). The fixture was recorded the same way by
//! `cargo run --bin record_engine_cases -- fixtures/engine-cases.bin` (see src/fixtures.rs).
//! Failures name case ids only, never a body or a secret.

use aidlp_e2e::fixtures::{self, Replay};
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::target_or_skip;
use aidlp_e2e::world::{World, WorldConfig};
use std::collections::HashSet;
use std::time::Instant;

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
    let mut reloads = Vec::new();
    for case in &cases {
        let answer = replay.run(case);
        match answer.got {
            Ok(got) if got == case.expect => {}
            Ok(_) => differ.push(case.id.as_str()),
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
