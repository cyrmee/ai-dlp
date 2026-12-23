//! The saved engine results: every case of fixtures/engine-cases.bin, sent in file order
//! through one fresh world, must give the body (sha256) and event action 0.6.0 gave.
//!
//! One world, in order, because 0.6.0 carries state from request to request: values it
//! learned from earlier cases, its per-text result cache, and the listed secrets (set
//! before each case, and checked per case to have been reloaded for it: see
//! `fixtures::Replay::run`). The fixture was recorded the same way.
//! Failures name case ids only, never a body or a secret.

use aidlp_e2e::fixtures::{self, Replay};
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

fn engine_cases_match_saved_results_run() {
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

    let own: HashMap<&str, &str> = RUST_OWN.lines().filter_map(|l| l.split_once(' ')).collect();
    for id in own.keys() {
        assert!(ids.contains(id), "{id} is in rust-own-cases.txt only");
    }

    // The marker key is WorldConfig's default, as when the fixture was recorded.
    let world = World::start(WorldConfig::default());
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
    engine_cases_match_saved_results_run();
}
