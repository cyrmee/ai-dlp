//! Records 0.6.0's answers into the engine-case fixture (see src/fixtures.rs):
//!
//! ```text
//! cargo run --bin record_engine_cases -- fixtures/engine-cases.bin
//! ```
//!
//! Starts one world on the python target (mitmdump + this checkout's core/ai_dlp.py) with
//! the default marker key, sends every case in file order (its secrets listed first, the
//! echo header on), and fills each case's `expect` with the sha256 of the echoed body and
//! its event's action. Nothing is written unless every case got an answer; failures name
//! case ids only.

use aidlp_e2e::fixtures::{self, Replay};
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::world::{World, WorldConfig};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [file] = args.as_slice() else {
        eprintln!("usage: record_engine_cases FIXTURE (e.g. fixtures/engine-cases.bin)");
        return ExitCode::from(2);
    };
    let file = PathBuf::from(file);
    if TargetKind::from_env() != TargetKind::Python {
        eprintln!(
            "record_engine_cases records 0.6.0 only: unset AIDLP_E2E_TARGET (or set it to python)"
        );
        return ExitCode::from(2);
    }
    let mut cases = fixtures::load_from(&file);
    let ids: HashSet<&str> = cases.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids.len(), cases.len(), "case ids are not unique");

    let world = World::start(TargetKind::Python, WorldConfig::default());
    let mut replay = Replay::new(&world);
    let started = Instant::now();
    let mut answers = Vec::with_capacity(cases.len());
    let mut failed = Vec::new();
    for (i, case) in cases.iter().enumerate() {
        let one = Instant::now();
        match replay.run(case) {
            Ok(got) => answers.push(got),
            Err(why) => failed.push(format!("{} ({why})", case.id)),
        }
        let took = one.elapsed();
        if took > Duration::from_secs(10) {
            eprintln!("slow: {} took {took:.1?}", case.id);
        }
        if (i + 1) % 100 == 0 {
            eprintln!("{} of {} cases sent", i + 1, cases.len());
        }
    }
    eprintln!("{} cases sent in {:.1?}", cases.len(), started.elapsed());
    if !failed.is_empty() {
        eprintln!(
            "{} cases got no answer (nothing written):\n  {}",
            failed.len(),
            failed.join("\n  ")
        );
        return ExitCode::FAILURE;
    }
    let end = Instant::now() + Duration::from_secs(5);
    while replay.secrets_reloads() < cases.len() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    let reloads = replay.secrets_reloads();
    if reloads != cases.len() {
        eprintln!(
            "the proxy reloaded secrets.txt {reloads} times for {} cases (nothing written)",
            cases.len()
        );
        return ExitCode::FAILURE;
    }

    let mut actions = BTreeMap::new();
    for (case, got) in cases.iter_mut().zip(answers) {
        *actions.entry(got.events_action.clone()).or_insert(0) += 1;
        case.expect = got;
    }
    fixtures::save_to(&file, &cases);
    eprintln!(
        "{} cases recorded into {} (actions: {actions:?})",
        cases.len(),
        file.display()
    );
    ExitCode::SUCCESS
}
