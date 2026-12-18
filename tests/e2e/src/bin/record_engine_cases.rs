//! Records 0.6.0's answers into the engine-case fixture (see src/fixtures.rs):
//!
//! ```text
//! cargo run --bin record_engine_cases -- fixtures/engine-cases.bin
//! ```
//!
//! Starts one world on the python target (mitmdump + this checkout's core/ai_dlp.py) with
//! the default marker key, sends every case in file order (its secrets listed first, the
//! echo header on), and fills each case's `expect` with the sha256 of the echoed body and
//! its event's action. Nothing is written unless every case got an answer with exactly
//! one secrets reload of its own; failures name case ids only.
//!
//! ```text
//! cargo run --bin record_engine_cases -- --check fixtures/engine-cases.bin [--against EXPORT]
//! ```
//!
//! Checks the fixture without a proxy: decodes it in memory and counts `[REDACTED:` in
//! every case's inputs (body and secrets). Only counts and case ids are printed, never
//! content. Some generated inputs hold marker-shaped text on purpose (the fuzzer's fake
//! markers, the suite's marker tests), so the count alone cannot tell them from text this
//! machine's ai-dlp redacted on its way into a tool's output. With `--against EXPORT` (a
//! fresh `/usr/bin/python3 -I tools/export_cases.py EXPORT`), every case's inputs must be
//! byte for byte what the generators make now: then every marker in them is one the
//! generators wrote, and none was picked up from redacted output. Expected bodies are not
//! stored (only their sha256), so there is nothing of theirs to count.

use aidlp_e2e::fixtures::{self, Replay};
use aidlp_e2e::target::TargetKind;
use aidlp_e2e::world::{World, WorldConfig};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let file = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--check", file] => return check(&PathBuf::from(file), None),
        ["--check", file, "--against", export] => {
            return check(&PathBuf::from(file), Some(&PathBuf::from(export)))
        }
        [file] if !file.starts_with("--") => file.to_string(),
        _ => {
            eprintln!(
                "usage: record_engine_cases FIXTURE\n       record_engine_cases --check FIXTURE [--against EXPORT]"
            );
            return ExitCode::from(2);
        }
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
        let answer = replay.run(case);
        match answer.got {
            Ok(got) => answers.push(got),
            Err(why) => failed.push(format!("{} ({why})", case.id)),
        }
        if let Err(why) = answer.reload {
            failed.push(why);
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
            "{} problems (nothing written):\n  {}",
            failed.len(),
            failed.join("\n  ")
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

const MARKER: &[u8] = b"[REDACTED:";

fn markers_in(data: &[u8]) -> usize {
    data.windows(MARKER.len()).filter(|w| *w == MARKER).count()
}

/// `--check`: counts and ids only, never content (see the crate docs above).
fn check(file: &Path, against: Option<&Path>) -> ExitCode {
    let cases = fixtures::load_from(file);
    let mut total = 0;
    let mut with = Vec::new();
    for c in &cases {
        let n = markers_in(&c.body)
            + c.secrets
                .iter()
                .map(|s| markers_in(s.as_bytes()))
                .sum::<usize>();
        if n > 0 {
            total += n;
            with.push(format!("{} ({n})", c.id));
        }
    }
    println!(
        "{} cases; `[REDACTED:` in inputs (bodies and secrets): {total} in {} cases",
        cases.len(),
        with.len()
    );
    for id in &with {
        println!("  {id}");
    }
    println!("expected bodies: stored as sha256 only, nothing to count");
    let unrecorded = cases.iter().filter(|c| !c.expect.is_recorded()).count();
    println!("cases without a recorded result: {unrecorded}");
    let Some(export) = against else {
        println!("inputs not compared with a fresh export (add --against EXPORT)");
        return if unrecorded == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    };
    let fresh = fixtures::load_from(export);
    let by_id: BTreeMap<&str, &fixtures::EngineCase> =
        fresh.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut differ = Vec::new();
    for c in &cases {
        match by_id.get(c.id.as_str()) {
            Some(f)
                if f.body == c.body
                    && f.secrets == c.secrets
                    && f.content_type == c.content_type => {}
            Some(_) => differ.push(format!("{} (inputs differ)", c.id)),
            None => differ.push(format!("{} (not in the export)", c.id)),
        }
    }
    let order_same = fresh.iter().map(|c| &c.id).eq(cases.iter().map(|c| &c.id));
    println!(
        "against {}: {} cases; {} of the fixture's cases differ from it; same ids in the same order: {order_same}",
        export.display(),
        fresh.len(),
        differ.len()
    );
    for id in &differ {
        println!("  {id}");
    }
    if differ.is_empty() && order_same && unrecorded == 0 {
        println!("ok: every input is exactly what the generators make; no marker in them came from redacted output");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
