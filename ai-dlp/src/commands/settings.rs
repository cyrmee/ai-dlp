//! `ai-dlp settings`: every setting in effect, as one JSON object, for the desktop app (app/).
//! Not in the usage text. It runs as the user and reads what the user may read: the secret
//! lists are not among it, and allow.txt holds only fingerprints.

use super::config::{all_problems, options_in_effect, pii_what};
use super::options::{Containers, container_routing, value_in_effect};
use super::services::reveal_is_on;
use super::widget::{object, text};
use crate::harvest;
use crate::out::Out;
use crate::paths::UserPaths;
use aidlp_scan::json::{self, Node};
use aidlp_scan::pypatterns::PII_CATEGORIES;
use proxy::inputs::pii_settings;
use proxy::pytext::first_word;
use std::path::Path;

pub fn run(paths: &UserPaths) -> i32 {
    let mut out = Out::stdout();
    out.line(json::dumps(&in_effect(paths)));
    out.exit_code(0)
}

fn in_effect(paths: &UserPaths) -> Node {
    let options = options_in_effect(paths);
    let (enabled, email_allow) = pii_settings(&options);
    let pii = PII_CATEGORIES.iter().map(|(name, (rule, _))| {
        object([
            ("name", text(name)),
            ("what", text(pii_what(name))),
            ("on", Node::Bool(enabled.iter().any(|r| r == rule))),
        ])
    });
    let containers = container_routing(paths);
    let uncovered = super::domains::read(paths).map(|lists| lists.uncovered);
    let harvest_list = file_text(&paths.harvest_conf);
    let folders = harvest::listed_folders(&harvest_list).unwrap_or_default();
    let (mut problems, unread) = all_problems(paths);
    problems.extend(
        unread
            .into_iter()
            .map(|why| (super::config::Level::Fail, why)),
    );
    object([
        ("version", text(aidlp_scan::VERSION)),
        ("reveal", Node::Bool(reveal_is_on(paths))),
        ("containersSupported", Node::Bool(cfg!(target_os = "linux"))),
        ("containers", Node::Bool(containers != Containers::Off)),
        (
            "containersInspected",
            Node::Bool(containers == Containers::On),
        ),
        ("workers", text(value_in_effect(paths, "scan-workers"))),
        ("scanMemory", text(value_in_effect(paths, "scan-memory"))),
        (
            "keepRequests",
            // What the services are installed with, when it is not set.
            text(match value_in_effect(paths, "keep-requests") {
                auto if auto == "auto" => "50".to_string(),
                number => number,
            }),
        ),
        ("pii", Node::Array(pii.collect())),
        ("emailAllow", texts(email_allow)),
        ("domains", text(file_text(&paths.domains))),
        ("uncovered", texts(uncovered.unwrap_or_default())),
        ("rules", text(file_text(&paths.gitleaks_config))),
        ("allow", allowed(&file_text(&paths.allow))),
        ("harvestAuto", Node::Bool(harvest::is_on(&harvest_list))),
        (
            "harvestFolders",
            texts(folders.iter().map(|f| f.display().to_string())),
        ),
        (
            "problems",
            texts(problems.into_iter().map(|(_, message)| message)),
        ),
    ])
}

fn texts(all: impl IntoIterator<Item = String>) -> Node {
    Node::Array(all.into_iter().map(text).collect())
}

/// A file's text; empty when it cannot be read ([`all_problems`] says why).
fn file_text(file: &Path) -> String {
    let raw = std::fs::read(file).unwrap_or_default();
    String::from_utf8_lossy(&raw).into_owned()
}

/// allow.txt's fingerprints, each with its comment (the day it was added).
fn allowed(list: &str) -> Node {
    let all = list.lines().filter_map(|line| {
        let (entry, note) = line.split_once('#').unwrap_or((line, ""));
        let fp = first_word(entry)?;
        Some(object([
            ("fingerprint", text(fp)),
            ("note", text(note.trim())),
        ]))
    });
    Node::Array(all.collect())
}
