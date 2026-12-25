//! How ai-dlp runs, and its checks.

use super::{App, kit};
use crate::program::Done;
use eframe::egui::{self, Ui};

#[derive(Default)]
pub struct State {
    pub result: Option<Done>,
}

/// What each check is called; their results are shown on this page.
pub const CHECKS: [&str; 5] = [
    "Check everything",
    "Test redaction",
    "Test Claude Code",
    "Look for updates",
    "Show log",
];

const COMMANDS: [&[&str]; 5] = [
    &["doctor"],
    &["test"],
    &["test", "--claude"],
    &["version"],
    &["log", "--no-pager", "-n", "300"],
];

impl App {
    pub(super) fn system_page(&mut self, ui: &mut Ui) {
        let saved = self.saved.clone().unwrap_or_default();
        for problem in &saved.problems {
            ui.add_space(6.0);
            kit::alert(ui, kit::ink(ui).warn, problem);
        }
        let new = &mut self.draft.settings;
        kit::pane(ui, "Behaviour", "", |ui| {
            kit::check(
                ui,
                &mut new.reveal,
                "Reveal in tool calls",
                "Fills redacted values back into the tool calls a model writes, on this machine. \
                 A model that is tricked can then use the real values.",
            );
            if new.containers_supported {
                let about = match saved.containers && !saved.containers_inspected {
                    true => "On, but the rules for it are not loaded: run the installer again.",
                    false => {
                        "Inspects Docker and Podman networks too. A container must trust \
                         /etc/ai-dlp/ca.pem to reach the listed services."
                    }
                };
                kit::check(ui, &mut new.containers, "Containers", about);
            }
        });
        kit::pane(ui, "Scanning", "", |ui| {
            let about = "Auto is one for each processor core, at most 16.";
            kit::setting(ui, "Parallel scans", about, |ui| {
                let all = std::iter::once("auto".into());
                let all: Vec<String> = all.chain((0..=16).map(|n: u8| n.to_string())).collect();
                kit::choose(ui, "Parallel scans", &mut new.workers, &all);
            });
            let about = "Auto is an eighth of the memory, 256M to 1G. Or 64M to 16G.";
            kit::setting(ui, "Scan memory", about, |ui| {
                ui.add(kit::field(&mut new.scan_memory, "auto").desired_width(88.0));
            });
        });
        if !new.keep_requests.is_empty() {
            kit::pane(ui, "Stored requests", "", |ui| {
                let mut all: Vec<String> = [0, 10, 50, 100, 200, 500, 10 * 100]
                    .map(|n: u32| n.to_string())
                    .into();
                if !all.contains(&new.keep_requests) {
                    all.push(new.keep_requests.clone());
                    all.sort_by_key(|n| n.parse::<u32>().unwrap_or(0));
                }
                let about = "Redacted copies of your latest requests with the whole body, to open \
                             under Activity. At most 512 MB. 0 keeps none, and deletes those there \
                             are within seconds.";
                kit::setting(ui, "Keep the last", about, |ui| {
                    kit::choose(ui, "Keep the last", &mut new.keep_requests, &all);
                });
            });
        }
        let mut start = None;
        kit::pane(ui, "Checks", "", |ui| {
            ui.horizontal_wrapped(|ui| {
                for (name, args) in CHECKS.into_iter().zip(COMMANDS) {
                    let button = egui::Button::new(name);
                    if ui.add_enabled(self.busy.is_none(), button).clicked() {
                        start = Some((name, args));
                    }
                }
            });
        });
        if let Some((name, args)) = start {
            self.system.result = None;
            self.command(name, args);
        }
        if let Some(result) = &self.system.result {
            kit::pane(ui, result.what, "", |ui| {
                ui.add(egui::Label::new(&result.output).selectable(true).wrap());
            });
        }
    }
}
