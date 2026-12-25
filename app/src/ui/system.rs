//! How ai-dlp runs, and its checks.

use super::{App, theme};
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
            ui.add(
                egui::Label::new(egui::RichText::new(problem).color(theme::colors(ui).warn)).wrap(),
            );
        }
        let new = &mut self.draft.settings;
        theme::group(ui, "Behaviour");
        theme::setting(
            ui,
            "Reveal in tool calls",
            "Fills redacted values back into the tool calls a model writes, on this machine. A \
             model that is tricked can then use the real values.",
            |ui| {
                theme::switch(ui, &mut new.reveal, "Reveal in tool calls");
            },
        );
        if new.containers_supported {
            let about = match saved.containers && !saved.containers_inspected {
                true => "On, but the rules for it are not loaded: run the installer again.",
                false => {
                    "Inspects Docker and Podman networks too. A container must trust \
                     /etc/ai-dlp/ca.pem to reach the listed services."
                }
            };
            theme::setting(ui, "Containers", about, |ui| {
                theme::switch(ui, &mut new.containers, "Containers");
            });
        }

        theme::group(ui, "Scanning");
        theme::setting(
            ui,
            "Parallel scans",
            "Auto is one for each processor core, at most 16.",
            |ui| {
                egui::ComboBox::from_id_salt("workers")
                    .selected_text(new.workers.clone())
                    .show_ui(ui, |ui| {
                        let all = std::iter::once("auto".into());
                        for n in all.chain((0..=16).map(|n: u8| n.to_string())) {
                            ui.selectable_value(&mut new.workers, n.clone(), n);
                        }
                    });
            },
        );
        theme::setting(
            ui,
            "Memory for scans",
            "Auto is an eighth of the memory, from 256M to 1G. Or a size from 64M to 16G.",
            |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut new.scan_memory)
                        .margin(egui::Margin::symmetric(10, 6))
                        .desired_width(76.0),
                );
            },
        );

        theme::group(ui, "Checks");
        let mut start = None;
        ui.horizontal_wrapped(|ui| {
            for (name, args) in CHECKS.into_iter().zip(COMMANDS) {
                if ui
                    .add_enabled(self.busy.is_none(), egui::Button::new(name))
                    .clicked()
                {
                    start = Some((name, args));
                }
            }
        });
        if let Some((name, args)) = start {
            self.system.result = None;
            self.command(name, args);
        }
        if let Some(result) = &self.system.result {
            ui.add_space(6.0);
            ui.label(result.what);
            theme::output(ui, &result.output);
        }
    }
}
