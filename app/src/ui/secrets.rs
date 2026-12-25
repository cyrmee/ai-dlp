//! The user's own secrets: the values listed by hand, the ones ai-dlp finds, and the values
//! that are not secret.

use super::{App, theme};
use crate::model::Changes;
use crate::program::Pick;
use eframe::egui::{self, RichText, Ui};

#[derive(Default)]
pub struct State {
    value: String,
}

/// The shortest value the secret list takes, in characters.
const SHORTEST: usize = 4;

impl App {
    pub(super) fn secrets_page(&mut self, ui: &mut Ui) {
        let free = self.busy.is_none();
        theme::note(
            ui,
            "The buttons here act at once, and may ask for your password. ai-dlp never shows a value \
             it holds.",
        );
        theme::group(ui, "One value");
        ui.add(
            egui::TextEdit::singleline(&mut self.secrets.value)
                .password(true)
                .hint_text("Paste a password, key or number")
                .margin(egui::Margin::symmetric(10, 7))
                .desired_width(f32::INFINITY),
        );
        let long = self.secrets.value.chars().count() >= SHORTEST;
        ui.horizontal_wrapped(|ui| {
            let ready = free && long;
            if theme::primary(ui, ready, "Always redact").clicked() {
                let value = std::mem::take(&mut self.secrets.value) + "\n";
                self.start("Add secret", vec!["add-secrets".into()], Some(value));
            }
            if ui
                .add_enabled(ready, egui::Button::new("Not a secret"))
                .clicked()
            {
                let value = std::mem::take(&mut self.secrets.value) + "\n";
                self.start("Mark as not secret", vec!["allow".into()], Some(value));
            }
            if ui
                .add_enabled(ready, egui::Button::new("Take off my list"))
                .clicked()
            {
                let value = std::mem::take(&mut self.secrets.value);
                self.forget(value);
            }
        });

        theme::group(ui, "Many values");
        theme::note(
            ui,
            match cfg!(windows) {
                true => "From .env files.",
                false => {
                    "From .env files, the PostgreSQL password file (~/.pgpass), or the pass store."
                }
            },
        );
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(free, |ui| {
                if ui.button("From files\u{2026}").clicked() {
                    self.runner.pick(Pick::SecretFiles);
                }
                if cfg!(windows) {
                    return;
                }
                if ui.button("From .pgpass").clicked() {
                    self.command("Add secrets", &["add-secrets", "--pgpass"]);
                }
                if ui.button("From pass").clicked() {
                    self.command("Add secrets", &["add-secrets", "--pass"]);
                }
            });
        });

        theme::group(ui, "Found for you, every 15 minutes");
        let mut auto = self.draft.settings.harvest_auto;
        theme::setting(
            ui,
            "Env files and logins",
            "Env files anywhere in your home folder, and the logins of tools such as AWS, GitHub \
             and Docker.",
            |ui| {
                ui.add_enabled_ui(free, |ui| {
                    theme::switch(ui, &mut auto, "Env files and logins")
                });
            },
        );
        if auto != self.draft.settings.harvest_auto {
            let to = if auto { "on" } else { "off" };
            self.command("Look for secrets", &["harvest", "auto", to]);
        }
        let mut remove = None;
        for folder in &self.draft.settings.harvest_folders {
            ui.horizontal(|ui| {
                let width = ui.available_width() - 100.0;
                ui.allocate_ui(egui::vec2(width, 30.0), |ui| {
                    ui.set_width(width);
                    ui.add(egui::Label::new(folder).truncate());
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add_enabled(free, egui::Button::new("Remove")).clicked() {
                        remove = Some(folder.clone());
                    }
                });
            });
        }
        if let Some(folder) = remove {
            self.command("Remove folder", &["harvest", "remove", &folder]);
        }
        ui.horizontal(|ui| {
            ui.add_enabled_ui(free, |ui| {
                if ui.button("Add folder\u{2026}").clicked() {
                    self.runner.pick(Pick::HarvestFolder);
                }
                if ui.button("Scan now").clicked() {
                    self.command("Scan folders", &["harvest", "now"]);
                }
            });
        });

        theme::group(ui, "Marked as not secret");
        let allow = &mut self.draft.settings.allow;
        if allow.is_empty() {
            theme::note(ui, "None.");
            return;
        }
        theme::note(
            ui,
            "Only a fingerprint of each value is kept. A removed one is redacted again once you \
             save.",
        );
        allow.retain(|one| {
            let mut keep = true;
            ui.horizontal(|ui| {
                let short: String = one.fingerprint.chars().take(12).collect();
                ui.label(RichText::new(short).monospace());
                ui.label(RichText::new(&one.note).weak());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    keep = !ui.button("Remove").clicked();
                });
            });
            keep
        });
    }

    /// Takes `value` off the secret list.
    fn forget(&mut self, value: String) {
        let changes = Changes {
            forget: Some(value),
            ..Default::default()
        };
        self.save("Take off the list", changes);
    }
}
