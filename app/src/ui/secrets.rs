//! The user's own secrets: the values listed by hand, the ones ai-dlp finds, and the values
//! that are not secret.

use super::{App, kit};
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
        kit::pane(ui, "One value", "acts at once", |ui| {
            self.one_value(ui, free)
        });
        kit::pane(ui, "Many values", "acts at once", |ui| {
            kit::note(
                ui,
                match cfg!(windows) {
                    true => "Adds every value in the .env files you choose.",
                    false => {
                        "Adds every value in .env files, the PostgreSQL password file (~/.pgpass), \
                         or the pass store."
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
        });
        kit::pane(ui, "Found for you every 15 minutes", "acts at once", |ui| {
            self.harvest(ui, free);
        });
        let count = self.draft.settings.allow.len().to_string();
        kit::pane(ui, "Marked as not secret", &count, |ui| self.allowed(ui));
    }

    fn one_value(&mut self, ui: &mut Ui, free: bool) {
        kit::note(
            ui,
            "ai-dlp never shows a value it holds. This one stays hidden too.",
        );
        let field = kit::field(&mut self.secrets.value, "Paste a password, key or number");
        ui.add(field.password(true).desired_width(f32::INFINITY));
        let ready = free && self.secrets.value.chars().count() >= SHORTEST;
        ui.horizontal_wrapped(|ui| {
            if kit::primary(ui, ready, "Always redact").clicked() {
                let value = std::mem::take(&mut self.secrets.value) + "\n";
                self.start("Add secret", vec!["add-secrets".into()], Some(value));
            }
            let button = |ui: &mut Ui, text| ui.add_enabled(ready, egui::Button::new(text));
            if button(ui, "Not a secret").clicked() {
                let value = std::mem::take(&mut self.secrets.value) + "\n";
                self.start("Mark as not secret", vec!["allow".into()], Some(value));
            }
            if button(ui, "Take off my list").clicked() {
                let value = std::mem::take(&mut self.secrets.value);
                self.forget(value);
            }
        });
    }

    fn harvest(&mut self, ui: &mut Ui, free: bool) {
        let mut auto = self.draft.settings.harvest_auto;
        ui.add_enabled_ui(free, |ui| {
            kit::check(
                ui,
                &mut auto,
                "Env files and logins",
                "Env files anywhere in your home folder, and the logins of tools such as AWS, \
                 GitHub and Docker.",
            );
        });
        if auto != self.draft.settings.harvest_auto {
            let to = if auto { "on" } else { "off" };
            self.command("Look for secrets", &["harvest", "auto", to]);
        }
        let mut remove = None;
        for folder in &self.draft.settings.harvest_folders {
            ui.horizontal(|ui| {
                if ui.add_enabled(free, egui::Button::new("Remove")).clicked() {
                    remove = Some(folder.clone());
                }
                ui.add(egui::Label::new(folder).truncate());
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
    }

    fn allowed(&mut self, ui: &mut Ui) {
        kit::note(
            ui,
            "Only a fingerprint of each value is kept. One you remove is redacted again once you \
             save.",
        );
        self.draft.settings.allow.retain(|one| {
            let mut keep = true;
            ui.horizontal(|ui| {
                keep = !ui.button("Remove").clicked();
                let short: String = one.fingerprint.chars().take(12).collect();
                ui.label(short);
                ui.label(RichText::new(&one.note).weak());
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
