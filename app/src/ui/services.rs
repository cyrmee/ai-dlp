//! The AI services that are inspected: domains.txt.

use super::{App, kit};
use crate::domains::{self, Row};
use crate::model::Changes;
use eframe::egui::{self, Ui};

pub const RENEW: &str = "Renew certificate";

#[derive(Default)]
pub struct State {
    new: String,
    as_text: bool,
}

impl App {
    pub(super) fn services_page(&mut self, ui: &mut Ui) {
        self.uncovered(ui);
        let name = self.services.new.trim().to_ascii_lowercase();
        let (mut add, mut other) = (false, false);
        kit::pane(ui, "Inspected services", "", |ui| {
            kit::note(
                ui,
                "Only these domains, with their subdomains, are decrypted and scanned. All other \
                 traffic passes untouched.",
            );
            ui.horizontal(|ui| {
                let field = kit::field(&mut self.services.new, "Add a domain: api.example.com");
                let field = ui.add(field.desired_width(320.0));
                let entered = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let fine = domains::is_domain(&name);
                let button = ui.add_enabled(fine, egui::Button::new("Add"));
                add = button.clicked() || (entered && fine);
                let text = match self.services.as_text {
                    true => "Show as a list",
                    false => "Edit as text",
                };
                kit::right(ui, |ui| other = ui.button(text).clicked());
            });
        });
        let text = &mut self.draft.settings.domains;
        if add {
            *text = domains::add(text, &name);
            self.services.new.clear();
        }
        if self.services.as_text {
            kit::pane(ui, "domains.txt", "", |ui| kit::editor(ui, text, 26));
        } else {
            let rows = domains::rows(text);
            let (relayed, inspected): (Vec<_>, Vec<_>) = rows.iter().partition(|r| r.relay);
            for section in inspected.chunk_by(|a, b| a.section == b.section) {
                kit::pane(ui, &section[0].section, "", |ui| table(ui, text, section));
            }
            if !relayed.is_empty() {
                let count = relayed.len().to_string();
                kit::pane(ui, "Relayed", &count, |ui| {
                    kit::note(
                        ui,
                        "Decrypted and passed on without a scan or a record. Google's sites share \
                         certificates with Gemini, so without these Gemini in a browser is not \
                         reliably inspected.",
                    );
                    kit::fold(ui, "Show them", |ui| table(ui, text, &relayed));
                });
            }
        }
        if other {
            self.services.as_text = !self.services.as_text;
        }
    }

    /// Listed domains that the certificate does not cover, and how to have them inspected.
    fn uncovered(&mut self, ui: &mut Ui) {
        let Some(saved) = &self.saved else { return };
        if saved.uncovered.is_empty() {
            return;
        }
        let names = saved.uncovered.join(", ");
        let changes = Changes {
            domains: Some(saved.domains.clone()),
            ..Default::default()
        };
        ui.add_space(6.0);
        let text = format!("Not inspected yet: {names}. The certificate must be renewed.");
        kit::alert(ui, kit::ink(ui).warn, text);
        let ready = self.busy.is_none() && self.changes().count() == 0;
        if ui.add_enabled(ready, egui::Button::new(RENEW)).clicked() {
            self.save(RENEW, changes);
        }
    }
}

/// The domains beside each other, as many as there is room for.
fn table(ui: &mut Ui, text: &mut String, rows: &[&Row]) {
    let longest = rows.iter().map(|row| row.name.len()).max().unwrap_or(0) + 4;
    let own = rows.iter().any(|row| row.section == "Added");
    let least = longest as f32 * kit::SIZE * 0.62 + if own { 110.0 } else { 20.0 };
    let columns = ((ui.available_width() / least.max(210.0)) as usize).clamp(1, 4);
    let width = ui.available_width() / columns as f32 - 14.0;
    ui.spacing_mut().item_spacing = egui::vec2(14.0, 0.0);
    for line in rows.chunks(columns) {
        ui.horizontal(|ui| {
            for row in line {
                let own = row.section == "Added";
                let width = if own { width - 90.0 } else { width };
                let mut on = row.on;
                if kit::tick(ui, &mut on, &row.name, "", width).changed() {
                    *text = domains::set(text, row.line, on);
                }
                if own && ui.button("Remove").clicked() {
                    *text = domains::remove(text, row.line);
                }
            }
        });
    }
}
