//! The AI services that are inspected: domains.txt.

use super::{App, theme};
use crate::domains::{self, Row};
use crate::model::Changes;
use eframe::egui::{self, RichText, Ui};

pub const RENEW: &str = "Renew certificate";

#[derive(Default)]
pub struct State {
    new: String,
    as_text: bool,
}

impl App {
    pub(super) fn services_page(&mut self, ui: &mut Ui) {
        theme::note(
            ui,
            "Only these domains, with their subdomains, are decrypted and scanned. All other \
             traffic passes untouched.",
        );
        self.uncovered(ui);
        ui.add_space(8.0);
        let name = self.services.new.trim().to_ascii_lowercase();
        let mut add = false;
        ui.horizontal(|ui| {
            let field = egui::TextEdit::singleline(&mut self.services.new)
                .hint_text("Add a domain: api.example.com")
                .margin(egui::Margin::symmetric(10, 7))
                .desired_width((ui.available_width() - 80.0).max(100.0));
            let field = ui.add(field);
            let entered = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let fine = domains::is_domain(&name);
            add = ui.add_enabled(fine, egui::Button::new("Add")).clicked() || (entered && fine);
        });
        let text = &mut self.draft.settings.domains;
        if add {
            *text = domains::add(text, &name);
            self.services.new.clear();
        }
        if self.services.as_text {
            ui.add(
                egui::TextEdit::multiline(text)
                    .code_editor()
                    .margin(egui::Margin::same(10))
                    .desired_rows(24)
                    .desired_width(f32::INFINITY),
            );
        } else {
            let rows = domains::rows(text);
            let (relayed, inspected): (Vec<_>, Vec<_>) = rows.iter().partition(|r| r.relay);
            let mut section = "";
            for row in inspected {
                if row.section != section {
                    section = &row.section;
                    theme::group(ui, section);
                }
                domain(ui, text, row);
            }
            if !relayed.is_empty() {
                ui.add_space(18.0);
                egui::CollapsingHeader::new(format!("Relayed ({})", relayed.len())).show(
                    ui,
                    |ui| {
                        theme::note(
                            ui,
                            "Decrypted and passed on without a scan or a record. Google's sites \
                         share certificates with Gemini, so without these Gemini in a browser is \
                         not reliably inspected.",
                        );
                        for row in relayed {
                            domain(ui, text, row);
                        }
                    },
                );
            }
        }
        ui.add_space(12.0);
        let other = match self.services.as_text {
            true => "Show as a list",
            false => "Edit as text",
        };
        if ui.button(other).clicked() {
            self.services.as_text = !self.services.as_text;
        }
    }

    /// Listed domains that the certificate does not cover, and how to have them inspected.
    fn uncovered(&mut self, ui: &mut Ui) {
        let Some(saved) = &self.saved else { return };
        if saved.uncovered.is_empty() {
            return;
        }
        ui.add_space(8.0);
        let names = saved.uncovered.join(", ");
        let changes = Changes {
            domains: Some(saved.domains.clone()),
            ..Default::default()
        };
        ui.add(
            egui::Label::new(
                RichText::new(format!(
                    "Not inspected yet: {names}. The certificate must be renewed."
                ))
                .color(theme::colors(ui).warn),
            )
            .wrap(),
        );
        let ready = self.busy.is_none() && self.changes().count() == 0;
        if ui.add_enabled(ready, egui::Button::new(RENEW)).clicked() {
            self.save(RENEW, changes);
        }
    }
}

fn domain(ui: &mut Ui, text: &mut String, row: &Row) {
    ui.horizontal(|ui| {
        let mut on = row.on;
        if theme::switch(ui, &mut on, &row.name).changed() {
            *text = domains::set(text, row.line, on);
        }
        ui.add_space(4.0);
        let name = RichText::new(&row.name);
        ui.label(if row.on { name } else { name.weak() });
        if row.section == "Added" {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Remove").clicked() {
                    *text = domains::remove(text, row.line);
                }
            });
        }
    });
}
