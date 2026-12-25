//! What is looked for: personal data, and the user's own rules.

use super::{App, theme};
use eframe::egui::{self, Ui};

/// The names of the categories that are not just their own.
fn title(name: &str) -> String {
    match name {
        "phone" => "Phone numbers".into(),
        "email" => "Email addresses".into(),
        "card" => "Card numbers".into(),
        "iban" => "IBANs".into(),
        "tin" => "TINs".into(),
        "bank-account" => "Bank accounts".into(),
        "passport" => "Passport numbers".into(),
        "names" => "Names".into(),
        other => other.into(),
    }
}

impl App {
    pub(super) fn detection_page(&mut self, ui: &mut Ui) {
        theme::note(
            ui,
            "API keys, tokens, passwords, Fayda numbers and your own secrets are always redacted.",
        );
        theme::group(ui, "Personal data");
        for category in &mut self.draft.settings.pii {
            let title = title(&category.name);
            // Nothing to add when it says the same.
            let about = match category.what.eq_ignore_ascii_case(&title) {
                true => "",
                false => &category.what,
            };
            theme::setting(ui, &title, about, |ui| {
                theme::switch(ui, &mut category.on, &title);
            });
        }
        theme::group(ui, "Email domains never redacted");
        theme::note(ui, "Your own domains, separated by commas.");
        let field = egui::TextEdit::singleline(&mut self.draft.email_allow)
            .hint_text("corp.example, school.example")
            .margin(egui::Margin::symmetric(10, 7))
            .desired_width(f32::INFINITY);
        ui.add(field);

        theme::group(ui, "Custom rules");
        theme::note(
            ui,
            "gitleaks.toml: patterns of your own, and what is let through. A mistake here is \
             refused when you save.",
        );
        egui::CollapsingHeader::new("Edit gitleaks.toml").show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut self.draft.settings.rules)
                    .code_editor()
                    .margin(egui::Margin::same(10))
                    .desired_rows(18)
                    .desired_width(f32::INFINITY),
            );
        });
    }
}
