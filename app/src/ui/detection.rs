//! What is looked for: personal data, and the user's own rules.

use super::{App, kit};
use eframe::egui::Ui;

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
        kit::pane(ui, "Personal data", "", |ui| {
            kit::note(
                ui,
                "Keys, tokens, passwords, Fayda numbers and your own secrets are always redacted. \
                 These you can choose:",
            );
            ui.add_space(4.0);
            ui.spacing_mut().item_spacing.y = 0.0;
            for category in &mut self.draft.settings.pii {
                let title = title(&category.name);
                // Nothing to add when it says the same.
                let about = match category.what.eq_ignore_ascii_case(&title) {
                    true => "",
                    false => &category.what,
                };
                kit::check(ui, &mut category.on, &title, about);
            }
        });
        kit::pane(ui, "Email domains never redacted", "", |ui| {
            kit::note(ui, "Your own domains, separated by commas.");
            let field = kit::field(&mut self.draft.email_allow, "corp.example, school.example");
            ui.add(field.desired_width(f32::INFINITY));
        });
        kit::pane(ui, "Custom rules", "gitleaks.toml", |ui| {
            kit::note(
                ui,
                "Patterns of your own, and what is let through. A mistake is refused when you save.",
            );
            kit::fold(ui, "Edit the rules", |ui| {
                kit::editor(ui, &mut self.draft.settings.rules, 18);
            });
        });
    }
}
