//! Whether ai-dlp is on, and what it did.

use super::{App, Loaded, Week, theme};
use crate::model::{Detail, Live, Request};
use eframe::egui::{self, Align, Layout, RichText, Sense, Ui};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Default)]
pub struct State {
    flagged_only: bool,
    search: String,
    /// The request that is open, and what was redacted in it once that is read.
    open: Option<Loaded>,
    pub history: Week,
}

impl State {
    pub fn loaded(&mut self, id: String, detail: Detail) {
        if let Some((open, shown)) = &mut self.open
            && *open == id
        {
            *shown = Some(detail);
        }
    }
}

impl App {
    pub(super) fn activity_page(&mut self, ui: &mut Ui) {
        let Some(live) = self.live.clone() else {
            ui.heading("ai-dlp");
            if !self.unread_line(ui) {
                ui.spinner();
            }
            return;
        };
        self.state_line(ui, &live);
        if !live.installed {
            return;
        }
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            for (name, n) in [
                ("requests today", total(&live)),
                ("redacted", live.count("redacted")),
                ("blocked", live.count("refused") + live.count("rejected")),
                ("images and PDFs", live.count("attachments")),
            ] {
                ui.vertical(|ui| {
                    ui.set_min_width(110.0);
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.label(RichText::new(n.to_string()).size(21.0));
                    theme::note(ui, name);
                });
            }
        });
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            for (flagged, name) in [(false, "All"), (true, "Flagged")] {
                let on = self.activity.flagged_only == flagged;
                if ui.selectable_label(on, name).clicked() {
                    self.activity.flagged_only = flagged;
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.activity.search)
                        .hint_text("Search")
                        .margin(egui::Margin::symmetric(10, 6))
                        .desired_width(180.0),
                );
            });
        });
        let wanted = self.activity.search.trim().to_lowercase();
        let shown: Vec<&Request> = live
            .recent
            .iter()
            .filter(|r| !self.activity.flagged_only || r.flagged())
            .filter(|r| wanted.is_empty() || matches(r, &wanted))
            .collect();
        if shown.is_empty() {
            ui.add_space(12.0);
            theme::note(ui, "No requests to show.");
        }
        for request in shown.into_iter().take(100) {
            self.request(ui, request);
        }
        self.week(ui);
    }

    fn state_line(&mut self, ui: &mut Ui, live: &Live) {
        let colors = theme::colors(ui);
        let up = live.proxy == "active";
        let (title, about, color) = match (live.installed, live.routing(), up) {
            (false, ..) => (
                "Not installed",
                "Install ai-dlp first, then open this app again.",
                colors.bad,
            ),
            (_, true, true) => (
                "On",
                "Secrets are taken out of what your apps send to AI services.",
                colors.accent,
            ),
            (_, true, false) => (
                "HTTPS is blocked",
                "Routing is on but the proxy is down. Turn ai-dlp off to let your apps connect.",
                colors.bad,
            ),
            (_, false, _) => (
                "Off",
                "What your apps send to AI services is not scanned.",
                colors.warn,
            ),
        };
        let mut on = live.routing();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.set_width(ui.available_width() - 50.0);
                ui.label(RichText::new(title).heading().color(color));
                ui.add(egui::Label::new(RichText::new(about).weak()).wrap());
            });
            if live.installed {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_enabled_ui(self.busy.is_none(), |ui| {
                        theme::switch(ui, &mut on, "ai-dlp on")
                    });
                });
            }
        });
        if on != live.routing() {
            match on {
                true => self.command("Turn on", &["on"]),
                false => self.command("Turn off", &["off"]),
            }
        }
        if live.installed && !live.ca_trusted {
            ui.colored_label(
                colors.bad,
                "The system does not trust ai-dlp's certificate. Run the installer again.",
            );
        }
        if !live.error.is_empty() {
            ui.colored_label(colors.bad, &live.error);
        }
    }

    fn request(&mut self, ui: &mut Ui, request: &Request) {
        let colors = theme::colors(ui);
        let open = matches!(&self.activity.open, Some((id, _)) if *id == request.id)
            && !request.id.is_empty();
        let row = egui::Frame::new()
            .inner_margin(egui::Margin::symmetric(0, 5))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.set_width(ui.available_width());
                    let (what, color) = summary(request, &colors);
                    let app = match request.app.is_empty() {
                        true => "Unknown app",
                        false => &request.app,
                    };
                    let cell = |ui: &mut Ui, width: f32, text: RichText| {
                        let size = egui::vec2(width, 20.0);
                        ui.allocate_ui_with_layout(
                            size,
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.set_width(width);
                                ui.add(egui::Label::new(text).truncate());
                            },
                        );
                    };
                    cell(ui, 34.0, RichText::new(ago(request.time)).small().weak());
                    cell(ui, 100.0, RichText::new(app));
                    cell(ui, 170.0, RichText::new(&request.host).weak());
                    cell(ui, ui.available_width(), RichText::new(what).color(color));
                });
            });
        let name = format!("{} {}", request.app, request.host);
        let click = ui.interact(
            row.response.rect,
            ui.scope_id().with(("request", &request.id, request.time)),
            Sense::click(),
        );
        click.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, name.as_str()));
        if click.hovered() || click.has_focus() {
            ui.painter().rect_stroke(
                row.response.rect.expand2(egui::vec2(6.0, 0.0)),
                6.0,
                egui::Stroke::new(1.0, ui.visuals().widgets.hovered.bg_fill),
                egui::StrokeKind::Inside,
            );
        }
        if click.clicked() {
            self.activity.open = match open || request.id.is_empty() {
                true => None,
                false => {
                    self.runner.load_detail(&request.id);
                    Some((request.id.clone(), None))
                }
            };
        }
        if open {
            self.detail(ui, request);
        }
    }

    fn detail(&mut self, ui: &mut Ui, request: &Request) {
        let Some((id, detail)) = self.activity.open.clone() else {
            return;
        };
        let mut allow = None;
        egui::Frame::new()
            .fill(theme::colors(ui).raised)
            .corner_radius(8)
            .inner_margin(12)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                theme::note(ui, format!("{}{}", request.host, request.path));
                for line in request.notes.iter().chain([&request.reason]) {
                    if !line.is_empty() {
                        ui.add(egui::Label::new(line).wrap());
                    }
                }
                let Some(detail) = &detail else {
                    ui.spinner();
                    return;
                };
                if !detail.error.is_empty() {
                    theme::note(ui, &detail.error);
                } else if detail.changes.is_empty() {
                    theme::note(ui, "Nothing was redacted in it.");
                }
                for change in &detail.changes {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        let times = match change.count {
                            0 | 1 => String::new(),
                            n => format!("  \u{d7}{n}"),
                        };
                        ui.label(RichText::new(format!("{}{times}", change.rule)).strong());
                        if change.allowable {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let button = egui::Button::new("Not a secret");
                                if ui.add_enabled(self.busy.is_none(), button).clicked() {
                                    allow = Some(change.marker.clone());
                                }
                            });
                        }
                    });
                    let around = format!("{}{}{}", change.before, change.marker, change.after);
                    let around = RichText::new(around).monospace().weak();
                    ui.add(egui::Label::new(around).selectable(true).wrap());
                }
            });
        if let Some(marker) = allow {
            self.command("Mark as not secret", &["widget", "allow", &id, &marker]);
        }
    }

    fn week(&mut self, ui: &mut Ui) {
        ui.add_space(12.0);
        let title = egui::CollapsingHeader::new("Last 7 days").id_salt("week");
        let shown = title.show(ui, |ui| {
            let Some(history) = &self.activity.history else {
                ui.spinner();
                return;
            };
            egui::Grid::new("days")
                .num_columns(3)
                .spacing([28.0, 4.0])
                .show(ui, |ui| {
                    for day in history.days.iter().rev() {
                        ui.label(RichText::new(&day.date).weak());
                        ui.label(format!("{} requests", day.allowed + day.redacted));
                        ui.label(format!("{} redacted", day.redacted));
                        ui.end_row();
                    }
                });
            for (title, top) in [
                ("Most redacted", &history.rules),
                ("Sent to", &history.hosts),
            ] {
                if top.is_empty() {
                    continue;
                }
                theme::group(ui, title);
                egui::Grid::new(title)
                    .num_columns(2)
                    .spacing([28.0, 4.0])
                    .show(ui, |ui| {
                        for one in top {
                            ui.label(&one.name);
                            ui.label(RichText::new(one.count.to_string()).weak());
                            ui.end_row();
                        }
                    });
            }
        });
        if shown.header_response.clicked() {
            self.runner.load_history();
        }
    }
}

fn total(live: &Live) -> i64 {
    ["allowed", "redacted", "refused", "rejected"]
        .iter()
        .map(|action| live.count(action))
        .sum()
}

fn matches(request: &Request, wanted: &str) -> bool {
    [&request.host, &request.path, &request.app]
        .into_iter()
        .chain(request.rules.keys())
        .chain(&request.notes)
        .any(|text| text.to_lowercase().contains(wanted))
}

fn summary(request: &Request, colors: &theme::Colors) -> (String, egui::Color32) {
    let plain = egui::Color32::GRAY;
    match request.action.as_str() {
        "redacted" => {
            let rules: Vec<String> = request
                .rules
                .iter()
                .map(|(rule, n)| match n {
                    1 => rule.clone(),
                    n => format!("{rule} \u{d7}{n}"),
                })
                .collect();
            let what = match rules.is_empty() {
                true => "redacted".into(),
                false => rules.join(", "),
            };
            (what, colors.accent)
        }
        "refused" => ("blocked by ai-dlp".into(), colors.bad),
        "rejected" => ("the app refused the certificate".into(), colors.bad),
        _ if !request.notes.is_empty() => (request.notes.join(", "), colors.warn),
        _ if !request.attachments.is_empty() => ("image or PDF".into(), plain),
        _ => ("unchanged".into(), plain),
    }
}

/// How long ago `ms` (since 1970) was, in a few characters.
fn ago(ms: i64) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |d| d.as_millis() as i64);
    match (now - ms).max(0) / 1000 {
        s if s < 60 => "now".into(),
        s if s < 3600 => format!("{}m", s / 60),
        s if s < 86_400 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    }
}
