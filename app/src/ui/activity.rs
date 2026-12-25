//! Whether ai-dlp is on, and what it did.

use super::look::Colors;
use super::{App, Loaded, Week, kit};
use crate::model::{Detail, Live, Request};
use eframe::egui::text::LayoutJob;
use eframe::egui::{self, Align, Layout, RichText, TextFormat, Ui};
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
            if !self.unread_line(ui) {
                ui.spinner();
            }
            return;
        };
        self.trouble(ui, &live);
        if !live.installed {
            return;
        }
        let c = kit::ink(ui);
        kit::pane(ui, "Today", "", |ui| {
            ui.horizontal_wrapped(|ui| {
                let blocked = live.count("refused") + live.count("rejected");
                for (n, name, color) in [
                    (total(&live), "requests", c.bright),
                    (live.count("redacted"), "redacted", c.accent),
                    (
                        blocked,
                        "blocked",
                        if blocked > 0 { c.bad } else { c.bright },
                    ),
                    (live.count("attachments"), "images and PDFs", c.bright),
                ] {
                    ui.label(RichText::new(n.to_string()).color(color));
                    ui.label(RichText::new(name).weak());
                    ui.add_space(20.0);
                }
            });
        });
        let wanted = self.activity.search.trim().to_lowercase();
        let shown: Vec<&Request> = live
            .recent
            .iter()
            .filter(|r| !self.activity.flagged_only || r.flagged())
            .filter(|r| wanted.is_empty() || matches(r, &wanted))
            .collect();
        let count = format!("{} of {}", shown.len(), live.recent.len());
        kit::pane(ui, "Requests", &count, |ui| {
            self.filters(ui);
            if shown.is_empty() {
                kit::note(
                    ui,
                    "None to show. Requests to AI services appear here as they are sent.",
                );
            }
            ui.spacing_mut().item_spacing.y = 0.0;
            for request in shown.into_iter().take(100) {
                self.request(ui, request);
            }
        });
        kit::pane(ui, "Last 7 days", "", |ui| self.week(ui));
    }

    /// What is wrong with ai-dlp itself; nothing when all is well.
    fn trouble(&self, ui: &mut Ui, live: &Live) {
        let c = kit::ink(ui);
        let up = live.proxy == "active";
        let mut say = |color, text: &str| {
            ui.add_space(6.0);
            kit::alert(ui, color, text);
        };
        match (live.installed, live.routing(), up) {
            (false, ..) => {
                return say(
                    c.bad,
                    "ai-dlp is not installed. Install it, then open this app again.",
                );
            }
            (_, true, false) => say(
                c.bad,
                "HTTPS is blocked: ai-dlp is on, but its proxy is down. Turn it off to let your \
                 apps connect without it.",
            ),
            (_, false, _) => say(
                c.warn,
                "ai-dlp is off. What your apps send to AI services is not scanned.",
            ),
            _ => {}
        }
        if !live.ca_trusted {
            say(
                c.bad,
                "The system does not trust ai-dlp's certificate. Run the installer again.",
            );
        }
        if !live.error.is_empty() {
            say(c.bad, &live.error);
        }
    }

    fn filters(&mut self, ui: &mut Ui) {
        let typed = ui.ctx().text_edit_focused();
        let key = |key| !typed && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, key));
        let (flag, find) = (key(egui::Key::F), key(egui::Key::Slash));
        if flag {
            self.activity.flagged_only = !self.activity.flagged_only;
        }
        ui.horizontal(|ui| {
            ui.label(RichText::new("/").color(kit::ink(ui).accent));
            let hint = "Search by app, site or rule";
            let field = ui.add(kit::field(&mut self.activity.search, hint).desired_width(300.0));
            if find {
                field.request_focus();
            }
            ui.add_space(8.0);
            let on = &mut self.activity.flagged_only;
            kit::tick(ui, on, "Flagged only", "", 140.0);
        });
        ui.add_space(4.0);
    }

    fn request(&mut self, ui: &mut Ui, request: &Request) {
        let c = kit::ink(ui);
        let open = matches!(&self.activity.open, Some((id, _)) if *id == request.id)
            && !request.id.is_empty();
        let name = format!("{} {}", request.app, request.host);
        let id = ui
            .scope_id()
            .with(("request", &request.id, request.time, &request.host));
        let click = kit::row(ui, id, &name, |ui| {
            let app = match request.app.is_empty() {
                true => "unknown app",
                false => &request.app,
            };
            let cell = |ui: &mut Ui, width: f32, job: LayoutJob| {
                ui.allocate_ui_with_layout(
                    egui::vec2(width, 24.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.set_width(width);
                        ui.add(egui::Label::new(job).truncate());
                    },
                );
            };
            let plain = |text: &str, color| {
                LayoutJob::simple_format(text.into(), TextFormat::simple(kit::font(), color))
            };
            cell(ui, 36.0, plain(&ago(request.time), c.dim));
            cell(ui, 120.0, plain(app, c.text));
            cell(ui, 230.0, plain(&request.host, c.dim));
            cell(ui, ui.available_width(), summary(request, &c));
        });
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

    /// What was redacted in the open request, each with the text around it.
    fn detail(&mut self, ui: &mut Ui, request: &Request) {
        let Some((id, detail)) = self.activity.open.clone() else {
            return;
        };
        let c = kit::ink(ui);
        let mut allow = None;
        let frame = egui::Frame::new().inner_margin(egui::Margin {
            left: 44,
            right: 0,
            top: 6,
            bottom: 12,
        });
        let shown = frame.show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 6.0;
            kit::note(ui, format!("{}{}", request.host, request.path));
            for line in request.notes.iter().chain([&request.reason]) {
                if !line.is_empty() {
                    kit::alert(ui, c.warn, line);
                }
            }
            let Some(detail) = &detail else {
                ui.spinner();
                return;
            };
            if !detail.error.is_empty() {
                kit::note(ui, &detail.error);
            } else if detail.changes.is_empty() {
                kit::note(ui, "Nothing was redacted in it.");
            }
            for change in &detail.changes {
                ui.horizontal(|ui| {
                    let room = ui.available_width() - 150.0;
                    ui.vertical(|ui| {
                        ui.set_width(room);
                        let rule = match change.count {
                            0 | 1 => change.rule.clone(),
                            n => format!("{} \u{d7}{n}", change.rule),
                        };
                        let text = kit::blocked(&c, &change.before, &rule, &change.after);
                        ui.add(egui::Label::new(text).selectable(true).wrap());
                    });
                    if change.allowable {
                        let button = egui::Button::new("Not a secret");
                        if ui.add_enabled(self.busy.is_none(), button).clicked() {
                            allow = Some(change.marker.clone());
                        }
                    }
                });
            }
        });
        let at = shown.response.rect;
        let bar = egui::Rect::from_min_max(
            egui::pos2(at.left() + 30.0, at.top() + 6.0),
            egui::pos2(at.left() + 32.0, at.bottom() - 12.0),
        );
        ui.painter().rect_filled(bar, 0.0, c.line);
        if let Some(marker) = allow {
            self.command("Mark as not secret", &["widget", "allow", &id, &marker]);
        }
    }

    fn week(&mut self, ui: &mut Ui) {
        let opened = kit::fold(ui, "Show them", |ui| {
            let Some(history) = &self.activity.history else {
                ui.spinner();
                return;
            };
            let grid = |name: &str, columns| {
                egui::Grid::new(name)
                    .num_columns(columns)
                    .spacing([28.0, 2.0])
            };
            grid("days", 3).show(ui, |ui| {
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
                ui.add_space(8.0);
                ui.label(RichText::new(title).color(kit::ink(ui).accent));
                grid(title, 2).show(ui, |ui| {
                    for one in top {
                        ui.label(&one.name);
                        ui.label(RichText::new(one.count.to_string()).weak());
                        ui.end_row();
                    }
                });
            }
        });
        if opened {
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

/// What became of a request: the rules that fired, each a solid block, or a few words.
fn summary(request: &Request, c: &Colors) -> LayoutJob {
    let words = |text: String, color| {
        LayoutJob::simple_format(text, TextFormat::simple(kit::font(), color))
    };
    match request.action.as_str() {
        "redacted" if request.rules.is_empty() => words("redacted".into(), c.accent),
        "redacted" => {
            let mut job = LayoutJob::default();
            for (n, (rule, count)) in request.rules.iter().enumerate() {
                let text = match count {
                    1 => format!(" {rule} "),
                    count => format!(" {rule} \u{d7}{count} "),
                };
                if n > 0 {
                    job.append(" ", 0.0, TextFormat::simple(kit::font(), c.dim));
                }
                job.append(&text, 0.0, kit::block(c));
            }
            job
        }
        "refused" => words("blocked by ai-dlp".into(), c.bad),
        "rejected" => words("the app refused the certificate".into(), c.bad),
        _ if !request.notes.is_empty() => words(request.notes.join(", "), c.warn),
        _ if !request.attachments.is_empty() => words("image or PDF".into(), c.dim),
        _ => words("unchanged".into(), c.dim),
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
