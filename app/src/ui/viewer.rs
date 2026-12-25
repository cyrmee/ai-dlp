//! One request, over the whole window: what was redacted in it, the conversation, the whole body,
//! and the headers. All of it is the redacted copy that ai-dlp keeps.

use super::kit;
use super::look::Colors;
use crate::body::{self, Ink, Line, Row};
use crate::model::{Detail, Request, Whole};
use eframe::egui::text::LayoutJob;
use eframe::egui::{self, Key, Modifiers, RichText, TextFormat, Ui};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum View {
    Redactions,
    Conversation,
    Body,
    Headers,
}

pub struct Viewer {
    pub request: Request,
    pub detail: Option<Detail>,
    pub whole: Option<Whole>,
    /// None until one is chosen, by the user or by what the request has.
    view: Option<View>,
    find: String,
    /// Whether text was typed when it was last drawn: Escape then leaves the field alone.
    typing: bool,
    /// The one of the places found that is shown.
    hit: usize,
    /// The rows of the view, for a width; made again when either changes.
    rows: Vec<Row>,
    made_for: Option<(View, usize)>,
    offset: f32,
    /// How far the view can be scrolled, and how much of it is seen.
    most: f32,
    page: f32,
}

/// What the viewer asks of the window.
pub enum Ask {
    Close,
    NotSecret(String),
}

impl Viewer {
    pub fn new(request: Request) -> Viewer {
        let known = !request.id.is_empty();
        Viewer {
            whole: (!known).then(|| Whole {
                error: "No copy of this request is kept.".into(),
                ..Whole::default()
            }),
            detail: (!known).then(Detail::default),
            request,
            view: None,
            find: String::new(),
            typing: false,
            hit: 0,
            rows: Vec::new(),
            made_for: None,
            offset: 0.0,
            most: 0.0,
            page: 0.0,
        }
    }

    /// The views this request has.
    fn views(&self) -> Vec<View> {
        let mut all = vec![View::Redactions];
        if let Some(whole) = self.whole.as_ref().filter(|w| w.error.is_empty()) {
            if whole.conversation.is_some() {
                all.push(View::Conversation);
            }
            all.extend([View::Body, View::Headers]);
        }
        all
    }

    fn view(&self) -> View {
        let views = self.views();
        let first = match self.request.rules.is_empty() {
            true => views.get(1).copied(),
            false => None,
        };
        self.view
            .filter(|view| views.contains(view))
            .or(first)
            .unwrap_or(View::Redactions)
    }

    /// Whether j and k scroll, and not go from button to button.
    pub fn scrolls(&self) -> bool {
        self.view() != View::Redactions
    }

    fn lines(&self) -> &[Line] {
        let Some(whole) = &self.whole else {
            return &[];
        };
        match self.view() {
            View::Redactions => &[],
            View::Conversation => whole.conversation.as_deref().unwrap_or_default(),
            View::Body => &whole.lines,
            View::Headers => &whole.header_lines,
        }
    }

    fn turn_to(&mut self, view: View) {
        self.view = Some(view);
        self.made_for = None;
        self.hit = 0;
    }

    pub fn show(&mut self, ui: &mut Ui, free: bool) -> Option<Ask> {
        let c = kit::ink(ui);
        let mut ask = None;
        let title = format!("{} {}", self.request.method, self.request.host);
        let size = match &self.whole {
            Some(whole) if whole.error.is_empty() => size(whole.body.len()),
            _ => String::new(),
        };
        let height = ui.available_height() - 12.0;
        kit::pane(ui, title.trim(), &size, |ui| {
            ui.set_height(height - 24.0);
            ui.horizontal(|ui| {
                if ui.button("Back").clicked() {
                    ask = Some(Ask::Close);
                }
                let app = match self.request.app.is_empty() {
                    true => "unknown app",
                    false => &self.request.app,
                };
                ui.label(app);
                let path = RichText::new(&self.request.path).weak();
                ui.add(egui::Label::new(path).truncate());
            });
            for line in self.request.notes.iter().chain([&self.request.reason]) {
                if !line.is_empty() {
                    kit::alert(ui, c.warn, line);
                }
            }
            ui.add_space(2.0);
            let find = self.tabs(ui, &c);
            ui.add_space(6.0);
            let was = std::mem::replace(&mut self.typing, find || ui.ctx().text_edit_focused());
            if !was && ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
                ask = Some(Ask::Close);
            }
            match self.view() {
                View::Redactions => {
                    egui::ScrollArea::vertical()
                        .auto_shrink(false)
                        .show(ui, |ui| {
                            if let Some(marker) = self.redactions(ui, &c, free) {
                                ask = Some(Ask::NotSecret(marker));
                            }
                        });
                }
                _ => self.text(ui, &c),
            }
        });
        ask
    }

    /// The views, the search, the copy button. Whether the search field was just asked for.
    fn tabs(&mut self, ui: &mut Ui, c: &Colors) -> bool {
        let typed = ui.ctx().text_edit_focused();
        let key = |ui: &Ui, key, held| !typed && ui.input_mut(|i| i.consume_key(held, key));
        let now = self.view();
        let views = self.views();
        let at = views.iter().position(|view| *view == now).unwrap_or(0);
        if key(ui, Key::L, Modifiers::NONE) || key(ui, Key::ArrowRight, Modifiers::NONE) {
            self.turn_to(views[(at + 1) % views.len()]);
        }
        if key(ui, Key::H, Modifiers::NONE) || key(ui, Key::ArrowLeft, Modifiers::NONE) {
            self.turn_to(views[(at + views.len() - 1) % views.len()]);
        }
        let find = key(ui, Key::Slash, Modifiers::NONE) && self.scrolls();
        ui.horizontal(|ui| {
            for view in views {
                let name = format!("{view:?}");
                if kit::tab(ui, view == self.view(), &name, "").clicked() {
                    self.turn_to(view);
                }
            }
            if !self.scrolls() {
                return;
            }
            kit::right(ui, |ui| {
                if ui.button("Copy body").clicked()
                    && let Some(whole) = &self.whole
                {
                    ui.ctx().copy_text(whole.body.clone());
                }
                let field = kit::field(&mut self.find, "Find").desired_width(170.0);
                let field = ui.add(field);
                if find {
                    field.request_focus();
                }
                if field.changed() {
                    self.hit = 0;
                    self.made_for = None;
                }
                let entered = field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                let hits = body::find(self.lines(), &self.find);
                if !self.find.is_empty() {
                    let shown = match hits.is_empty() {
                        true => "none".to_string(),
                        false => format!("{} of {}", self.hit + 1, hits.len()),
                    };
                    ui.label(RichText::new(shown).color(c.dim));
                }
                let last = hits.len().saturating_sub(1);
                let before = self.hit;
                if key(ui, Key::N, Modifiers::SHIFT) {
                    self.hit = self.hit.checked_sub(1).unwrap_or(last);
                } else if key(ui, Key::N, Modifiers::NONE) {
                    self.hit = if self.hit < last { self.hit + 1 } else { 0 };
                }
                if (entered || field.changed() || before != self.hit)
                    && let Some(hit) = hits.get(self.hit)
                {
                    self.go_to(ui, *hit);
                }
            });
        });
        find
    }

    /// Scrolls to a place that was found.
    fn go_to(&mut self, ui: &Ui, (line, at): (usize, usize)) {
        self.lay_out(ui);
        let row = self
            .rows
            .iter()
            .position(|row| row.line == line && at < row.end.max(1));
        let height = kit::row_height(ui);
        self.offset = (row.unwrap_or(0) as f32 * height - self.page / 3.0).max(0.0);
    }

    /// Makes the rows for the width there is, when they are not made yet.
    fn lay_out(&mut self, ui: &Ui) {
        let columns = ((ui.max_rect().width() - 12.0) / kit::letter_width(ui)) as usize;
        let want = (self.view(), columns);
        if self.made_for == Some(want) {
            return;
        }
        let first = self.made_for.is_none() && self.find.is_empty();
        self.rows = body::wrap(self.lines(), columns);
        self.made_for = Some(want);
        self.most = f32::INFINITY;
        if first {
            // The newest message is the last one.
            self.offset = match self.view() {
                View::Conversation => f32::INFINITY,
                _ => 0.0,
            };
        }
    }

    fn text(&mut self, ui: &mut Ui, c: &Colors) {
        let Some(whole) = &self.whole else {
            ui.spinner();
            return;
        };
        if whole.truncated && self.view() != View::Headers {
            kit::alert(ui, c.warn, "Cut: the body is longer than what is kept.");
        }
        self.lay_out(ui);
        let height = kit::row_height(ui);
        self.keys(ui, height);
        ui.spacing_mut().item_spacing.y = 0.0;
        let total = self.rows.len();
        let seen = ui.available_height();
        self.most = (total as f32 * height - seen).max(0.0);
        self.offset = self.offset.clamp(0.0, self.most);
        let hits = body::find(self.lines(), &self.find);
        let hit = hits.get(self.hit).copied();
        let lines = self.lines();
        let shown = egui::ScrollArea::vertical()
            .auto_shrink(false)
            .vertical_scroll_offset(self.offset)
            .show_rows(ui, height, total, |ui, range| {
                for row in &self.rows[range] {
                    let line = &lines[row.line];
                    let of_line = hits
                        .iter()
                        .enumerate()
                        .filter(|(_, (n, _))| *n == row.line)
                        .map(|(_, (n, at))| (*at, at + self.find.len(), Some((*n, *at)) == hit));
                    let job = paint(line, row, c, &of_line.collect::<Vec<_>>());
                    ui.allocate_ui(egui::vec2(ui.available_width(), height), |ui| {
                        ui.set_height(height);
                        ui.add(egui::Label::new(job).selectable(true).extend());
                    });
                }
            });
        self.offset = shown.state.clamped_offset().y;
        self.page = shown.inner_rect.height();
    }

    /// As in less.
    fn keys(&mut self, ui: &Ui, height: f32) {
        if ui.ctx().text_edit_focused() {
            return;
        }
        let page = (self.page - 2.0 * height).max(height);
        let steps = [
            (Key::J, Modifiers::NONE, height * 3.0),
            (Key::ArrowDown, Modifiers::NONE, height * 3.0),
            (Key::K, Modifiers::NONE, -height * 3.0),
            (Key::ArrowUp, Modifiers::NONE, -height * 3.0),
            (Key::Space, Modifiers::NONE, page),
            (Key::PageDown, Modifiers::NONE, page),
            (Key::PageUp, Modifiers::NONE, -page),
            (Key::G, Modifiers::SHIFT, f32::INFINITY),
            (Key::End, Modifiers::NONE, f32::INFINITY),
            (Key::G, Modifiers::NONE, f32::NEG_INFINITY),
            (Key::Home, Modifiers::NONE, f32::NEG_INFINITY),
        ];
        for (key, held, step) in steps {
            while ui.input_mut(|i| i.consume_key(held, key)) {
                self.offset = (self.offset + step).max(0.0);
            }
        }
    }

    /// Each redaction with the text around it; the marker of one that is no secret, if so said.
    fn redactions(&self, ui: &mut Ui, c: &Colors, free: bool) -> Option<String> {
        if let Some(whole) = self.whole.as_ref().filter(|w| !w.error.is_empty()) {
            kit::note(ui, &whole.error);
            kit::note(
                ui,
                "Copies are kept of your own latest requests; how many is set under System.",
            );
        }
        let Some(detail) = &self.detail else {
            ui.spinner();
            return None;
        };
        if detail.error.is_empty() && detail.changes.is_empty() && !self.request.id.is_empty() {
            kit::note(ui, "Nothing was redacted in it.");
        }
        let mut allow = None;
        for change in &detail.changes {
            ui.horizontal(|ui| {
                let room = ui.available_width() - 150.0;
                ui.vertical(|ui| {
                    ui.set_width(room);
                    let rule = match change.count {
                        0 | 1 => change.rule.clone(),
                        n => format!("{} \u{d7}{n}", change.rule),
                    };
                    let text = kit::blocked(c, &change.before, &rule, &change.after);
                    ui.add(egui::Label::new(text).selectable(true).wrap());
                });
                if change.allowable {
                    let button = egui::Button::new("Not a secret");
                    if ui.add_enabled(free, button).clicked() {
                        allow = Some(change.marker.clone());
                    }
                }
            });
            ui.add_space(6.0);
        }
        allow
    }
}

/// A row in its inks. `hits`: what was found in its line, from where to where, and whether it is
/// the one shown.
fn paint(line: &Line, row: &Row, c: &Colors, hits: &[(usize, usize, bool)]) -> LayoutJob {
    let mut job = LayoutJob::default();
    let plain = |color| TextFormat::simple(kit::font(), color);
    job.append(&" ".repeat(row.indent), 0.0, plain(c.text));
    let mut at = row.start;
    for (end, ink) in &line.inks {
        let end = (*end).min(row.end);
        while at < end {
            let mut format = match ink {
                Ink::Text => plain(c.text),
                Ink::Dim => plain(c.dim),
                Ink::Key => plain(c.accent),
                Ink::Str => plain(c.text),
                Ink::Num => plain(c.warn),
                Ink::Role => plain(c.good),
                Ink::Block => kit::block(c),
            };
            // Up to where what was found starts or ends.
            let inside = hits.iter().find(|(from, to, _)| (*from..*to).contains(&at));
            let next = match inside {
                Some((_, to, shown)) => {
                    format.background = if *shown { c.warn } else { c.selection };
                    format.color = if *shown { c.background } else { c.bright };
                    *to
                }
                None => {
                    let starts = hits.iter().map(|(from, ..)| *from);
                    starts.filter(|from| *from > at).min().unwrap_or(end)
                }
            };
            let next = next.min(end);
            job.append(&line.text[at..next], 0.0, format);
            at = next;
        }
    }
    job
}

fn size(bytes: usize) -> String {
    match bytes {
        b if b < 10_000 => format!("{b} bytes"),
        b if b < 1 << 20 => format!("{} KB", b >> 10),
        b => format!("{:.1} MB", b as f64 / f64::from(1 << 20)),
    }
}
