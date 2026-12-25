//! What the pages are made of: boxes with their title in the border, rows to tick, folds.

use super::look::{Colors, colors};
use eframe::egui::{
    self, Align, Color32, FontFamily, FontId, Key, Label, Layout, Margin, Rect, Response, RichText,
    Role, Sense, Stroke, StrokeKind, TextEdit, TextFormat, Ui, WidgetInfo, pos2, text::LayoutJob,
    vec2,
};

/// One size of text, as in a terminal.
pub const SIZE: f32 = 13.5;

/// Where the text beside a setting's name starts.
const NAME: f32 = 250.0;

pub fn font() -> FontId {
    FontId::new(SIZE, FontFamily::Monospace)
}

pub fn ink(ui: &Ui) -> Colors {
    colors(ui.ctx())
}

/// A box with `title` in its border, and `aside` at the border's right end.
pub fn pane<R>(ui: &mut Ui, title: &str, aside: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    let c = ink(ui);
    ui.add_space(8.0);
    let shown = egui::Frame::new()
        .stroke(Stroke::new(1.0, c.line))
        .inner_margin(Margin {
            left: 14,
            right: 14,
            top: 14,
            bottom: 10,
        })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        });
    let border = shown.response.rect;
    let painter = ui.painter();
    let put = |text: &str, color: Color32, right: bool| {
        if text.is_empty() {
            return;
        }
        let galley = painter.layout_no_wrap(text.into(), font(), color);
        let x = match right {
            true => border.right() - 14.0 - galley.size().x,
            false => border.left() + 14.0,
        };
        let at = pos2(x, border.top() - galley.size().y / 2.0);
        let gap = Rect::from_min_size(at, galley.size()).expand2(vec2(6.0, 0.0));
        painter.rect_filled(gap, 0.0, c.background);
        painter.galley(at, galley, color);
    };
    put(title, c.accent, false);
    put(aside, c.dim, true);
    // Painted, so said to screen readers here.
    let top = Rect::from_min_size(border.min, vec2(border.width(), 1.0));
    let id = shown.response.id.with(title);
    ui.interact(top, id, Sense::hover())
        .widget_info(|| WidgetInfo::labeled(Role::Label, true, title));
    ui.add_space(8.0);
    shown.inner
}

/// Gives `response` its place among what the keys go through: marked while it has the focus, and
/// scrolled to when it gets it.
fn mark(ui: &Ui, response: &Response, under: egui::layers::ShapeIdx) {
    if response.gained_focus() {
        response.scroll_to_me(None);
    }
    if response.has_focus() || response.hovered() {
        let c = ink(ui);
        let rect = response.rect.expand2(vec2(6.0, 0.0));
        ui.painter()
            .set(under, egui::Shape::rect_filled(rect, 0.0, c.selection));
        if response.has_focus() {
            let bar = Rect::from_min_size(rect.min, vec2(2.0, rect.height()));
            ui.painter().rect_filled(bar, 0.0, c.accent);
        }
    }
}

/// The width of a letter, and the height of a line, of the one font.
pub fn letter_width(ui: &Ui) -> f32 {
    ui.painter()
        .layout_no_wrap("0".repeat(100), font(), Color32::WHITE)
        .size()
        .x
        / 100.0
}

pub fn row_height(ui: &Ui) -> f32 {
    ui.painter()
        .layout_no_wrap("0".into(), font(), Color32::WHITE)
        .size()
        .y
        .ceil()
}

/// One of several views: `number name`, the other way round when it is the one shown.
pub fn tab(ui: &mut Ui, here: bool, name: &str, number: &str) -> Response {
    let c = ink(ui);
    let mut job = LayoutJob::default();
    let ink = |color| TextFormat::simple(font(), if here { c.background } else { color });
    if !number.is_empty() {
        job.append(&format!("{number} "), 0.0, ink(c.accent));
    }
    job.append(&name.to_lowercase(), 0.0, ink(c.text));
    let galley = ui.painter().layout_job(job);
    let size = galley.size() + vec2(16.0, 8.0);
    let (rect, tab) = ui.allocate_exact_size(size, Sense::click());
    tab.widget_info(|| WidgetInfo::selected(Role::Tab, true, here, name));
    let fill = match (here, tab.hovered() || tab.has_focus()) {
        (true, _) => c.accent,
        (_, true) => c.selection,
        _ => c.background,
    };
    ui.painter().rect_filled(rect, 0.0, fill);
    ui.painter()
        .galley(rect.min + vec2(8.0, 4.0), galley, c.text);
    tab
}

/// A row to press, with what `add` draws.
pub fn row(ui: &mut Ui, id: egui::Id, name: &str, add: impl FnOnce(&mut Ui)) -> Response {
    let under = ui.painter().add(egui::Shape::Noop);
    let inner = ui.horizontal(|ui| {
        ui.set_width(ui.available_width());
        add(ui);
    });
    let response = ui.interact(inner.response.rect, id, Sense::click());
    response.widget_info(|| WidgetInfo::labeled(Role::Button, true, name));
    mark(ui, &response, under);
    response
}

/// `[x] name    about`, to tick anywhere on it.
pub fn check(ui: &mut Ui, on: &mut bool, name: &str, about: &str) -> Response {
    let width = ui.available_width();
    tick(ui, on, name, about, width)
}

/// [`check`] of a set width, for several beside each other.
pub fn tick(ui: &mut Ui, on: &mut bool, name: &str, about: &str, width: f32) -> Response {
    let c = ink(ui);
    let enabled = ui.is_enabled();
    let color = |c: Color32| if enabled { c } else { c.gamma_multiply(0.5) };
    let mut job = LayoutJob::default();
    let mut put = |text: &str, ink: Color32| {
        job.append(text, 0.0, TextFormat::simple(font(), color(ink)));
    };
    put("[", c.dim);
    put(if *on { "x" } else { " " }, c.accent);
    put("] ", c.dim);
    put(name, if *on { c.bright } else { c.text });
    let wide = width > 560.0;
    job.wrap.max_width = if wide && !about.is_empty() {
        NAME - 12.0
    } else {
        width
    };
    let name_text = ui.painter().layout_job(job);
    let indent = if wide { NAME } else { 33.0 };
    let about_text = ui
        .painter()
        .layout(about.into(), font(), color(c.dim), width - indent);
    let height = match (about.is_empty(), wide) {
        (true, _) => name_text.size().y,
        (_, true) => name_text.size().y.max(about_text.size().y),
        _ => name_text.size().y + about_text.size().y,
    };
    let (rect, mut response) = ui.allocate_exact_size(vec2(width, height + 6.0), Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    response.widget_info(|| WidgetInfo::selected(Role::CheckBox, enabled, *on, name));
    let under = ui.painter().add(egui::Shape::Noop);
    mark(ui, &response, under);
    let at = rect.min + vec2(0.0, 3.0);
    let below = if wide { 0.0 } else { name_text.size().y };
    ui.painter().galley(at, name_text, c.text);
    if !about.is_empty() {
        ui.painter()
            .galley(at + vec2(indent, below), about_text, c.dim);
    }
    response
}

/// `name  <control>  about`.
pub fn setting(ui: &mut Ui, name: &str, about: &str, control: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        let start = ui.cursor().left();
        ui.label(name);
        ui.add_space((start + NAME - 100.0 - ui.cursor().left()).max(0.0));
        control(ui);
        ui.add_space(8.0);
        ui.add(Label::new(RichText::new(about).weak()).wrap());
    });
}

/// `< value >`: one of `all`, by the arrows.
pub fn choose(ui: &mut Ui, name: &str, value: &mut String, all: &[String]) {
    let bright = ink(ui).bright;
    let at = all.iter().position(|one| one == value).unwrap_or(0);
    let mut arrow = |ui: &mut Ui, text: &str, to: Option<usize>, what: &str| {
        let button = ui.add_enabled(to.is_some(), egui::Button::new(text));
        button.widget_info(|| {
            WidgetInfo::labeled(Role::Button, to.is_some(), format!("{name}: {what}"))
        });
        if let Some(to) = to.filter(|_| button.clicked()) {
            value.clone_from(&all[to]);
        }
    };
    arrow(ui, "<", at.checked_sub(1), "less");
    let shown = all.get(at).cloned().unwrap_or_default();
    ui.add_sized([40.0, 24.0], Label::new(RichText::new(shown).color(bright)));
    arrow(ui, ">", Some(at + 1).filter(|n| *n < all.len()), "more");
}

/// `[+] title`, which shows more when it is pressed; whether it was opened just now.
pub fn fold(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui)) -> bool {
    let id = ui.make_persistent_id(title);
    let was: bool = ui.data(|data| data.get_temp(id)).unwrap_or(false);
    let c = ink(ui);
    let pressed = row(ui, id.with("row"), title, |ui| {
        ui.label(RichText::new(if was { "[-]" } else { "[+]" }).color(c.accent));
        ui.label(title);
    });
    let open = was != pressed.clicked();
    ui.data_mut(|data| data.insert_temp(id, open));
    if open {
        add(ui);
    }
    open && !was
}

pub fn note(ui: &mut Ui, text: impl Into<String>) {
    ui.add(Label::new(RichText::new(text).weak()).wrap());
}

pub fn alert(ui: &mut Ui, color: Color32, text: impl Into<String>) {
    ui.add(Label::new(RichText::new(text).color(color)).wrap());
}

/// The one button that does what the page is for.
pub fn primary(ui: &mut Ui, enabled: bool, text: &str) -> Response {
    let c = ink(ui);
    let button = egui::Button::new(RichText::new(text).color(c.background)).fill(c.accent);
    let response = ui.add_enabled(enabled, button);
    if response.has_focus() {
        let rect = response.rect.expand(2.0);
        let stroke = Stroke::new(1.0, c.bright);
        ui.painter()
            .rect_stroke(rect, 0.0, stroke, StrokeKind::Outside);
    }
    response
}

/// A field for one line, after a prompt.
pub fn field<'t>(text: &'t mut String, hint: &str) -> TextEdit<'t> {
    TextEdit::singleline(text)
        .hint_text(hint.to_string())
        .margin(Margin::symmetric(8, 4))
}

pub fn editor(ui: &mut Ui, text: &mut String, rows: usize) {
    ui.add(
        TextEdit::multiline(text)
            .code_editor()
            .margin(Margin::same(8))
            .desired_rows(rows)
            .desired_width(f32::INFINITY),
    );
}

/// What was redacted, where it was: a solid block with the rule's name on it.
pub fn blocked(c: &Colors, before: &str, rule: &str, after: &str) -> LayoutJob {
    let mut job = LayoutJob::default();
    let plain = TextFormat::simple(font(), c.dim);
    job.append(before, 0.0, plain.clone());
    job.append(&format!(" {rule} "), 0.0, block(c));
    job.append(after, 0.0, plain);
    job
}

pub fn block(c: &Colors) -> TextFormat {
    TextFormat {
        background: c.accent,
        ..TextFormat::simple(font(), c.background)
    }
}

/// `add`, at the right end of the line.
pub fn right(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    ui.with_layout(Layout::right_to_left(Align::Center), add);
}

/// The keys of a line below everything, `(key, what it does)`.
pub fn keys(ui: &mut Ui, all: &[(&str, &str)]) {
    let c = ink(ui);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 7.0;
        for (key, what) in all {
            ui.label(RichText::new(*key).color(c.accent));
            ui.label(RichText::new(*what).weak());
            ui.add_space(8.0);
        }
    });
}

/// j and k, and the arrows, go through what can be pressed, unless text is typed. They pass over
/// text fields, where the next one would be typed: Tab goes there.
pub fn walk(ctx: &egui::Context) {
    use egui::FocusDirection::{Next, Previous};
    let last = egui::Id::unique("ai-dlp walk");
    let mut go = None;
    if ctx.text_edit_focused() {
        go = ctx.data(|data| data.get_temp::<bool>(last));
    } else {
        let pressed = |key| ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, key));
        if pressed(Key::J) || pressed(Key::ArrowDown) {
            go = Some(true);
        } else if pressed(Key::K) || pressed(Key::ArrowUp) {
            go = Some(false);
        }
    }
    ctx.data_mut(|data| data.remove::<bool>(last));
    if let Some(down) = go {
        ctx.data_mut(|data| data.insert_temp(last, down));
        ctx.memory_mut(|m| m.move_focus(if down { Next } else { Previous }));
        // Once more, to see whether it is a field.
        ctx.request_repaint();
    }
}
