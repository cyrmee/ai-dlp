//! The look: one accent, no frames, space instead of lines; light or dark as the desktop is.

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Sense,
    Stroke, TextStyle, Theme, Ui, Visuals, WidgetInfo, vec2,
};
use std::sync::Arc;

/// The system's interface fonts, the first that is there; else egui's own.
const FONTS: [&str; 7] = [
    "/usr/share/fonts/Adwaita/AdwaitaSans-Regular.ttf",
    "/usr/share/fonts/inter/InterVariable.ttf",
    "/usr/share/fonts/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
    "/System/Library/Fonts/SFNS.ttf",
    r"C:\Windows\Fonts\segoeui.ttf",
];

pub struct Colors {
    pub accent: Color32,
    pub warn: Color32,
    pub bad: Color32,
    /// Under what the pointer is on or what is open.
    pub raised: Color32,
}

pub fn colors(ui: &Ui) -> Colors {
    match ui.visuals().dark_mode {
        true => Colors {
            accent: Color32::from_rgb(0x4c, 0xc3, 0x8a),
            warn: Color32::from_rgb(0xe5, 0xb4, 0x54),
            bad: Color32::from_rgb(0xf0, 0x7a, 0x72),
            raised: Color32::from_rgb(0x22, 0x25, 0x28),
        },
        false => Colors {
            accent: Color32::from_rgb(0x12, 0x7a, 0x4e),
            warn: Color32::from_rgb(0x8f, 0x5d, 0x00),
            bad: Color32::from_rgb(0xb8, 0x33, 0x2b),
            raised: Color32::from_rgb(0xec, 0xee, 0xef),
        },
    }
}

pub fn apply(ctx: &egui::Context) {
    if let Some(font) = FONTS.iter().find_map(|file| std::fs::read(file).ok()) {
        let mut fonts = FontDefinitions::default();
        fonts
            .font_data
            .insert("system".into(), Arc::new(FontData::from_owned(font)));
        let family = fonts.families.entry(FontFamily::Proportional).or_default();
        family.insert(0, "system".into());
        ctx.set_fonts(fonts);
    }
    ctx.set_visuals_of(Theme::Dark, visuals(true));
    ctx.set_visuals_of(Theme::Light, visuals(false));
    ctx.all_styles_mut(|style| {
        let sizes = [
            (TextStyle::Heading, 21.0),
            (TextStyle::Body, 14.0),
            (TextStyle::Button, 14.0),
            (TextStyle::Small, 12.0),
        ];
        for (text, size) in sizes {
            style
                .text_styles
                .insert(text, FontId::new(size, FontFamily::Proportional));
        }
        style.text_styles.insert(
            TextStyle::Monospace,
            FontId::new(12.5, FontFamily::Monospace),
        );
        style.spacing.item_spacing = vec2(8.0, 8.0);
        style.spacing.button_padding = vec2(12.0, 6.0);
        style.spacing.interact_size.y = 30.0;
        style.spacing.scroll = egui::style::ScrollStyle::thin();
        style.interaction.selectable_labels = false;
    });
}

fn visuals(dark: bool) -> Visuals {
    let (mut v, page, field, button, hover, text, weak) = if dark {
        (
            Visuals::dark(),
            Color32::from_rgb(0x17, 0x19, 0x1b),
            Color32::from_rgb(0x20, 0x23, 0x26),
            Color32::from_rgb(0x2a, 0x2e, 0x32),
            Color32::from_rgb(0x35, 0x3a, 0x3f),
            Color32::from_rgb(0xe6, 0xe8, 0xea),
            Color32::from_rgb(0x9a, 0xa1, 0xa8),
        )
    } else {
        (
            Visuals::light(),
            Color32::from_rgb(0xfa, 0xfa, 0xfa),
            Color32::from_rgb(0xee, 0xf0, 0xf1),
            Color32::from_rgb(0xe6, 0xe8, 0xea),
            Color32::from_rgb(0xda, 0xdd, 0xe0),
            Color32::from_rgb(0x1b, 0x1e, 0x21),
            Color32::from_rgb(0x5d, 0x65, 0x6d),
        )
    };
    v.panel_fill = page;
    v.window_fill = page;
    v.extreme_bg_color = field;
    v.text_edit_bg_color = Some(field);
    v.weak_text_color = Some(weak);
    v.selection.bg_fill = hover;
    v.selection.stroke = Stroke::new(1.0, text);
    let w = &mut v.widgets;
    for (state, fill) in [
        (&mut w.noninteractive, page),
        (&mut w.inactive, button),
        (&mut w.hovered, hover),
        (&mut w.active, hover),
        (&mut w.open, hover),
    ] {
        state.bg_fill = fill;
        state.weak_bg_fill = fill;
        state.corner_radius = CornerRadius::same(7);
        state.fg_stroke = Stroke::new(1.0, text);
        state.bg_stroke = Stroke::NONE;
        state.expansion = 0.0;
    }
    v
}

/// A switch: a label's worth of `name` for screen readers, nothing beside it.
pub fn switch(ui: &mut Ui, on: &mut bool, name: &str) -> egui::Response {
    let (rect, mut response) = ui.allocate_exact_size(vec2(36.0, 20.0), Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    let enabled = ui.is_enabled();
    response.widget_info(|| WidgetInfo::selected(egui::Role::CheckBox, enabled, *on, name));
    let at = ui.ctx().animate_bool_responsive(response.id, *on);
    let off = ui.visuals().widgets.hovered.bg_fill;
    let fill = off.lerp_to_gamma(colors(ui).accent, at);
    let ring = match response.has_focus() {
        true => Stroke::new(2.0, ui.visuals().text_color()),
        false => Stroke::NONE,
    };
    let painter = ui.painter();
    painter.rect(rect, 10.0, fill, ring, egui::StrokeKind::Outside);
    let x = egui::lerp(rect.left() + 10.0..=rect.right() - 10.0, at);
    painter.circle_filled(egui::pos2(x, rect.center().y), 7.0, Color32::WHITE);
    response
}

/// A setting: its name, a line that explains it, and its control on the right.
pub fn setting(ui: &mut Ui, name: &str, about: &str, control: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        let room = (ui.available_width() - 150.0).max(120.0);
        ui.vertical(|ui| {
            ui.set_width(room);
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(name);
            if !about.is_empty() {
                ui.add(egui::Label::new(egui::RichText::new(about).small().weak()).wrap());
            }
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), control);
    });
    ui.add_space(6.0);
}

/// The title of a group of settings.
pub fn group(ui: &mut Ui, title: &str) {
    ui.add_space(18.0);
    ui.label(
        egui::RichText::new(title)
            .size(13.0)
            .color(colors(ui).accent),
    );
    ui.add_space(2.0);
}

pub fn note(ui: &mut Ui, text: impl Into<String>) {
    ui.add(egui::Label::new(egui::RichText::new(text).small().weak()).wrap());
}

/// A button for the one thing to do next.
pub fn primary(ui: &mut Ui, enabled: bool, text: &str) -> egui::Response {
    let ink = match ui.visuals().dark_mode {
        true => Color32::from_rgb(0x0c, 0x1c, 0x14),
        false => Color32::WHITE,
    };
    let button = egui::Button::new(egui::RichText::new(text).color(ink)).fill(colors(ui).accent);
    ui.add_enabled(enabled, button)
}

/// Text of a program, to select and copy.
pub fn output(ui: &mut Ui, text: &str) {
    egui::Frame::new()
        .fill(ui.visuals().extreme_bg_color)
        .corner_radius(7)
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let text = egui::RichText::new(text).monospace();
            ui.add(egui::Label::new(text).selectable(true).wrap());
        });
}
