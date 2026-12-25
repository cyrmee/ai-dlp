//! The colors and the font: Omarchy's, of the theme that is on now, and again when it changes.
//! Elsewhere the colors are those of two of Omarchy's own themes, one dark and one light.

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Id, Stroke,
    TextStyle, Theme, Visuals, vec2,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Colors {
    pub background: Color32,
    /// Under the row that has the focus.
    pub selection: Color32,
    /// Borders.
    pub line: Color32,
    pub text: Color32,
    pub dim: Color32,
    pub bright: Color32,
    pub accent: Color32,
    pub good: Color32,
    pub warn: Color32,
    pub bad: Color32,
}

/// Tokyo Night's and Flexoki Light's.
const DARK: &str = "background = \"#1a1b26\"\nselection = \"#292e42\"\nmuted = \"#414868\"\nforeground = \"#a9b1d6\"\ndark_foreground = \"#565f89\"\nbright_foreground = \"#c0caf5\"\naccent = \"#7aa2f7\"\ngreen = \"#9ece6a\"\nyellow = \"#e0af68\"\nred = \"#f7768e\"";
const LIGHT: &str = "background = \"#fffcf0\"\nselection = \"#e6e4d9\"\nmuted = \"#b7b5ac\"\nforeground = \"#100f0f\"\ndark_foreground = \"#6f6e69\"\nbright_foreground = \"#100f0f\"\naccent = \"#205ea6\"\ngreen = \"#66800b\"\nyellow = \"#ad8301\"\nred = \"#af3029\"";

impl Colors {
    /// The colors of an Omarchy colors.toml; None when it lacks one. Text that a theme makes too
    /// faint to read is brought nearer to its foreground.
    fn read(text: &str) -> Option<Colors> {
        let get = |name: &str| {
            text.lines().find_map(|line| {
                let (key, value) = line.split_once('=')?;
                let value = value.trim().trim_matches(['"', '\'']);
                (key.trim() == name).then(|| Color32::from_hex(value).ok())?
            })
        };
        let (background, text) = (get("background")?, get("foreground")?);
        let ink = |name: &str, least: f32| Some(readable(get(name)?, background, text, least));
        Some(Colors {
            background,
            text,
            selection: get("selection")?,
            line: ink("muted", 1.6)?,
            dim: ink("dark_foreground", 4.5)?,
            bright: get("bright_foreground")?,
            accent: ink("accent", 4.5)?,
            good: ink("green", 4.5)?,
            warn: ink("yellow", 4.5)?,
            bad: ink("red", 4.5)?,
        })
    }

    fn is_dark(&self) -> bool {
        luminance(self.background) < 0.2
    }
}

/// WCAG's relative luminance.
fn luminance(color: Color32) -> f32 {
    let [r, g, b] = [color.r(), color.g(), color.b()].map(|c| {
        let c = f32::from(c) / 255.0;
        match c <= 0.040_45 {
            true => c / 12.92,
            false => ((c + 0.055) / 1.055).powf(2.4),
        }
    });
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

fn contrast(a: Color32, b: Color32) -> f32 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

fn readable(color: Color32, on: Color32, toward: Color32, least: f32) -> Color32 {
    (0..=10u8)
        .map(|step| color.lerp_to_gamma(toward, f32::from(step) / 10.0))
        .find(|c| contrast(*c, on) >= least)
        .unwrap_or(toward)
}

/// colors.toml of the Omarchy theme that is on.
pub fn omarchy() -> Option<PathBuf> {
    let state = match std::env::var_os("XDG_STATE_HOME") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => PathBuf::from(std::env::var_os("HOME")?).join(".local/state"),
    };
    Some(state.join("omarchy/current/theme/colors.toml"))
}

fn slot() -> Id {
    Id::unique("ai-dlp colors")
}

pub fn colors(ctx: &egui::Context) -> Colors {
    let both: Option<[Colors; 2]> = ctx.data(|data| data.get_temp(slot()));
    let [dark, light] = both.unwrap_or_else(defaults);
    match ctx.theme() {
        Theme::Dark => dark,
        Theme::Light => light,
    }
}

fn defaults() -> [Colors; 2] {
    [DARK, LIGHT].map(|text| Colors::read(text).expect("the app's own colors are whole"))
}

/// Sets the look, and keeps to the theme in the file `theme`.
pub fn apply(ctx: &egui::Context, theme: Option<PathBuf>) {
    fonts(ctx);
    let read = |file: &PathBuf| std::fs::read_to_string(file).unwrap_or_default();
    let mut text = theme.as_ref().map(read).unwrap_or_default();
    paint(ctx, &text);
    let Some(file) = theme else { return };
    let ctx = ctx.clone();
    // A theme is a new folder in the old one's place, so the file is looked at, not watched.
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(1));
            let now = read(&file);
            // Not there for a moment, while the folders change places.
            if now != text && Colors::read(&now).is_some() {
                text = now;
                paint(&ctx, &text);
                ctx.request_repaint();
            }
        }
    });
}

fn paint(ctx: &egui::Context, theme: &str) {
    // A theme is dark or light itself, whatever the desktop says.
    let both = match Colors::read(theme) {
        Some(colors) => [colors, colors],
        None => defaults(),
    };
    ctx.data_mut(|data| data.insert_temp(slot(), both));
    let [dark, light] = both;
    ctx.set_visuals_of(Theme::Dark, visuals(&dark));
    ctx.set_visuals_of(Theme::Light, visuals(&light));
}

fn visuals(c: &Colors) -> Visuals {
    let mut v = match c.is_dark() {
        true => Visuals::dark(),
        false => Visuals::light(),
    };
    v.panel_fill = c.background;
    v.window_fill = c.background;
    v.extreme_bg_color = c.background;
    v.text_edit_bg_color = Some(c.background);
    v.weak_text_color = Some(c.dim);
    v.selection.bg_fill = c.selection;
    v.selection.stroke = Stroke::new(1.0, c.accent);
    v.text_cursor.stroke = Stroke::new(8.0, c.accent.gamma_multiply(0.6));
    let w = &mut v.widgets;
    // What the pointer or the focus is on is drawn the other way round, as in a terminal.
    for (state, fill, ink, border) in [
        (&mut w.noninteractive, c.background, c.text, c.line),
        (&mut w.inactive, c.background, c.text, c.line),
        (&mut w.hovered, c.selection, c.bright, c.accent),
        (&mut w.active, c.accent, c.background, c.accent),
        (&mut w.open, c.selection, c.bright, c.accent),
    ] {
        state.bg_fill = fill;
        state.weak_bg_fill = fill;
        state.corner_radius = CornerRadius::ZERO;
        state.fg_stroke = Stroke::new(1.0, ink);
        state.bg_stroke = Stroke::new(1.0, border);
        state.expansion = 0.0;
    }
    v
}

/// The font the terminal has: the system's own answer on Linux.
fn font_file() -> Option<Vec<u8>> {
    let asked = std::process::Command::new("fc-match")
        .args(["-f", "%{file}", "monospace"])
        .output();
    let asked = asked
        .ok()
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned());
    let known = [
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\consola.ttf",
    ];
    asked
        .iter()
        .map(String::as_str)
        .chain(known)
        .filter(|file| !file.is_empty())
        .find_map(|file| std::fs::read(file).ok())
}

fn fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let mono = fonts.families.entry(FontFamily::Monospace).or_default();
    if let Some(font) = font_file() {
        let font = Arc::new(FontData::from_owned(font));
        fonts.font_data.insert("terminal".into(), font);
        mono.insert(0, "terminal".into());
    }
    // One font everywhere.
    let mono = mono.clone();
    fonts.families.insert(FontFamily::Proportional, mono);
    ctx.set_fonts(fonts);
    ctx.all_styles_mut(|style| {
        for text in [
            TextStyle::Heading,
            TextStyle::Body,
            TextStyle::Button,
            TextStyle::Small,
            TextStyle::Monospace,
        ] {
            style
                .text_styles
                .insert(text, FontId::new(super::kit::SIZE, FontFamily::Monospace));
        }
        style.spacing.item_spacing = vec2(8.0, 6.0);
        style.spacing.button_padding = vec2(9.0, 3.0);
        style.spacing.interact_size.y = 24.0;
        style.spacing.scroll = egui::style::ScrollStyle::thin();
        // Beside the boxes, in the margin the page leaves it.
        style.spacing.scroll.floating_allocated_width = 0.0;
        style.interaction.selectable_labels = false;
        style.animation_time = 0.0;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_theme_is_read_whole_or_not_at_all() {
        let dark = Colors::read(DARK).unwrap();
        assert!(dark.is_dark() && !Colors::read(LIGHT).unwrap().is_dark());
        assert_eq!(dark.background, Color32::from_rgb(0x1a, 0x1b, 0x26));
        assert_eq!(Colors::read("accent = \"#123456\""), None);
        assert_eq!(Colors::read(&DARK.replace("#7aa2f7", "blue")), None);
    }

    #[test]
    fn every_ink_can_be_read() {
        // A theme whose inks are all but its background.
        let faint = LIGHT
            .replace("#6f6e69", "#f5f2e6")
            .replace("#ad8301", "#ffee99");
        for theme in [DARK, LIGHT, &faint] {
            let c = Colors::read(theme).unwrap();
            for ink in [c.dim, c.accent, c.good, c.warn, c.bad] {
                assert!(contrast(ink, c.background) >= 4.5, "{ink:?}");
            }
        }
    }
}
