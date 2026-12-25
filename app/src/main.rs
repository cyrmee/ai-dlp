// No console window behind it on Windows.
#![cfg_attr(windows, windows_subsystem = "windows")]

use aidlp_app::program::Program;
use aidlp_app::ui::{App, look};
use eframe::egui::ViewportBuilder;

/// For the title bar and the taskbar; Linux takes it from the app's desktop entry.
fn icon() -> eframe::egui::IconData {
    let png = include_bytes!("../icon.png");
    eframe::icon_data::from_png_bytes(png).unwrap_or_default()
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_title("ai-dlp")
            .with_app_id("ai-dlp-app")
            .with_inner_size([980.0, 700.0])
            .with_min_inner_size([640.0, 420.0])
            .with_icon(icon()),
        ..Default::default()
    };
    eframe::run_native(
        "ai-dlp",
        options,
        Box::new(|cc| {
            Ok(Box::new(App::new(
                &cc.egui_ctx,
                Program::installed(),
                look::omarchy(),
            )))
        }),
    )
}
