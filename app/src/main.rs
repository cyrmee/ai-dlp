use aidlp_app::{program::Program, ui::App};
use eframe::egui::ViewportBuilder;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_title("ai-dlp")
            .with_app_id("ai-dlp-app")
            .with_inner_size([860.0, 640.0])
            .with_min_inner_size([640.0, 420.0]),
        ..Default::default()
    };
    eframe::run_native(
        "ai-dlp",
        options,
        Box::new(|cc| Ok(Box::new(App::new(&cc.egui_ctx, Program::installed())))),
    )
}
