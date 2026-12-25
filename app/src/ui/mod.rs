//! The window: five pages on the left, a page, and the bar that saves.

mod activity;
mod detection;
mod secrets;
mod services;
mod system;
mod theme;

use crate::model::{Changes, Detail, Draft, History, Live, Settings};
use crate::program::{Answer, Done, Pick, Program, Runner};
use eframe::egui::{self, Align, Layout, Margin, RichText, Ui};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Page {
    Activity,
    Detection,
    Services,
    Secrets,
    System,
}

const PAGES: [Page; 5] = [
    Page::Activity,
    Page::Detection,
    Page::Services,
    Page::Secrets,
    Page::System,
];

pub struct App {
    runner: Runner,
    page: Page,
    live: Option<Live>,
    /// The settings in effect, and as edited; None until they are read.
    saved: Option<Settings>,
    draft: Draft,
    /// Why the settings cannot be shown.
    unread: Option<String>,
    /// The command at work: one at a time, since each may ask for the password.
    busy: Option<&'static str>,
    done: Option<Done>,
    /// Whether the window had the focus when it was last drawn.
    focused: bool,
    activity: activity::State,
    services: services::State,
    secrets: secrets::State,
    system: system::State,
}

impl App {
    pub fn new(ctx: &egui::Context, program: Program) -> App {
        theme::apply(ctx);
        let wake = ctx.clone();
        let runner = Runner::new(program, move || wake.request_repaint());
        runner.load_settings();
        runner.follow(Duration::ZERO);
        App {
            runner,
            page: Page::Activity,
            live: None,
            saved: None,
            draft: Draft::default(),
            unread: None,
            busy: None,
            done: None,
            focused: true,
            activity: Default::default(),
            services: Default::default(),
            secrets: Default::default(),
            system: Default::default(),
        }
    }

    fn changes(&self) -> Changes {
        match &self.saved {
            Some(saved) => self.draft.changes(saved),
            None => Changes::default(),
        }
    }

    fn take_answers(&mut self) {
        for answer in self.runner.answers() {
            match answer {
                Answer::Settings(Ok(settings)) => {
                    self.unread = None;
                    // Edits not saved yet stay; saving finds out whether they still fit.
                    if self.changes().count() == 0 {
                        self.draft = Draft::of(&settings);
                        self.saved = Some(*settings);
                    }
                }
                Answer::Settings(Err(why)) => self.unread = Some(why),
                Answer::Live(live) => self.live = Some(*live),
                Answer::FeedEnded => self.runner.follow(Duration::from_secs(5)),
                Answer::Detail(id, detail) => self.activity.loaded(id, detail),
                Answer::History(history) => self.activity.history = Some(history),
                Answer::Picked(pick, paths) => self.picked(pick, paths),
                Answer::Done(done) => self.finished(done),
            }
        }
    }

    fn finished(&mut self, done: Done) {
        self.busy = None;
        if done.ok && done.what == SAVE {
            // What is in effect is read again below, and becomes the draft.
            self.draft = self.saved.as_ref().map(Draft::of).unwrap_or_default();
        }
        if system::CHECKS.contains(&done.what) {
            self.system.result = Some(done);
        } else {
            self.done = Some(done);
        }
        self.runner.load_settings();
    }

    fn picked(&mut self, pick: Pick, paths: Vec<PathBuf>) {
        if paths.is_empty() || self.busy.is_some() {
            return;
        }
        let mut args: Vec<_> = match pick {
            Pick::SecretFiles => vec!["add-secrets".into()],
            Pick::HarvestFolder => vec!["harvest".into(), "add".into()],
        };
        args.extend(paths.into_iter().map(PathBuf::into_os_string));
        let what = match pick {
            Pick::SecretFiles => "Add secrets",
            Pick::HarvestFolder => "Add folder",
        };
        self.start(what, args, None);
    }

    /// Runs `ai-dlp ARGS`; what it said is shown at its end.
    fn start(&mut self, what: &'static str, args: Vec<std::ffi::OsString>, input: Option<String>) {
        self.busy = Some(what);
        self.done = None;
        self.runner.run(what, args, input);
    }

    fn command(&mut self, what: &'static str, args: &[&str]) {
        self.start(what, args.iter().map(Into::into).collect(), None);
    }

    fn save(&mut self, what: &'static str, changes: Changes) {
        if let Some(saved) = self.saved.clone() {
            self.busy = Some(what);
            self.done = None;
            self.runner.save(what, changes, saved);
        }
    }

    pub fn show(&mut self, ui: &mut Ui) {
        self.take_answers();
        // Back in the window: the settings may have been changed elsewhere.
        let focused = ui.input(|i| i.focused);
        if focused && !self.focused && self.busy.is_none() {
            self.runner.load_settings();
        }
        self.focused = focused;

        let page = ui.visuals().panel_fill;
        let frame = |x: i8, y: i8| {
            egui::Frame::new()
                .fill(page)
                .inner_margin(Margin::symmetric(x, y))
        };
        egui::Panel::left("pages")
            .exact_size(180.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(frame(14, 18))
            .show(ui, |ui| self.sidebar(ui));
        if self.changes().count() > 0 || self.busy.is_some() || self.done.is_some() {
            egui::Panel::bottom("save")
                .resizable(false)
                .show_separator_line(true)
                .frame(frame(24, 12))
                .show(ui, |ui| self.bar(ui));
        }
        egui::CentralPanel::default()
            .frame(frame(24, 18))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(self.page as u8)
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        ui.set_max_width(ui.available_width().min(680.0) - 8.0);
                        self.page(ui);
                        ui.add_space(24.0);
                    });
            });
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        for page in PAGES {
            let text = RichText::new(format!("{page:?}"));
            let text = match page == self.page {
                true => text.strong(),
                false => text.weak(),
            };
            let button = egui::Button::selectable(page == self.page, text)
                .min_size(egui::vec2(ui.available_width(), 32.0));
            ui.scope(|ui| {
                ui.visuals_mut().selection.bg_fill = theme::colors(ui).raised;
                ui.visuals_mut().selection.stroke.color = ui.visuals().strong_text_color();
                ui.spacing_mut().item_spacing.y = 2.0;
                if ui.add(button).clicked() {
                    self.page = page;
                }
            });
        }
        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            if let Some(live) = &self.live {
                theme::note(ui, format!("Version {}", live.version));
                if live.is_outdated() {
                    theme::note(ui, format!("{} is out", live.latest));
                }
            }
        });
    }

    fn page(&mut self, ui: &mut Ui) {
        if self.page == Page::Activity {
            return self.activity_page(ui);
        }
        ui.heading(format!("{:?}", self.page));
        self.unread_line(ui);
        if self.saved.is_none() {
            if self.unread.is_none() {
                ui.spinner();
            }
            return;
        }
        match self.page {
            Page::Activity => {}
            Page::Detection => self.detection_page(ui),
            Page::Services => self.services_page(ui),
            Page::Secrets => self.secrets_page(ui),
            Page::System => self.system_page(ui),
        }
    }

    /// Why the settings could not be read, if so.
    fn unread_line(&self, ui: &mut Ui) -> bool {
        let Some(why) = &self.unread else {
            return false;
        };
        ui.add_space(8.0);
        let why = RichText::new(why).color(theme::colors(ui).bad);
        ui.add(egui::Label::new(why).wrap());
        if ui.button("Try again").clicked() {
            self.runner.load_settings();
        }
        true
    }

    /// What is not saved yet, what is being done, or how it went.
    fn bar(&mut self, ui: &mut Ui) {
        let changes = self.changes();
        let count = changes.count();
        if let Some(what) = self.busy {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("{what}\u{2026}"));
            });
            return;
        }
        if let Some(done) = &self.done {
            let mut close = false;
            let color = match done.ok {
                true => theme::colors(ui).accent,
                false => theme::colors(ui).bad,
            };
            ui.horizontal(|ui| {
                let state = if done.ok { "done" } else { "failed" };
                ui.colored_label(color, format!("{}: {state}", done.what));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    close = ui.button("Close").clicked();
                });
            });
            let said = match done.what {
                SAVE | services::RENEW if done.ok => match done.output.contains("ca: new") {
                    true => RESTART,
                    // Only what went to stderr is news.
                    false => done.output.trim_start_matches("saved").trim(),
                },
                _ => done.output.as_str(),
            };
            if !said.is_empty() {
                egui::ScrollArea::vertical()
                    .max_height(140.0)
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(RichText::new(said).weak())
                                .selectable(true)
                                .wrap(),
                        );
                    });
            }
            if close {
                self.done = None;
            }
        }
        if count == 0 {
            return;
        }
        let problem = self.draft.problem();
        let (mut save, mut discard) = (false, false);
        ui.horizontal(|ui| {
            match &problem {
                Some(why) => ui.colored_label(theme::colors(ui).bad, why),
                None => ui.label(match count {
                    1 => "1 change not saved".to_string(),
                    n => format!("{n} changes not saved"),
                }),
            };
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                save = theme::primary(ui, problem.is_none(), "Save").clicked();
                discard = ui.button("Discard").clicked();
            });
        });
        if changes.domains.is_some() {
            theme::note(ui, format!("Saving makes a new certificate. {RESTART}"));
        }
        if save {
            self.save(SAVE, changes);
        } else if discard {
            self.draft = self.saved.as_ref().map(Draft::of).unwrap_or_default();
            self.done = None;
            self.runner.load_settings();
        }
    }
}

const SAVE: &str = "Save";

const RESTART: &str = "Then restart your browser and every AI app, Claude Code sessions too: they \
                       cannot connect until they have read the new certificate.";

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        self.show(ui);
    }
}

/// For the tests: what they look at and set.
#[doc(hidden)]
impl App {
    pub fn is_loaded(&self) -> bool {
        self.saved.is_some() && self.live.is_some()
    }

    pub fn is_busy(&self) -> bool {
        self.busy.is_some()
    }

    pub fn result(&self) -> Option<&Done> {
        self.done.as_ref()
    }
}

type Loaded = (String, Option<Detail>);
type Week = Option<History>;
