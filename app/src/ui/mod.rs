//! The window, as a terminal program is laid out: the pages along the top, a page of boxes, what is
//! not saved yet, and the keys.

mod activity;
mod detection;
mod kit;
pub mod look;
mod secrets;
mod services;
mod system;
mod viewer;

use crate::model::{Changes, Draft, History, Live, Settings};
use crate::program::{Answer, Done, Pick, Program, Runner};
use eframe::egui::{self, Key, Label, Margin, Modifiers, RichText, Ui};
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
    /// `theme`: the colors.toml to keep to ([`look::omarchy`]).
    pub fn new(ctx: &egui::Context, program: Program, theme: Option<PathBuf>) -> App {
        look::apply(ctx, theme);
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
                Answer::Whole(id, whole) => self.activity.read(id, *whole),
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

        self.shortcuts(ui.ctx());
        let c = kit::ink(ui);
        let frame = |x: i8, y: i8| {
            egui::Frame::new()
                .fill(c.background)
                .inner_margin(Margin::symmetric(x, y))
        };
        egui::Panel::top("pages")
            .resizable(false)
            .show_separator_line(false)
            .frame(frame(16, 12))
            .show(ui, |ui| self.top(ui));
        egui::Panel::bottom("keys")
            .resizable(false)
            .show_separator_line(false)
            .frame(frame(16, 8))
            .show(ui, |ui| self.keys(ui));
        if self.changes().count() > 0 || self.busy.is_some() || self.done.is_some() {
            egui::Panel::bottom("save")
                .resizable(false)
                .show_separator_line(false)
                .frame(egui::Frame::new().fill(c.background).inner_margin(Margin {
                    top: 8,
                    ..Margin::symmetric(16, 0)
                }))
                .show(ui, |ui| self.bar(ui));
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(c.background).inner_margin(Margin {
                right: 4,
                ..Margin::symmetric(16, 0)
            }))
            .show(ui, |ui| {
                if self.reading().is_some() {
                    let margin = Margin {
                        right: 12,
                        ..Margin::ZERO
                    };
                    let frame = egui::Frame::new().inner_margin(margin);
                    return frame.show(ui, |ui| self.request_page(ui)).inner;
                }
                egui::ScrollArea::vertical()
                    .id_salt(self.page as u8)
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        ui.set_max_width(ui.available_width().min(1200.0) - 12.0);
                        self.page(ui);
                        ui.add_space(16.0);
                    });
            });
    }

    /// The request that is open.
    fn reading(&self) -> Option<&viewer::Viewer> {
        let open = self.activity.open.as_ref();
        open.filter(|_| self.page == Page::Activity)
    }

    /// The keys that work everywhere, but while text is typed.
    fn shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::S)) {
            let changes = self.changes();
            if changes.count() > 0 && self.busy.is_none() && self.draft.problem().is_none() {
                self.save(SAVE, changes);
            }
        }
        if self.reading().is_none_or(|viewer| !viewer.scrolls()) {
            kit::walk(ctx);
        }
        if ctx.text_edit_focused() {
            return;
        }
        let digits = [Key::Num1, Key::Num2, Key::Num3, Key::Num4, Key::Num5];
        for (key, page) in digits.into_iter().zip(PAGES) {
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, key)) {
                self.page = page;
                self.activity.open = None;
            }
        }
    }

    /// The pages, and whether ai-dlp is on.
    fn top(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            for (n, page) in PAGES.into_iter().enumerate() {
                let (name, number) = (format!("{page:?}"), (n + 1).to_string());
                if kit::tab(ui, page == self.page, &name, &number).clicked() {
                    self.page = page;
                    self.activity.open = None;
                }
            }
            kit::right(ui, |ui| self.power(ui));
        });
    }

    /// Whether ai-dlp is on, and the button that turns it.
    fn power(&mut self, ui: &mut Ui) {
        let c = kit::ink(ui);
        let Some(live) = self.live.as_ref().filter(|live| live.installed) else {
            return;
        };
        let on = live.routing();
        let (state, color) = match (on, live.proxy == "active") {
            (true, true) => ("on", c.good),
            (true, false) => ("blocked", c.bad),
            _ => ("off", c.warn),
        };
        let what = if on { "Turn off" } else { "Turn on" };
        let button = ui.add_enabled(self.busy.is_none(), egui::Button::new(what));
        ui.add_space(6.0);
        ui.label(RichText::new(state).color(color));
        ui.label(RichText::new("ai-dlp").weak());
        if button.clicked() {
            self.command(what, &[if on { "off" } else { "on" }]);
        }
    }

    fn keys(&self, ui: &mut Ui) {
        let typing = ui.ctx().text_edit_focused();
        let mut all = match typing {
            true => vec![("esc", "leave the field"), ("tab", "next")],
            false => vec![
                ("1-5", "pages"),
                ("j k", "move"),
                ("space", "press"),
                ("tab", "fields too"),
            ],
        };
        if let Some(viewer) = self.reading().filter(|_| !typing) {
            all = vec![("esc", "back"), ("h l", "views")];
            match viewer.scrolls() {
                true => all.extend([
                    ("j k", "scroll"),
                    ("space", "page"),
                    ("g G", "top, end"),
                    ("/", "find"),
                    ("n N", "next, last"),
                ]),
                false => all.extend([("j k", "move"), ("enter", "press")]),
            }
        } else if self.page == Page::Activity && !typing {
            all.extend([("/", "search"), ("f", "flagged only")]);
        }
        if self.changes().count() > 0 {
            all.push((
                if cfg!(target_os = "macos") {
                    "cmd+s"
                } else {
                    "ctrl+s"
                },
                "save",
            ));
        }
        ui.horizontal(|ui| {
            kit::keys(ui, &all);
            kit::right(ui, |ui| {
                if let Some(live) = &self.live {
                    let late = match live.is_outdated() {
                        true => format!(", {} is out", live.latest),
                        false => String::new(),
                    };
                    ui.label(RichText::new(format!("{}{late}", live.version)).weak());
                }
            });
        });
    }

    fn page(&mut self, ui: &mut Ui) {
        if self.page == Page::Activity {
            return self.activity_page(ui);
        }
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
        kit::alert(ui, kit::ink(ui).bad, why);
        if ui.button("Try again").clicked() {
            self.runner.load_settings();
        }
        true
    }

    /// What is not saved yet, what is being done, or how it went.
    fn bar(&mut self, ui: &mut Ui) {
        let c = kit::ink(ui);
        if let Some(what) = self.busy {
            kit::pane(ui, what, "", |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("At work. It may ask for your password.");
                });
            });
            return;
        }
        if let Some(done) = &self.done {
            let said = match done.what {
                SAVE | services::RENEW if done.ok => match done.output.contains("ca: new") {
                    true => RESTART,
                    // Only what went to stderr is news.
                    false => done.output.trim_start_matches("saved").trim(),
                },
                _ => done.output.as_str(),
            };
            let close = kit::pane(ui, done.what, "", |ui| {
                let mut close = false;
                ui.horizontal(|ui| {
                    match done.ok {
                        true => ui.label(RichText::new("Done").color(c.good)),
                        false => ui.label(RichText::new("Failed").color(c.bad)),
                    };
                    kit::right(ui, |ui| close = ui.button("Close").clicked());
                });
                if !said.is_empty() {
                    let scroll = egui::ScrollArea::vertical().max_height(140.0);
                    scroll.show(ui, |ui| {
                        ui.add(Label::new(said).selectable(true).wrap());
                    });
                }
                close
            });
            if close {
                self.done = None;
            }
        }
        let changes = self.changes();
        let title = match changes.count() {
            0 => return,
            1 => "1 change not saved".to_string(),
            n => format!("{n} changes not saved"),
        };
        let problem = self.draft.problem();
        let (mut save, mut discard) = (false, false);
        kit::pane(ui, &title, "", |ui| {
            ui.horizontal(|ui| {
                save = kit::primary(ui, problem.is_none(), "Save").clicked();
                discard = ui.button("Discard").clicked();
                if let Some(why) = &problem {
                    kit::alert(ui, c.bad, why);
                } else if changes.domains.is_some() {
                    kit::note(ui, format!("Saving makes a new certificate. {RESTART}"));
                }
            });
        });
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

    /// What it waits for, or what went wrong.
    pub fn waits(&self) -> String {
        let (saved, live) = (self.saved.is_some(), self.live.is_some());
        let (unread, busy) = (&self.unread, &self.busy);
        format!("settings read: {saved}, feed: {live}, {unread:?}, at work: {busy:?}")
    }

    pub fn is_busy(&self) -> bool {
        self.busy.is_some()
    }

    pub fn result(&self) -> Option<&Done> {
        self.done.as_ref()
    }
}

type Week = Option<History>;
