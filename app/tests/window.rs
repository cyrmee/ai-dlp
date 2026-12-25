//! The window, clicked through without a display. `ai-dlp` is a script that answers as the
//! real one does and keeps what it was given; `end_to_end` uses the real one.
#![cfg(unix)]

use aidlp_app::program::Program;
use aidlp_app::ui::App;
use eframe::egui::{Theme, accesskit::Role, vec2};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const DOMAINS: &str = include_str!("../../core/domains.txt");

struct Fake(tempfile::TempDir);

impl Fake {
    fn new() -> Fake {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let fake = Fake(dir);
        let categories = [
            ("phone", "Ethiopian mobile numbers (09.., 07.., +251)", true),
            ("email", "email addresses", true),
            ("card", "card numbers (Luhn-checked)", true),
            (
                "names",
                "names after a person-name label (full_name: ...)",
                false,
            ),
        ];
        let pii: Vec<_> = categories
            .iter()
            .map(|(name, what, on)| serde_json::json!({"name": name, "what": what, "on": on}))
            .collect();
        fake.settings(&serde_json::json!({
            "version": "0.7.7", "reveal": false, "containersSupported": true, "containers": false,
            "containersInspected": false, "workers": "auto", "scanMemory": "auto", "keepRequests": "50",
            "pii": pii, "emailAllow": ["corp.example"], "domains": DOMAINS,
            "uncovered": [], "rules": "[extend]\nuseDefault = true\n",
            "allow": [{"fingerprint": "ab".repeat(32), "note": "2026-12-03"}],
            "harvestAuto": true, "harvestFolders": ["/home/me/source"], "problems": [],
        }));
        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_millis() as i64;
        let request = |ago: i64, app: &str, host: &str, action: &str, rules, id: &str| {
            serde_json::json!({
                "time": now - ago * 1000, "app": app, "host": host, "action": action,
                "rules": rules, "id": id, "path": "/v1/messages", "notes": [], "reason": "",
                "attachments": [], "method": "POST", "bytes": 900, "test": false, "port": 1,
            })
        };
        let none = serde_json::json!({});
        fake.write("live", &serde_json::json!({
            "installed": true, "proxy": "active", "firewall": "active", "error": "",
            "counts": {"allowed": 412, "redacted": 9, "refused": 1, "rejected": 0, "attachments": 3},
            "version": "0.7.7", "latest": "", "caTrusted": true,
            "recent": [
                request(4, "Claude Code", "api.anthropic.com", "redacted",
                    serde_json::json!({"password-assignment": 2, "aws-access-token": 1}), "one"),
                request(200, "Chrome", "chatgpt.com", "allowed", none.clone(), "two"),
                request(9000, "Codex", "api.openai.com", "refused", none, "three"),
            ],
        }).to_string());
        fake.write("detail", r#"{"changes":[{"rule":"password-assignment","marker":"[marker]","before":"DB_PASSWORD=","after":" DB_HOST=db.internal","count":2,"allowable":true}]}"#);
        let marker = ["[REDACTED", ":password-assignment:3f9a]"].concat();
        let talk: Vec<_> = (0..40)
            .map(|n| serde_json::json!({"role": "user", "content": format!("question {n}")}))
            .chain([serde_json::json!({"role": "assistant", "content": [
                {"type": "text", "text": "I will look at the settings."},
                {"type": "tool_use", "name": "Bash", "input": {"command": "cat .env", "timeout": 5}},
            ]}), serde_json::json!({"role": "user", "content": [
                {"type": "tool_result", "content": format!("DB_HOST=db.internal\nDB_PASSWORD={marker}\nDB_NAME=app")},
            ]})])
            .collect();
        let body = serde_json::json!({
            "model": "claude-opus-5-6", "max_tokens": 32000, "stream": true,
            "system": "You are a careful assistant.", "messages": talk,
        });
        fake.write(
            "request",
            &serde_json::json!({
                "method": "POST", "host": "api.anthropic.com", "path": "/v1/messages",
                "headers": [["content-type", "application/json"], ["authorization", "[hidden]"]],
                "body": serde_json::to_string_pretty(&body).unwrap(), "truncated": false,
            })
            .to_string(),
        );
        fake.write("history", r#"{"days":[{"date":"2026-12-25","allowed":412,"redacted":9}],"rules":[{"name":"password-assignment","count":7}],"hosts":[]}"#);
        // Each run that changes something: its arguments, then its stdin.
        fake.script(
            "ai-dlp",
            r#"case "$1 $2" in
  "settings ") cat "$D/settings"; exit;;
  "widget feed") cat "$D/live"; echo; exec sleep 60;;
  "widget detail") cat "$D/detail"; exit;;
  "widget request") cat "$D/request"; exit;;
  "widget history") cat "$D/history"; exit;;
esac
{ echo "$*"; cat; } >> "$D/calls"
echo "said something"; exit "$(cat "$D/code" 2>/dev/null || echo 0)""#,
        );
        fake
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        // Whole or not at all: a run may be reading it.
        std::fs::write(self.path("new"), text).unwrap();
        std::fs::rename(self.path("new"), self.path(name)).unwrap();
    }

    fn settings(&self, value: &serde_json::Value) {
        self.write("settings", &value.to_string());
    }

    fn script(&self, name: &str, body: &str) {
        let text = format!("#!/bin/bash\nD='{}'\n{body}\n", self.0.path().display());
        std::fs::write(self.path(name), text).unwrap();
        std::fs::set_permissions(self.path(name), PermissionsExt::from_mode(0o755)).unwrap();
    }

    fn program(&self) -> Program {
        Program {
            ai_dlp: self.path("ai-dlp"),
        }
    }

    fn calls(&self) -> String {
        std::fs::read_to_string(self.path("calls")).unwrap_or_default()
    }
}

fn open(program: Program, theme: Theme) -> Harness<'static, App> {
    open_as(program, theme, None)
}

fn open_as(program: Program, theme: Theme, look: Option<PathBuf>) -> Harness<'static, App> {
    let mut window = Harness::builder()
        .with_size(vec2(980.0, 3000.0))
        .with_theme(theme)
        .build_eframe(|cc| App::new(&cc.egui_ctx, program, look));
    until(&mut window, App::is_loaded);
    window
}

/// Draws until `ready`; the answers come from threads.
fn until(window: &mut Harness<'_, App>, ready: impl Fn(&App) -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !ready(window.state()) {
        let state = window.state().waits();
        assert!(Instant::now() < end, "no answer: {state}");
        std::thread::sleep(Duration::from_millis(10));
        window.step();
    }
    window.run_steps(6);
}

fn click(window: &mut Harness<'_, App>, name: &str) {
    // A setting's text has its switch's name; the switch is meant.
    let node = window
        .query_all_by_label(name)
        .find(|node| node.accesskit_node().role() != Role::Label);
    node.unwrap_or_else(|| panic!("no {name}")).click();
    window.run_steps(6);
}

fn finish(window: &mut Harness<'_, App>) {
    until(window, |app| !app.is_busy());
}

#[test]
fn several_settings_are_saved_at_once() {
    let fake = Fake::new();
    let mut window = open(fake.program(), Theme::Dark);
    assert!(window.query_by_label("Save").is_none());
    click(&mut window, "Detection");
    click(&mut window, "Phone numbers");
    click(&mut window, "System");
    click(&mut window, "Reveal in tool calls");
    click(&mut window, "Services");
    click(&mut window, "cursor.sh");
    window.get_by_label("3 changes not saved");
    assert_eq!(fake.calls(), "", "nothing before Save");
    click(&mut window, "Save");
    finish(&mut window);
    let domains = DOMAINS.replace("# cursor.sh", "cursor.sh");
    assert_eq!(
        fake.calls(),
        format!(
            "configure\noption reveal on\noption pii-phone off\ndomains {}\n{domains}\n",
            domains.len()
        )
    );
    assert!(window.state().result().unwrap().ok);
}

#[test]
fn a_save_that_fails_keeps_the_changes() {
    let fake = Fake::new();
    fake.write("code", "126");
    let mut window = open(fake.program(), Theme::Dark);
    click(&mut window, "System");
    click(&mut window, "Containers");
    click(&mut window, "Save");
    finish(&mut window);
    assert!(!window.state().result().unwrap().ok);
    window.get_by_label("1 change not saved");
    click(&mut window, "Discard");
    assert!(window.query_by_label("Save").is_none());
}

#[test]
fn a_file_changed_elsewhere_is_not_overwritten() {
    let fake = Fake::new();
    let mut window = open(fake.program(), Theme::Dark);
    click(&mut window, "Services");
    click(&mut window, "cursor.sh");
    let text = std::fs::read_to_string(fake.path("settings")).unwrap();
    let mut now: serde_json::Value = serde_json::from_str(&text).unwrap();
    now["domains"] = "claude.ai\n".into();
    fake.settings(&now);
    click(&mut window, "Save");
    finish(&mut window);
    let result = window.state().result().unwrap();
    assert!(!result.ok && result.output.contains("outside this window"));
    assert_eq!(fake.calls(), "");
}

#[test]
fn a_secret_goes_on_stdin_only() {
    let fake = Fake::new();
    let mut window = open(fake.program(), Theme::Dark);
    click(&mut window, "Secrets");
    for (button, call) in [
        ("Always redact", "add-secrets\nmy-value-1\n"),
        ("Not a secret", "allow\nmy-value-1\n"),
        ("Take off my list", "configure\nforget 10\nmy-value-1\n"),
    ] {
        let _ = std::fs::remove_file(fake.path("calls"));
        let field = window.get_by_role(Role::PasswordInput);
        field.focus();
        field.type_text("my-value-1");
        window.run_steps(6);
        click(&mut window, button);
        finish(&mut window);
        assert_eq!(fake.calls(), call, "{button}");
    }
}

#[test]
fn a_redaction_is_opened_and_marked() {
    let fake = Fake::new();
    let mut window = open(fake.program(), Theme::Dark);
    click(&mut window, "Claude Code api.anthropic.com");
    let end = Instant::now() + Duration::from_secs(20);
    while window.query_by_label("Not a secret").is_none() {
        assert!(Instant::now() < end, "no detail");
        window.step();
    }
    window.run_steps(6);
    click(&mut window, "Not a secret");
    finish(&mut window);
    assert_eq!(fake.calls(), "widget allow one [marker]\n");
    let _ = std::fs::remove_file(fake.path("calls"));
    click(&mut window, "Turn off");
    finish(&mut window);
    assert_eq!(fake.calls(), "off\n");
}

/// The whole request, by the keys: its views, the search, and back.
#[test]
fn a_whole_request_is_read() {
    use eframe::egui::{Key, Modifiers};
    let fake = Fake::new();
    let mut window = open(fake.program(), Theme::Dark);
    window.set_size(vec2(980.0, 500.0));
    click(&mut window, "Claude Code api.anthropic.com");
    let shows = |window: &Harness<'_, App>, text: &str| {
        window.query_all_by_label_contains(text).next().is_some()
    };
    let wait = |window: &mut Harness<'_, App>, text: &str| {
        let end = Instant::now() + Duration::from_secs(20);
        while !shows(window, text) {
            assert!(Instant::now() < end, "{text} is not shown");
            std::thread::sleep(Duration::from_millis(5));
            window.step();
        }
    };
    wait(&mut window, "Conversation");
    window.run_steps(3);
    let press = |window: &mut Harness<'_, App>, key| {
        window.key_press(key);
        window.run_steps(4);
    };
    press(&mut window, Key::L);
    // The newest message first, and the oldest at the other end.
    wait(&mut window, "calls Bash");
    wait(&mut window, "password-assignment:3f9a");
    assert!(!shows(&window, "question 1"));
    press(&mut window, Key::G);
    wait(&mut window, "You are a careful assistant.");
    press(&mut window, Key::Slash);
    window.get_by_role(Role::TextInput).type_text("QUESTION 25");
    window.run_steps(4);
    wait(&mut window, "1 of 1");
    wait(&mut window, "question 25");
    press(&mut window, Key::Escape);
    press(&mut window, Key::L);
    press(&mut window, Key::G);
    wait(&mut window, "max_tokens: 32000,");
    press(&mut window, Key::L);
    wait(&mut window, "authorization: hidden");
    press(&mut window, Key::Escape);
    wait(&mut window, "Flagged only");
    window.key_press_modifiers(Modifiers::NONE, Key::Num5);
    window.run_steps(4);
    click(&mut window, "Keep the last: more");
    click(&mut window, "Save");
    finish(&mut window);
    assert_eq!(fake.calls(), "configure\noption keep-requests 100\n");
}

/// Everything by the keys alone.
#[test]
fn the_keys_reach_everything() {
    use eframe::egui::{Event, Key, Modifiers};
    let fake = Fake::new();
    let mut window = open(fake.program(), Theme::Dark);
    let press = |window: &mut Harness<'_, App>, key| {
        window.key_press(key);
        window.run_steps(3);
    };
    press(&mut window, Key::Num5);
    // The five pages, the power button, then the page's first row.
    for _ in 0..7 {
        press(&mut window, Key::J);
    }
    press(&mut window, Key::Space);
    window.get_by_label("Save");
    window.key_press_modifiers(Modifiers::COMMAND, Key::S);
    window.run_steps(3);
    finish(&mut window);
    assert_eq!(fake.calls(), "configure\noption reveal on\n");
    // They pass over the field for email domains, and nothing is typed there.
    press(&mut window, Key::Num2);
    for _ in 0..12 {
        // The key and its letter at once, as from a keyboard.
        let key = |pressed| Event::Key {
            key: Key::J,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: Modifiers::NONE,
        };
        let events = [key(true), Event::Text("j".into()), key(false)];
        window.input_mut().events.extend(events);
        window.run_steps(3);
        assert!(!window.ctx.text_edit_focused());
    }
    assert!(window.query_by_label("Discard").is_none());
    // What is typed is text, not a key.
    press(&mut window, Key::Num1);
    press(&mut window, Key::Slash);
    let field = window.get_by_role(Role::TextInput);
    assert!(field.is_focused());
    field.type_text("j2");
    window.run_steps(3);
    assert_eq!(
        window.get_by_role(Role::TextInput).value().as_deref(),
        Some("j2")
    );
}

/// A new Omarchy theme is taken over while the window is open.
#[test]
fn a_new_theme_is_followed() {
    let fake = Fake::new();
    let theme = |background: &str| {
        let names = ["selection", "muted", "foreground", "dark_foreground"];
        let more = ["bright_foreground", "accent", "green", "yellow", "red"];
        let ink = names
            .into_iter()
            .chain(more)
            .map(|n| format!("{n} = \"#ffffff\"\n"));
        format!("background = \"{background}\"\n") + &ink.collect::<String>()
    };
    fake.write("colors.toml", &theme("#000000"));
    let look = Some(fake.path("colors.toml"));
    let mut window = open_as(fake.program(), Theme::Dark, look);
    let fill = |window: &Harness<'_, App>| window.ctx.global_style().visuals.panel_fill.to_hex();
    assert_eq!(fill(&window), "#000000ff");
    fake.write("colors.toml", &theme("#102030"));
    let end = Instant::now() + Duration::from_secs(10);
    while fill(&window) != "#102030ff" {
        assert!(Instant::now() < end, "the old colors stay");
        std::thread::sleep(Duration::from_millis(50));
        window.step();
    }
}

#[test]
fn an_older_ai_dlp_is_named() {
    let fake = Fake::new();
    fake.write("settings", "ai-dlp: redact secrets from everything\n");
    std::fs::remove_file(fake.path("live")).unwrap();
    let mut window = Harness::builder()
        .with_size(vec2(860.0, 900.0))
        .build_eframe(|cc| App::new(&cc.egui_ctx, fake.program(), None));
    for page in ["Activity", "Detection"] {
        window.run_steps(4);
        click(&mut window, page);
        let end = Instant::now() + Duration::from_secs(20);
        while window.query_by_label_contains("too old").is_none() {
            assert!(Instant::now() < end, "it does not say so");
            window.step();
        }
    }
}

/// The real program, a test harness build, in a folder of its own:
/// `AIDLP_BIN=../ai-dlp/target/debug/ai-dlp cargo test -- --ignored end_to_end`.
#[test]
#[ignore = "needs AIDLP_BIN, a test harness build of ai-dlp"]
fn end_to_end() {
    let bin = std::env::var("AIDLP_BIN").expect("AIDLP_BIN");
    let bin = std::fs::canonicalize(bin).unwrap();
    let fake = Fake::new();
    let root = fake.path("root");
    for folder in [
        "etc/ai-dlp",
        "run",
        "home/.config",
        "var/log/ai-dlp",
        "var/lib/ai-dlp",
    ] {
        std::fs::create_dir_all(root.join(folder)).unwrap();
    }
    let etc = |file: &str| root.join("etc/ai-dlp").join(file);
    std::fs::write(root.join("etc/group"), "ai-dlp:x:961:\n").unwrap();
    std::fs::write(etc("options.conf"), "# mine\nreveal = off\n").unwrap();
    std::fs::write(etc("domains.txt"), DOMAINS).unwrap();
    std::fs::write(etc("secrets.txt"), "my-value-1\nmy-value-2\n").unwrap();
    std::fs::copy(Path::new("../core/gitleaks.toml"), etc("gitleaks.toml")).unwrap();
    fake.script(
        "real",
        &format!(
            "exec env -i PATH='{0}/bin':/usr/bin HOME='{0}/home' AIDLP_TEST_ROOT='{0}' '{1}' \"$@\"",
            root.display(),
            bin.display()
        ),
    );
    // The one that would ask for the password.
    std::fs::create_dir_all(root.join("bin")).unwrap();
    fake.script("root/bin/pkexec", "exec \"$@\"");
    std::fs::create_dir_all(root.join("usr/bin")).unwrap();
    std::os::unix::fs::symlink(&bin, root.join("usr/bin/ai-dlp")).unwrap();
    let program = Program {
        ai_dlp: fake.path("real"),
    };
    let mut window = open(program, Theme::Dark);
    click(&mut window, "Detection");
    click(&mut window, "Phone numbers");
    click(&mut window, "System");
    click(&mut window, "Reveal in tool calls");
    click(&mut window, "Save");
    finish(&mut window);
    let result = window.state().result().unwrap();
    assert!(result.ok, "{}", result.output);
    let options = std::fs::read_to_string(etc("options.conf")).unwrap();
    assert_eq!(options, "# mine\nreveal = on\npii-phone = off\n");
    click(&mut window, "Secrets");
    let field = window.get_by_role(Role::PasswordInput);
    field.focus();
    field.type_text("my-value-1");
    window.run_steps(6);
    click(&mut window, "Take off my list");
    finish(&mut window);
    let secrets = std::fs::read_to_string(etc("secrets.txt")).unwrap();
    assert_eq!(secrets, "my-value-2\n");
}

/// Pictures of every page, in target/tmp/pictures.
#[test]
#[ignore = "draws pictures to look at; needs a Vulkan driver"]
fn pictures() {
    let to = Path::new(env!("CARGO_TARGET_TMPDIR")).join("pictures");
    std::fs::create_dir_all(&to).unwrap();
    let fake = Fake::new();
    let own = aidlp_app::ui::look::omarchy().filter(|file| file.exists());
    for (theme, name, look) in [
        (Theme::Dark, "dark", None),
        (Theme::Light, "light", None),
        (Theme::Dark, "omarchy", own),
    ] {
        let mut window = open_as(fake.program(), theme, look);
        window.set_size(vec2(980.0, 700.0));
        for page in ["Activity", "Detection", "Services", "Secrets", "System"] {
            click(&mut window, page);
            if page == "Activity" {
                click(&mut window, "Claude Code api.anthropic.com");
                std::thread::sleep(Duration::from_millis(300));
            }
            if page == "Detection" {
                click(&mut window, "Names");
                for _ in 0..2 {
                    window.key_press(eframe::egui::Key::K);
                    window.run_steps(3);
                }
            }
            window.remove_cursor();
            window.run_steps(8);
            let picture = window.render().expect("a picture");
            picture.save(to.join(format!("{name}-{page}.png"))).unwrap();
            if page == "Activity" {
                for view in ["Conversation", "Body"] {
                    click(&mut window, view);
                    window.remove_cursor();
                    window.run_steps(4);
                    let picture = window.render().expect("a picture");
                    picture.save(to.join(format!("{name}-{view}.png"))).unwrap();
                }
            }
        }
    }
}
