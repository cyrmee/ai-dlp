//! What `ai-dlp settings` and `ai-dlp widget ...` answer, and the changes a save sends.

use crate::body::{self, Line};
use serde::Deserialize;
use std::collections::BTreeMap;

/// `ai-dlp settings`: every setting in effect.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub version: String,
    pub reveal: bool,
    /// Whether this system has them to inspect: Linux.
    pub containers_supported: bool,
    pub containers: bool,
    /// Whether the container rules are really loaded, when `containers` is on.
    pub containers_inspected: bool,
    pub workers: String,
    pub scan_memory: String,
    /// How many requests are kept to look at; empty from an ai-dlp that cannot be told.
    pub keep_requests: String,
    pub pii: Vec<Category>,
    pub email_allow: Vec<String>,
    /// domains.txt.
    pub domains: String,
    /// Listed domains that the certificate does not cover: they are not inspected.
    pub uncovered: Vec<String>,
    /// gitleaks.toml.
    pub rules: String,
    pub allow: Vec<Allowed>,
    pub harvest_auto: bool,
    pub harvest_folders: Vec<String>,
    pub problems: Vec<String>,
}

/// A category of personal data.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Category {
    pub name: String,
    pub what: String,
    pub on: bool,
}

/// A value marked as not secret: its keyed fingerprint, and when it was marked.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Allowed {
    pub fingerprint: String,
    pub note: String,
}

/// The settings as edited in the window, next to the ones in effect.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Draft {
    pub settings: Settings,
    /// The email domains as typed.
    pub email_allow: String,
}

impl Draft {
    pub fn of(settings: &Settings) -> Draft {
        Draft {
            settings: settings.clone(),
            email_allow: settings.email_allow.join(", "),
        }
    }

    fn email_domains(&self) -> Vec<String> {
        self.email_allow
            .split([',', ' ', '\n'])
            .map(|d| d.trim().trim_start_matches(['@', '.']).to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect()
    }

    /// What differs from `saved`, as `ai-dlp admin configure` takes it.
    pub fn changes(&self, saved: &Settings) -> Changes {
        let new = &self.settings;
        let mut options = Vec::new();
        let on_off = |on: bool| if on { "on" } else { "off" }.to_string();
        if new.reveal != saved.reveal {
            options.push(("reveal".into(), on_off(new.reveal)));
        }
        if new.containers != saved.containers {
            options.push(("containers".into(), on_off(new.containers)));
        }
        if new.workers != saved.workers {
            options.push(("scan-workers".into(), new.workers.clone()));
        }
        if new.scan_memory.trim() != saved.scan_memory {
            options.push(("scan-memory".into(), new.scan_memory.trim().to_string()));
        }
        if new.keep_requests != saved.keep_requests {
            options.push(("keep-requests".into(), new.keep_requests.clone()));
        }
        for category in &new.pii {
            let before = saved.pii.iter().find(|c| c.name == category.name);
            if before.is_none_or(|before| before.on != category.on) {
                options.push((format!("pii-{}", category.name), on_off(category.on)));
            }
        }
        let emails = self.email_domains();
        if emails != saved.email_allow {
            options.push(("email-allow".into(), emails.join(",")));
        }
        let differs = |new: &String, old: &String| (new != old).then(|| new.clone());
        Changes {
            options,
            unallow: saved
                .allow
                .iter()
                .filter(|a| !new.allow.contains(a))
                .map(|a| a.fingerprint.clone())
                .collect(),
            forget: None,
            domains: differs(&new.domains, &saved.domains),
            rules: differs(&new.rules, &saved.rules),
        }
    }

    /// Why the draft cannot be saved, if so. The root helper checks everything again.
    pub fn problem(&self) -> Option<String> {
        if !is_memory(self.settings.scan_memory.trim()) {
            return Some("Scan memory is auto, or a size from 64M to 16G".into());
        }
        let bad = |d: &String| {
            !d.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        };
        if let Some(domain) = self.email_domains().into_iter().find(bad) {
            return Some(format!("Not an email domain: {domain}"));
        }
        if !crate::domains::rows(&self.settings.domains)
            .iter()
            .any(|row| row.on && !row.relay)
        {
            return Some("At least one service must be inspected".into());
        }
        None
    }
}

/// `auto`, or a size from 64M to 16G.
fn is_memory(value: &str) -> bool {
    if value == "auto" {
        return true;
    }
    let Some((at, unit)) = value.char_indices().next_back() else {
        return false;
    };
    let digits = &value[..at];
    if digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match (digits.parse::<u32>(), unit.to_ascii_uppercase()) {
        (Ok(n), 'M') => (64..=16384).contains(&n),
        (Ok(n), 'G') => (1..=16).contains(&n),
        _ => false,
    }
}

/// Changes for `ai-dlp admin configure`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Changes {
    pub options: Vec<(String, String)>,
    pub unallow: Vec<String>,
    /// Values to take off the secret list, one per line.
    pub forget: Option<String>,
    pub domains: Option<String>,
    pub rules: Option<String>,
}

impl Changes {
    pub fn count(&self) -> usize {
        self.options.len()
            + self.unallow.len()
            + usize::from(self.forget.is_some())
            + usize::from(self.domains.is_some())
            + usize::from(self.rules.is_some())
    }

    /// The text the helper reads on its stdin (ai-dlp/src/admin/configure.rs).
    pub fn text(&self) -> String {
        let mut out = String::new();
        for (key, value) in &self.options {
            out += &format!("option {key} {value}\n");
        }
        for fingerprint in &self.unallow {
            out += &format!("unallow {fingerprint}\n");
        }
        let blocks = [
            ("forget", &self.forget),
            ("domains", &self.domains),
            ("rules", &self.rules),
        ];
        for (name, block) in blocks {
            if let Some(block) = block {
                out += &format!("{name} {}\n{block}\n", block.len());
            }
        }
        out
    }
}

/// A state of `ai-dlp widget feed`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Live {
    pub installed: bool,
    pub proxy: String,
    pub firewall: String,
    pub counts: BTreeMap<String, i64>,
    pub recent: Vec<Request>,
    pub error: String,
    pub version: String,
    pub latest: String,
    pub ca_trusted: bool,
}

impl Live {
    pub fn routing(&self) -> bool {
        self.firewall == "active"
    }

    /// Whether a later release is known.
    pub fn is_outdated(&self) -> bool {
        let numbers = |v: &str| -> Vec<u32> {
            let parts = v.trim_start_matches('v').split('.');
            parts.map(|n| n.parse().unwrap_or(0)).collect()
        };
        !self.latest.is_empty() && numbers(&self.latest) > numbers(&self.version)
    }

    pub fn count(&self, action: &str) -> i64 {
        self.counts.get(action).copied().unwrap_or(0)
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Request {
    /// Milliseconds since 1970.
    pub time: i64,
    pub action: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub app: String,
    pub id: String,
    pub reason: String,
    pub rules: BTreeMap<String, i64>,
    pub notes: Vec<String>,
    pub attachments: Vec<serde_json::Value>,
}

impl Request {
    /// Whether it is more than a request that passed unchanged.
    pub fn flagged(&self) -> bool {
        self.action != "allowed" || !self.notes.is_empty()
    }
}

/// `ai-dlp widget detail ID`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Detail {
    pub error: String,
    pub changes: Vec<Redaction>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Redaction {
    pub rule: String,
    pub marker: String,
    pub before: String,
    pub after: String,
    pub count: i64,
    pub allowable: bool,
}

/// `ai-dlp widget request ID`, and its lines, made off the window's thread.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Whole {
    pub error: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub truncated: bool,
    #[serde(skip)]
    pub lines: Vec<Line>,
    #[serde(skip)]
    pub conversation: Option<Vec<Line>>,
    #[serde(skip)]
    pub header_lines: Vec<Line>,
}

impl Whole {
    pub fn laid_out(mut self) -> Whole {
        let json: Option<serde_json::Value> = serde_json::from_str(&self.body).ok();
        self.lines = body::formatted(&self.body, json.as_ref());
        self.conversation = json.as_ref().and_then(body::conversation);
        self.header_lines = body::headers(&self.headers);
        self
    }
}

/// `ai-dlp widget history`: the last 7 days.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct History {
    pub days: Vec<Day>,
    pub rules: Vec<Named>,
    pub hosts: Vec<Named>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Day {
    pub date: String,
    pub allowed: i64,
    pub redacted: i64,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Named {
    pub name: String,
    pub count: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn saved() -> Settings {
        Settings {
            workers: "auto".into(),
            scan_memory: "auto".into(),
            domains: "claude.ai\n".into(),
            pii: vec![Category {
                name: "phone".into(),
                on: true,
                ..Default::default()
            }],
            allow: vec![Allowed {
                fingerprint: "ab".repeat(32),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn only_what_changed_is_sent() {
        let saved = saved();
        let mut draft = Draft::of(&saved);
        assert_eq!(draft.changes(&saved).count(), 0);
        assert_eq!(draft.problem(), None);
        draft.settings.reveal = true;
        draft.settings.pii[0].on = false;
        draft.settings.allow.clear();
        draft.settings.domains = "claude.ai\nx.ai\n".into();
        draft.email_allow = "@Corp.example, a.b".into();
        let changes = draft.changes(&saved);
        assert_eq!(changes.count(), 5);
        assert_eq!(
            changes.text(),
            format!(
                "option reveal on\noption pii-phone off\noption email-allow corp.example,a.b\n\
                 unallow {}\ndomains 15\nclaude.ai\nx.ai\n\n",
                "ab".repeat(32)
            )
        );
    }

    #[test]
    fn a_draft_that_cannot_be_saved_says_why() {
        let mut draft = Draft::of(&saved());
        for (value, fine) in [
            ("auto", true),
            ("64M", true),
            ("16g", true),
            ("63M", false),
            ("17G", false),
            ("+64M", false),
            ("", false),
            ("é", false),
        ] {
            draft.settings.scan_memory = value.into();
            assert_eq!(draft.problem().is_none(), fine, "{value:?}");
        }
        draft.settings.scan_memory = "auto".into();
        draft.email_allow = "a_b".into();
        assert!(draft.problem().is_some());
        draft.email_allow.clear();
        draft.settings.domains = "# claude.ai\nrelay google.com\n".into();
        assert!(draft.problem().is_some());
    }
}
