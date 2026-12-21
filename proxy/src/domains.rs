//! domains.txt as 0.6.0 reads it (core/ai_dlp.py: `_entries`, `DomainList`): one domain per
//! line, `#` comments, `relay <domain>` lines for relayed domains, entries lowercased and
//! stripped of trailing dots, invalid entries (not `_DOMAIN_RX`) skipped with a warning, and
//! a name matching a domain when it is that domain or ends in `.<domain>`.
//!
//! As in 0.6.0's `DomainList.current`, only domains the CA's name constraint covers are kept;
//! the others are logged as `NOT inspecting ...` and passed through, so a client is never
//! served a certificate it must refuse.

use crate::ca::{CaSnap, CaWatch};
use crate::inputs::{FileStamp, settled, stamp};
use crate::log;
use crate::pytext::{py_splitlines_str, py_strip};
use aidlp_scan::pyre::Rx;
use aidlp_scan::rules_data::{_DOMAIN_RX, DEFAULT_DOMAINS};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

/// The inspected and relayed domains of one domains.txt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lists {
    /// Inspected: decrypted and scanned (with their subdomains).
    pub inspect: Vec<String>,
    /// Relayed (`relay <domain>`): decrypted, passed on without scanning.
    pub relay: Vec<String>,
    /// Listed or relayed, but outside the CA's name constraint: neither inspected nor
    /// relayed (0.6.0's `uncovered`, in its order: listed, then relay).
    pub uncovered: Vec<String>,
}

impl Lists {
    /// What 0.6.0 uses when domains.txt does not exist: DEFAULT_DOMAINS, no relay.
    pub fn defaults() -> Lists {
        Lists {
            inspect: DEFAULT_DOMAINS.iter().map(|d| d.to_string()).collect(),
            relay: Vec::new(),
            uncovered: Vec::new(),
        }
    }

    /// Keeps only the domains `permitted` covers (all of them when it is None), as 0.6.0's
    /// `DomainList.current` does with `ca_permitted_names`; the rest go to `uncovered`.
    pub fn restricted(self, permitted: Option<&[String]>) -> Lists {
        self.restricted_by(|d| crate::ca::covered(d, permitted))
    }

    /// [`Lists::restricted`] for a CA as the proxy holds it ([`CaSnap::covers`]).
    pub fn restricted_by(self, covers: impl Fn(&str) -> bool) -> Lists {
        let covered = |d: &String| covers(d);
        let uncovered = self
            .inspect
            .iter()
            .chain(&self.relay)
            .filter(|d| !covered(d))
            .cloned()
            .collect();
        Lists {
            inspect: self.inspect.into_iter().filter(covered).collect(),
            relay: self.relay.into_iter().filter(covered).collect(),
            uncovered,
        }
    }

    /// Parses a domains.txt text, like 0.6.0's `parse_domains`/`parse_relay`. `warn` gets
    /// each invalid entry, whole (lowercased, without `relay ` and trailing dots, as 0.6.0's
    /// `warn` gets it), and whether it is on a relay line, in the order of the lines.
    pub fn parse(text: &str, mut warn: impl FnMut(&str, bool)) -> Lists {
        let mut lists = Lists::default();
        for line in py_splitlines_str(text) {
            let entry = py_strip(line.split('#').next().unwrap_or("")).to_lowercase();
            if entry.is_empty() {
                continue;
            }
            let (list, entry, relay) = match entry.strip_prefix("relay ") {
                Some(rest) => (&mut lists.relay, py_strip(rest), true),
                None => (&mut lists.inspect, entry.as_str(), false),
            };
            let entry = entry.trim_end_matches('.');
            if valid_domain(entry) {
                if !list.iter().any(|d| d == entry) {
                    list.push(entry.to_string());
                }
            } else {
                warn(entry, relay);
            }
        }
        lists
    }

    /// Whether `host` (an SNI) is an inspected domain or a subdomain of one.
    pub fn inspected(&self, host: Option<&str>) -> bool {
        host.is_some_and(|h| host_matches(h, &self.inspect))
    }

    /// Whether `host` is a relayed domain or a subdomain of one.
    pub fn relayed(&self, host: Option<&str>) -> bool {
        host.is_some_and(|h| host_matches(h, &self.relay))
    }
}

/// 0.6.0's match: `host` lowercased and stripped of trailing dots is one of `domains`, or
/// ends in `.` and one of them. An empty host matches nothing.
pub fn host_matches(host: &str, domains: &[String]) -> bool {
    if host.is_empty() {
        return false;
    }
    let host = host.to_lowercase();
    let host = host.trim_end_matches('.');
    domains.iter().any(|d| {
        host == d
            || host
                .strip_suffix(d.as_str())
                .is_some_and(|rest| rest.ends_with('.'))
    })
}

/// Whether `entry` matches 0.6.0's `_DOMAIN_RX` (from core/rules, through the scan
/// engine's translation of Python's `re`, so the two cannot drift).
pub fn valid_domain(entry: &str) -> bool {
    static RX: OnceLock<Rx> = OnceLock::new();
    let rx = RX.get_or_init(|| Rx::pat(&_DOMAIN_RX).expect("_DOMAIN_RX compiles"));
    matches!(rx.match_at(entry.as_bytes(), 0), Ok(Some(_)))
}

/// domains.txt, read again whenever it changes, as 0.6.0's `DomainList.current` does,
/// but keyed on the file's modification time, size and inode ([`FileStamp`]) rather than
/// the time alone, and read again at every call while it changed less than a second ago
/// ([`settled`]): a truncate-then-write that lands in one coarse mtime tick is never kept
/// as an empty list (0.6.0 keeps it until the next edit; KNOWN_0_6_0_BUGS). A missing
/// file means [`Lists::defaults`]. Only the domains the CA covers are kept
/// ([`Lists::restricted`]).
///
/// [`DomainList::current`] runs on the runtime: it takes one `stat` there and a short lock;
/// a read of the file runs on a blocking thread, one at a time.
pub struct DomainList {
    path: PathBuf,
    /// The CA and what it covers; the lists are read again when it is replaced.
    ca: Arc<CaWatch>,
    state: Mutex<Loaded>,
    /// Held while the file is read, so one read serves the calls that wait for it.
    reading: tokio::sync::Mutex<()>,
}

struct Loaded {
    /// The stamp the lists were read at (None inside: the file was missing), the CA
    /// generation they were restricted by, and whether that read may be kept; None: never
    /// read.
    read: Option<(Option<FileStamp>, u64, bool)>,
    lists: Arc<Lists>,
}

impl Loaded {
    /// The lists, if they were read at `stamp`, under CA `generation`, and may be kept.
    fn hit(&self, stamp: &Option<FileStamp>, generation: u64) -> Option<Arc<Lists>> {
        match &self.read {
            Some((read, g, true)) if read == stamp && *g == generation => Some(self.lists.clone()),
            _ => None,
        }
    }
}

impl DomainList {
    pub fn new(path: PathBuf, ca: Arc<CaWatch>) -> DomainList {
        DomainList {
            path,
            ca,
            state: Mutex::new(Loaded {
                read: None,
                lists: Arc::new(Lists::defaults()),
            }),
            reading: tokio::sync::Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Loaded> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The current lists, read again first if the file changed. If it cannot be read, the
    /// previous lists stay (logged), and the next call tries again.
    pub async fn current(self: &Arc<Self>) -> Arc<Lists> {
        let snap = self.ca.current().await;
        if let Some(lists) = self.lock().hit(&stamp(&self.path), snap.generation) {
            return lists;
        }
        let _reading = self.reading.lock().await;
        // Read by the call this one waited for? The CA is asked again: the lists are never
        // restricted by one older than the one a connection that follows would sign with.
        let snap = self.ca.current().await;
        let now = stamp(&self.path);
        if let Some(lists) = self.lock().hit(&now, snap.generation) {
            return lists;
        }
        let this = self.clone();
        match tokio::task::spawn_blocking(move || this.read(now, &snap)).await {
            Ok(lists) => lists,
            Err(_) => self.lock().lists.clone(),
        }
    }

    /// Reads the file (blocking), as of `stamp`, restricted by the CA `snap`.
    fn read(&self, stamp: Option<FileStamp>, snap: &CaSnap) -> Arc<Lists> {
        let lists = match stamp {
            None => Lists::defaults(),
            Some(_) => match std::fs::read(&self.path) {
                Ok(bytes) => {
                    let text = String::from_utf8_lossy(&bytes);
                    Lists::parse(&text, |entry, _| {
                        // 0.6.0 logs `e[:80]`.
                        let entry: String = entry.chars().take(80).collect();
                        log::line(format_args!(
                            "ai-dlp: ignoring invalid domain {entry:?} in {}",
                            self.path.display()
                        ))
                    })
                }
                Err(e) => {
                    log::line(format_args!(
                        "ai-dlp: cannot read {}: {e}; keeping the domains read before",
                        self.path.display()
                    ));
                    return self.lock().lists.clone();
                }
            },
        };
        let lists = lists.restricted_by(|d| snap.covers(d));
        let mut state = self.lock();
        // A file read again only because it changed recently, and found the same, is not
        // logged again.
        let same = state
            .read
            .as_ref()
            .is_some_and(|(read, _, _)| *read == stamp)
            && *state.lists == lists;
        state.read = Some((stamp, snap.generation, settled(&stamp)));
        if !same {
            state.lists = Arc::new(lists);
            log::line(format_args!(
                "ai-dlp: inspecting {} domain(s): {}",
                state.lists.inspect.len(),
                state.lists.inspect.join(", ")
            ));
            // Log contract (tests/e2e/README.md), 0.6.0's text: on every read that leaves
            // any out.
            if !state.lists.uncovered.is_empty() {
                log::line(format_args!(
                    "ai-dlp: NOT inspecting {}: the CA does not cover them yet; \
                     run the ai-dlp installer again to issue a matching CA",
                    state.lists.uncovered.join(", ")
                ));
            }
        }
        state.lists.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    fn parse(text: &str) -> (Lists, Vec<String>) {
        let mut warned = Vec::new();
        let lists = Lists::parse(text, |e, _| warned.push(e.to_string()));
        (lists, warned)
    }

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_like_0_6_0() {
        let text = "Anthropic.COM.  # the API\n\n  claude.ai\nrelay  Gemini.Google.com..\n\
                    # comment only\nanthropic.com\nrelay\nnot_a_domain\nx.c\n";
        let (lists, warned) = parse(text);
        assert_eq!(lists.inspect, list(&["anthropic.com", "claude.ai"]));
        assert_eq!(lists.relay, list(&["gemini.google.com"]));
        // "relay" alone is not a relay line: it is an entry, and not a valid domain.
        assert_eq!(warned, list(&["relay", "not_a_domain", "x.c"]));
    }

    /// The warning gets the whole entry and whether its line is a relay line (check-config
    /// lists the inspected ones, then the relay ones); the proxy's log cuts it to 80
    /// characters, as 0.6.0's `e[:80]`.
    #[test]
    fn warn_gets_the_whole_entry_and_its_list() {
        let long = format!("{}_.com", "a".repeat(100));
        let text = format!("bad_one\nrelay Bad_Relay.\n{long}\nrelay x\n");
        let mut warned = Vec::new();
        Lists::parse(&text, |e, relay| warned.push((e.to_string(), relay)));
        assert_eq!(
            warned,
            [
                ("bad_one".to_string(), false),
                ("bad_relay".to_string(), true),
                (long, false),
                ("x".to_string(), true),
            ]
        );
    }

    #[test]
    fn python_line_breaks_and_whitespace() {
        let (lists, _) =
            parse("a.example.com\rb.example.com\x0bc.example.com\u{2028}\x1cd.example.com\x1f");
        assert_eq!(
            lists.inspect,
            list(&[
                "a.example.com",
                "b.example.com",
                "c.example.com",
                "d.example.com"
            ])
        );
    }

    /// A team policy's domains are a managed block of comment-delimited lines in domains.txt
    /// (core/aidlp_team.py, BLOCK_START and BLOCK_END): the proxy reads them as any others.
    #[test]
    fn a_team_policys_managed_block_is_read_as_domains() {
        let text = "anthropic.com\nrelay relay.test\n\n\
            # --- team policy: managed by `ai-dlp team`, changes here are replaced ---\n\
            ai.example.org\nmodels.example.net\n\
            # --- end of team policy ---\n";
        let (lists, warned) = parse(text);
        assert_eq!(
            lists.inspect,
            list(&["anthropic.com", "ai.example.org", "models.example.net"])
        );
        assert_eq!(lists.relay, list(&["relay.test"]));
        assert!(warned.is_empty(), "{warned:?}");
        // Covered only once the CA is renewed for them, like any other listed domain.
        let permitted = list(&["anthropic.com", "relay.test"]);
        let lists = Lists::parse(text, |_, _| {}).restricted(Some(&permitted));
        assert_eq!(lists.inspect, ["anthropic.com"]);
        assert_eq!(lists.uncovered, ["ai.example.org", "models.example.net"]);
    }

    #[test]
    fn domain_rx_is_0_6_0s() {
        for ok in [
            "ab.cd",
            "a.example.com",
            "xn--bcher-kva.example",
            "a-b.co",
            "1.2.ab",
        ] {
            assert!(valid_domain(ok), "{ok}");
        }
        for bad in [
            "a.b",      // too short (4..=253)
            "example",  // one label
            "-a.com",   // label starts with '-'
            "a-.com",   // label ends with '-'
            "a..com",   // empty label
            "a.c0m",    // last label: letters only
            "a.com.",   // trailing dot (stripped before matching)
            "a b.com",  // space
            "ä.com",    // not ASCII
            "a.com\nb", // newline
        ] {
            assert!(!valid_domain(bad), "{bad:?}");
        }
        let label63 = "a".repeat(63);
        assert!(valid_domain(&format!("{label63}.com")));
        assert!(!valid_domain(&format!("a{label63}.com")));
    }

    #[test]
    fn suffix_match_like_0_6_0() {
        let d = list(&["anthropic.com"]);
        assert!(host_matches("anthropic.com", &d));
        assert!(host_matches("api.anthropic.com", &d));
        assert!(host_matches("API.Anthropic.COM", &d));
        assert!(host_matches("api.anthropic.com.", &d));
        assert!(host_matches("api.anthropic.com...", &d));
        assert!(!host_matches("evilanthropic.com", &d));
        assert!(!host_matches("anthropic.com.evil.net", &d));
        assert!(!host_matches("nthropic.com", &d));
        assert!(!host_matches("", &d));
        assert!(!host_matches(".", &d));
        // A leading dot is a subdomain of nothing but still ends in ".anthropic.com".
        assert!(host_matches(".anthropic.com", &d));
    }

    /// domains.txt's lists and the CA's coverage use one match (`host_matches`): they
    /// agree with each other, and with 0.6.0's `DomainList.matches` and `_covered`, on the
    /// edge cases.
    #[test]
    fn list_match_and_ca_coverage_agree() {
        let names = list(&["anthropic.com", "relay.test"]);
        let lists = Lists {
            inspect: names.clone(),
            relay: Vec::new(),
            uncovered: Vec::new(),
        };
        for (host, want) in [
            ("anthropic.com", true),
            ("API.Anthropic.COM.", true),
            ("x.relay.test", true),
            ("relay.test..", true),
            (".anthropic.com", true),
            ("evilanthropic.com", false),
            ("anthropic.com.evil.net", false),
            ("nthropic.com", false),
            ("com", false),
            (".", false),
            ("", false),
        ] {
            assert_eq!(lists.inspected(Some(host)), want, "list: {host:?}");
            assert_eq!(crate::ca::covered(host, Some(&names)), want, "CA: {host:?}");
        }
        assert!(crate::ca::covered("anything.example", None));
    }

    /// domains.txt and options.conf strip their entries with one `str.strip()`, Python
    /// 3.12's: they agree on the edge characters. (domains.txt had its own, Rust's
    /// whitespace plus \x1c-\x1f, which turned out to match Python's table at every code
    /// point.)
    #[test]
    fn domains_and_options_strip_alike() {
        for (c, space) in [
            (' ', true),
            ('\t', true),
            ('\x1f', true),
            ('\u{a0}', true),
            ('\u{1680}', true),
            ('\u{2007}', true),
            ('\u{202f}', true),
            ('\u{3000}', true),
            ('\u{180e}', false),
            ('\u{200b}', false),
            ('\u{2060}', false),
            ('\u{feff}', false),
        ] {
            let domains = Lists::parse(&format!("{c}example.com{c}\n"), |_, _| {});
            let options: std::collections::HashMap<_, _> =
                crate::inputs::parse_options_ordered(&format!("{c}scan-workers{c}={c}2{c}\n"))
                    .into_iter()
                    .collect();
            assert_eq!(
                domains.inspect == ["example.com"],
                space,
                "domains.txt: {c:?}"
            );
            assert_eq!(
                options.get("scan-workers").map(String::as_str) == Some("2"),
                space,
                "options.conf: {c:?}"
            );
        }
    }

    #[test]
    fn none_or_empty_sni_is_never_listed() {
        let lists = Lists::defaults();
        assert!(!lists.inspected(None));
        assert!(!lists.inspected(Some("")));
        assert!(lists.inspected(Some("claude.ai")));
        assert!(!lists.relayed(Some("claude.ai")));
    }

    #[tokio::test]
    async fn missing_file_means_default_domains_and_edits_are_reread() {
        let dir = crate::test_support::Scratch::new("aidlp-proxy-domains");
        let path = dir.join("domains.txt");
        let _ = std::fs::remove_file(&path);
        let list = Arc::new(DomainList::new(path.clone(), Arc::new(CaWatch::none())));
        assert_eq!(*list.current().await, Lists::defaults());

        std::fs::write(&path, "example.org\nrelay relay.test\n").unwrap();
        let lists = list.current().await;
        assert_eq!(lists.inspect, ["example.org"]);
        assert_eq!(lists.relay, ["relay.test"]);

        std::fs::write(&path, "example.net\n").unwrap();
        let f = std::fs::File::options().write(true).open(&path).unwrap();
        f.set_modified(SystemTime::now() + std::time::Duration::from_secs(5))
            .unwrap();
        assert_eq!(list.current().await.inspect, ["example.net"]);
    }

    #[test]
    fn only_covered_domains_are_kept() {
        let lists = Lists::parse(
            "anthropic.com\nnewai.test\nrelay relay.test\nrelay other.test\n",
            |_, _| {},
        );
        let permitted = list(&["anthropic.com", "relay.test"]);
        let lists = lists.restricted(Some(&permitted));
        assert_eq!(lists.inspect, ["anthropic.com"]);
        assert_eq!(lists.relay, ["relay.test"]);
        assert_eq!(lists.uncovered, ["newai.test", "other.test"]);
        assert!(!lists.inspected(Some("newai.test")));
        assert!(!lists.relayed(Some("other.test")));
        // A permitted parent covers a listed subdomain.
        let lists = Lists::parse("api.anthropic.com\n", |_, _| {}).restricted(Some(&permitted));
        assert_eq!(lists.inspect, ["api.anthropic.com"]);
        // No constraint: everything stays.
        let all = Lists::parse("newai.test\n", |_, _| {}).restricted(None);
        assert_eq!(all.inspect, ["newai.test"]);
        assert!(all.uncovered.is_empty());
    }

    /// Sets `path`'s modification time.
    fn set_mtime(path: &Path, when: SystemTime) {
        let f = std::fs::File::options().write(true).open(path).unwrap();
        f.set_modified(when).unwrap();
    }

    /// A truncate-then-write inside one mtime tick: the read that saw the empty file must
    /// not be kept, or every listed body passes unscanned until the next edit.
    #[tokio::test]
    async fn a_write_in_the_same_mtime_tick_is_read_again() {
        let dir = crate::test_support::Scratch::new("aidlp-proxy-tick");
        let path = dir.join("domains.txt");
        let list = Arc::new(DomainList::new(path.clone(), Arc::new(CaWatch::none())));
        // Settled: the tick is well in the past.
        let tick = SystemTime::now() - std::time::Duration::from_secs(10);
        std::fs::write(&path, "").unwrap();
        set_mtime(&path, tick);
        assert!(list.current().await.inspect.is_empty());
        std::fs::write(&path, "example.org\n").unwrap();
        set_mtime(&path, tick);
        assert_eq!(
            list.current().await.inspect,
            ["example.org"],
            "size changed, same mtime"
        );
        // Same size and mtime, but the change is recent: read again at every call.
        let now = SystemTime::now();
        std::fs::write(&path, "example.org\n").unwrap();
        set_mtime(&path, now);
        assert_eq!(list.current().await.inspect, ["example.org"]);
        std::fs::write(&path, "example.net\n").unwrap();
        set_mtime(&path, now);
        assert_eq!(
            list.current().await.inspect,
            ["example.net"],
            "unsettled: read again"
        );
    }
}
