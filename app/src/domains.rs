//! domains.txt as rows to tick. The file stays the user's: a row is one of its lines, and a
//! change touches that line only. A domain that is commented out is a row that is off.

/// The heading that domains added in the app go under.
const ADDED: &str = "# --- Added ---";

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    /// The line in the file, from 0.
    pub line: usize,
    pub name: String,
    pub on: bool,
    /// Decrypted and passed on, not inspected (`relay NAME`).
    pub relay: bool,
    /// The heading above it (`# --- NAME ---`).
    pub section: String,
}

pub fn rows(text: &str) -> Vec<Row> {
    let mut section = String::new();
    let mut rows = Vec::new();
    for (line, content) in text.lines().enumerate() {
        let content = content.trim();
        if let Some(rest) = content.strip_prefix("# ---") {
            section = rest.trim_matches(['-', ' ']).to_string();
            continue;
        }
        let (on, entry) = match content.strip_prefix('#') {
            Some(rest) => (false, rest),
            None => (true, content.split('#').next().unwrap_or_default()),
        };
        let entry = entry.trim().to_ascii_lowercase();
        let (relay, name) = match entry.strip_prefix("relay ") {
            Some(name) => (true, name.trim()),
            None => (false, entry.as_str()),
        };
        if is_domain(name) {
            rows.push(Row {
                line,
                name: name.to_string(),
                on,
                relay,
                section: section.clone(),
            });
        }
    }
    rows
}

/// Whether `name` looks like a domain: labels of letters, digits and hyphens, the last one
/// with a letter in it. (ai-dlp has the last word when the list is saved.)
pub fn is_domain(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    let label = |l: &&str| {
        !l.is_empty()
            && l.len() < 64
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    labels.len() > 1
        && labels.iter().all(label)
        && labels
            .last()
            .is_some_and(|l| l.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// Turns the domain on `line` on or off, by its `#`.
pub fn set(text: &str, line: usize, on: bool) -> String {
    edit(text, line, |content| {
        let bare = content.trim_start().trim_start_matches('#').trim_start();
        Some(match on {
            true => bare.to_string(),
            false => format!("# {bare}"),
        })
    })
}

pub fn remove(text: &str, line: usize) -> String {
    edit(text, line, |_| None)
}

/// Adds `name`, or turns it on where the list has it already.
pub fn add(text: &str, name: &str) -> String {
    if let Some(row) = rows(text).iter().find(|r| r.name == name && !r.relay) {
        return set(text, row.line, true);
    }
    let mut out = text.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    // The heading is the last one of the file, or a new one is.
    let last = text.lines().rfind(|l| l.starts_with("# ---"));
    if last != Some(ADDED) {
        out += &format!("\n{ADDED}\n");
    }
    out + name + "\n"
}

fn edit(text: &str, line: usize, change: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for (n, whole) in text.split_inclusive('\n').enumerate() {
        if n != line {
            out += whole;
            continue;
        }
        let content = whole.trim_end_matches(['\n', '\r']);
        if let Some(new) = change(content) {
            out += &new;
            out += &whole[content.len()..];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "# ai-dlp: domains, one per line.\n# (anthropic.com covers api.anthropic.com).\n\n# --- Claude ---------\nclaude.ai  # the page\n# cursor.sh\n# --- Relayed ---\nrelay google.com";

    #[test]
    fn rows_are_the_domains_on_and_off() {
        let rows = rows(LIST);
        let short: Vec<_> = rows
            .iter()
            .map(|r| (r.line, r.name.as_str(), r.on, r.relay, r.section.as_str()))
            .collect();
        assert_eq!(
            short,
            [
                (4, "claude.ai", true, false, "Claude"),
                (5, "cursor.sh", false, false, "Claude"),
                (7, "google.com", true, true, "Relayed"),
            ]
        );
    }

    #[test]
    fn a_change_touches_its_line_only() {
        let off = set(LIST, 4, false);
        assert_eq!(off, LIST.replace("claude.ai  #", "# claude.ai  #"));
        assert_eq!(set(&off, 4, true), LIST);
        assert_eq!(set(LIST, 5, true), LIST.replace("# cursor.sh", "cursor.sh"));
        assert_eq!(remove(LIST, 7), LIST.replace("relay google.com", ""));
        assert_eq!(set("a.b\r\nc.d\r\n", 0, false), "# a.b\r\nc.d\r\n");
    }

    #[test]
    fn a_domain_is_added_once() {
        let one = add(LIST, "x.ai");
        assert_eq!(one, format!("{LIST}\n\n# --- Added ---\nx.ai\n"));
        let two = add(&one, "y.ai");
        assert_eq!(two, format!("{one}y.ai\n"));
        assert_eq!(add(&two, "x.ai"), two);
        assert_eq!(add(LIST, "cursor.sh"), set(LIST, 5, true));
        for bad in ["", "ai", "a b.c", "0.6.0", "-a.com", "http://a.b", "a..b"] {
            assert!(!is_domain(bad), "{bad:?}");
        }
    }
}
