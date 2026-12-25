//! A stored request as lines to read: its body as JSON laid out, or as the conversation in it,
//! and its headers. Long strings go over as many lines as they have.

use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Ink {
    Text,
    Dim,
    Key,
    Str,
    Num,
    /// Who says something.
    Role,
    /// What was redacted: the rule, and the number that tells one value from another.
    Block,
}

/// A line of text: where each ink ends, in bytes.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Line {
    pub text: String,
    pub inks: Vec<(usize, Ink)>,
}

impl Line {
    fn put(&mut self, text: &str, ink: Ink) {
        if text.is_empty() {
            return;
        }
        self.text.push_str(text);
        match self.inks.last_mut() {
            Some((end, last)) if *last == ink => *end = self.text.len(),
            _ => self.inks.push((self.text.len(), ink)),
        }
    }

    /// Adds text in which something may have been redacted.
    fn say(&mut self, text: &str, ink: Ink) {
        let mut rest = text;
        while let Some((before, inside, after)) = redaction(rest) {
            self.put(before, ink);
            self.put(&format!(" {inside} "), Ink::Block);
            rest = after;
        }
        self.put(rest, ink);
    }
}

/// The first marker in `text`: what is before it, what it says, what is after it.
fn redaction(text: &str) -> Option<(&str, &str, &str)> {
    const START: &str = concat!("[", "REDACTED:");
    let mut from = 0;
    loop {
        let at = from + text[from..].find(START)?;
        let inside = &text[at + START.len()..];
        let known = |b: u8| b.is_ascii_alphanumeric() || b"_.-:".contains(&b);
        let end = inside.bytes().take_while(|b| known(*b)).count();
        if end > 0 && inside[end..].starts_with(']') {
            return Some((&text[..at], &inside[..end], &inside[end + 1..]));
        }
        from = at + START.len();
    }
}

/// A tab as spaces, and nothing that a line cannot show.
fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| *c == '\t' || !c.is_control())
        .collect::<String>()
        .replace('\t', "    ")
}

#[derive(Default)]
struct Writer {
    lines: Vec<Line>,
}

impl Writer {
    fn line(&mut self, indent: usize) -> &mut Line {
        self.lines.push(Line::default());
        let line = self.lines.last_mut().expect("just added");
        line.put(&" ".repeat(indent), Ink::Text);
        line
    }

    fn last(&mut self) -> &mut Line {
        if self.lines.is_empty() {
            self.lines.push(Line::default());
        }
        self.lines.last_mut().expect("not empty")
    }

    /// Text over its own lines.
    fn text(&mut self, text: &str, indent: usize, ink: Ink) {
        for line in text.lines() {
            self.line(indent).say(&clean(line), ink);
        }
    }

    /// `value` as JSON, going on where the last line ends.
    fn json(&mut self, value: &Value, indent: usize) {
        match value {
            Value::Object(all) if !all.is_empty() => {
                self.last().put("{", Ink::Dim);
                for (n, (key, value)) in all.iter().enumerate() {
                    let line = self.line(indent + 2);
                    line.put(&clean(key), Ink::Key);
                    line.put(": ", Ink::Dim);
                    self.json(value, indent + 2);
                    if n + 1 < all.len() {
                        self.last().put(",", Ink::Dim);
                    }
                }
                self.line(indent).put("}", Ink::Dim);
            }
            Value::Array(all) if !all.is_empty() => {
                self.last().put("[", Ink::Dim);
                for (n, value) in all.iter().enumerate() {
                    self.line(indent + 2);
                    self.json(value, indent + 2);
                    if n + 1 < all.len() {
                        self.last().put(",", Ink::Dim);
                    }
                }
                self.line(indent).put("]", Ink::Dim);
            }
            Value::String(text) => {
                self.last().put("\"", Ink::Dim);
                for (n, part) in text.split('\n').enumerate() {
                    if n > 0 {
                        self.line(indent + 2);
                    }
                    self.last().say(&clean(part), Ink::Str);
                }
                self.last().put("\"", Ink::Dim);
            }
            other => self.last().put(&other.to_string(), Ink::Num),
        }
    }

    /// Who speaks, after an empty line.
    fn role(&mut self, role: &str, more: &str) {
        if !self.lines.is_empty() {
            self.lines.push(Line::default());
        }
        let line = self.line(0);
        line.put(&clean(role), Ink::Role);
        line.put(&format!("  {more}"), Ink::Dim);
    }

    /// What a message holds: a text, or parts of several kinds.
    fn content(&mut self, content: &Value) {
        match content {
            Value::Null => {}
            Value::String(text) => self.text(text, 2, Ink::Text),
            Value::Array(parts) => parts.iter().for_each(|part| self.part(part)),
            other => self.part(other),
        }
    }

    fn part(&mut self, part: &Value) {
        if let Value::String(text) = part {
            return self.text(text, 2, Ink::Text);
        }
        let word = |key: &str| part.get(key).and_then(Value::as_str);
        let kind = word("type").unwrap_or_default();
        let call = part.get("functionCall").or_else(|| part.get("function"));
        if let Some(text) = word("thinking") {
            self.label("thinking", "");
            self.text(text, 4, Ink::Dim);
        } else if let Some(text) = word("text") {
            self.text(text, 2, Ink::Text);
        } else if kind == "tool_use" || kind == "function_call" || call.is_some() {
            let of = |key: &str| part.get(key).or_else(|| call?.get(key));
            let name = of("name").and_then(Value::as_str).unwrap_or_default();
            self.label("calls", name);
            let given = of("input")
                .or_else(|| of("arguments"))
                .or_else(|| of("args"));
            self.given(given.unwrap_or(&Value::Null));
        } else if let Some(answer) = ["content", "output"]
            .iter()
            .filter(|_| kind.ends_with("_result") || kind.ends_with("_output"))
            .find_map(|key| part.get(key))
        {
            let failed = part.get("is_error") == Some(&Value::Bool(true));
            self.label("result", if failed { "failed" } else { "" });
            match answer {
                Value::String(text) => self.text(text, 4, Ink::Text),
                other => self.content(other),
            }
        } else if matches!(
            kind,
            "image" | "document" | "input_image" | "image_url" | "file"
        ) {
            self.label(kind, "");
        } else {
            self.line(2);
            self.json(part, 2);
        }
    }

    fn label(&mut self, what: &str, name: &str) {
        let line = self.line(2);
        line.put(what, Ink::Key);
        line.put(&format!(" {}", clean(name)), Ink::Text);
    }

    /// What a tool is called with: a name and a value per line, not JSON's marks.
    fn given(&mut self, input: &Value) {
        // OpenAI sends it as JSON in a string.
        let inner = input
            .as_str()
            .and_then(|text| serde_json::from_str(text).ok());
        match inner.as_ref().unwrap_or(input) {
            Value::Null => {}
            Value::Object(all) => {
                for (key, value) in all {
                    let line = self.line(4);
                    line.put(&clean(key), Ink::Dim);
                    match value {
                        Value::String(text) if text.contains('\n') => {
                            self.text(text, 6, Ink::Str);
                        }
                        Value::String(text) => {
                            line.put("  ", Ink::Dim);
                            line.say(&clean(text), Ink::Str);
                        }
                        other => {
                            line.put("  ", Ink::Dim);
                            self.json(other, 4);
                        }
                    }
                }
            }
            other => {
                self.line(4);
                self.json(other, 4);
            }
        }
    }
}

/// The body laid out: JSON, or the text it is.
pub fn formatted(body: &str, json: Option<&Value>) -> Vec<Line> {
    let mut out = Writer::default();
    match json {
        Some(value) => out.json(value, 0),
        None => out.text(body, 0, Ink::Text),
    }
    out.lines
}

/// The conversation in a request to an AI service, as Anthropic's, OpenAI's and Google's have it;
/// None when there is none.
pub fn conversation(body: &Value) -> Option<Vec<Line>> {
    let messages = ["messages", "contents", "input"]
        .iter()
        .find_map(|key| body.get(key)?.as_array())?;
    let has_role = |m: &&Value| m.get("role").is_some();
    messages.iter().find(has_role)?;
    let mut out = Writer::default();
    let system = [
        "system",
        "instructions",
        "systemInstruction",
        "system_instruction",
    ];
    if let Some(system) = system.iter().find_map(|key| body.get(key)) {
        out.role("system", "");
        out.content(system.get("parts").unwrap_or(system));
    }
    if let Some(Value::Array(tools)) = body.get("tools") {
        let name = |tool: &Value| {
            let of = tool
                .get("name")
                .or_else(|| tool.get("function")?.get("name"));
            of.and_then(Value::as_str).map(str::to_string)
        };
        let names: Vec<String> = tools.iter().filter_map(name).collect();
        out.role("tools", &tools.len().to_string());
        out.text(&names.join(", "), 2, Ink::Dim);
    }
    for (n, message) in messages.iter().enumerate() {
        let word = |key: &str| message.get(key).and_then(Value::as_str);
        let role = word("role").or_else(|| word("type")).unwrap_or("message");
        out.role(role, &format!("{} of {}", n + 1, messages.len()));
        match message.get("content").or_else(|| message.get("parts")) {
            Some(content) => out.content(content),
            None if message.get("role").is_none() => out.part(message),
            None => {}
        }
        if let Some(calls) = message.get("tool_calls") {
            out.content(calls);
        }
    }
    Some(out.lines)
}

pub fn headers(all: &[(String, String)]) -> Vec<Line> {
    let mut out = Writer::default();
    for (name, value) in all {
        let line = out.line(0);
        line.put(&clean(name), Ink::Key);
        line.put(": ", Ink::Dim);
        match value == "[hidden]" {
            true => line.put("hidden", Ink::Dim),
            false => line.say(&clean(value), Ink::Str),
        }
    }
    out.lines
}

/// A piece of a line that fits the window.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Row {
    pub line: usize,
    pub start: usize,
    pub end: usize,
    /// The spaces before it, when it goes on from the row above.
    pub indent: usize,
}

/// `lines` over rows of `columns` characters, broken at a space where one is near the end.
pub fn wrap(lines: &[Line], columns: usize) -> Vec<Row> {
    let columns = columns.max(20);
    // Chinese, Ethiopic, emoji: about twice as wide.
    let width = |c: char| if (c as u32) < 0x1100 { 1 } else { 2 };
    let mut rows = Vec::with_capacity(lines.len());
    for (line, Line { text, .. }) in lines.iter().enumerate() {
        let hang = text
            .bytes()
            .take_while(|b| *b == b' ')
            .count()
            .min(columns / 2);
        let (mut start, mut indent) = (0, 0);
        loop {
            let (mut used, mut end, mut space) = (indent, text.len(), None);
            for (at, c) in text[start..].char_indices() {
                used += width(c);
                if used > columns {
                    end = start + at;
                    break;
                }
                if c == ' ' && used > columns * 2 / 3 {
                    space = Some(start + at + 1);
                }
            }
            if end < text.len() {
                end = space.unwrap_or(end);
            }
            rows.push(Row {
                line,
                start,
                end,
                indent,
            });
            if end >= text.len() {
                break;
            }
            (start, indent) = (end, hang);
        }
    }
    rows
}

/// Where `wanted` is in `lines` (ASCII in any case): the line, and the place in it.
pub fn find(lines: &[Line], wanted: &str) -> Vec<(usize, usize)> {
    let wanted = wanted.to_ascii_lowercase();
    if wanted.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for (n, line) in lines.iter().enumerate() {
        let text = line.text.to_ascii_lowercase();
        found.extend(text.match_indices(&wanted).map(|(at, _)| (n, at)));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(lines: &[Line]) -> String {
        let all: Vec<&str> = lines.iter().map(|l| l.text.as_str()).collect();
        all.join("\n")
    }

    /// In two pieces, so that nothing takes this file for a stored request.
    fn marked(text: &str) -> String {
        text.replace("<>", &["[REDACTED", ":password:3f9a]"].concat())
    }

    #[test]
    fn json_is_laid_out_with_its_strings_over_lines() {
        let body = marked(r#"{"b": [1, null], "a": "x\ny <> z", "e": {}, "f": []}"#);
        let value: Value = serde_json::from_str(&body).unwrap();
        let lines = formatted(&body, Some(&value));
        assert_eq!(
            shown(&lines),
            "{\n  b: [\n    1,\n    null\n  ],\n  a: \"x\n    y  password:3f9a  z\",\n  e: {},\n  f: []\n}"
        );
        let blocks = lines.iter().flat_map(|l| &l.inks);
        assert_eq!(blocks.filter(|(_, ink)| *ink == Ink::Block).count(), 1);
        assert_eq!(shown(&formatted("a\r\n\tb\u{7}", None)), "a\n    b");
    }

    #[test]
    fn a_conversation_is_told_by_who_speaks() {
        let anthropic = serde_json::json!({
            "system": [{"type": "text", "text": "Be brief."}],
            "tools": [{"name": "Bash"}, {"name": "Read"}],
            "messages": [
                {"role": "user", "content": "hi"},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": "hm"},
                    {"type": "tool_use", "name": "Bash", "input": {"command": "ls", "n": 2}},
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "content": [{"type": "text", "text": "a\nb"}]},
                    {"type": "image", "source": {}},
                ]},
            ],
        });
        assert_eq!(
            shown(&conversation(&anthropic).unwrap()),
            "system  \n  Be brief.\n\ntools  2\n  Bash, Read\n\nuser  1 of 3\n  hi\n\n\
             assistant  2 of 3\n  thinking \n    hm\n  calls Bash\n    command  ls\n    n  2\n\n\
             user  3 of 3\n  result \n  a\n  b\n  image "
        );
        let openai = serde_json::json!({"messages": [
            {"role": "system", "content": "s"},
            {"role": "assistant", "content": null, "tool_calls": [
                {"type": "function", "function": {"name": "f", "arguments": "{\"x\": \"1\"}"}},
            ]},
        ]});
        let text = shown(&conversation(&openai).unwrap());
        assert!(text.ends_with("  calls f\n    x  1"), "{text}");
        let google = serde_json::json!({"contents": [{"role": "user", "parts": [{"text": "q"}]}]});
        assert_eq!(shown(&conversation(&google).unwrap()), "user  1 of 1\n  q");
        for other in ["{}", "[]", "{\"input\": \"x\"}", "{\"messages\": [1]}"] {
            assert!(conversation(&serde_json::from_str(other).unwrap()).is_none());
        }
    }

    #[test]
    fn rows_hold_every_character_once() {
        let text = format!("  {} {}", "word ".repeat(20), "é".repeat(70));
        let lines = [formatted(&text, None).remove(0), Line::default()];
        let rows = wrap(&lines, 30);
        let first: Vec<&Row> = rows.iter().filter(|r| r.line == 0).collect();
        let whole: String = first
            .iter()
            .map(|r| &lines[0].text[r.start..r.end])
            .collect();
        assert_eq!(whole, lines[0].text);
        assert!(first.len() > 5 && first[1].indent == 2);
        for row in &first {
            let n = lines[0].text[row.start..row.end].chars().count() + row.indent;
            assert!(n <= 30, "{n}");
        }
        assert_eq!(rows.len(), first.len() + 1, "an empty line has its row");
        assert_eq!(find(&lines, "WORD").len(), 20);
    }
}
