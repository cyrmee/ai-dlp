//! Anthropic-style server-sent event streams (the model's streamed answer), and the
//! redaction markers in bodies: what the reveal tests build and read.

use serde_json::{json, Value};

/// One SSE event: `event: <name>` and its JSON `data`.
pub fn event(name: &str, data: Value) -> Vec<u8> {
    format!("event: {name}\ndata: {data}\n\n").into_bytes()
}

/// An Anthropic-style stream: a text block that mentions `marker`, then a tool_use block
/// whose input holds `marker` cut in two `input_json_delta` fragments, as the model streams
/// it.
pub fn stream_with(marker: &str) -> Vec<Vec<u8>> {
    let (a, b) = marker.split_at(marker.len() / 2);
    vec![
        event(
            "message_start",
            json!({"type":"message_start","message":{"id":"msg_1","role":"assistant","content":[]}}),
        ),
        event(
            "content_block_start",
            json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
        ),
        event(
            "content_block_delta",
            json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":format!("the value is {marker} ok")}}),
        ),
        event(
            "content_block_stop",
            json!({"type":"content_block_stop","index":0}),
        ),
        event(
            "content_block_start",
            json!({"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"write","input":{}}}),
        ),
        event(
            "content_block_delta",
            json!({"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":format!("{{\"line\":\"{a}")}}),
        ),
        event(
            "content_block_delta",
            json!({"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":format!("{b}\"}}")}}),
        ),
        event(
            "content_block_stop",
            json!({"type":"content_block_stop","index":1}),
        ),
        event("message_stop", json!({"type":"message_stop"})),
    ]
}

/// What a client reads from such a stream: (the tool input, joined from its
/// `input_json_delta` fragments; the text block, joined from its `text_delta`s).
/// Panics if a `data:` line is not JSON.
pub fn tool_input_and_text(stream: &[u8]) -> (String, String) {
    let text = String::from_utf8_lossy(stream);
    let (mut tool_input, mut text_block) = (String::new(), String::new());
    for line in text.lines().filter_map(|l| l.strip_prefix("data:")) {
        let v: Value = serde_json::from_str(line.trim()).expect("SSE data is JSON");
        match v["delta"]["type"].as_str() {
            Some("input_json_delta") => {
                tool_input += v["delta"]["partial_json"].as_str().unwrap_or_default()
            }
            Some("text_delta") => text_block += v["delta"]["text"].as_str().unwrap_or_default(),
            _ => {}
        }
    }
    (tool_input, text_block)
}

/// The first redaction marker (`[REDACTED:<rule>:<id>]`) in `body`, if there is one.
pub fn first_marker(body: &[u8]) -> Option<String> {
    let body = String::from_utf8_lossy(body);
    let start = body.find("[REDACTED:")?;
    let end = start + body[start..].find(']')? + 1;
    Some(body[start..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_round_trip() {
        // Built at run time: a literal marker in the source would be one.
        let marker = format!("[{}:password-like:{}]", "REDACTED", "0a1b");
        let stream: Vec<u8> = stream_with(&marker).concat();
        let (tool, text) = tool_input_and_text(&stream);
        assert_eq!(tool, format!("{{\"line\":\"{marker}\"}}"));
        assert_eq!(text, format!("the value is {marker} ok"));
        assert_eq!(first_marker(&stream).as_deref(), Some(marker.as_str()));
        assert_eq!(first_marker(b"nothing here"), None);
    }
}
