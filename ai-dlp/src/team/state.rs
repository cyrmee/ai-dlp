//! The sync's state (0.6.0: aidlp_team.py `load_state`, `save_state`): a Python dict, kept
//! as JSON in state.json, its keys in the order they were first set.

use crate::events;
use aidlp_scan::json::{self, Node};
use std::path::Path;

/// The state. Its methods are the dict's.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State(Vec<(Vec<u8>, Node)>);

impl State {
    /// The state in the bytes of state.json: empty when they are not a JSON object in UTF-8.
    pub fn parse(raw: &[u8]) -> State {
        match std::str::from_utf8(raw).ok().and_then(events::parse_line) {
            Some(Node::Object(pairs)) => State(pairs),
            _ => State::default(),
        }
    }

    /// [`State::parse`] of the file `path`, for the user commands (root reads it with
    /// `admin::read_private`): empty when it cannot be read.
    pub fn read(path: &Path) -> State {
        std::fs::read(path)
            .map(|raw| State::parse(&raw))
            .unwrap_or_default()
    }

    /// What 0.6.0 writes to state.json: `json.dumps(state, indent=2)` and a line end.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = json::dumps_indent(&Node::Object(self.0.clone()), 2);
        out.push(b'\n');
        out
    }

    /// `state.get(key)`.
    pub fn get(&self, key: &str) -> Option<&Node> {
        self.at(key).map(|n| &self.0[n].1)
    }

    /// `state[key] = value`: a key that is there keeps its position.
    pub fn set(&mut self, key: &str, value: Node) {
        match self.at(key) {
            Some(n) => self.0[n].1 = value,
            None => self.0.push((key.as_bytes().to_vec(), value)),
        }
    }

    /// `state.pop(key, None)`.
    pub fn pop(&mut self, key: &str) -> Option<Node> {
        self.at(key).map(|n| self.0.remove(n).1)
    }

    /// `state.setdefault(key, value)`.
    pub fn setdefault(&mut self, key: &str, value: Node) -> &Node {
        let n = self.at(key).unwrap_or_else(|| {
            self.0.push((key.as_bytes().to_vec(), value));
            self.0.len() - 1
        });
        &self.0[n].1
    }

    /// `state.update(...)`.
    pub fn update<'a>(&mut self, pairs: impl IntoIterator<Item = (&'a str, Node)>) {
        for (key, value) in pairs {
            self.set(key, value);
        }
    }

    fn at(&self, key: &str) -> Option<usize> {
        self.0.iter().position(|(k, _)| k == key.as_bytes())
    }
}
