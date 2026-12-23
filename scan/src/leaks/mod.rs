//! gitleaks' detection, in the program: what `gitleaks stdin` 8.30.1 finds in a text, without
//! starting it for every request (a start costs about 0.07 s of CPU, most requests are tiny).
//!
//! A port of gitleaks (MIT, (c) 2019 Zachary Rice: core/gitleaks/LICENSE): its default rules are
//! core/gitleaks/default.toml, as released. [`config`] reads a rules file as it does, [`goregex`]
//! turns Go's expressions into this program's, [`codec`] decodes, [`detect`] finds. The tests
//! compare with the real program (tests/leaks.rs).
//!
//! Two things differ, both to scan more: gitleaks skips a text whose first bytes look like a
//! program's or a PDF's (`MZ`, `%PDF`), and splits a text where the pipe it reads happened to be
//! empty.

pub mod codec;
pub mod config;
pub mod detect;
pub mod goregex;

pub use config::Rules;
pub use detect::Finding;

/// The gitleaks whose rules and detection these are.
pub const VERSION: &str = "8.30.1";
