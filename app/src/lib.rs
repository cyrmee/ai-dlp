//! ai-dlp's desktop app: what ai-dlp does, and every setting it has, in one window.
//!
//! - [`program`]: runs the installed `ai-dlp` in the background and reads its answers.
//! - [`model`]: those answers, and the changes to save (`ai-dlp admin configure`).
//! - [`body`]: a stored request as lines to read.
//! - [`domains`]: domains.txt as a list to tick, its comments and order kept.
//! - [`ui`]: the window.
//!
//! The app runs as the user. It reads no file of ai-dlp's and writes none: whatever needs
//! root goes through `ai-dlp`, which asks for the password, to ai-dlp's own root helpers.

pub mod body;
pub mod domains;
pub mod model;
pub mod program;
pub mod ui;
