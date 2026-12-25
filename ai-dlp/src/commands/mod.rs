//! One module per command family. Each command's `run` takes what it needs and returns the
//! exit code.

pub mod add_secrets;
pub mod allow;
pub mod config;
pub mod doctor;
pub mod domains;
pub mod harvest;
pub mod log;
pub mod make_ca;
pub mod options;
pub mod proxy;
pub mod save_settings;
pub mod selftest;
pub mod services;
pub mod settings;
pub mod stats;
pub mod widget;
