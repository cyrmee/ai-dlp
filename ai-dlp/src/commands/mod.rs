//! One module per command family. Each command's `run` takes what it needs and returns the
//! exit code.

pub mod allow;
pub mod config;
pub mod doctor;
pub mod domains;
pub mod harvest;
pub mod proxy;
pub mod selftest;
pub mod stats;
pub mod team;
