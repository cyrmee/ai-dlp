//! The commands Windows has as the other systems have them.

#[path = "../commands/add_secrets.rs"]
pub mod add_secrets;
#[path = "../commands/allow.rs"]
pub mod allow;
#[path = "../commands/config.rs"]
pub mod config;
#[path = "../commands/domains.rs"]
pub mod domains;
#[path = "../commands/harvest.rs"]
pub mod harvest;
#[path = "../commands/make_ca.rs"]
pub mod make_ca;
#[path = "../commands/options.rs"]
pub mod options;
#[path = "../commands/proxy.rs"]
pub mod proxy;
#[path = "../commands/save_settings.rs"]
pub mod save_settings;
#[path = "../commands/selftest.rs"]
pub mod selftest;
#[path = "../commands/services.rs"]
pub mod services;
#[path = "../commands/settings.rs"]
pub mod settings;
#[path = "../commands/stats.rs"]
pub mod stats;
#[path = "../commands/widget.rs"]
pub mod widget;

/// Not here: `status` and `test` have what it checks. Its list of the system's certificates is
/// Linux's.
pub mod doctor {
    pub(crate) const BUNDLES: [&str; 0] = [];
}
