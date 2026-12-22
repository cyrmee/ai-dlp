//! The ai-dlp program's commands: what 0.6.0's `ai-dlp` shell wrapper (linux/ai-dlp) and its
//! Python tool (core/aidlp_tool.py) do, with the same output and exit codes, and the proxy
//! daemon (`ai-dlp proxy`). [`run`] is the whole program; main.rs only calls it.
//!
//! - [`env`]: the one reader of the environment.
//! - [`paths`]: where each command reads and writes (0.6.0's `AI_DLP_*` variables, and the
//!   fixed paths, under `AIDLP_TEST_ROOT` in a test harness build).
//! - [`py`]: Python's formatting, ordering and error text, which the output reproduces.
//! - [`out`]: stdout, ending quietly when the reader has gone.
//! - [`run`](mod@run): the programs a command runs.
//! - [`commands`]: one module per command family.
//! - [`admin`]: the root helpers (`ai-dlp admin <name>`), and [`elevate`], how the user
//!   commands run them.
//! - [`ca`]: the CA: made, kept and checked, for `make-ca` and `admin renew-ca`.
//! - [`harvest`]: finding secret values in the user's folders.
//! - [`events`]: the event log, and the counts `stats` and `doctor` take from it.
//! - [`team`]: the team policy, its settings and state, for `ai-dlp team` and the sync.
//! - [`time`]: local dates; [`isodate`]: dates as Python's `date.fromisoformat` reads them.
//! - [`pytoml`]: TOML as Python's `tomllib` reads it.
//! - [`net`]: the commands' own HTTPS requests; [`x509name`]: who issued a certificate.

pub mod admin;
pub mod ca;
pub mod commands;
pub mod elevate;
pub mod env;
pub mod events;
pub mod harvest;
pub mod isodate;
pub mod net;
pub mod out;
pub mod paths;
pub mod py;
pub mod pytoml;
pub mod run;
pub mod team;
pub mod time;
pub mod x509name;

use std::ffi::OsString;

/// 0.6.0's usage text (linux/ai-dlp's `usage`), printed for no subcommand or an unknown
/// one. The `workers`, `engine` and `scan-memory` entries lose their Python wording: Linux
/// has one scan engine. The internal subcommands (`proxy`, and the ones later tasks add:
/// `admin`, `make-ca`, `harvest-values`, `widget`) are not listed.
pub const USAGE: &str = "\
ai-dlp: redact secrets from everything sent to AI services

  ai-dlp status            proxy, routing, CA trust and version
  ai-dlp version           installed and running version, and the latest release
  ai-dlp domains           inspected domains, and whether the CA covers each
  ai-dlp on                route all HTTPS through the proxy (listed domains are inspected)
  ai-dlp off               stop routing (AI traffic goes out unscanned!)
  ai-dlp test [--claude]   send fake secrets through the proxy and check they are redacted;
                           --claude also checks a new Claude Code session can connect
  ai-dlp log [-f]          proxy log: redactions and notes (never values)
  ai-dlp add-secrets ...   add secret values to the exact-match list (see --help)
  ai-dlp harvest           folders scanned for secret values, and the last result
  ai-dlp harvest add DIR   scan DIR (.env files, configs) every 15 minutes
  ai-dlp harvest remove DIR
  ai-dlp harvest now       scan now
  ai-dlp allow             mark values (one per line on stdin) as not secret
  ai-dlp reveal on|off     fill redacted values back into tool calls the model writes
                           (off by default; see the README before turning it on)
  ai-dlp doctor            check everything ai-dlp needs, with a live test (for bug reports)
  ai-dlp stats [--days N]  what was inspected and redacted (default: the last 7 days)
  ai-dlp check-config      check the settings files for typos and unknown settings
  ai-dlp pii               personal data redacted (phone, email, card, ...), per category
  ai-dlp pii CATEGORY on|off
  ai-dlp pii email-allow DOMAIN,...   email domains that are never redacted
  ai-dlp workers [auto|N]  how many requests are scanned in parallel: up to N threads
                           (auto: one per core, at most 16)
  ai-dlp engine [auto|rust|python]   the scan engine setting, kept for older settings
                           files: Linux has one scan engine, the compiled one
  ai-dlp scan-memory [auto|SIZE]     memory for scans in progress, 64M to 16G
                           (auto: an eighth of the RAM, 256M to 1G)
  ai-dlp containers        whether Docker/Podman containers are inspected, and how to
                           make a container trust the CA
  ai-dlp containers on|off inspect HTTPS from container networks too (off by default)
  ai-dlp team              team policy and anonymous reports: settings and last results
  ai-dlp team policy URL KEY   apply the policy at URL, signed by KEY (an SSH public key,
                           \"ssh-ed25519 AAAA...\" or a .pub file); checked every hour
  ai-dlp team policy off
  ai-dlp team report URL|off   send daily counts (never values) to URL
  ai-dlp team sync         check the policy and send the report now
  ai-dlp team check-policy FILE   (admins) check a policy file before signing it
";

/// Runs the command line `args` (the arguments after the program's name) and returns the
/// exit code.
pub fn run(args: Vec<OsString>) -> i32 {
    let mut args = args.into_iter();
    let command = args.next();
    let rest: Vec<OsString> = args.collect();
    let command = command.as_ref().and_then(|c| c.to_str());
    // The root helpers check for root first, then for the test root (admin::run).
    if command == Some("admin") {
        return admin::run(&rest);
    }
    // A test harness build never runs a command against the host's paths. The proxy has
    // its own guards (an explicit --confdir and listeners, AI_DLP_* from its test helper).
    if command != Some("proxy")
        && let Err(why) = paths::check_test_root(&env::var)
    {
        eprintln!("{why}");
        return 2;
    }
    match command {
        Some("proxy") => commands::proxy::run(rest),
        // The wrapper passes no arguments of its own to `domains` and `check-config`.
        Some("domains") => commands::domains::run(&paths::UserPaths::from_process_env()),
        Some("check-config") => {
            commands::config::check_config(&paths::UserPaths::from_process_env())
        }
        // linux/ai-dlp: `pii` with no first argument (`${1:-}` is empty: none, or "")
        // lists the options.
        Some("pii") if rest.first().is_none_or(|a| a.is_empty()) => {
            commands::config::pii(&paths::UserPaths::from_process_env())
        }
        Some("pii") => commands::options::pii_command(&rest),
        Some("reveal") => commands::options::reveal_command(&rest),
        Some("containers") => {
            commands::options::containers_command(&paths::UserPaths::from_process_env(), &rest)
        }
        Some("workers") => {
            commands::options::workers_command(&paths::UserPaths::from_process_env(), &rest)
        }
        Some("engine") => {
            commands::options::engine_command(&paths::UserPaths::from_process_env(), &rest)
        }
        Some("scan-memory") => {
            commands::options::scan_memory_command(&paths::UserPaths::from_process_env(), &rest)
        }
        Some("status") => commands::services::status_command(&paths::UserPaths::from_process_env()),
        Some("version" | "--version") => commands::services::version_command(),
        Some("on") => commands::services::on_command(&paths::UserPaths::from_process_env()),
        Some("off") => commands::services::off_command(&paths::UserPaths::from_process_env()),
        Some("log") => commands::log::log_command(&rest),
        Some("doctor") => commands::doctor::run(&paths::UserPaths::from_process_env(), &rest),
        Some("stats") => commands::stats::run(&paths::UserPaths::from_process_env(), &rest),
        Some("add-secrets") => commands::add_secrets::run(&rest),
        Some("allow") => commands::allow::run(&rest),
        Some("harvest") => commands::harvest::harvest_command(
            &paths::UserPaths::from_process_env().harvest_conf,
            &rest,
        ),
        Some("harvest-values") => commands::harvest::harvest_values(&rest),
        Some("test") => commands::selftest::run(&paths::UserPaths::from_process_env(), &rest),
        Some("make-ca") => commands::make_ca::run(&rest),
        Some("team") => commands::team::run(&paths::UserPaths::from_process_env(), &rest),
        // linux/ai-dlp: anything else is the usage, exit 0.
        _ => {
            let mut out = out::Out::stdout();
            out.write(USAGE);
            out.exit_code(0)
        }
    }
}
