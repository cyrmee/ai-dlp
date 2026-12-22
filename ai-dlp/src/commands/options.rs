//! The commands that change or show one option of options.conf (linux/ai-dlp): `reveal`,
//! `pii CATEGORY`, `pii email-allow`, `containers`, `workers`, `engine`, `scan-memory`.
//!
//! - A value is checked with the wrapper's own pattern first: the usage line on stderr and
//!   exit 2, before anything is elevated. Then `<ADMIN_EXE> admin set-option KEY VALUE` runs
//!   through sudo or pkexec, and its exit code is the command's.
//! - Without a value, `workers`, `engine` and `scan-memory` print the option's last line in
//!   the options.conf the proxy reads ([`UserPaths`]), and `containers` whether it is on and
//!   how a container comes to trust the CA. (An empty value is none, as in the wrapper.)
//! - Arguments after the ones a command takes are ignored.
//!
//! The functions are named `*_command`: the check that no root helper reads the environment
//! (tests/dispatch.rs `admin_reads_no_environment`) goes by names, and `engine` or
//! `containers` alone would match half the program.

use crate::admin::set_option::{
    is_blank, is_domain_list, is_engine, is_on_off, is_pii_category, is_workers, memory_size,
    value_part,
};
use crate::elevate::{self, Tty};
use crate::out::Out;
use crate::paths::UserPaths;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// `args[i]`: `""` when there is none (bash's `${1:-}`), None when it is not UTF-8 (which no
/// pattern here matches).
fn arg(args: &[OsString], i: usize) -> Option<&str> {
    args.get(i).map_or(Some(""), |a| a.to_str())
}

/// `usage: ai-dlp <text>` on stderr, exit 2.
fn usage(text: &str) -> i32 {
    eprintln!("usage: ai-dlp {text}");
    2
}

/// Elevates `admin set-option key value`.
fn elevate_set_option(key: &str, value: &str) -> i32 {
    let argv = elevate::admin_argv("set-option", &[key.into(), value.into()]);
    let argv: Vec<&OsStr> = argv.iter().map(OsString::as_os_str).collect();
    elevate::exit_code(elevate::elevate(&argv, None, Tty::Stdin))
}

/// `ai-dlp reveal on|off`.
pub fn reveal_command(args: &[OsString]) -> i32 {
    match arg(args, 0) {
        Some(value) if is_on_off(value) => elevate_set_option("reveal", value),
        _ => usage("reveal on|off"),
    }
}

/// `ai-dlp pii` with a first argument: `pii email-allow DOMAINS` (none clears the list), or
/// `pii CATEGORY on|off`.
pub fn pii_command(args: &[OsString]) -> i32 {
    match (arg(args, 0), arg(args, 1)) {
        (Some("email-allow"), Some(domains)) if is_domain_list(domains) => {
            elevate_set_option("email-allow", domains)
        }
        (Some("email-allow"), _) => usage("pii email-allow DOMAIN,..."),
        (Some(category), Some(value)) if is_pii_category(category) && is_on_off(value) => {
            elevate_set_option(&format!("pii-{category}"), value)
        }
        _ => usage("pii CATEGORY on|off (see: ai-dlp pii)"),
    }
}

/// `ai-dlp containers [on|off]`.
pub fn containers_command(paths: &UserPaths, args: &[OsString]) -> i32 {
    match arg(args, 0) {
        Some("") => {}
        Some(value) if is_on_off(value) => return elevate_set_option("containers", value),
        _ => return usage("containers [on|off]"),
    }
    let mut out = Out::stdout();
    out.line(if containers_on(&paths.options) {
        "containers: inspected (HTTPS from Docker/Podman networks goes through the proxy)"
    } else {
        "containers: NOT inspected (turn on with: ai-dlp containers on)"
    });
    let ca = paths.ca.as_os_str().as_bytes();
    // The text with the CA's path in its two places.
    let [before, between, after] = CONTAINERS_HELP;
    out.write(
        [
            before.as_bytes(),
            ca,
            between.as_bytes(),
            ca,
            after.as_bytes(),
        ]
        .concat(),
    );
    out.exit_code(0)
}

/// `grep -qE '^\s*containers\s*=\s*on'`.
fn containers_on(options: &Path) -> bool {
    std::fs::read(options).is_ok_and(|text| {
        text.split(|&b| b == b'\n').any(|line| {
            value_part(line, "containers").is_some_and(|value| {
                let at = value.iter().position(|&b| !is_blank(b));
                at.is_some_and(|at| value[at..].starts_with(b"on"))
            })
        })
    })
}

/// What the wrapper prints under the listing, cut where the CA's path goes.
const CONTAINERS_HELP: [&str; 3] = [
    "
A container must trust the ai-dlp CA to reach the listed AI services while this is on
(other sites are not affected). Mount the CA and point the runtime at it:

  docker run -v ",
    ":/etc/ai-dlp/ca.pem:ro -e NODE_EXTRA_CA_CERTS=/etc/ai-dlp/ca.pem ...

or, in compose.yaml:
  volumes: [\"",
    ":/etc/ai-dlp/ca.pem:ro\"]
  environment: {NODE_EXTRA_CA_CERTS: /etc/ai-dlp/ca.pem}

For curl, Python and other OpenSSL clients, add it to the image's trust store
(Debian/Ubuntu images: mount it as /usr/local/share/ca-certificates/ai-dlp.crt and run
update-ca-certificates). Without that, the container cannot reach the listed AI
services, which also means nothing leaves unscanned.
",
];

/// `ai-dlp workers [auto|N]`.
pub fn workers_command(paths: &UserPaths, args: &[OsString]) -> i32 {
    match arg(args, 0) {
        Some("") => show(
            &paths.options,
            "scan-workers",
            "change with: ai-dlp workers auto|N; takes effect at the next request",
        ),
        Some(value) if is_workers(value) => elevate_set_option("scan-workers", value),
        _ => usage("workers auto|N (N from 0 to 16)"),
    }
}

/// `ai-dlp engine [auto|rust|python]`.
pub fn engine_command(paths: &UserPaths, args: &[OsString]) -> i32 {
    match arg(args, 0) {
        Some("") => show(
            &paths.options,
            "scan-engine",
            "Linux has one scan engine; the setting is kept so older options.conf files keep \
             working",
        ),
        Some(value) if is_engine(value) => elevate_set_option("scan-engine", value),
        _ => usage("engine auto|rust|python"),
    }
}

/// `ai-dlp scan-memory [auto|SIZE]`: the size's form is checked here, its range by the
/// helper, as in 0.6.0.
pub fn scan_memory_command(paths: &UserPaths, args: &[OsString]) -> i32 {
    match arg(args, 0) {
        Some("") => show(
            &paths.options,
            "scan-memory",
            "change with: ai-dlp scan-memory auto|SIZE, SIZE from 64M to 16G; takes effect at \
             the next request",
        ),
        Some(value) if value == "auto" || memory_size(value).is_some() => {
            elevate_set_option("scan-memory", value)
        }
        _ => usage("scan-memory auto|SIZE (SIZE from 64M to 16G, e.g. 512M or 2G)"),
    }
}

/// `KEY = VALUE  (note)`: the value of the last line of `options` that sets `key`, up to a
/// blank or `#`; `auto` when it is empty or there is none.
fn show(options: &Path, key: &str, note: &str) -> i32 {
    let text = std::fs::read(options).unwrap_or_default();
    let value = text
        .split(|&b| b == b'\n')
        .filter_map(|line| value_part(line, key))
        .next_back()
        .and_then(|value| {
            let start = value.iter().position(|&b| !is_blank(b))?;
            value[start..].split(|&b| is_blank(b) || b == b'#').next()
        })
        .filter(|value| !value.is_empty())
        .unwrap_or(b"auto");
    let mut out = Out::stdout();
    out.line([key.as_bytes(), b" = ", value, b"  (", note.as_bytes(), b")"].concat());
    out.exit_code(0)
}
