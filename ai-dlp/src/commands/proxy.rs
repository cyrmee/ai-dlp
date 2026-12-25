//! `ai-dlp proxy`: the proxy daemon (the `proxy` crate). Not in the usage text: the
//! service runs it.
//!
//! Arguments are parsed by hand: a handful of flags does not need a parser crate.

use proxy::{Config, Listeners};
use std::ffi::OsString;
use std::path::PathBuf;

/// Exit status for a command line that cannot be run (as argparse's).
const USAGE_EXIT: i32 = 2;
/// Exit status when the proxy cannot start or stops on an error.
const FAILURE: i32 = 1;

#[cfg(not(feature = "test-harness"))]
const PROXY_USAGE: &str = "ai-dlp proxy [--confdir=DIR] [--listen=HOST:PORT]...";
#[cfg(feature = "test-harness")]
const PROXY_USAGE: &str = "ai-dlp proxy [--confdir=DIR] [--listen=HOST:PORT]... \
                           [--connect-listen=HOST:PORT]... [--trust-upstream-ca=PEM] \
                           [--no-address-lookup]";

fn usage() -> String {
    format!(
        "usage: {PROXY_USAGE}\n\n\
         ai-dlp {}: redacts secrets from requests to AI services.\n\n\
         proxy    run the proxy daemon\n\
         \x20 --confdir=DIR   the folder holding mitmproxy-ca.pem (default: $AI_DLP_STATE_DIR \
         or /var/lib/ai-dlp)\n\
         \x20 --listen=HOST:PORT  a transparent listener, for traffic the nftables redirect sends \
         (repeatable; a packaged build defaults to 127.0.0.1:18443 and 0.0.0.0:18444, as the 0.6.0 service)\n\
         \x20 AI_DLP_MAX_CONNECTIONS  the most client connections open at once (default 4096)\n",
        aidlp_scan::VERSION
    ) + HARNESS_USAGE
}

#[cfg(not(feature = "test-harness"))]
const HARNESS_USAGE: &str = "";
#[cfg(feature = "test-harness")]
const HARNESS_USAGE: &str = "  test harness build only:\n\
     \x20 --connect-listen=HOST:PORT   an explicit-proxy CONNECT listener (repeatable)\n\
     \x20 --trust-upstream-ca=PEM      also trust this CA for upstream TLS\n\
     \x20 --no-address-lookup          do not look up the listed domains' addresses\n";

/// A parsed `ai-dlp proxy` command line.
#[derive(Debug, Default, PartialEq, Eq)]
struct ProxyArgs {
    confdir: Option<PathBuf>,
    listen: Vec<std::net::SocketAddr>,
    /// The account to run as, once what only root can open is open.
    #[cfg(target_os = "macos")]
    user: Option<String>,
    #[cfg(feature = "test-harness")]
    connect_listen: Vec<std::net::SocketAddr>,
    #[cfg(feature = "test-harness")]
    trust_upstream_ca: Option<PathBuf>,
    #[cfg(feature = "test-harness")]
    no_address_lookup: bool,
}

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Proxy(ProxyArgs),
    Help,
}

/// `--name=value` or `--name value`: the value of flag `name` in `arg`, taking the next
/// argument when it is not joined with `=`. None when `arg` is another flag.
fn flag_value(
    arg: &str,
    name: &str,
    rest: &mut impl Iterator<Item = String>,
) -> Option<Result<String, String>> {
    let after = arg.strip_prefix(name)?;
    if let Some(value) = after.strip_prefix('=') {
        return Some(Ok(value.to_string()));
    }
    if !after.is_empty() {
        return None;
    }
    Some(rest.next().ok_or_else(|| format!("{name} needs a value")))
}

/// Parses the arguments after `proxy`.
fn parse(args: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut args = args.into_iter();
    let mut parsed = ProxyArgs::default();
    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if let Some(value) = flag_value(&arg, "--confdir", &mut args) {
            let value = value?;
            if value.is_empty() {
                return Err("--confdir needs a folder".into());
            }
            parsed.confdir = Some(PathBuf::from(value));
            continue;
        }
        if let Some(value) = flag_value(&arg, "--listen", &mut args) {
            let value = value?;
            let addr = value
                .parse()
                .map_err(|_| format!("--listen={value}: expected HOST:PORT (an IP address)"))?;
            parsed.listen.push(addr);
            continue;
        }
        #[cfg(target_os = "macos")]
        if let Some(value) = flag_value(&arg, "--user", &mut args) {
            parsed.user = Some(value?).filter(|name| !name.is_empty());
            if parsed.user.is_none() {
                return Err("--user needs an account".into());
            }
            continue;
        }
        #[cfg(feature = "test-harness")]
        {
            if let Some(value) = flag_value(&arg, "--connect-listen", &mut args) {
                let value = value?;
                let addr = value
                    .parse()
                    .map_err(|_| format!("--connect-listen={value}: expected HOST:PORT"))?;
                parsed.connect_listen.push(addr);
                continue;
            }
            if let Some(value) = flag_value(&arg, "--trust-upstream-ca", &mut args) {
                let value = value?;
                if value.is_empty() {
                    return Err("--trust-upstream-ca needs a PEM file".into());
                }
                parsed.trust_upstream_ca = Some(PathBuf::from(value));
                continue;
            }
            if arg == "--no-address-lookup" {
                parsed.no_address_lookup = true;
                continue;
            }
        }
        return Err(format!("unknown argument: {arg}"));
    }
    Ok(Command::Proxy(parsed))
}

/// Opens what only root can (pf's device, which says where a connection was going), then goes on
/// as the account `name` for good.
#[cfg(target_os = "macos")]
fn become_user(name: &str) -> Result<(), String> {
    proxy::origin::open_firewall().map_err(|e| format!("cannot open /dev/pf: {e}"))?;
    let c_name = std::ffi::CString::new(name).map_err(|_| "a NUL in --user".to_string())?;
    let failed = |what: &str| format!("{what} {name}: {}", std::io::Error::last_os_error());
    // SAFETY: the name ends with a NUL; the entry is read at once, and no other thread runs yet.
    unsafe {
        let entry = libc::getpwnam(c_name.as_ptr());
        if entry.is_null() {
            return Err(format!("no account {name}"));
        }
        let (uid, gid) = ((*entry).pw_uid, (*entry).pw_gid);
        if uid == 0 {
            return Err("--user must not be root".into());
        }
        if libc::initgroups(c_name.as_ptr(), gid as libc::c_int) != 0 || libc::setgid(gid) != 0 {
            return Err(failed("cannot take the groups of"));
        }
        if libc::setuid(uid) != 0 {
            return Err(failed("cannot become"));
        }
        if libc::setuid(0) == 0 || libc::geteuid() != uid {
            return Err("root was not given up".into());
        }
    }
    Ok(())
}

fn run_proxy(args: ProxyArgs) -> i32 {
    #[cfg(target_os = "macos")]
    if let Some(name) = &args.user
        && let Err(why) = become_user(name)
    {
        eprintln!("ai-dlp: {why}");
        return FAILURE;
    }
    let confdir = args.confdir.unwrap_or_else(proxy::config::default_confdir);
    #[allow(unused_mut)]
    let mut config = match Config::from_env(confdir) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("ai-dlp: {e}");
            return FAILURE;
        }
    };
    #[allow(unused_mut, clippy::needless_update)]
    let mut listeners = Listeners {
        transparent: args.listen,
        ..Listeners::default()
    };
    #[cfg(feature = "test-harness")]
    {
        config.extra_upstream_ca = args.trust_upstream_ca;
        config.address_lookup = !args.no_address_lookup;
        listeners.connect = args.connect_listen;
    }
    if listeners.is_empty() {
        // A packaged build runs as the 0.6.0 service does: 18443 and 18444. A test harness
        // build never falls back to them (the host's own proxy uses those ports): it needs
        // an explicit listener.
        if cfg!(feature = "test-harness") {
            eprintln!(
                "ai-dlp: a test harness build needs --listen or --connect-listen\n{}",
                usage()
            );
            return USAGE_EXIT;
        }
        listeners = Listeners::packaged_default();
    }
    match proxy::run_blocking(config, listeners) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ai-dlp: {e}");
            FAILURE
        }
    }
}

/// `ai-dlp proxy ARGS...`; `args` are the arguments after `proxy`. An argument that is not
/// UTF-8 is an unknown argument.
pub fn run(args: Vec<OsString>) -> i32 {
    let args = match args
        .into_iter()
        .map(|a| a.into_string())
        .collect::<Result<Vec<String>, OsString>>()
    {
        Ok(args) => args,
        Err(bad) => {
            eprintln!(
                "ai-dlp: unknown argument: {}\n{}",
                bad.to_string_lossy(),
                usage()
            );
            return USAGE_EXIT;
        }
    };
    match parse(args) {
        Ok(Command::Help) => {
            print!("{}", usage());
            0
        }
        Ok(Command::Proxy(args)) => run_proxy(args),
        Err(why) => {
            eprintln!("ai-dlp: {why}\n{}", usage());
            USAGE_EXIT
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_strs(args: &[&str]) -> Result<Command, String> {
        parse(args.iter().map(|s| s.to_string()))
    }

    #[test]
    // `..default()` fills the test-harness fields, which exist only with that feature.
    #[allow(clippy::needless_update)]
    fn confdir_with_or_without_equals() {
        let want = || {
            Ok(Command::Proxy(ProxyArgs {
                confdir: Some(PathBuf::from("/tmp/state")),
                ..ProxyArgs::default()
            }))
        };
        assert_eq!(parse_strs(&["--confdir=/tmp/state"]), want());
        assert_eq!(parse_strs(&["--confdir", "/tmp/state"]), want());
        assert_eq!(parse_strs(&[]), Ok(Command::Proxy(ProxyArgs::default())));
    }

    #[test]
    fn bad_command_lines() {
        assert!(parse_strs(&["serve"]).unwrap_err().contains("serve"));
        assert!(parse_strs(&["--confdir"]).is_err());
        assert!(parse_strs(&["--confdir="]).is_err());
        assert!(
            parse_strs(&["--confdirx=/a"])
                .unwrap_err()
                .contains("--confdirx=/a")
        );
        assert!(parse_strs(&["--bogus"]).unwrap_err().contains("--bogus"));
    }

    #[test]
    fn listen_flag() {
        let got = parse_strs(&["--listen=127.0.0.1:9", "--listen", "[::]:10"]);
        let want = Command::Proxy(ProxyArgs {
            listen: vec!["127.0.0.1:9".parse().unwrap(), "[::]:10".parse().unwrap()],
            ..ProxyArgs::default()
        });
        assert_eq!(got, Ok(want));
        assert!(parse_strs(&["--listen=localhost:9"]).is_err());
        assert!(parse_strs(&["--listen"]).is_err());
    }

    #[cfg(not(feature = "test-harness"))]
    #[test]
    fn harness_flags_are_unknown_without_the_feature() {
        for flag in [
            "--connect-listen=127.0.0.1:1",
            "--trust-upstream-ca=/x.pem",
            "--no-address-lookup",
        ] {
            assert_eq!(
                parse_strs(&[flag]),
                Err(format!("unknown argument: {flag}"))
            );
        }
    }

    #[cfg(feature = "test-harness")]
    #[test]
    fn harness_flags() {
        let got = parse_strs(&[
            "--confdir=/s",
            "--connect-listen=127.0.0.1:8080",
            "--connect-listen",
            "[::1]:8081",
            "--trust-upstream-ca=/up.pem",
            "--no-address-lookup",
        ]);
        let want = Command::Proxy(ProxyArgs {
            confdir: Some(PathBuf::from("/s")),
            listen: vec![],
            connect_listen: vec![
                "127.0.0.1:8080".parse().unwrap(),
                "[::1]:8081".parse().unwrap(),
            ],
            trust_upstream_ca: Some(PathBuf::from("/up.pem")),
            no_address_lookup: true,
            #[cfg(target_os = "macos")]
            user: None,
        });
        assert_eq!(got, Ok(want));
        assert!(parse_strs(&["--connect-listen=localhost"]).is_err());
    }
}
