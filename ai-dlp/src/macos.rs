//! `on`, `off`, `status`, `log` and `doctor` on macOS, and their root halves (`ai-dlp admin
//! turn-on`, `firewall-down`, `firewall-up`). The services are launchd's, the rules pf's:
//!
//! - `dev.ai-dlp.proxy` runs the proxy, and starts it again whenever it ends.
//! - `dev.ai-dlp.firewall` runs `admin firewall-up` at the start and every 15 seconds. pf has one
//!   main ruleset, which others replace (a VPN, a system update): ai-dlp's rules are then gone
//!   from it, and AI traffic would go out unscanned with nobody told. It puts them back.
//!
//! The rules themselves are in pf's anchor `ai-dlp`; the main ruleset is /etc/pf.conf's with two
//! lines more that name the anchor. /etc/pf.conf is only read.

use crate::admin::{self, AdminPaths, Owner};
use crate::ca;
use crate::elevate::{self, Tty};
use crate::out::Out;
use crate::paths::UserPaths;
use aidlp_scan::VERSION;
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PROXY: &str = "dev.ai-dlp.proxy";
const FIREWALL: &str = "dev.ai-dlp.firewall";
const DAEMONS: &str = "/Library/LaunchDaemons";
const ANCHOR: &str = "ai-dlp";
const RULES: &str = "/etc/ai-dlp/ai-dlp.pf";
const PF_CONF: &str = "/etc/pf.conf";
const KEYCHAIN: &str = "/Library/Keychains/System.keychain";
const LOG: &str = "/var/log/ai-dlp-proxy.log";

/// Runs a system program: whether it ended well, and what it printed (both streams).
fn ask(program: &str, args: &[&str], input: Option<&[u8]>) -> (bool, String) {
    let started = Command::new(program)
        .args(args)
        .stdin(match input {
            Some(_) => Stdio::piped(),
            None => Stdio::null(),
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match started {
        Ok(child) => child,
        Err(e) => return (false, format!("{program}: {e}")),
    };
    if let (Some(mut pipe), Some(input)) = (child.stdin.take(), input) {
        let _ = pipe.write_all(input);
    }
    match child.wait_with_output() {
        Ok(done) => {
            let text = [done.stdout, done.stderr].concat();
            let text = String::from_utf8_lossy(&text).into_owned();
            (done.status.success(), text)
        }
        Err(e) => (false, format!("{program}: {e}")),
    }
}

fn pfctl(args: &[&str]) -> (bool, String) {
    ask("/sbin/pfctl", args, None)
}

fn launchctl(args: &[&str]) -> (bool, String) {
    ask("/bin/launchctl", args, None)
}

// ---------------------------------------------------------------- the firewall

/// /etc/pf.conf's text with ai-dlp's anchors in it. pf wants translation before filtering, so the
/// one for redirects goes after the last line of that kind (or before the first filter line).
pub fn with_anchors(conf: &str) -> String {
    let first = |line: &str| {
        let line = line.trim_start();
        line.split(|c: char| c.is_whitespace() || c == '"')
            .next()
            .unwrap_or_default()
            .to_string()
    };
    let ours = |line: &&str| !line.contains("anchor \"ai-dlp\"");
    let lines: Vec<&str> = conf.lines().filter(ours).collect();
    let translates = [
        "rdr-anchor",
        "nat-anchor",
        "binat-anchor",
        "rdr",
        "nat",
        "binat",
        "no",
    ];
    let filters = [
        "anchor",
        "block",
        "pass",
        "dummynet-anchor",
        "load",
        "antispoof",
    ];
    let at = |words: &[&str], last: bool| {
        let mut found = lines.iter().enumerate();
        let is = |(n, line): (usize, &&str)| words.contains(&&first(line)[..]).then_some(n);
        match last {
            true => found.filter_map(is).next_back().map(|n| n + 1),
            false => found.find_map(is),
        }
    };
    // A rule may go on over several lines: only behind its last one.
    let whole = |mut n: usize| {
        while n > 0 && n < lines.len() && lines[n - 1].trim_end().ends_with('\\') {
            n += 1;
        }
        n
    };
    let place = at(&translates, true)
        .map(whole)
        .or_else(|| at(&filters, false))
        .unwrap_or(lines.len());
    let mut out = String::new();
    for (n, line) in lines.iter().enumerate() {
        if n == place {
            out.push_str("rdr-anchor \"ai-dlp\"\n");
        }
        out.push_str(line);
        out.push('\n');
    }
    if place >= lines.len() {
        out.push_str("rdr-anchor \"ai-dlp\"\n");
    }
    out.push_str("anchor \"ai-dlp\"\n");
    out
}

/// Whether pf is on, runs ai-dlp's anchor, and the anchor has its rules. (Root only.)
fn rules_loaded() -> bool {
    let names = |text: &str| text.contains("anchor \"ai-dlp\"");
    let has = |args: &[&str], what: &dyn Fn(&str) -> bool| {
        let (ok, text) = pfctl(args);
        ok && what(&text)
    };
    has(&["-s", "info"], &|t| t.contains("Status: Enabled"))
        && has(&["-s", "nat"], &names)
        && has(&["-s", "rules"], &names)
        && has(&["-a", ANCHOR, "-s", "nat"], &|t| t.contains("18443"))
        && has(&["-a", ANCHOR, "-s", "rules"], &|t| t.contains("route-to"))
}

const BROWSERS: [&str; 3] = [
    "com.google.Chrome",
    "com.microsoft.Edge",
    "com.brave.Browser",
];
const POLICIES: [&str; 2] = ["EncryptedClientHelloEnabled", "QuicAllowed"];

/// Chrome, Edge and Brave must not hide the name of the site they connect to (Encrypted Client
/// Hello), nor use QUIC. macOS empties this folder at a start, so it is seen to with the rules.
/// A browser somebody else manages keeps its file.
fn set_policies() {
    for browser in BROWSERS {
        let file = format!("/Library/Managed Preferences/{browser}.plist");
        if Path::new(&file).exists() {
            continue;
        }
        let _ = std::fs::create_dir_all("/Library/Managed Preferences");
        for policy in POLICIES {
            let args = ["write", &file, policy, "-bool", "false"];
            ask("/usr/bin/defaults", &args, None);
        }
        ask("/bin/chmod", &["644", &file], None);
    }
}

/// `admin firewall-up`: the rules are loaded, if they are not. Quiet when there is nothing to do.
pub fn firewall_up() -> i32 {
    set_policies();
    if rules_loaded() {
        return 0;
    }
    let conf = std::fs::read_to_string(PF_CONF).unwrap_or_default();
    let (main, why) = ask(
        "/sbin/pfctl",
        &["-q", "-f", "-"],
        Some(with_anchors(&conf).as_bytes()),
    );
    let (own, own_why) = pfctl(&["-q", "-a", ANCHOR, "-f", RULES]);
    let (on, on_why) = pfctl(&["-e"]);
    if rules_loaded() {
        eprintln!("ai-dlp: the routing rules were loaded");
        return 0;
    }
    for (ok, why) in [(main, why), (own, own_why), (on, on_why)] {
        if !ok {
            eprintln!("ai-dlp: pfctl: {}", why.trim());
        }
    }
    eprintln!("ai-dlp: the routing rules could not be loaded");
    1
}

/// `admin firewall-down`: no rules, now and at the next start.
pub fn turn_off() -> i32 {
    // First what would put them back.
    let service = format!("system/{FIREWALL}");
    let (disabled, _) = launchctl(&["disable", &service]);
    launchctl(&["bootout", &service]);
    let (flushed, why) = pfctl(&["-q", "-a", ANCHOR, "-F", "all"]);
    if rules_loaded() || !flushed {
        eprintln!(
            "ai-dlp: the routing rules could not be removed: {}",
            why.trim()
        );
        return 4;
    }
    if !disabled {
        eprintln!("ai-dlp: {FIREWALL} could not be disabled: routing comes back at the next start");
        return 3;
    }
    0
}

// ---------------------------------------------------------------- the services

fn start(label: &str) -> Result<(), String> {
    let service = format!("system/{label}");
    launchctl(&["enable", &service]);
    if !launchctl(&["print", &service]).0 {
        let plist = format!("{DAEMONS}/{label}.plist");
        let (ok, why) = launchctl(&["bootstrap", "system", &plist]);
        if !ok {
            return Err(format!("launchd does not take {plist}: {}", why.trim()));
        }
    }
    Ok(())
}

/// Whether the proxy's service runs, and something listens where the rules send HTTPS. (A
/// connection from here does not get there while the rules are loaded.)
fn proxy_answers() -> bool {
    let (known, service) = launchctl(&["print", &format!("system/{PROXY}")]);
    let (asked, sockets) = ask("/usr/sbin/netstat", &["-an", "-p", "tcp"], None);
    known && asked && service.contains("state = running") && listens(&sockets)
}

/// Whether netstat's list has the proxy's listener: `tcp4 0 0 127.0.0.1.18443 *.* LISTEN`.
fn listens(sockets: &str) -> bool {
    let at = proxy::listen::HOST_LISTEN;
    let at = format!("{}.{}", at.ip(), at.port());
    sockets.lines().any(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        words.get(3) == Some(&at.as_str()) && words.last() == Some(&"LISTEN")
    })
}

fn trusted(ca: &Path) -> bool {
    let ca = ca.to_string_lossy();
    ask("/usr/bin/security", &["verify-cert", "-c", &ca], None).0
}

/// `admin turn-on`: the CA is trusted, the proxy answers, then the rules are loaded.
pub fn turn_on() -> i32 {
    let paths = AdminPaths::get();
    let turned = || -> Result<(), String> {
        if !trusted(&paths.ca) {
            trust(&paths.ca)?;
        }
        start(PROXY)?;
        let since = Instant::now();
        while !proxy_answers() {
            if since.elapsed() > Duration::from_secs(20) {
                return Err(format!("the proxy does not answer (see {LOG})"));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        start(FIREWALL)?;
        match firewall_up() {
            0 => Ok(()),
            _ => Err("no routing".into()),
        }
    };
    match turned() {
        Ok(()) => 0,
        Err(why) => {
            eprintln!("ai-dlp: {why}");
            // On as before: AI traffic is scanned or blocked, not let out.
            if rules_loaded() { 6 } else { turn_off().max(5) }
        }
    }
}

// ---------------------------------------------------------------- the commands

fn as_root(helper: &str) -> i32 {
    let argv = elevate::admin_argv(helper, &[]);
    let argv: Vec<_> = argv.iter().map(OsString::as_os_str).collect();
    elevate::exit_code(elevate::elevate(&argv, None, Tty::Stdin))
}

pub fn on_command(paths: &UserPaths) -> i32 {
    let code = as_root("turn-on");
    println!(
        "{}",
        match code {
            0 =>
                "All HTTPS from your apps now goes through ai-dlp; only the listed domains \
                 (ai-dlp domains) are decrypted and inspected. Restart AI apps that were open.",
            6 =>
                "HTTPS IS BLOCKED: routing is on, as before, but ai-dlp does not work (see above). \
                 To let your apps connect without it, unscanned: ai-dlp off",
            _ => "ai-dlp is NOT on: AI traffic goes out unscanned (see above).",
        }
    );
    if code == 0 {
        println!(
            "Claude Code and other Node apps: log out and in once, or start them with \
             NODE_EXTRA_CA_CERTS={}",
            paths.ca.display()
        );
    }
    code
}

pub fn off_command() -> i32 {
    let code = as_root("firewall-down");
    println!(
        "{}",
        match code {
            0 => "ai-dlp is off: AI traffic goes out unscanned.",
            3 => "ai-dlp is off now, but comes back at the next start (see above).",
            _ => "ai-dlp may still be on (see above).",
        }
    );
    code
}

/// The states of the proxy and of the routing, in systemd's words; None when not installed.
pub fn states(_: &UserPaths) -> Option<[String; 2]> {
    if !Path::new(DAEMONS).join(format!("{PROXY}.plist")).exists() {
        return None;
    }
    let word = |on: bool| if on { "active" } else { "inactive" }.to_string();
    let routing = launchctl(&["print", &format!("system/{FIREWALL}")]).0;
    Some([word(proxy_answers()), word(routing)])
}

pub fn ca_is_trusted(paths: &UserPaths) -> bool {
    trusted(&paths.ca)
}

/// The name of this account's program whose connection has the local port `port`.
pub fn program_at(port: u16) -> Option<String> {
    let at = format!("-iTCP:{port}");
    let (_, text) = ask("/usr/sbin/lsof", &["-nP", &at, "-Fcn"], None);
    program_in(&text, port)
}

/// The program in lsof's fields whose connection starts at `port`: `cNAME`, then its
/// connections, `nHERE:PORT->THERE:443`.
fn program_in(fields: &str, port: u16) -> Option<String> {
    let mut name = None;
    for line in fields.lines() {
        if let Some(program) = line.strip_prefix('c') {
            // lsof writes a space as \x20.
            name = Some(program.replace("\\x20", " "));
        } else if let Some((here, _)) = line.strip_prefix('n').and_then(|n| n.split_once("->"))
            && here.ends_with(&format!(":{port}"))
        {
            return name;
        }
    }
    None
}

/// `admin renew-ca`: the CA for the listed domains. It is made as the proxy's account, whose key
/// it is; root takes the certificate alone, and checks it. One that was trusted is replaced in the
/// keychain; before the first `ai-dlp on` there is none.
pub fn renew_ca() -> i32 {
    match renewed(&AdminPaths::get()) {
        Ok(lines) => {
            print!("{lines}");
            0
        }
        Err(why) => {
            eprintln!("ai-dlp: {why}");
            1
        }
    }
}

fn renewed(p: &AdminPaths) -> Result<String, String> {
    let lock = admin::lock().map_err(|_| "try again in a moment".to_string())?;
    let domains = ca::listed_domains(&p.domains)?;
    if domains.is_empty() {
        return Err(ca::no_domains(&p.domains));
    }
    let mut cmd = Command::new("/usr/bin/sudo");
    cmd.env_clear().args(["-u", admin::ACCOUNT, "--"]);
    cmd.arg(&p.admin_exe).arg("make-ca");
    cmd.args([&p.domains, &p.state_dir]).arg("-");
    let limit = Duration::from_secs(60);
    let made = crate::run::capture_apart(&mut cmd, limit, crate::run::CAPTURE_LIMIT)
        .map_err(|e| format!("cannot run sudo: {e}"))?;
    if made.code() != Some(0) {
        return Err(format!(
            "the certificate could not be made: {}",
            String::from_utf8_lossy(&made.stderr).trim().escape_debug()
        ));
    }
    let cert = ca::checked(&made.stdout, &domains).map_err(|problems| problems.join("; "))?;
    let before = std::fs::read(&p.ca).unwrap_or_default();
    let old = ca::ours(&before);
    let was_trusted = trusted(&p.ca);
    let new = old.as_ref() != Some(&cert);
    admin::write_atomic(
        &lock,
        &p.ca,
        ca::to_pem(&cert).as_bytes(),
        0o644,
        Owner::Root,
    )
    .map_err(|e| format!("cannot write {}: {e}", p.ca.display()))?;
    if new && was_trusted {
        trust(&p.ca)?;
        // The old one goes last: a failure above leaves both.
        if let Some(old) = old {
            let digest = aws_lc_rs::digest::digest(
                &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
                old.as_ref(),
            );
            let print: String = digest.as_ref().iter().map(|b| format!("{b:02X}")).collect();
            let args = ["delete-certificate", "-Z", &print, KEYCHAIN];
            ask("/usr/bin/security", &args, None);
        }
    }
    let word = if new { "new" } else { "kept" };
    Ok(format!("domains: {}\nca: {word}\n", domains.join(" ")))
}

/// Has the system trust the CA in `ca`. macOS asks for the user's password in a window here.
fn trust(ca: &Path) -> Result<(), String> {
    let file = ca.to_string_lossy();
    let args = [
        "add-trusted-cert",
        "-d",
        "-r",
        "trustRoot",
        "-k",
        KEYCHAIN,
        &file,
    ];
    let (ok, why) = ask("/usr/bin/security", &args, None);
    match ok && trusted(ca) {
        true => Ok(()),
        false => Err(format!(
            "the certificate {file} is not trusted, and without that no listed site would \
             connect: {}. In a terminal macOS can ask you: sudo ai-dlp on",
            why.trim()
        )),
    }
}

/// `status` and `doctor`. Whether the rules are loaded only root can see; without asking for a
/// password, the service that loads them is looked at.
pub fn status_command(paths: &UserPaths) -> i32 {
    let mut out = Out::stdout();
    let proxy = proxy_answers();
    let routing = launchctl(&["print", &format!("system/{FIREWALL}")]).0;
    let trusts = trusted(&paths.ca);
    out.line(format!(
        "proxy:    {}",
        if proxy { "running" } else { "NOT running" }
    ));
    out.line(match (routing, proxy) {
        (true, true) => "routing:  on",
        (true, false) => "routing:  on, so HTTPS is BLOCKED until the proxy runs",
        _ => "routing:  OFF: AI traffic goes out unscanned (turn it on: ai-dlp on)",
    });
    out.line(match trusts {
        true => format!("CA:       trusted ({})", paths.ca.display()),
        false => "CA:       NOT trusted (ai-dlp on asks for it)".to_string(),
    });
    out.line(format!("version:  {VERSION}"));
    out.exit_code(i32::from(!(proxy && routing && trusts)))
}

/// `doctor`: the state, the settings, and a live test.
pub fn doctor_command(paths: &UserPaths) -> i32 {
    let parts = [
        status_command(paths),
        crate::commands::config::check_config(paths),
        crate::commands::selftest::run(paths, &[]),
    ];
    i32::from(parts.iter().any(|code| *code != 0))
}

pub fn log_command(args: &[OsString]) -> i32 {
    let follow = args.iter().any(|a| a == "-f");
    let mut cmd = Command::new("/usr/bin/tail");
    cmd.args(["-n", "200"]);
    if follow {
        cmd.arg("-F");
    }
    match cmd.arg(LOG).status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) => {
            eprintln!("ai-dlp: cannot read the log: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{listens, program_in, with_anchors};

    const APPLE: &str = "# comment\nscrub-anchor \"com.apple/*\"\nnat-anchor \"com.apple/*\"\nrdr-anchor \"com.apple/*\"\ndummynet-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\nload anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n";

    #[test]
    fn the_listener_in_netstats_list() {
        let line = |at: &str, state: &str| format!("tcp4  0  0  {at}  *.*  {state}\n");
        assert!(listens(&line("127.0.0.1.18443", "LISTEN")));
        assert!(!listens(&line("127.0.0.1.18443", "TIME_WAIT")));
        assert!(!listens(&line("127.0.0.1.184431", "LISTEN")));
    }

    #[test]
    fn the_program_in_lsofs_fields() {
        let text = "p71\ncGoogle\\x20Chrome\nf21\nn192.168.1.5:50123->160.79.104.10:443\n\
                    p99\ncnode\nf3\nn[::1]:50124->[::1]:443\n";
        assert_eq!(program_in(text, 50123).as_deref(), Some("Google Chrome"));
        assert_eq!(program_in(text, 50124).as_deref(), Some("node"));
        assert_eq!(program_in(text, 443), None);
    }

    #[test]
    fn the_anchors_stand_where_pf_wants_them() {
        let made = with_anchors(APPLE);
        let at = |what: &str| made.find(what).unwrap();
        assert!(at("rdr-anchor \"com.apple/*\"") < at("rdr-anchor \"ai-dlp\""));
        assert!(at("rdr-anchor \"ai-dlp\"") < at("dummynet-anchor"));
        assert!(made.ends_with("anchor \"ai-dlp\"\n"));
        assert_eq!(with_anchors(&made), made, "again: once");
        // No file, only filters, a rule over two lines.
        assert_eq!(
            with_anchors(""),
            "rdr-anchor \"ai-dlp\"\nanchor \"ai-dlp\"\n"
        );
        assert_eq!(
            with_anchors("pass out all\n"),
            "rdr-anchor \"ai-dlp\"\npass out all\nanchor \"ai-dlp\"\n"
        );
        assert_eq!(
            with_anchors("rdr on en0 \\\n to any -> ::1\npass all"),
            "rdr on en0 \\\n to any -> ::1\nrdr-anchor \"ai-dlp\"\npass all\nanchor \"ai-dlp\"\n"
        );
    }
}
