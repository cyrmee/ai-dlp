//! `ai-dlp domains` against 0.6.0's `aidlp_tool.py domains DOMAINS CA` (what linux/ai-dlp
//! runs, with /etc/ai-dlp/domains.txt and /etc/ai-dlp/ca.pem), on the same scratch config.

mod common;

use common::{Ran, Sandbox};
use std::ffi::OsString;

/// 0.6.0's output for the sandbox's domains.txt and ca.pem.
fn python_domains(sandbox: &Sandbox) -> Ran {
    let domains = sandbox.etc().join("domains.txt").into_os_string();
    let ca = sandbox.etc().join("ca.pem").into_os_string();
    sandbox.run_python(
        "aidlp_tool.py",
        &[&OsString::from("domains"), &domains, &ca],
    )
}

/// Runs both and checks they print the same and end the same; returns the output.
fn same_as_0_6_0(sandbox: &Sandbox, case: &str) -> String {
    let want = python_domains(sandbox);
    let got = sandbox.run(&["domains"]);
    assert_eq!(
        got.stdout(),
        want.stdout(),
        "{case}: stdout differs (0.6.0 stderr: {})",
        want.stderr()
    );
    assert_eq!(
        got.code,
        want.code,
        "{case}: exit code (stderr: {})",
        got.stderr()
    );
    if want.code == 0 {
        assert_eq!(got.stderr(), "", "{case}");
    } else {
        // A traceback in 0.6.0 is one line in Rust.
        let err = got.stderr();
        assert!(
            err.starts_with("ai-dlp: ") && err.lines().count() == 1,
            "{case}: {err}"
        );
    }
    got.stdout()
}

/// A CA from 0.6.0's own maker (core/make_ca.py) for the domains in `domains`, written to
/// the sandbox's ca.pem.
fn make_ca(sandbox: &Sandbox, name: &str, domains: &str) {
    make_ca_at(sandbox, name, domains, &sandbox.etc().join("ca.pem"));
}

/// [`make_ca`], written to `out`.
fn make_ca_at(sandbox: &Sandbox, name: &str, domains: &str, out: &std::path::Path) {
    let list = sandbox.write(&format!("ca-{name}/domains.txt"), domains);
    let state = sandbox.path(&format!("ca-{name}/state"));
    std::fs::create_dir_all(&state).unwrap();
    let out = sandbox.run_python(
        "make_ca.py",
        &[
            &list.into_os_string(),
            &state.into_os_string(),
            &out.as_os_str().to_os_string(),
        ],
    );
    assert_eq!(out.code, 0, "make_ca.py: {}{}", out.stdout(), out.stderr());
}

/// A domains.txt with what 0.6.0's parser handles: comments, relay lines, case, trailing
/// dots, CRLF, duplicates, invalid entries (skipped quietly by this command) and bytes
/// that are not UTF-8.
const LISTED: &[u8] = b"# AI services\r\n\
    Anthropic.COM.\r\n\
    api.openai.com  # inline comment\n\
    anthropic.com\n\
    \n\
    relay google.com\n\
    relay   Gstatic.com.\n\
    relay\n\
    relay not_a_domain\n\
    bad domain\n\
    -x.example\n\
    caf\xe9.example\n\
    mistral.ai\x0bgroq.com\n\
    \xc2\x85deepseek.com\n";

#[test]
fn domains_matches_0_6_0() {
    let sandbox = Sandbox::new("domains");
    let domains = sandbox.etc().join("domains.txt");
    let ca = sandbox.etc().join("ca.pem");

    // No domains.txt and no CA: 0.6.0's default list, unrestricted.
    let out = same_as_0_6_0(&sandbox, "no files");
    assert!(out.contains("  inspected      anthropic.com\n"), "{out}");
    assert!(!out.contains("NOT inspected"), "{out}");

    // Relay lines and everything else the parser handles; a CA for exactly those names.
    std::fs::write(&domains, LISTED).unwrap();
    let names = "anthropic.com\napi.openai.com\nmistral.ai\ngroq.com\ndeepseek.com\n\
                 relay google.com\nrelay gstatic.com\n";
    make_ca(&sandbox, "all", names);
    let out = same_as_0_6_0(&sandbox, "relay lines, a CA covering all");
    assert!(
        out.contains("  relayed        gstatic.com  (decrypted"),
        "{out}"
    );
    assert!(!out.contains("NOT inspected"), "{out}");

    // A CA that leaves two names uncovered (one inspected, one relayed).
    make_ca(
        &sandbox,
        "two-short",
        "anthropic.com\napi.openai.com\ndeepseek.com\ngroq.com\nrelay google.com\n",
    );
    let out = same_as_0_6_0(&sandbox, "a CA that leaves two names uncovered");
    let uncovered: Vec<&str> = out
        .lines()
        .filter(|l| l.contains("NOT inspected"))
        .collect();
    assert_eq!(uncovered.len(), 2, "{out}");

    // The same CA with no domains.txt: the defaults, restricted by it.
    std::fs::remove_file(&domains).unwrap();
    let out = same_as_0_6_0(&sandbox, "no domains.txt, a restricting CA");
    assert!(out.contains("NOT inspected  claude.ai"), "{out}");

    // An empty domains.txt: nothing listed.
    std::fs::write(&domains, b"# nothing\n").unwrap();
    assert_eq!(same_as_0_6_0(&sandbox, "empty domains.txt"), "");

    // A CA that cannot be read: no restriction (0.6.0's `ca_permitted_names` gives None).
    std::fs::write(&domains, LISTED).unwrap();
    std::fs::write(
        &ca,
        b"-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let out = same_as_0_6_0(&sandbox, "a CA that is not a certificate");
    assert!(!out.contains("NOT inspected"), "{out}");
    std::fs::write(&ca, b"").unwrap();
    same_as_0_6_0(&sandbox, "an empty CA file");
    make_ca(&sandbox, "unreadable", "anthropic.com\n");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&ca).is_err() {
            let out = same_as_0_6_0(&sandbox, "a CA without read permission");
            assert!(!out.contains("NOT inspected"), "{out}");
        }
        std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    std::fs::remove_file(&ca).unwrap();
    same_as_0_6_0(&sandbox, "no CA file");

    // A domains.txt that cannot be read: 0.6.0 stops with a traceback (exit 1).
    std::fs::remove_file(&domains).unwrap();
    std::fs::create_dir(&domains).unwrap();
    same_as_0_6_0(&sandbox, "domains.txt is a folder");
}

/// `ai-dlp domains` reads the files the proxy reads: `AI_DLP_DOMAINS` and `AI_DLP_CA`
/// (each defaulting under `AI_DLP_CONFIG_DIR`), not the config folder's when they point
/// elsewhere. 0.6.0's wrapper hard-codes /etc/ai-dlp/domains.txt and ca.pem; the tool is
/// run here with the files the variables name.
#[test]
fn domains_honours_ai_dlp_domains_and_ai_dlp_ca() {
    let sandbox = Sandbox::new("domains-vars");
    // The config folder's own files, which must not be read.
    sandbox.write("etc/domains.txt", "anthropic.com\n");
    make_ca(&sandbox, "etc", "anthropic.com\n");
    let list = sandbox.write("elsewhere/list.txt", "openai.com\nrelay google.com\n");
    let ca = sandbox.path("elsewhere/ca-cert.pem");
    make_ca_at(&sandbox, "elsewhere", "openai.com\n", &ca);
    let want = sandbox.run_python(
        "aidlp_tool.py",
        &[
            &OsString::from("domains"),
            &list.clone().into_os_string(),
            &ca.clone().into_os_string(),
        ],
    );
    let mut cmd = sandbox.ai_dlp(&["domains"]);
    cmd.env("AI_DLP_DOMAINS", &list).env("AI_DLP_CA", &ca);
    let got = common::run(cmd, None);
    assert_eq!(got.code, 0, "{}", got.stderr());
    assert_eq!(got.stdout(), want.stdout());
    assert_eq!(
        got.stdout(),
        "  inspected      openai.com\n  NOT inspected  google.com  (the CA does not cover it: run the installer again)\n"
    );
}
