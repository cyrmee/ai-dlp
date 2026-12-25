//! `ai-dlp settings` and `ai-dlp admin configure`, which the desktop app (app/) reads and
//! writes the settings with. (tests/ca.rs has the renewal after a change of the domains.)
#![cfg(feature = "test-harness")]

mod common;

use common::{Ran, Sandbox, run_admin_checking_env};

const FP: &str = "abababababababababababababababababababababababababababababababab";
const RULES: &str = "[[rules]]\nid = \"mine\"\nregex = '''mine-[0-9]{8}'''\n";

fn sandbox(name: &str) -> Sandbox {
    let sandbox = Sandbox::new(name);
    sandbox.write("sysroot/etc/group", "ai-dlp:x:961:\n");
    sandbox.write(
        "etc/options.conf",
        "# mine\npii-phone = off\nreveal = off\n",
    );
    sandbox.write("etc/domains.txt", "anthropic.com\n");
    sandbox.write("etc/gitleaks.toml", RULES);
    let other = "cd".repeat(32);
    sandbox.write(
        "etc/allow.txt",
        format!("# head\n{FP}  # 2026-12-01\n{other}\n"),
    );
    sandbox.write(
        "etc/secrets.txt",
        "first-value\nsecond-value\nthird-value\n",
    );
    sandbox
}

fn configure(sandbox: &Sandbox, changes: &str) -> Ran {
    run_admin_checking_env(
        sandbox.ai_dlp(&["admin", "configure"]),
        Some(changes.as_bytes()),
    )
}

/// `ai-dlp configure` hands its stdin to the helper, through the program that asks for the
/// password, and ends as the helper does.
#[test]
fn the_users_command_hands_the_changes_over() {
    let sandbox = sandbox("configure-user");
    sandbox.fake("pkexec", "exec \"$@\"");
    let ran = sandbox.run_with_stdin(&["configure"], b"option reveal on\n");
    assert_eq!(
        (ran.code, ran.stdout().as_str()),
        (0, "saved\n"),
        "{}",
        ran.stderr()
    );
    assert!(read(&sandbox, "etc/options.conf").contains("reveal = on\n"));
    let ran = sandbox.run_with_stdin(&["configure"], b"option reveal maybe\n");
    assert_eq!(ran.code, 2);
    sandbox.fake("pkexec", "exit 126");
    assert_eq!(
        sandbox
            .run_with_stdin(&["configure"], b"option reveal off\n")
            .code,
        126
    );
}

fn read(sandbox: &Sandbox, file: &str) -> String {
    std::fs::read_to_string(sandbox.path(file)).unwrap()
}

#[test]
fn several_changes_are_written_at_once() {
    let sandbox = sandbox("configure");
    let rules = RULES.replace("mine", "ours");
    let ran = configure(
        &sandbox,
        &format!(
            "option reveal on\noption scan-memory 512m\noption email-allow corp.example\n\
             unallow {FP}\nforget 13\nsecond-value\n\nrules {}\n{rules}\n",
            rules.len()
        ),
    );
    assert_eq!(
        (ran.code, ran.stdout().as_str()),
        (0, "saved\n"),
        "{}",
        ran.stderr()
    );
    assert_eq!(ran.stderr(), "");
    assert_eq!(
        read(&sandbox, "etc/options.conf"),
        "# mine\npii-phone = off\nreveal = on\nscan-memory = 512M\nemail-allow = corp.example\n"
    );
    assert_eq!(
        read(&sandbox, "etc/allow.txt"),
        format!("# head\n{}\n", "cd".repeat(32))
    );
    assert_eq!(
        read(&sandbox, "etc/secrets.txt"),
        "first-value\nthird-value\n"
    );
    assert_eq!(read(&sandbox, "etc/gitleaks.toml"), rules);
    // An update then keeps them.
    assert!(sandbox.path("etc/gitleaks.own").exists());
    assert_eq!(read(&sandbox, "etc/domains.txt"), "anthropic.com\n");
}

#[test]
fn one_change_that_is_not_valid_and_nothing_is_written() {
    let sandbox = sandbox("configure-bad");
    let files = [
        "options.conf",
        "allow.txt",
        "secrets.txt",
        "gitleaks.toml",
        "domains.txt",
    ];
    let all = || files.map(|f| read(&sandbox, &format!("etc/{f}")));
    let before = all();
    for bad in [
        "option reveal maybe\n",
        "option scan-memory 1M\n",
        "domains 9\nnot a.b/c\n",
        "domains 14\nrelay some.com\n",
        "domains 0\n\n",
        "rules 10\n[[rules]]\n\n",
        "rules 3\n[[x\n",
        "forget 90\nsecond-value\n",
        "something\n",
    ] {
        let ran = configure(
            &sandbox,
            &format!("option pii-email off\nunallow {FP}\n{bad}"),
        );
        assert_eq!((ran.code, ran.stdout().as_str()), (2, ""), "{bad:?}");
        assert!(
            ran.stderr().ends_with("; nothing was written\n"),
            "{}",
            ran.stderr()
        );
        assert!(!ran.stderr().contains("second-value"));
        assert_eq!(all(), before, "{bad:?}");
    }
}

#[test]
fn settings_are_shown_without_a_secret() {
    let sandbox = sandbox("settings");
    sandbox.write("home/.config/ai-dlp/harvest.conf", "/usr\n#auto: off\n");
    let ran = sandbox.run(&["settings"]);
    assert_eq!((ran.code, ran.stderr().as_str()), (0, ""));
    let shown = ran.stdout();
    for part in [
        "\"reveal\": false",
        "\"containers\": false",
        "\"workers\": \"auto\"",
        "\"keepRequests\": \"50\"",
        "\"name\": \"phone\", \"what\": \"Ethiopian mobile numbers (09.., 07.., +251)\", \"on\": false",
        "\"domains\": \"anthropic.com\\n\"",
        "\"note\": \"2026-12-01\"",
        "\"harvestAuto\": false",
        "\"harvestFolders\": [\"/usr\"]",
        "\"problems\": []",
    ] {
        assert!(shown.contains(part), "{part} is not in {shown}");
    }
    assert!(!shown.contains("-value"), "{shown}");
}
