//! `ai-dlp check-config` and `ai-dlp pii` against 0.6.0's tool (`aidlp_tool.py check-config
//! /etc/ai-dlp --harvest $HARVEST_CONF` and `aidlp_tool.py pii /etc/ai-dlp/options.conf`, as
//! linux/ai-dlp runs them), on the same scratch config; and the options checks the proxy
//! shares (`proxy::inputs::option_problems`) against 0.6.0's `option_problems`.

mod common;

use common::{Ran, Sandbox};
use std::ffi::{OsStr, OsString};

/// 0.6.0's check-config for the sandbox's config folder and harvest list.
fn python_check_config(sandbox: &Sandbox) -> Ran {
    sandbox.run_python(
        "aidlp_tool.py",
        &[
            &OsString::from("check-config"),
            &sandbox.etc().into_os_string(),
            &OsString::from("--harvest"),
            &harvest_conf(sandbox).into_os_string(),
        ],
    )
}

/// `${XDG_CONFIG_HOME:-$HOME/.config}/ai-dlp/harvest.conf` in the sandbox.
fn harvest_conf(sandbox: &Sandbox) -> std::path::PathBuf {
    sandbox.path("home/.config/ai-dlp/harvest.conf")
}

/// Runs 0.6.0's check-config and `ai-dlp check-config`; checks they print the same and end
/// the same, and returns the output. Where 0.6.0 stops with a traceback (exit 1), Rust
/// prints one line on stderr instead.
fn same_check_config(sandbox: &Sandbox, case: &str) -> String {
    let want = python_check_config(sandbox);
    let got = sandbox.run(&["check-config"]);
    same(&got, &want, case);
    got.stdout()
}

/// The same stdout and exit code; stderr empty in Rust, or one `ai-dlp: ` line where
/// 0.6.0 gave a traceback.
fn same(got: &Ran, want: &Ran, case: &str) {
    assert_eq!(
        got.stdout(),
        want.stdout(),
        "{case}: stdout differs (0.6.0 stderr: {})",
        want.stderr()
    );
    assert_eq!(got.code, want.code, "{case}: exit code ({})", got.stderr());
    if want.stderr().contains("Traceback") {
        let err = got.stderr();
        assert!(
            err.starts_with("ai-dlp: ") && err.lines().count() == 1,
            "{case}: {err}"
        );
    } else {
        assert_eq!(got.stderr(), want.stderr(), "{case}: stderr");
    }
}

/// A domains.txt and CA that check-config passes, so a test sees only its own file's
/// problems.
fn clean_config(sandbox: &Sandbox) {
    sandbox.write("etc/domains.txt", "anthropic.com\nrelay google.com\n");
    sandbox.make_ca(
        "clean",
        "anthropic.com\nrelay google.com\n",
        &sandbox.etc().join("ca.pem"),
    );
}

/// options.conf texts with every problem 0.6.0's `option_problems` names.
const OPTIONS_CASES: &[&[u8]] = &[
    b"",
    b"reveal = on\ncontainers = OFF\npii-names = yes\npii-card = 0\n",
    b"scan-wrkers = 2\nfoo=bar\n=on\n",
    b"reveal = maybe\ncontainers = enabled\npii-email = \npii-bogus = on\n",
    b"email-allow = corp.example, x.org\n",
    b"email-allow = a.org;b.org ; c.org\n",
    b"email-allow = @x.org\n",
    b"email-allow = a b\n",
    b"email-allow = ,x\n",
    b"email-allow = a.org,\n",
    b"email-allow = it's\n",
    b"email-allow = \"quoted\"\n",
    b"scan-workers = auto\nscan-workers = 0\n",
    b"scan-workers = 16\n",
    b"scan-workers = 17\n",
    b"scan-workers = 016\n",
    b"scan-workers = -1\n",
    b"scan-workers =\n",
    "scan-workers = \u{ff11}\u{ff16}\n".as_bytes(),
    "scan-workers = \u{663}\n".as_bytes(),
    b"scan-engine = rust\nscan-engine = pypy\n",
    b"scan-engine = python\n",
    b"scan-memory = auto\n",
    b"scan-memory = 512M\n",
    b"scan-memory = 512m\n",
    b"scan-memory = 16G\n",
    b"scan-memory = 17G\n",
    b"scan-memory = 63M\n",
    b"scan-memory = 64M\n",
    b"scan-memory = 0G\n",
    b"scan-memory = 1T\n",
    b"scan-memory = M\n",
    b"scan-memory = 1.5G\n",
    "scan-memory = \u{ff11}G\n".as_bytes(),
    // Duplicate keys: the first position, the last value.
    b"reveal = bad\nfoo = 1\nREVEAL = on\nfoo = 2\n",
    // Upper case, comments, CRLF, tabs, a value with '=', no final newline.
    b"Reveal = MAYBE # a comment\r\n\tcontainers\t=\ton\r\nreveal2 = a=b",
    // A byte that is not UTF-8, Unicode spaces, a line break Python splits on.
    b"reveal = \xff\n\xc2\xa0scan-engine\xc2\xa0= rust\nscan-engine = x\x0bscan-workers = y\n",
    // Characters repr escapes.
    b"reveal = a\\b\x01\n",
];

/// Python's `option_problems(Options._read(path))` for each options file: the problems of
/// each case, one per line, each case ended by a NUL line.
fn python_option_problems(sandbox: &Sandbox, files: &[std::path::PathBuf]) -> Vec<Vec<String>> {
    let code = "from pathlib import Path\n\
                from ai_dlp import Options, option_problems\n\
                for p in sys.argv[1:]:\n\
                \x20   for line in option_problems(Options._read(Path(p))): print(line)\n\
                \x20   print('\\0')\n";
    let args: Vec<&OsStr> = files.iter().map(|f| f.as_os_str()).collect();
    let out = common::run(sandbox.python_code(code, &args), None);
    assert_eq!(out.code, 0, "{}", out.stderr());
    let mut cases = vec![Vec::new()];
    for line in out.stdout().lines() {
        if line == "\0" {
            cases.push(Vec::new());
        } else {
            cases.last_mut().unwrap().push(line.to_string());
        }
    }
    cases.pop();
    cases
}

#[test]
fn option_problems_match_0_6_0() {
    let sandbox = Sandbox::new("config-options");
    let files: Vec<_> = OPTIONS_CASES
        .iter()
        .enumerate()
        .map(|(i, text)| sandbox.write(&format!("cases/{i}.conf"), text))
        .collect();
    let want = python_option_problems(&sandbox, &files);
    assert_eq!(want.len(), OPTIONS_CASES.len());
    for (text, want) in OPTIONS_CASES.iter().zip(&want) {
        let values = proxy::inputs::parse_options_ordered(&String::from_utf8_lossy(text));
        let got = proxy::inputs::option_problems(&values);
        assert_eq!(
            &got,
            want,
            "options.conf {:?}",
            String::from_utf8_lossy(text)
        );
    }
    assert!(want.iter().any(|w| !w.is_empty()));

    // The same through check-config: each problem a WARN line naming options.conf.
    clean_config(&sandbox);
    let out = same_check_config(&sandbox, "options.conf missing");
    assert_eq!(out, "  PASS  settings are valid\n");
    for (i, text) in OPTIONS_CASES.iter().enumerate() {
        sandbox.write("etc/options.conf", text);
        same_check_config(&sandbox, &format!("options case {i}"));
    }
    // A folder where options.conf should be: nothing read, nothing to say.
    std::fs::remove_file(sandbox.etc().join("options.conf")).unwrap();
    std::fs::create_dir(sandbox.etc().join("options.conf")).unwrap();
    let out = same_check_config(&sandbox, "options.conf is a folder");
    assert_eq!(out, "  PASS  settings are valid\n");
}

#[test]
fn domain_warnings_in_0_6_0s_order() {
    let sandbox = Sandbox::new("config-domains");
    let domains = sandbox.etc().join("domains.txt");
    let ca = sandbox.etc().join("ca.pem");

    // No domains.txt: the built-in domains, a WARN.
    let out = same_check_config(&sandbox, "no domains.txt");
    assert!(out.contains("is missing: only the built-in"), "{out}");

    // A bad relay entry before a bad plain one: the plain entries' warnings come first.
    // Two long entries that share their first 80 characters: two lines, alike. The same
    // bad entry as a plain and a relay line: once.
    let long = "a".repeat(85);
    let text = format!(
        "relay bad_relay.example\nnot a domain\nanthropic.com\n{long}_x\n{long}_y\n\
         relay not a domain\nit's\"bad\nrelay\nrelay  \n\u{e9}t\u{e9}.example\nrelay google.com\n"
    );
    std::fs::write(&domains, &text).unwrap();
    let out = same_check_config(&sandbox, "bad entries");
    let first_plain = out.find("'not a domain'").expect("plain warning");
    let relay = out.find("'bad_relay.example'").expect("relay warning");
    assert!(first_plain < relay, "{out}");
    assert_eq!(out.matches("'not a domain'").count(), 1, "{out}");
    let cut = format!("'{}'", "a".repeat(80));
    assert_eq!(out.matches(&cut).count(), 2, "{out}");

    // Only bad entries: no domains listed, a FAIL.
    std::fs::write(&domains, "bad one\nrelay also_bad\n# comment\n").unwrap();
    let out = same_check_config(&sandbox, "nothing listed");
    assert!(out.contains("  FAIL  "), "{out}");

    // Non-UTF-8 bytes, CRLF, Python line breaks.
    std::fs::write(
        &domains,
        b"anthropic.com\r\nopenai.com\x0bmistral.ai\xc2\x85caf\xe9.example\n",
    )
    .unwrap();
    same_check_config(&sandbox, "odd bytes");

    // A CA that leaves more than 8 listed names uncovered: the first 8 are named, in
    // 0.6.0's order (inspected, then relayed; a name listed both ways twice).
    let names: Vec<String> = (0..10).map(|i| format!("site{i}.example")).collect();
    let mut text = String::from("anthropic.com\nrelay site3.example\n");
    for n in &names {
        text += &format!("{n}\n");
    }
    std::fs::write(&domains, &text).unwrap();
    sandbox.make_ca("one", "anthropic.com\n", &ca);
    let out = same_check_config(&sandbox, "a CA covering one name");
    assert!(out.contains("the CA does not cover site0.example"), "{out}");
    // A CA covering everything: nothing to say about it.
    sandbox.make_ca("all", &text, &ca);
    let out = same_check_config(&sandbox, "a CA covering all");
    assert!(!out.contains("does not cover"), "{out}");
    // A CA that cannot be read: no restriction.
    std::fs::write(&ca, b"not a certificate\n").unwrap();
    same_check_config(&sandbox, "a CA that is not one");
    std::fs::remove_file(&ca).unwrap();

    // A domains.txt that cannot be read: 0.6.0 stops with a traceback (exit 1).
    std::fs::remove_file(&domains).unwrap();
    std::fs::create_dir(&domains).unwrap();
    let out = same_check_config(&sandbox, "domains.txt is a folder");
    assert_eq!(out, "");
}

#[test]
fn allow_txt_bad_lines_are_numbered() {
    let sandbox = Sandbox::new("config-allow");
    clean_config(&sandbox);
    let allow = sandbox.etc().join("allow.txt");
    let fp = "0123456789abcdef".repeat(4);
    let text = format!(
        "{fp}\n{}  # 2026-01-01\n# a comment\n\n   # indented comment\nnot-a-fingerprint\n\
         {}\n{}\r\n{fp}x\n{fp}\u{a0}trailing\nzz\x0b{fp}\nlast line without newline",
        fp.to_uppercase(),
        &fp[1..],
        "f".repeat(65),
    );
    std::fs::write(&allow, text).unwrap();
    let out = same_check_config(&sandbox, "allow.txt");
    assert!(
        out.contains("allow.txt:6: not a fingerprint (add values with ai-dlp allow), ignored"),
        "{out}"
    );
    std::fs::write(&allow, b"\xff\xfe\n").unwrap();
    same_check_config(&sandbox, "allow.txt not UTF-8");
    std::fs::remove_file(&allow).unwrap();
    std::fs::create_dir(&allow).unwrap();
    same_check_config(&sandbox, "allow.txt is a folder");
}

/// gitleaks.toml cases: (name, text, whether the output is compared as a set of lines,
/// whether a `not valid TOML (` message is compared only up to its parenthesis).
const GITLEAKS_CASES: &[(&str, &[u8], bool, bool)] = &[
    (
        "valid",
        b"title = \"x\"\n[[rules]]\nid = \"a\"\nregex = '''x'''\n",
        false,
        false,
    ),
    ("no rules", b"title = \"x\"\n", false, false),
    (
        "a missing id",
        b"[[rules]]\nregex = \"x\"\n[[rules]]\nid = \"b\"\nregex = \"y\"\n",
        false,
        false,
    ),
    (
        "two missing ids",
        b"[[rules]]\nregex = \"x\"\n[[rules]]\npath = \"y\"\n",
        false,
        false,
    ),
    (
        "a path-only rule",
        b"[[rules]]\nid = \"p\"\npath = '''\\.env$'''\n",
        false,
        false,
    ),
    (
        "empty id and regex",
        b"[[rules]]\nid = \"\"\nregex = \"x\"\n[[rules]]\nid = \"e\"\nregex = \"\"\n",
        false,
        false,
    ),
    (
        "duplicate ids",
        b"[[rules]]\nid = \"a\"\nregex = \"1\"\n[[rules]]\nid = \"b\"\nregex = \"2\"\n\
          [[rules]]\nid = \"a\"\nregex = \"3\"\n[[rules]]\nid = \"b\"\nregex = \"4\"\n\
          [[rules]]\nid = \"it's\"\nregex = \"5\"\n[[rules]]\nid = \"it's\"\nregex = \"6\"\n\
          [[rules]]\nid = \"c\"\nregex = \"7\"\n",
        true,
        false,
    ),
    (
        "numbers and booleans as ids",
        b"[[rules]]\nid = 1\nregex = \"1\"\n[[rules]]\nid = true\nregex = \"2\"\n\
          [[rules]]\nid = 2.5\nregex = \"3\"\n[[rules]]\nid = 2.5\nregex = \"4\"\n\
          [[rules]]\nid = 0\nregex = 1\n",
        true,
        false,
    ),
    // Python 3.12: "unhashable type: 'list'"; 3.14 words it differently.
    (
        "a list as an id, twice",
        b"[[rules]]\nid = [1]\nregex = \"1\"\n[[rules]]\nid = [1]\nregex = \"2\"\n",
        false,
        true,
    ),
    (
        "a list as an id, once",
        b"[[rules]]\nid = [1]\nregex = \"1\"\n",
        false,
        false,
    ),
    ("rules is a number", b"rules = 5\n", false, false),
    ("rules is a string", b"rules = \"ab\"\n", false, false),
    ("rules is an empty string", b"rules = \"\"\n", false, false),
    ("rules holds a string", b"rules = [\"x\"]\n", false, false),
    ("rules is a table", b"[rules]\nid = \"x\"\n", false, false),
    ("rules is an empty table", b"[rules]\n", false, false),
    ("not TOML", b"[[rules]\nid = \"x\"\n", false, true),
    ("a duplicate key", b"a = 1\na = 2\n", false, true),
    // Not UTF-8: Python's own message, compared in full.
    ("not UTF-8", b"title = \"\xff\"\n", false, false),
    (
        "a sequence cut short",
        b"title = \"\xe2\x82(\"\n",
        false,
        false,
    ),
    (
        "not UTF-8 at the end",
        b"title = 1\n#\xf0\x9f\x98",
        false,
        false,
    ),
    // read_text's universal newlines: a lone CR ends a line, CRLF too.
    (
        "bare CR line endings",
        b"[[rules]]\rid = 'a'\rregex = 'x'\r",
        false,
        false,
    ),
    (
        "CRLF line endings",
        b"[[rules]]\r\nid = 'a'\r\nregex = 'x'\r\n",
        false,
        false,
    ),
    // A byte order mark is a character tomllib refuses.
    (
        "a byte order mark",
        b"\xef\xbb\xbf[[rules]]\nid = 'a'\nregex = 'x'\n",
        false,
        false,
    ),
];

#[test]
fn gitleaks_toml_problems() {
    let sandbox = Sandbox::new("config-gitleaks");
    clean_config(&sandbox);
    let rules = sandbox.etc().join("gitleaks.toml");
    let loose = |text: &str, cut: bool| {
        let mut lines: Vec<String> = text
            .lines()
            .map(|l| match l.find(": not valid TOML (") {
                Some(at) if cut => l[..at + ": not valid TOML (".len()].to_string(),
                _ => l.to_string(),
            })
            .collect();
        lines.sort();
        lines
    };
    for (name, text, as_set, cut) in GITLEAKS_CASES {
        std::fs::write(&rules, text).unwrap();
        let want = python_check_config(&sandbox);
        let got = sandbox.run(&["check-config"]);
        assert_eq!(got.code, want.code, "{name}: {}", got.stderr());
        assert_eq!(got.stderr(), "", "{name}");
        if *as_set || *cut {
            assert_eq!(
                loose(&got.stdout(), *cut),
                loose(&want.stdout(), *cut),
                "{name}"
            );
        } else {
            assert_eq!(got.stdout(), want.stdout(), "{name}");
        }
        if *cut {
            // One line, cut at 120 characters inside the parentheses.
            let line = got.stdout();
            assert!(
                line.ends_with("): gitleaks fails and only ai-dlp's built-in rules run\n"),
                "{name}: {line}"
            );
        }
    }
    // Duplicate ids are listed in sorted order (Python's set order varies).
    std::fs::write(&rules, GITLEAKS_CASES[6].1).unwrap();
    let got = sandbox.run(&["check-config"]).stdout();
    let dups: Vec<&str> = got
        .lines()
        .filter(|l| l.contains("defined twice"))
        .collect();
    assert_eq!(dups.len(), 3, "{got}");
    assert!(dups[0].contains("rule id 'a'"), "{got}");
    assert!(dups[1].contains("rule id 'b'"), "{got}");
    assert!(dups[2].contains("rule id \"it's\""), "{got}");
    // A folder: an OS error, as Python words it.
    std::fs::remove_file(&rules).unwrap();
    std::fs::create_dir(&rules).unwrap();
    same_check_config(&sandbox, "gitleaks.toml is a folder");
}

#[test]
fn harvest_lines_that_are_not_folders() {
    let sandbox = Sandbox::new("config-harvest");
    clean_config(&sandbox);
    std::fs::create_dir_all(sandbox.path("home/src")).unwrap();
    std::fs::create_dir_all(sandbox.path("projects/a")).unwrap();
    sandbox.write("projects/file.txt", "x");
    let conf = harvest_conf(&sandbox);
    // No harvest.conf: nothing to say.
    same_check_config(&sandbox, "no harvest.conf");
    let projects = sandbox.path("projects");
    let text = format!(
        "# folders\n\n{p}/a\n  {p}/a/  \n~/src\n~/missing\n~\n{p}/file.txt\n{p}/none\n\
         etc\nrelative/none\n   # indented\n",
        p = projects.display()
    );
    // A line that is not UTF-8 (read with errors replaced).
    let text = [text.as_bytes(), b"caf\xe9\n"].concat();
    std::fs::create_dir_all(conf.parent().unwrap()).unwrap();
    std::fs::write(&conf, text).unwrap();
    let out = same_check_config(&sandbox, "harvest.conf");
    assert!(out.contains("~/missing is not a folder"), "{out}");
    assert!(!out.contains("~/src is not"), "{out}");
    // `~name` for an account that does not exist: pathlib raises "Could not determine
    // home directory." (a traceback, exit 1).
    std::fs::write(&conf, "/\n~no_such_user_q9/x\n").unwrap();
    let out = same_check_config(&sandbox, "an unknown account");
    assert_eq!(out, "");
    std::fs::remove_file(&conf).unwrap();
    std::fs::create_dir(&conf).unwrap();
    same_check_config(&sandbox, "harvest.conf is a folder");
}

/// 0.6.0's `pii` for the sandbox's options.conf.
fn python_pii(sandbox: &Sandbox) -> Ran {
    sandbox.run_python(
        "aidlp_tool.py",
        &[
            &OsString::from("pii"),
            &sandbox.etc().join("options.conf").into_os_string(),
        ],
    )
}

#[test]
fn pii_matches_0_6_0() {
    let sandbox = Sandbox::new("config-pii");
    let options = sandbox.etc().join("options.conf");
    let cases: &[&[u8]] = &[
        b"",
        b"pii-names = on\npii-card = off\nemail-allow = Corp.Example, @x.org\n",
        b"pii-phone = 0\npii-email = no\npii-iban = false\npii-tin = maybe\npii-names = TRUE\n\
          pii-passport = yes\npii-bank-account = 1\n",
        b"email-allow = a.org; .b.org,, @ \n",
        b"email-allow =\nreveal = sometimes\nscan-wrkers = 1\n",
    ];
    // No options.conf.
    same(
        &sandbox.run(&["pii"]),
        &python_pii(&sandbox),
        "no options.conf",
    );
    for (i, text) in cases.iter().enumerate() {
        std::fs::write(&options, text).unwrap();
        let got = sandbox.run(&["pii"]);
        same(&got, &python_pii(&sandbox), &format!("pii case {i}"));
        assert_eq!(got.stdout().lines().count(), 9);
    }
    // `ai-dlp pii ""`: the wrapper's `${1:-}` is empty, so it lists.
    let got = sandbox.run(&["pii", ""]);
    same(&got, &python_pii(&sandbox), "pii \"\"");
    std::fs::remove_file(&options).unwrap();
    std::fs::create_dir(&options).unwrap();
    same(
        &sandbox.run(&["pii"]),
        &python_pii(&sandbox),
        "options.conf is a folder",
    );
}

/// A clean config, then one with a bad option: `ai-dlp check-config` exits 0 then 1, as the
/// e2e test pins it.
#[test]
fn check_config_clean_then_bad() {
    let sandbox = Sandbox::new("config-clean");
    clean_config(&sandbox);
    let ran = sandbox.run(&["check-config"]);
    assert_eq!(ran.code, 0, "{}", ran.stderr());
    assert_eq!(ran.stdout(), "  PASS  settings are valid\n");
    sandbox.write("etc/options.conf", "scan-wrkers = 2\n");
    let ran = sandbox.run(&["check-config", "ignored", "--extra"]);
    assert_eq!(ran.code, 1);
    assert_eq!(
        ran.stdout(),
        format!(
            "  WARN  {}: unknown option 'scan-wrkers' (ignored)\n",
            sandbox.etc().join("options.conf").display()
        )
    );
}

/// check-config and pii read the files the proxy reads: `AI_DLP_OPTIONS`, `AI_DLP_DOMAINS`,
/// `AI_DLP_CA`, `AI_DLP_ALLOW` and `AI_DLP_GITLEAKS_CONFIG`, not the config folder's when
/// they point elsewhere. 0.6.0's tool is run on a folder holding those files under their
/// usual names, which the variables name.
#[test]
fn check_config_and_pii_honour_the_proxys_variables() {
    let sandbox = Sandbox::new("config-vars");
    // The config folder's own files, clean or not, must not be read.
    clean_config(&sandbox);
    sandbox.write("etc/options.conf", "reveal = on\n");
    sandbox.write("etc/allow.txt", "");
    sandbox.write("etc/gitleaks.toml", "title = 'x'\n");
    // The files the variables name, each with a problem of its own.
    let other = sandbox.path("elsewhere");
    sandbox.write(
        "elsewhere/options.conf",
        "pii-names = on\nscan-wrkers = 2\n",
    );
    sandbox.write(
        "elsewhere/domains.txt",
        "openai.com\nnot a domain\nrelay google.com\n",
    );
    sandbox.make_ca("elsewhere", "openai.com\n", &other.join("ca.pem"));
    sandbox.write("elsewhere/allow.txt", "not-a-fingerprint\n");
    sandbox.write("elsewhere/gitleaks.toml", "[[rules]]\nregex = 'x'\n");
    let with_vars = |args: &[&str]| {
        let mut cmd = sandbox.ai_dlp(args);
        for (name, file) in [
            ("AI_DLP_OPTIONS", "options.conf"),
            ("AI_DLP_DOMAINS", "domains.txt"),
            ("AI_DLP_CA", "ca.pem"),
            ("AI_DLP_ALLOW", "allow.txt"),
            ("AI_DLP_GITLEAKS_CONFIG", "gitleaks.toml"),
        ] {
            cmd.env(name, other.join(file));
        }
        common::run(cmd, None)
    };
    let want = sandbox.run_python(
        "aidlp_tool.py",
        &[
            &OsString::from("check-config"),
            &other.clone().into_os_string(),
            &OsString::from("--harvest"),
            &harvest_conf(&sandbox).into_os_string(),
        ],
    );
    let got = with_vars(&["check-config"]);
    same(&got, &want, "check-config with the variables");
    let out = got.stdout();
    for what in [
        "options.conf: unknown option 'scan-wrkers'",
        "domains.txt: not a domain name",
        "the CA does not cover google.com",
        "allow.txt:1: not a fingerprint",
        "gitleaks.toml: a rule without an id",
    ] {
        assert!(out.contains(what), "{what}: {out}");
    }
    assert!(!out.contains("/etc/"), "{out}");
    let want = sandbox.run_python(
        "aidlp_tool.py",
        &[
            &OsString::from("pii"),
            &other.join("options.conf").into_os_string(),
        ],
    );
    let got = with_vars(&["pii"]);
    same(&got, &want, "pii with AI_DLP_OPTIONS");
    assert!(
        got.stdout().contains("  names         on "),
        "{}",
        got.stdout()
    );
}

/// gitleaks.toml nested as deep as the parser's own caps let it, in keys and inline tables
/// together: a FAIL line. (It ended the process: a stack overflow aborts.)
#[test]
fn deep_gitleaks_toml_is_a_problem_not_a_crash() {
    let sandbox = Sandbox::new("config-deep");
    clean_config(&sandbox);
    let key = format!("{{{} = ", ["a"; 79].join("."));
    let path = sandbox.write(
        "etc/gitleaks.toml",
        format!("x = {}1{}\n", key.repeat(79), "}".repeat(79)),
    );
    let got = sandbox.run(&["check-config"]);
    assert_eq!(
        got.stdout(),
        format!(
            "  FAIL  {}: not valid TOML (nested deeper than 100 levels): gitleaks fails and only \
             ai-dlp's built-in rules run\n",
            path.display()
        ),
        "{}",
        got.stderr()
    );
    assert_eq!((got.code, got.stderr().as_str()), (1, ""));
}

/// When the thread that parses TOML cannot be started (no memory for its stack), the file is
/// said to be unchecked, not invalid: an admin would look for a mistake that is not there.
#[test]
fn gitleaks_toml_that_could_not_be_parsed_is_not_called_invalid() {
    let sandbox = Sandbox::new("config-no-thread");
    clean_config(&sandbox);
    let path = sandbox.write("etc/gitleaks.toml", "[[rules]]\nid = \"a\"\nregex = 'x'\n");
    let mut cmd = sandbox.ai_dlp(&["check-config"]);
    common::limit_address_space(&mut cmd, 200 << 20);
    let got = common::run(cmd, None);
    let line = got.stdout();
    assert!(
        line.starts_with(&format!(
            "  FAIL  {}: could not be checked (no thread to parse it: ",
            path.display()
        )),
        "{line}{}",
        got.stderr()
    );
    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(
        !line.contains("not valid TOML") && !line.contains("built-in"),
        "{line}"
    );
    assert_eq!((got.code, got.stderr().as_str()), (1, ""));
}
