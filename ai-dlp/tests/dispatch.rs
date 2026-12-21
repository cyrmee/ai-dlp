//! The command dispatch, the Python formatting helpers (`aidlp_cli::py`) against
//! `/usr/bin/python3 -I`, and the sandbox's environment.

mod common;

use common::{PYTHON, Sandbox, checkout};

// ---- dispatch ----

/// linux/ai-dlp's usage text (0.6.0), from its `cat <<'USAGE'` block.
fn wrapper_usage() -> String {
    let script = std::fs::read_to_string(checkout().join("linux/ai-dlp")).expect("linux/ai-dlp");
    let start = script.find("cat <<'USAGE'\n").expect("usage block") + "cat <<'USAGE'\n".len();
    let len = script[start..].find("\nUSAGE\n").expect("usage end") + 1;
    script[start..start + len].to_string()
}

/// The usage without the `workers`, `engine` and `scan-memory` entries, which lose their
/// Python wording in Rust (plan: "Output that may differ", usage text).
fn without_engine_entries(usage: &str) -> (String, String) {
    let mut kept = String::new();
    let mut engine = String::new();
    let mut in_engine = false;
    for line in usage.split_inclusive('\n') {
        if line.starts_with("  ai-dlp workers ") {
            in_engine = true;
        } else if line.starts_with("  ai-dlp containers ") {
            in_engine = false;
        }
        if in_engine {
            engine.push_str(line);
        } else {
            kept.push_str(line);
        }
    }
    (kept, engine)
}

#[test]
fn unknown_command_prints_usage_and_exits_0() {
    let sandbox = Sandbox::new("dispatch-usage");
    let (want, old_engine) = without_engine_entries(&wrapper_usage());
    assert!(old_engine.contains("Python"), "{old_engine}");
    for args in [
        &[][..],
        &["bogus"][..],
        &["help"][..],
        &["-h"][..],
        &["--help"][..],
        &["", "x"][..],
    ] {
        let out = sandbox.run(args);
        assert_eq!(out.code, 0, "ai-dlp {args:?}: {}", out.stderr());
        assert_eq!(out.stderr(), "", "ai-dlp {args:?}");
        let (got, engine) = without_engine_entries(&out.stdout());
        assert_eq!(got, want, "ai-dlp {args:?}: the usage is not 0.6.0's");
        for entry in [
            "  ai-dlp workers ",
            "  ai-dlp engine ",
            "  ai-dlp scan-memory ",
        ] {
            assert!(engine.contains(entry), "no {entry:?} entry: {engine}");
        }
        assert!(!engine.contains("Python"), "{engine}");
        // The internal subcommands are not listed.
        for internal in ["proxy", "admin", "make-ca", "harvest-values", "widget"] {
            assert!(
                !out.stdout()
                    .lines()
                    .any(|l| l.starts_with(&format!("  ai-dlp {internal}"))),
                "the usage lists `{internal}`"
            );
        }
    }
}

#[test]
fn proxy_keeps_its_parser_and_usage() {
    let sandbox = Sandbox::new("dispatch-proxy");
    let help = sandbox.run(&["proxy", "--help"]);
    assert_eq!(help.code, 0, "{}", help.stderr());
    assert!(
        help.stdout().starts_with("usage: ai-dlp proxy"),
        "{}",
        help.stdout()
    );
    let bad = sandbox.run(&["proxy", "--bogus"]);
    assert_eq!(bad.code, 2);
    assert!(
        bad.stderr().contains("unknown argument: --bogus"),
        "{}",
        bad.stderr()
    );
    assert!(
        bad.stderr().contains("usage: ai-dlp proxy"),
        "{}",
        bad.stderr()
    );
}

// ---- Python formatting ----

/// A text given as code points, in the surrogatepass form the helpers take (a lone
/// surrogate as its 3-byte sequence).
fn text(cps: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    for &cp in cps {
        match char::from_u32(cp) {
            Some(c) => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
            None => out.extend_from_slice(&[
                0xED,
                0x80 | ((cp >> 6) & 0x3F) as u8,
                0x80 | (cp & 0x3F) as u8,
            ]),
        }
    }
    out
}

fn cps(s: &str) -> Vec<u32> {
    s.chars().map(|c| c as u32).collect()
}

/// Runs `code` with `/usr/bin/python3 -I` in a sandbox and returns its stdout lines.
fn python_lines(sandbox: &Sandbox, code: &str) -> Vec<String> {
    let mut cmd = sandbox.command(PYTHON);
    cmd.args(["-I", "-B", "-c", code]);
    let out = common::run(cmd, None);
    assert_eq!(out.code, 0, "python: {}", out.stderr());
    out.stdout().lines().map(str::to_string).collect()
}

#[test]
fn repr_matches_python() {
    let cases: Vec<Vec<u32>> = vec![
        vec![],
        cps("plain"),
        cps("it's"),
        cps("say \"hi\""),
        cps("it's \"both\""),
        cps("back\\slash"),
        cps("\n\t\r\x0b\x0c"),
        vec![0, 0x1f, 0x7f, 0x80, 0x9f],
        vec![0xa0, 0xad, 0xe9],
        vec![0x2028, 0x2029, 0x200b, 0xfeff],
        vec![0xd800],
        vec![0xdc80, 0xdcff, 0x61, 0xdfff],
        vec![0x1f600, 0x10348],
        vec![0xe0001, 0x10ffff, 0xf0000],
        vec![0x378, 0xffff, 0xfffe],
        cps("日本語 ﾃｽﾄ"),
    ];
    let sandbox = Sandbox::new("dispatch-repr");
    let code = format!(
        "cases = {:?}\nfor c in cases: print(repr(''.join(map(chr, c))))",
        cases
    );
    let want = python_lines(&sandbox, &code);
    assert_eq!(want.len(), cases.len());
    for (case, want) in cases.iter().zip(&want) {
        assert_eq!(
            &aidlp_cli::py::repr(text(case)),
            want,
            "code points {case:x?}"
        );
    }
    // A byte that is not UTF-8 is the surrogate surrogateescape decodes it to.
    assert_eq!(aidlp_cli::py::repr([b'a', 0xff, b'b']), "'a\\udcffb'");
    assert_eq!(aidlp_cli::py::repr("x"), "'x'");
}

#[test]
fn sort_matches_python() {
    let values: Vec<Vec<u8>> = vec![
        b"abc".to_vec(),
        b"ab".to_vec(),
        b"Z".to_vec(),
        b"".to_vec(),
        "日本語".as_bytes().to_vec(),
        "日本".as_bytes().to_vec(),
        "é".as_bytes().to_vec(),
        vec![0xe9],
        vec![0xff],
        vec![b'a', 0xff, b'b'],
        vec![b'a', 0x80],
        vec![0xed, 0xa0, 0x80],
        "\u{d7ff}".as_bytes().to_vec(),
        "\u{e000}".as_bytes().to_vec(),
        "\u{ffff}".as_bytes().to_vec(),
        "😀".as_bytes().to_vec(),
        "\u{10ffff}".as_bytes().to_vec(),
        vec![0xc3],
        vec![0xf0, 0x9f],
    ];
    let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let sandbox = Sandbox::new("dispatch-sort");
    let code = format!(
        "vals = [bytes.fromhex(h).decode('utf-8', 'surrogateescape') for h in {:?}]\n\
         for v in sorted(vals): print(v.encode('utf-8', 'surrogateescape').hex())",
        values.iter().map(|v| hex(v)).collect::<Vec<_>>()
    );
    let want = python_lines(&sandbox, &code);
    // Python prints nothing visible for the empty value: the line is there, empty.
    let mut got = values.clone();
    aidlp_cli::py::sort(&mut got);
    let got: Vec<String> = got.iter().map(|v| hex(v)).collect();
    assert_eq!(got, want);
}

#[test]
fn text_helpers_match_python() {
    let sandbox = Sandbox::new("dispatch-text");
    let words = ["", "ab", "日本語", "é", "abcdefghijkl"];
    let code = format!(
        "for w in {:?}:\n print('[' + w.ljust(6) + '|' + w.rjust(6) + '|' + w[:2] + '|' + str(len(w)) + ']')",
        words
    );
    let want = python_lines(&sandbox, &code);
    for (w, want) in words.iter().zip(&want) {
        let got = format!(
            "[{}|{}|{}|{}]",
            aidlp_cli::py::ljust(w, 6),
            aidlp_cli::py::rjust(w, 6),
            aidlp_cli::py::chars(w, 2),
            aidlp_cli::py::len(w)
        );
        assert_eq!(&got, want);
    }
    // A lone surrogate is one character, as is a byte that is not UTF-8.
    assert_eq!(aidlp_cli::py::len(text(&[0x61, 0xd800, 0x62])), 3);
    assert_eq!(aidlp_cli::py::len([0x61u8, 0xff]), 2);
}

#[test]
fn os_error_matches_python() {
    let sandbox = Sandbox::new("dispatch-oserror");
    let missing = sandbox.path("no such file");
    let quoted = sandbox.path("it's here");
    std::fs::create_dir(&quoted).unwrap();
    let code = format!(
        "for p in [{:?}, {:?}]:\n try: open(p).read()\n except OSError as e: print(e)",
        missing.display().to_string(),
        quoted.display().to_string()
    );
    let want = python_lines(&sandbox, &code);
    let got: Vec<String> = [&missing, &quoted]
        .iter()
        .map(|p| {
            let e = std::fs::read(p).unwrap_err();
            aidlp_cli::py::os_error(&e, p)
        })
        .collect();
    assert_eq!(got, want);
}

// ---- the sandbox ----

/// The names of the environment variables `source` reads: every `"AI_DLP_..."` or
/// `"AIDLP_..."` literal, and the literal in every `var("X")`/`var_os("X")`. Its tests
/// module is left out.
fn variables_read(source: &str) -> Vec<String> {
    let source = source
        .split("#[cfg(test)]\nmod tests {")
        .next()
        .unwrap_or_default();
    let mut names = Vec::new();
    let is_name = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    };
    for (i, literal) in source.split('"').enumerate() {
        // Odd pieces are inside quotes (well enough for these sources: no escaped quotes
        // before a name).
        if i % 2 == 1
            && is_name(literal)
            && (literal.starts_with("AI_DLP_") || literal.starts_with("AIDLP_"))
        {
            names.push(literal.to_string());
        }
    }
    for call in ["var(\"", "var_os(\""] {
        for rest in source.split(call).skip(1) {
            let name = rest.split('"').next().unwrap_or_default();
            if is_name(name) {
                names.push(name.to_string());
            }
        }
    }
    names
}

fn rust_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("source folder").flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every variable the program reads (this crate, and the proxy and scan crates it runs)
/// is one the sandbox sets; the sandbox's children see nothing else.
#[test]
fn drift_every_variable_is_set_by_the_sandbox() {
    let mut files = Vec::new();
    for crate_dir in ["ai-dlp/src", "proxy/src", "scan/src"] {
        rust_sources(&checkout().join(crate_dir), &mut files);
    }
    let mut read: Vec<(String, String)> = Vec::new();
    for file in &files {
        let source = std::fs::read_to_string(file).expect("source");
        for name in variables_read(&source) {
            read.push((name, file.display().to_string()));
        }
    }
    // The scanner finds the reads it is meant to find.
    for want in [
        "AI_DLP_CONFIG_DIR",
        "AIDLP_TEST_ROOT",
        "PATH",
        "HOME",
        "XDG_CONFIG_HOME",
    ] {
        assert!(
            read.iter().any(|(n, _)| n == want),
            "no read of {want} found"
        );
    }
    let set: Vec<&str> = common::set_var_names().collect();
    for (name, file) in &read {
        assert!(
            set.contains(&name.as_str()),
            "{file} reads {name}, which the sandbox (tests/common/mod.rs, SET_VARS) does not set"
        );
    }

    // A child of the sandbox sees only SET_VARS (bash adds its own few).
    let sandbox = Sandbox::new("dispatch-env");
    sandbox.fake("show-env", "compgen -e");
    let out = common::run(sandbox.command(sandbox.path("bin/show-env")), None);
    assert_eq!(out.code, 0, "{}", out.stderr());
    let seen: Vec<String> = out.stdout().lines().map(str::to_string).collect();
    for name in &seen {
        assert!(
            set.contains(&name.as_str())
                || ["PWD", "SHLVL", "_", "OLDPWD"].contains(&name.as_str()),
            "the sandbox's child inherited {name}"
        );
    }
    for name in &set {
        assert!(
            seen.iter().any(|s| s == name),
            "the sandbox does not set {name}"
        );
    }
}

/// `AIDLP_TEST_ROOT` is compiled into test harness builds only: a packaged build never
/// reads it, and its name is not in the binary.
#[test]
fn test_root_is_only_in_harness_builds() {
    let name = b"AIDLP_TEST_ROOT";
    let bytes = std::fs::read(env!("CARGO_BIN_EXE_ai-dlp")).expect("the ai-dlp binary");
    let has = bytes.windows(name.len()).any(|w| w == name);
    assert_eq!(has, cfg!(feature = "test-harness"));
}
