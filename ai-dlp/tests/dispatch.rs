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
    let cases: Vec<Vec<u32>> = vec![
        vec![],
        cps("ab"),
        cps("日本語"),
        cps("é"),
        cps("abcdefghijkl"),
        vec![0xd800, 0x61],
        vec![0x61, 0xdcff, 0xdc80, 0x1f600],
    ];
    // Each result in surrogatepass form, as hex.
    let code = format!(
        "cases = {:?}\n\
         for c in cases:\n\
         \x20w = ''.join(map(chr, c))\n\
         \x20print('|'.join(x.encode('utf-8', 'surrogatepass').hex() for x in \
         (w.ljust(6), w.rjust(6), w[:2], w[:3])) + '|' + str(len(w)))",
        cases
    );
    let want = python_lines(&sandbox, &code);
    assert_eq!(want.len(), cases.len());
    let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
    for (case, want) in cases.iter().zip(&want) {
        let w = text(case);
        let got = format!(
            "{}|{}|{}|{}|{}",
            hex(&aidlp_cli::py::ljust(&w, 6)),
            hex(&aidlp_cli::py::rjust(&w, 6)),
            hex(aidlp_cli::py::chars(&w, 2)),
            hex(aidlp_cli::py::chars(&w, 3)),
            aidlp_cli::py::len(&w)
        );
        assert_eq!(&got, want, "code points {case:x?}");
    }
    // A byte that is not UTF-8 is one character too.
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

/// The files that read the environment themselves (`std::env`), each for a reason. Any
/// other use of `std::env` (but `std::env::args`), or of `getenv`, in the program's
/// sources fails the drift test.
const ENV_READERS: &[&str] = &[
    // This crate's one reader (`aidlp_cli::env::var`).
    "ai-dlp/src/env.rs",
    // The proxy's variables (`Config::from_env`), and PATH for its programs.
    "proxy/src/config.rs",
    // `std::env::temp_dir()` (TMPDIR): OCR's scratch folders.
    "proxy/src/ocr.rs",
];

/// All-caps literals of the program's sources that are not variable names (each with
/// where it is). Anything else all-caps counts as a variable read: a name can reach a
/// read through a call, a closure, a constant or another crate. Each must still be in
/// the sources (`drift_every_variable_is_set_by_the_sandbox` checks).
const NOT_VARIABLES: &[&str] = &[
    // proxy/src/config.rs: `os.confstr("CS_PATH")` in a doc comment.
    "CS_PATH",
    // ai-dlp/src/commands/config.rs: `Level::as_str`, a check's verdict.
    "PASS",
    "WARN",
    "FAIL",
    "SKIP",
    // proxy/src/clienthello.rs: the SSH banner.
    "SSH",
    // proxy/src/listen.rs: the CONNECT method.
    "CONNECT",
    // proxy/src/scan.rs: what a note names (TLS, the REVEAL setting).
    "TLS",
    "REVEAL",
    // ai-dlp/src/x509name.rs: RFC 4514's short names.
    "STREET",
    "UID",
    // ai-dlp/src/env.rs: what `ai-dlp admin` removes, and nothing reads (with TMPDIR and
    // TZDIR, which the sandbox sets).
    "GCONV_PATH",
    "GETCONF_DIR",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "LOCPATH",
    "NIS_PATH",
    "NLSPATH",
    "RESOLV_ADD_TRIM_DOMAINS",
    "RESOLV_HOST_CONF",
    "RESOLV_MULTI",
    "RESOLV_OVERRIDE_TRIM_DOMAINS",
    "RESOLV_REORDER",
    "RES_OPTIONS",
    // Image signatures: proxy/src/lastresort.rs, proxy/src/ocr.rs, scan/src/extract.rs.
    "RIFF",
    "WEBP",
    "IHDR",
    "VP8L",
    "VP8X",
    // The marker's word: proxy/src/reveal.rs, scan/src/{marker,present,rebuild,redact}.rs.
    "REDACTED",
    // scan/src/lib.rs: `env!("OUT_DIR")`, read when the crate is built, not at run time.
    "OUT_DIR",
    // scan/src/python.rs: the Python module's attribute names.
    "VERSION",
    "PY_VERSION",
    "UNIDATA_VERSION",
    "SOURCE_DIGEST",
];

/// `source` without its tests module.
fn without_tests(source: &str) -> &str {
    source
        .split("#[cfg(test)]\nmod tests {")
        .next()
        .unwrap_or_default()
}

/// The string literals of `source` (well enough here: these sources escape no quote
/// before such a literal), each with the text just before its opening quote.
fn literals(source: &str) -> Vec<(&str, &str)> {
    let pieces: Vec<&str> = source.split('"').collect();
    pieces
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(i, piece)| (pieces[i - 1], *piece))
        .collect()
}

/// Whether `s` looks like a variable's name: `[A-Z][A-Z0-9_]{2,}`.
fn all_caps(s: &str) -> bool {
    s.len() >= 3
        && s.as_bytes()[0].is_ascii_uppercase()
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Whether `word` is in `text` as a whole word (not inside a longer name).
fn has_word(text: &str, word: &str) -> bool {
    let ident = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    text.match_indices(word).any(|(at, _)| {
        !ident(text[..at].chars().next_back()) && !ident(text[at + word.len()..].chars().next())
    })
}

/// The variables one source file of the program (`rel`, from the checkout) may read, or
/// why it reads the environment where it must not:
/// - outside [`ENV_READERS`], any use of `std::env` but `std::env::args` (also as `use
///   std::{..., env, ...}`), or of `getenv`, is refused;
/// - every all-caps literal not in [`NOT_VARIABLES`] is a name read;
/// - so is any literal passed straight to a `var(`/`var_os(` call, whatever its case
///   (`https_proxy`);
/// - `temp_dir()` reads TMPDIR.
///
/// The tests module is left out.
fn variables_in(rel: &str, source: &str) -> Result<Vec<String>, String> {
    let source = without_tests(source);
    if !ENV_READERS.contains(&rel) {
        let std_env = source
            .split("std::env")
            .skip(1)
            .any(|rest| !rest.starts_with("::args"));
        let use_group = source.match_indices("std::{").any(|(at, _)| {
            let group = &source[at..];
            let end = group.find(';').unwrap_or(group.len());
            has_word(&group[..end], "env")
        });
        if std_env || use_group || source.contains("getenv") {
            return Err(format!(
                "{rel} reads the environment itself: use aidlp_cli::env::var (or list it in \
                 ENV_READERS, with why)"
            ));
        }
    }
    let mut names = Vec::new();
    for (before, literal) in literals(source) {
        // rustfmt may put the literal on the line after the call's parenthesis.
        let before = before.trim_end();
        let passed = before.ends_with("var(") || before.ends_with("var_os(");
        if (all_caps(literal) && !NOT_VARIABLES.contains(&literal)) || passed {
            names.push(literal.to_string());
        }
    }
    if source.contains("temp_dir(") {
        names.push("TMPDIR".to_string());
    }
    Ok(names)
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

/// The sources of the program: this crate, and the proxy and scan crates it runs
/// (`ai-dlp proxy`), each with its path from the checkout.
fn program_sources() -> Vec<(String, String)> {
    let mut sources = Vec::new();
    for crate_dir in ["ai-dlp/src", "proxy/src", "scan/src"] {
        let mut files = Vec::new();
        rust_sources(&checkout().join(crate_dir), &mut files);
        for file in files {
            let rel = file
                .strip_prefix(checkout())
                .expect("in the checkout")
                .display()
                .to_string();
            sources.push((rel, std::fs::read_to_string(&file).expect("source")));
        }
    }
    sources
}

/// The variables the program may read, each with the file it is named in
/// ([`variables_in`] over [`program_sources`]).
fn variables_read() -> Vec<(String, String)> {
    let mut read = Vec::new();
    for (rel, source) in program_sources() {
        let names = variables_in(&rel, &source).unwrap_or_else(|why| panic!("{why}"));
        read.extend(names.into_iter().map(|name| (name, rel.clone())));
    }
    read
}

/// The scanner catches the ways a read could slip past it (Task 1's re-review): a helper
/// called from a file that reads nothing itself, a name kept in a constant elsewhere,
/// `std::env` under another name, and a lower-case name.
#[test]
fn drift_scan_catches_reads_however_written() {
    let names = |rel: &str, source: &str| variables_in(rel, source).expect(rel);
    // A helper of config.rs called from a file that reads nothing itself.
    assert!(
        names(
            "proxy/src/helper.rs",
            "fn f() { crate::config::var(\"AI_DLP_NEW\"); }"
        )
        .contains(&"AI_DLP_NEW".to_string())
    );
    // A name constant in a file that reads nothing, read from elsewhere.
    assert!(
        names(
            "scan/src/names.rs",
            "pub const NAME: &str = \"AIDLP_SOMETHING\";"
        )
        .contains(&"AIDLP_SOMETHING".to_string())
    );
    // Lower-case names passed straight to a read.
    assert!(
        names(
            "ai-dlp/src/net.rs",
            "let p = crate::env::var(\"https_proxy\");"
        )
        .contains(&"https_proxy".to_string())
    );
    assert!(
        names("proxy/src/config.rs", "std::env::var_os(\"no_proxy\")")
            .contains(&"no_proxy".to_string())
    );
    assert!(
        names(
            "ai-dlp/src/net.rs",
            "let p = crate::env::var(\n        \"no_proxy\",\n    );"
        )
        .contains(&"no_proxy".to_string())
    );
    // temp_dir() reads TMPDIR.
    assert_eq!(
        names("proxy/src/ocr.rs", "let t = std::env::temp_dir();"),
        ["TMPDIR"]
    );
    // std::env outside ENV_READERS, however it is named.
    for source in [
        "use std::env as e;\nfn f() { e::var_os(\"X\"); }",
        "use std::env::var_os;",
        "use std::{\n    env,\n    io,\n};",
        "use std::{io::{self, Read}, env::var};",
        "let t = std::env::temp_dir();",
        "unsafe { libc::getenv(name.as_ptr()) }",
    ] {
        for rel in [
            "proxy/src/listen.rs",
            "scan/src/engine.rs",
            "ai-dlp/src/run.rs",
        ] {
            assert!(variables_in(rel, source).is_err(), "{rel}: {source}");
        }
    }
    // What is allowed: the arguments, other words containing "env", the tests module.
    assert_eq!(
        names("ai-dlp/src/main.rs", "std::env::args_os().skip(1)"),
        Vec::<String>::new()
    );
    assert_eq!(
        names(
            "proxy/src/x.rs",
            "use std::{io, environment_free};\n#[cfg(test)]\nmod tests {\n use std::env;\n const A: &str = \"AIDLP_ONLY_IN_TESTS\";\n}"
        ),
        Vec::<String>::new()
    );
}

/// Every variable the program reads (this crate, and the proxy and scan crates it runs)
/// is one the sandbox sets; the sandbox's children see nothing else.
#[test]
fn drift_every_variable_is_set_by_the_sandbox() {
    let read = variables_read();
    // The scanner finds the reads it is meant to find, through calls and closures alike.
    for want in [
        "AI_DLP_CONFIG_DIR",
        "AIDLP_TEST_ROOT",
        "PATH",
        "HOME",
        "XDG_CONFIG_HOME",
        "STATE_DIRECTORY",
        "AIDLP_TEST_PROC_NET",
    ] {
        assert!(
            read.iter().any(|(n, _)| n == want),
            "no read of {want} found"
        );
    }
    // Every literal NOT_VARIABLES lets through is still in the sources.
    let sources = program_sources();
    for word in NOT_VARIABLES {
        let quoted = format!("\"{word}\"");
        assert!(
            sources.iter().any(|(_, s)| s.contains(&quoted)),
            "NOT_VARIABLES lists {word}, which no source has any more"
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

/// The variables only a test harness build reads, all of them
/// (`only_the_harness_build_has_its_names` finds any that is missing here).
const HARNESS_VARS: &[&str] = &[
    "AIDLP_TEST_CLAUDE_TIMEOUT",
    "AIDLP_TEST_ENV_READS",
    "AIDLP_TEST_PASSTHROUGH",
    "AIDLP_TEST_PROC_NET",
    "AIDLP_TEST_ROOT",
    "AIDLP_TEST_WORKER_TIMEOUT",
];

/// The proxy's flags only a test harness build takes, all of them.
const HARNESS_FLAGS: &[&str] = &[
    "--connect-listen",
    "--no-address-lookup",
    "--trust-upstream-ca",
];

/// What else only a test harness build does or says: the fault header, what it logs, its
/// refusal to connect elsewhere, its files under the test root.
const HARNESS_TEXT: &[&str] = &[
    "x-ai-dlp-test-fault",
    "ai-dlp: test harness: ",
    "CONNECT proxy (test harness) listening at ",
    "test harness build",
    "ai-dlp test harness: environment ",
    "harvest-seconds",
    "/run/ai-dlp-test-proxy",
];

/// What the tests use to steer ai-dlp is compiled into test harness builds only: every name
/// of it is in that binary, and none in a packaged one. The variables and the flags are
/// taken from the sources and from the harness build's own usage, so a new one fails here
/// until it is on its list.
#[test]
fn only_the_harness_build_has_its_names() {
    let harness = cfg!(feature = "test-harness");
    let bytes = std::fs::read(env!("CARGO_BIN_EXE_ai-dlp")).expect("the ai-dlp binary");
    let has = |name: &str| bytes.windows(name.len()).any(|w| w == name.as_bytes());
    for name in [HARNESS_VARS, HARNESS_FLAGS, HARNESS_TEXT].concat() {
        assert_eq!(has(name), harness, "{name}");
    }
    // Whatever its name, and wherever it comes from.
    assert_eq!(has("AIDLP_TEST"), harness);

    let mut vars = Vec::<String>::new();
    for (_, source) in program_sources() {
        for (at, _) in source.match_indices("AIDLP_TEST") {
            let name = source[at..]
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_');
            vars.push(name.collect());
        }
    }
    vars.sort();
    vars.dedup();
    assert_eq!(vars, HARNESS_VARS, "HARNESS_VARS is not the sources' list");

    let sandbox = Sandbox::new("dispatch-harness-flags");
    let usage = sandbox.run(&["proxy", "--help"]).stdout();
    let mut flags: Vec<&str> = match usage.split_once("test harness build only:") {
        Some((_, own)) => own
            .split_whitespace()
            .filter(|word| word.starts_with("--"))
            .map(|word| word.split('=').next().unwrap_or_default())
            .collect(),
        None => Vec::new(),
    };
    flags.sort();
    flags.dedup();
    let want = if harness { HARNESS_FLAGS } else { &[] };
    assert_eq!(
        flags, want,
        "HARNESS_FLAGS is not the usage's list:\n{usage}"
    );
}

/// Every line of the usage text is a command that is there: none answers with the usage, as
/// an unknown one does. The three the build does not have yet say so in one line, exit 2.
#[cfg(feature = "test-harness")]
#[test]
fn every_command_of_the_usage_is_there() {
    let sandbox = Sandbox::new("dispatch-every");
    sandbox.fake("pkexec", "echo elevated; exit 1");
    sandbox.fake("systemctl", "exit 1");
    sandbox.fake("journalctl", "echo ai-dlp harvest");
    sandbox.write("etc/domains.txt", "anthropic.com\n");
    let folder = sandbox.path("home").display().to_string();
    let policy = sandbox.write("policy.json", "{}").display().to_string();
    let mut seen = 0;
    for line in aidlp_cli::USAGE.lines() {
        let Some(line) = line.strip_prefix("  ai-dlp ") else {
            continue;
        };
        // The command as its line gives it, up to the text, with a value for each word.
        let shown = line.split("  ").next().unwrap_or_default();
        let shown =
            shown.trim_end_matches(" apply the policy at URL, signed by KEY (an SSH public key,");
        let mut args: Vec<&str> = Vec::new();
        for word in shown.split(' ') {
            let first = word.split('|').next().unwrap_or_default();
            args.push(match first {
                _ if word.starts_with('[') || first == "..." => continue,
                "DIR" => &folder,
                "FILE" => &policy,
                "CATEGORY" => "email",
                "DOMAIN,..." => "example.org",
                "URL" => "https://policy.example/p.json",
                "KEY" => "ssh-ed25519 AAAA",
                word => word,
            });
        }
        let got = sandbox.run(&args);
        seen += 1;
        let (out, err) = (got.stdout(), got.stderr());
        assert!(
            !out.contains("redact secrets from everything"),
            "{args:?} is unknown"
        );
        assert!(!(out + &err).is_empty(), "{args:?} says nothing");
        let absent =
            args[0] == "team" && ["policy", "report", "sync"].contains(args.get(1).unwrap_or(&""));
        if absent {
            assert_eq!(got.code, 2, "{args:?}");
            assert_eq!(
                err,
                format!(
                    "ai-dlp: `ai-dlp team {}` is not in this build yet; nothing was changed\n",
                    args[1]
                )
            );
        } else {
            assert!(!err.contains("not in this build"), "{args:?}: {err}");
        }
    }
    assert_eq!(seen, aidlp_cli::USAGE.matches("\n  ai-dlp ").count());
    // Another word is the usage, exit 2, as in 0.6.0.
    let got = sandbox.run(&["team", "bogus"]);
    assert_eq!((got.code, got.stdout().as_str()), (2, aidlp_cli::USAGE));
    // The root helpers behind them.
    for helper in ["team-set", "team-sync"] {
        let got = sandbox.run(&["admin", helper]);
        assert_eq!(got.code, 2);
        let want =
            format!("ai-dlp: admin {helper} is not in this build yet; nothing was changed\n");
        assert_eq!(got.stderr(), want);
    }
}

/// A test harness build runs no command but `proxy` without a test root: unset, empty,
/// relative or not an existing folder, it is refused (one line, exit 2) rather than run
/// against the host's /etc/ai-dlp and /usr/bin. A packaged build has no test root.
#[test]
fn harness_build_refuses_commands_without_a_test_root() {
    let sandbox = Sandbox::new("dispatch-root");
    std::fs::write(sandbox.path("a-file"), "").unwrap();
    let file = sandbox.path("a-file").display().to_string();
    let missing = sandbox.path("missing").display().to_string();
    let bad: [Option<&str>; 5] = [None, Some(""), Some("sysroot"), Some(&missing), Some(&file)];
    for root in bad {
        for args in [&["domains"][..], &[][..], &["bogus"][..]] {
            let mut cmd = sandbox.ai_dlp(args);
            match root {
                None => cmd.env_remove("AIDLP_TEST_ROOT"),
                Some(root) => cmd.env("AIDLP_TEST_ROOT", root),
            };
            let out = common::run(cmd, None);
            if cfg!(feature = "test-harness") {
                assert_eq!(
                    out.code,
                    2,
                    "root {root:?}, ai-dlp {args:?}: {}",
                    out.stdout()
                );
                assert_eq!(out.stdout(), "", "root {root:?}, ai-dlp {args:?}");
                let err = out.stderr();
                assert!(
                    err.lines().count() == 1 && err.contains("AIDLP_TEST_ROOT"),
                    "root {root:?}: {err}"
                );
            } else {
                assert_eq!(out.code, 0, "{}", out.stderr());
            }
        }
    }
    // `proxy` has guards of its own and is not held back.
    let mut cmd = sandbox.ai_dlp(&["proxy", "--help"]);
    cmd.env_remove("AIDLP_TEST_ROOT");
    let out = common::run(cmd, None);
    assert_eq!(out.code, 0, "{}", out.stderr());
    assert!(out.stdout().starts_with("usage: ai-dlp proxy"));
}

/// The one way the root helpers (ai-dlp/src/admin/**) may touch the environment:
/// - `paths::check_test_root(&crate::env::var)` and `paths::test_root()` (a test harness
///   build's test root; a packaged build has none, by `cfg`);
/// - `crate::env::drop_unsafe_variables()` (it reads TZ only to drop one that names a file,
///   and drops TZDIR and the C library's other variables);
/// - `crate::env::report_reads()` (the test harness build's report of what was read).
const ADMIN_ENV_CALLS: &[&str] = &[
    "paths::check_test_root(&crate::env::var)",
    "paths::test_root()",
    "crate::env::drop_unsafe_variables()",
    "crate::env::report_reads()",
];

/// Functions outside admin/ that read the environment, which a helper must not call
/// whatever [`env_readers`] finds: PATH lookups (a helper uses `system_tool`), HOME,
/// and the user side's elevation.
const ADMIN_FORBIDDEN_WORDS: &[&str] = &[
    "which",
    "which_on_path",
    "expanduser",
    "elevate",
    "UserPaths",
    "from_process_env",
    "from_env",
];

/// `source` with every comment, string literal (raw ones too) and char literal emptied
/// (their quotes kept, their text gone), line breaks kept: what is left is code.
fn code_only(source: &str) -> String {
    let b: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let keep_breaks = |out: &mut String, text: &[char]| {
        out.extend(text.iter().filter(|c| **c == '\n'));
    };
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let start = i;
            i += 2;
            while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            keep_breaks(&mut out, &b[start..i]);
        } else if c == 'r' && (next == Some('"') || next == Some('#')) && {
            // Not inside a longer name; a `b` before it (br"...", a raw byte string) only
            // when the `b` itself starts a word.
            let ident = |p: &char| p.is_alphanumeric() || *p == '_';
            match b[..i].last() {
                Some('b') => !b[..i - 1].last().is_some_and(ident),
                last => !last.is_some_and(ident),
            }
        } {
            // r"..." or r#"..."# (br"..." too): ends at a quote followed by as many #.
            let mut j = i + 1;
            let mut hashes = 0;
            while b.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if b.get(j) != Some(&'"') {
                out.push(c);
                i += 1;
                continue;
            }
            let start = j + 1;
            let mut k = start;
            while k < b.len() {
                if b[k] == '"' && (0..hashes).all(|h| b.get(k + 1 + h) == Some(&'#')) {
                    break;
                }
                k += 1;
            }
            out.push_str("r\"\"");
            keep_breaks(&mut out, &b[start..k.min(b.len())]);
            i = (k + 1 + hashes).min(b.len());
        } else if c == '"' {
            let start = i + 1;
            let mut k = start;
            while k < b.len() && b[k] != '"' {
                if b[k] == '\\' {
                    k += 1;
                }
                k += 1;
            }
            out.push_str("\"\"");
            keep_breaks(&mut out, &b[start..k.min(b.len())]);
            i = (k + 1).min(b.len());
        } else if c == '\'' && next == Some('\\') {
            // An escaped char literal: '\n', '\'', '\u{..}'.
            let mut k = i + 2;
            while k < b.len() && b[k] != '\'' {
                k += 1;
            }
            if k == i + 2 {
                k += 1; // '\''
                while k < b.len() && b[k] != '\'' {
                    k += 1;
                }
            }
            out.push_str("' '");
            i = (k + 1).min(b.len());
        } else if c == '\'' && b.get(i + 2) == Some(&'\'') {
            out.push_str("' '");
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// A function of the program, as the source check sees it.
#[derive(Clone, Debug, PartialEq)]
struct ProgramFn {
    /// Its file, from the checkout.
    file: String,
    /// Its module's name: the file's stem (its folder's, for a mod.rs).
    module: String,
    /// The type of the `impl` block it is in, if any.
    owner: Option<String>,
    name: String,
    /// Its code, comments and literals taken out: from the line after its `fn` to the next
    /// `fn`.
    body: String,
}

/// The module name of the source file `rel`.
fn module_of(rel: &str) -> String {
    let path = std::path::Path::new(rel);
    let stem = if path.file_name().is_some_and(|n| n == "mod.rs") {
        path.parent().and_then(|p| p.file_name())
    } else {
        path.file_stem()
    };
    stem.map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Every `use` declaration of `code` (code only), joined.
fn uses_of(code: &str) -> String {
    let mut uses = String::new();
    for (at, _) in code.match_indices("use ") {
        let line_start = code[..at].rfind('\n').map_or(0, |n| n + 1);
        let before = code[line_start..at].trim();
        if !before.is_empty() && !before.starts_with("pub") {
            continue;
        }
        let end = code[at..].find(';').map_or(code.len(), |n| at + n + 1);
        uses.push_str(&code[at..end]);
        uses.push('\n');
    }
    uses
}

/// The type an `impl` line (code only, at the start of a line) is for: the last path part
/// of the type after `for`, or after `impl` and its generics, without its own generics.
fn impl_type(line: &str) -> Option<String> {
    let rest = line.strip_prefix("impl")?;
    if !rest.starts_with([' ', '<']) {
        return None;
    }
    let rest = rest.split('{').next().unwrap_or_default();
    let target = match rest.rfind(" for ") {
        Some(at) => &rest[at + 5..],
        // Skip the impl's own generics: `impl<'a, W: Write> Out<W>`.
        None if rest.starts_with('<') => {
            let mut depth = 0;
            let mut end = rest.len();
            for (i, c) in rest.char_indices() {
                match c {
                    '<' => depth += 1,
                    '>' => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    end = i + 1;
                    break;
                }
            }
            &rest[end..]
        }
        None => rest,
    };
    let target = target.trim().split('<').next().unwrap_or_default();
    let name = target.rsplit("::").next().unwrap_or_default().trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// The functions of `sources` (each with its path from the checkout), outside their tests
/// modules, and each file's `use` declarations.
fn program_fns(sources: &[(String, String)]) -> (Vec<ProgramFn>, Vec<(String, String)>) {
    let mut fns: Vec<ProgramFn> = Vec::new();
    let mut uses = Vec::new();
    for (rel, source) in sources {
        let code = code_only(without_tests(source));
        uses.push((rel.clone(), uses_of(&code)));
        let module = module_of(rel);
        let mut owner: Option<String> = None;
        let mut current: Option<usize> = None;
        for line in code.lines() {
            if line.starts_with("impl") {
                owner = impl_type(line);
            } else if line == "}" {
                owner = None;
            }
            if let Some(at) = line.find("fn ") {
                let ident: String = line[at + 3..]
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if !ident.is_empty()
                    && (at == 0 || !line[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_'))
                {
                    fns.push(ProgramFn {
                        file: rel.clone(),
                        module: module.clone(),
                        owner: if line.starts_with(char::is_whitespace) {
                            owner.clone()
                        } else {
                            None
                        },
                        body: format!("{}\n", &line[at + 3 + ident.len()..]),
                        name: ident,
                    });
                    current = Some(fns.len() - 1);
                    continue;
                }
            }
            if let Some(n) = current {
                fns[n].body.push_str(line);
                fns[n].body.push('\n');
            }
        }
    }
    (fns, uses)
}

/// The functions that read the environment, and what a source must not name.
struct EnvReaders {
    /// The readers, the direct ones first.
    readers: Vec<ProgramFn>,
    /// How many functions of the program (admin/ included) have each name.
    defined: std::collections::HashMap<String, usize>,
}

/// Whether `text` (code only) of file `file`, whose `use` declarations are `uses`, in an
/// `impl` of `owner`, names the reader `r`:
/// - a method: `Type::name`, `.name(` on any value (its type is not known here), or `Self::name`/`self.name(` in the same type's impl;
/// - a function of the same file: its name;
/// - a function of another file: `module::name`, or its name where the file's `use`
///   declarations import it (by name, or `module::*`);
/// - any reader whose name no other function of the program has: its name.
///
/// Not seen: a module renamed by `use ... as`, and a `static` whose initialiser reads. In
/// ai-dlp/ the run-time record of reads (`common::run_admin_checking_env`) covers those: it
/// holds what `crate::env::var` was asked for. In proxy/ and scan/, which read `std::env`
/// directly, neither check sees them.
fn names_reader(
    text: &str,
    file: &str,
    owner: Option<&str>,
    uses: &str,
    r: &ProgramFn,
    defined: &std::collections::HashMap<String, usize>,
) -> bool {
    let name = r.name.as_str();
    if defined.get(name).copied().unwrap_or(0) == 1 && has_word(text, name) {
        return true;
    }
    match &r.owner {
        Some(ty) => {
            text.contains(&format!(".{name}("))
                || has_word(text, &format!("{ty}::{name}"))
                || (owner == Some(ty.as_str())
                    && (has_word(text, &format!("Self::{name}"))
                        || text.contains(&format!("self.{name}("))))
        }
        None if r.file == file => has_word(text, name),
        None => {
            has_word(text, &format!("{}::{name}", r.module))
                || (has_word(uses, &r.module)
                    && (has_word(uses, name) || uses.contains(&format!("{}::*", r.module)))
                    && has_word(text, name))
        }
    }
}

/// The functions of `sources` outside admin/, env.rs and the dispatch (lib.rs, main.rs)
/// that read the environment, computed until nothing new is added:
/// - a direct reader's code has `env::var`, `var_os(`, `getenv` or `temp_dir()` (the drift
///   scan's call sites);
/// - a function that names a reader ([`names_reader`]) is one, however deep the chain
///   (`Ocr::new` -> `Ocr::with_limits` -> `temp_dir()`), across ai-dlp/, proxy/ and scan/.
///
/// `paths::test_root` is left out: it reads only `AIDLP_TEST_ROOT`, which a helper may
/// read ([`ADMIN_ENV_CALLS`]), so what calls it (`run::system_tool`) is not a reader for
/// that.
fn env_readers_in(sources: &[(String, String)]) -> EnvReaders {
    let (all, uses) = program_fns(sources);
    let mut defined = std::collections::HashMap::new();
    for f in &all {
        *defined.entry(f.name.clone()).or_insert(0) += 1;
    }
    let fns: Vec<ProgramFn> = all
        .into_iter()
        .filter(|f| {
            !f.file.starts_with("ai-dlp/src/admin/")
                && ![
                    "ai-dlp/src/env.rs",
                    "ai-dlp/src/lib.rs",
                    "ai-dlp/src/main.rs",
                ]
                .contains(&f.file.as_str())
        })
        .collect();
    let uses_of_file = |file: &str| {
        uses.iter()
            .find(|(rel, _)| rel == file)
            .map(|(_, u)| u.as_str())
            .unwrap_or_default()
    };
    let allowed = |f: &ProgramFn| f.file == "ai-dlp/src/paths.rs" && f.name == "test_root";
    let mut readers: Vec<ProgramFn> = fns
        .iter()
        .filter(|f| {
            !allowed(f)
                && ["env::var", "var_os(", "getenv", "temp_dir()"]
                    .iter()
                    .any(|r| f.body.contains(r))
        })
        .cloned()
        .collect();
    loop {
        let found: Vec<ProgramFn> = fns
            .iter()
            .filter(|f| !allowed(f) && !readers.contains(f))
            .filter(|f| {
                readers.iter().any(|r| {
                    names_reader(
                        &f.body,
                        &f.file,
                        f.owner.as_deref(),
                        uses_of_file(&f.file),
                        r,
                        &defined,
                    )
                })
            })
            .cloned()
            .collect();
        if found.is_empty() {
            break;
        }
        readers.extend(found);
    }
    EnvReaders { readers, defined }
}

/// [`env_readers_in`] of the program.
fn env_readers() -> EnvReaders {
    env_readers_in(&program_sources())
}

/// The words that name a reader of `readers` in a source whose `use` declarations are
/// `uses` (see [`names_reader`]): `Type::name` for a method, `module::name` for a
/// function, and the bare name where `uses` imports it or no other function has it.
fn reader_words(uses: &str, readers: &EnvReaders) -> Vec<String> {
    let mut words = Vec::new();
    for r in &readers.readers {
        let name = &r.name;
        let mut add = |w: String| {
            if !words.contains(&w) {
                words.push(w);
            }
        };
        if readers.defined.get(name).copied().unwrap_or(0) == 1 {
            add(name.clone());
        }
        match &r.owner {
            Some(ty) => add(format!("{ty}::{name}")),
            None => {
                add(format!("{}::{name}", r.module));
                if has_word(uses, &r.module)
                    && (has_word(uses, name) || uses.contains(&format!("{}::*", r.module)))
                {
                    add(name.clone());
                }
            }
        }
    }
    words
}

/// What in the admin source `source` reads the environment, other than through
/// [`ADMIN_ENV_CALLS`]. Comments and literals are taken out first. Refused:
/// - any other `env::` (`std::env`, `crate::env`, a `use ... env::...`), `env as`, `getenv`,
///   or a `var(`/`var_os(` call;
/// - the words of [`ADMIN_FORBIDDEN_WORDS`], and any function of `readers`, called or
///   named ([`reader_words`]), a method also as `.name(` on any value;
/// - code after the tests module (which the other checks skip).
fn admin_env_problems(rel: &str, source: &str, readers: &EnvReaders) -> Vec<String> {
    let mut problems = Vec::new();
    let mut parts = source.splitn(2, "#[cfg(test)]\nmod tests {");
    let head = parts.next().unwrap_or_default();
    if let Some(tests) = parts.next() {
        let lines: Vec<&str> = tests.lines().filter(|l| !l.trim().is_empty()).collect();
        let top: Vec<&&str> = lines
            .iter()
            .filter(|l| !l.starts_with(char::is_whitespace))
            .collect();
        if top != [&"}"] || lines.last() != Some(&"}") {
            problems.push(format!(
                "{rel}: code after the tests module, or a tests module that does not end the file"
            ));
        }
    }
    let code = code_only(head);
    let words = reader_words(&uses_of(&code), readers);
    for (n, line) in code.lines().enumerate() {
        let mut rest = line.to_string();
        for allowed in ADMIN_ENV_CALLS {
            rest = rest.replace(allowed, "");
        }
        for bad in ["env::", "env as", "getenv", "var(", "var_os("] {
            if rest.contains(bad) {
                problems.push(format!("{rel}:{}: `{bad}` in `{}`", n + 1, line.trim()));
            }
        }
        for word in ADMIN_FORBIDDEN_WORDS
            .iter()
            .copied()
            .chain(words.iter().map(String::as_str))
        {
            if has_word(&rest, word) {
                problems.push(format!("{rel}:{}: `{word}` in `{}`", n + 1, line.trim()));
            }
        }
        // A method reader called on a value, whose type is not known here: refused even
        // when another type's method has the same name.
        for r in readers.readers.iter().filter(|r| r.owner.is_some()) {
            let call = format!(".{}(", r.name);
            if rest.contains(&call) {
                problems.push(format!("{rel}:{}: `{call}` in `{}`", n + 1, line.trim()));
            }
        }
    }
    problems
}

/// How a reader is shown: `Type::name` for a method, `module::name` for a function.
fn reader_name(r: &ProgramFn) -> String {
    format!("{}::{}", r.owner.as_deref().unwrap_or(&r.module), r.name)
}

/// The admin sources, by path relative to the checkout.
fn admin_sources() -> Vec<(String, String)> {
    program_sources()
        .into_iter()
        .filter(|(rel, _)| rel.starts_with("ai-dlp/src/admin/"))
        .collect()
}

/// The reader list is computed until nothing new is added (Task 3's security re-review,
/// m-1): a function that calls a reader is one, however many calls away from the read, in
/// ai-dlp/, proxy/ and scan/ alike; and the admin check refuses what names any of them.
#[test]
fn env_readers_reach_every_caller() {
    let sources: Vec<(String, String)> = [
        (
            "proxy/src/deep.rs",
            "pub struct Deep;\nimpl Deep {\n    pub fn new() -> Deep {\n        Deep::with_limits(1)\n    }\n    fn with_limits(n: u8) -> Deep {\n        let t = std::env::temp_dir();\n        Deep\n    }\n}\n",
        ),
        (
            "scan/src/user.rs",
            "pub struct Other;\nimpl Other {\n    pub fn new() -> Other {\n        Other\n    }\n}\npub fn helper() -> u8 {\n    let d = proxy::deep::Deep::new();\n    0\n}\npub fn unrelated() -> Other {\n    Other::new()\n}\n",
        ),
        (
            "ai-dlp/src/mid.rs",
            "use aidlp_scan::user::helper;\npub fn middle() {\n    helper();\n}\n",
        ),
        (
            "ai-dlp/src/top.rs",
            "pub fn top() {\n    crate::mid::middle();\n}\n",
        ),
        (
            "ai-dlp/src/one.rs",
            "pub fn line() -> P { std::env::temp_dir() }\n",
        ),
        (
            "ai-dlp/src/two.rs",
            "impl Reads {\n    pub fn go(&self) -> P { std::env::temp_dir() }\n}\nimpl Plain {\n    pub fn go(&self) {}\n    pub fn stay(&self) {}\n}\n",
        ),
    ]
    .iter()
    .map(|(rel, s)| (rel.to_string(), s.to_string()))
    .collect();
    let readers = env_readers_in(&sources);
    let shown: Vec<String> = readers.readers.iter().map(reader_name).collect();
    assert_eq!(
        shown,
        [
            "Deep::with_limits",
            "one::line",
            "Reads::go",
            "Deep::new",
            "user::helper",
            "mid::middle",
            "top::top"
        ],
        "four calls from the read"
    );
    for bad in [
        "let x = crate::top::top();",
        "use crate::mid::*;\nfn f() { middle(); }",
        "use crate::mid::{middle as m};",
        "let d = proxy::deep::Deep::new();",
        "value.with_limits(3);",
        "let p = crate::one::line();",
        // A method whose name another type has too: the value's type is not known here.
        "a.go();",
        "let p = crate::two::Reads::go(&a);",
    ] {
        assert!(
            !admin_env_problems("x.rs", bad, &readers).is_empty(),
            "the admin check misses: {bad}"
        );
    }
    // Another type's `new` is not a reader, nor a longer name that holds a reader's.
    for fine in [
        "let o = Other::new(); let v = Vec::new();",
        "let t = top_level(); let m = middle_of(1);",
        "a.stay(); a.going(); let g = a.go; crate::two::Plain::go(&a);",
    ] {
        assert!(
            admin_env_problems("x.rs", fine, &readers).is_empty(),
            "the admin check refuses: {fine}: {:?}",
            admin_env_problems("x.rs", fine, &readers)
        );
    }
}

/// The root helpers take no path, and nothing else, from the environment: in
/// src/admin/**, the only reads are [`ADMIN_ENV_CALLS`]; no function that reads it
/// elsewhere is called; the user commands' paths (`UserPaths`) are never used. With the
/// packaged-build unit test `paths::tests::a_packaged_build_never_reads_the_test_root` and
/// the run-time record (ai-dlp/tests/admin_allow.rs
/// `allow_values_reads_only_the_test_root_and_tz`), this pins that a helper's paths are the
/// compiled-in constants.
#[test]
fn admin_reads_no_environment() {
    let readers = env_readers();
    let shown: Vec<String> = readers.readers.iter().map(reader_name).collect();
    for known in [
        "run::which_on_path",
        "py::expanduser",
        "elevate::elevate",
        "UserPaths::from_process_env",
        "Config::from_env",
        "Ocr::with_limits",
        // Two calls from the read: Ocr::new -> Ocr::with_limits -> temp_dir().
        "Ocr::new",
    ] {
        assert!(
            shown.iter().any(|r| r == known),
            "env_readers misses {known}: {shown:?}"
        );
    }
    // A helper may read the test root: what reads only that is not a reader.
    for allowed in ["paths::test_root", "run::system_tool"] {
        assert!(
            !shown.iter().any(|r| r == allowed),
            "{allowed} reads only the test root: {shown:?}"
        );
    }
    let sources = admin_sources();
    assert!(
        sources
            .iter()
            .any(|(rel, _)| rel == "ai-dlp/src/admin/mod.rs"),
        "no admin sources found"
    );
    let problems: Vec<String> = sources
        .iter()
        .flat_map(|(rel, source)| admin_env_problems(rel, source, &readers))
        .collect();
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // The check itself catches each way a helper could read the environment.
    let tail = "fn ok() {}\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n";
    for bad in [
        "let p = crate::env::var(\"AI_DLP_ALLOW\");",
        "let p = std::env::var_os(\"X\");",
        "let p = env::var(\"X\");",
        "use crate::env::var as v; let p = v(\"X\");",
        "let p = crate::paths::UserPaths::from_process_env().allow;",
        "let p = libc::getenv(c);",
        "let p = paths::check_test_root(&crate::env::var); let q = crate::env::var(\"X\");",
        // One call away, outside admin/.
        "let sudo = crate::run::which_on_path(\"sudo\");",
        "let sudo = crate::run::which(\"sudo\", None);",
        "let f = crate::run::which_on_path; f(\"sudo\");",
        "let home = crate::py::expanduser(\"~/x\");",
        "let s = crate::elevate::elevate(&a, None, Tty::Stdin);",
        "let c = proxy::config::Config::from_env();",
        "let r = crate::paths::test_root_from(&|n| std::env::var_os(n));",
        // A `//` inside a string does not hide the rest of the line.
        "let u = \"file://x\"; let p = crate::env::var(\"X\");",
        "let u = r#\"a//b\"#; let p = crate::env::var(\"X\");",
        // Renamed.
        "use crate::env as e; let f = e::var; f(\"X\");",
        "use crate::{env as e};",
        // Code after the tests module.
        &format!("{tail}fn after() {{ let x = 1; }}\n"),
        // A block comment does not end the line's check early.
        "/* note */ let p = crate::env::var(\"X\");",
        // A raw byte string ends at its first quote: its `\"` does not hide the rest.
        "let u = br\"x\\\"; let p = crate::env::var(\"X\");",
        "let u = br#\"x\\\"#; let p = crate::env::var(\"X\");",
    ] {
        assert!(
            !admin_env_problems("x.rs", bad, &readers).is_empty(),
            "the admin check misses: {bad}"
        );
    }
    for fine in [
        "if let Err(why) = paths::check_test_root(&crate::env::var) {",
        "crate::env::drop_unsafe_variables();",
        "crate::env::report_reads();",
        "AdminPaths::under(paths::test_root().as_deref())",
        "// UserPaths are the user commands', never read here",
        "/// elevate: never called from a helper",
        "let msg = \"which elevate expanduser env::var\";",
        "let c = '\"'; let d = '\\''; let e = 'x';",
        tail,
    ] {
        assert!(
            admin_env_problems("x.rs", fine, &readers).is_empty(),
            "the admin check refuses: {fine}: {:?}",
            admin_env_problems("x.rs", fine, &readers)
        );
    }
}
