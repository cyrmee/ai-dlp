//! build.rs's check of the PCRE2 build settings (codegen/pcre2.rs): it reads them from
//! scan/.cargo/config.toml and refuses a build whose C flags, as cc gives them to pcre2-sys,
//! do not carry them.

#[path = "../codegen/pcre2.rs"]
mod pcre2;

use std::collections::HashMap;

const T: &str = "x86_64-unknown-linux-gnu";
const CROSS: &str = "aarch64-unknown-linux-gnu";

/// Settings for these tests (not the config's values).
fn required() -> Vec<(String, String)> {
    [("LINK_SIZE", "4"), ("PARENS_NEST_LIMIT", "777")]
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .into()
}

fn check(target: &str, vars: &[(&str, &str)]) -> Result<(), String> {
    let env: HashMap<String, String> = vars
        .iter()
        .map(|&(k, v)| (k.to_string(), v.to_string()))
        .collect();
    pcre2::check(|k| env.get(k).cloned(), target, T, &required())
}

const GOOD: &str = "-DLINK_SIZE=4 -DPARENS_NEST_LIMIT=777";

#[test]
fn the_config_sets_what_the_check_needs() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/.cargo/config.toml");
    let text = std::fs::read_to_string(path).unwrap();
    let defines = pcre2::required_defines(&text).unwrap();
    let names: Vec<&str> = defines.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["LINK_SIZE", "PARENS_NEST_LIMIT"]);
    assert_eq!(defines[0].1, "4");
    assert!(
        defines[1].1.parse::<u32>().unwrap() > 250,
        "above PCRE2's default"
    );
    // This build ran with them (build.rs checked the same thing).
    assert!(text.lines().any(|l| l == "PCRE2_SYS_STATIC = \"1\""));
}

#[test]
fn a_config_without_the_lines_is_an_error() {
    assert!(pcre2::required_defines("").is_err());
    let host_only = "HOST_CFLAGS = \"-DLINK_SIZE=4\"\n";
    assert!(pcre2::required_defines(host_only).is_err());
    let differ = "HOST_CFLAGS = \"-DLINK_SIZE=4\"\nTARGET_CFLAGS = \"-DLINK_SIZE=2\"\n";
    assert!(pcre2::required_defines(differ).is_err());
    let no_link_size = "HOST_CFLAGS = \"-DX=1\"\nTARGET_CFLAGS = \"-DX=1\"\n";
    assert!(pcre2::required_defines(no_link_size).is_err());
    let ok =
        "# c\nHOST_CFLAGS = \"-DLINK_SIZE=4 -DX=9\"\nTARGET_CFLAGS = \"-DLINK_SIZE=4 -DX=9\"\n";
    let want = [("LINK_SIZE", "4"), ("X", "9")].map(|(n, v)| (n.to_string(), v.to_string()));
    assert_eq!(pcre2::required_defines(ok).unwrap(), want);
}

#[test]
fn native_build_with_the_settings_passes() {
    check(T, &[("PCRE2_SYS_STATIC", "1"), ("HOST_CFLAGS", GOOD)]).unwrap();
    // Other flags around them, and CFLAGS (which cc adds first) too.
    check(
        T,
        &[
            ("PCRE2_SYS_STATIC", "1"),
            ("CFLAGS", "-O2 -march=x86-64 -DLINK_SIZE=2"),
            (
                "HOST_CFLAGS",
                "-g -D LINK_SIZE=4 -DPARENS_NEST_LIMIT=777 -Wall",
            ),
        ],
    )
    .unwrap();
}

#[test]
fn a_build_without_the_settings_fails_and_says_why() {
    let e = check(T, &[]).unwrap_err();
    assert!(e.contains("PCRE2_SYS_STATIC is None"), "{e}");
    assert!(e.contains("do not define LINK_SIZE"), "{e}");
    assert!(e.contains("do not define PARENS_NEST_LIMIT"), "{e}");
    assert!(e.contains(".cargo/config.toml"), "{e}");
    let e = check(T, &[("PCRE2_SYS_STATIC", "0"), ("HOST_CFLAGS", GOOD)]).unwrap_err();
    assert!(e.contains("PCRE2_SYS_STATIC is Some(\"0\")"), "{e}");
    let e = check(
        T,
        &[("PCRE2_SYS_STATIC", "1"), ("HOST_CFLAGS", "-DLINK_SIZE=4")],
    )
    .unwrap_err();
    assert!(
        e.contains("do not define PARENS_NEST_LIMIT (it must be 777)"),
        "{e}"
    );
}

#[test]
fn a_later_flag_wins_as_with_cc() {
    // CFLAGS_<target> comes after HOST_CFLAGS.
    let e = check(
        T,
        &[
            ("PCRE2_SYS_STATIC", "1"),
            ("HOST_CFLAGS", GOOD),
            ("CFLAGS_x86_64_unknown_linux_gnu", "-DLINK_SIZE=2"),
        ],
    )
    .unwrap_err();
    assert!(e.contains("define LINK_SIZE as 2, not 4"), "{e}");
    let e = check(
        T,
        &[
            ("PCRE2_SYS_STATIC", "1"),
            ("HOST_CFLAGS", GOOD),
            ("CFLAGS_x86_64-unknown-linux-gnu", "-ULINK_SIZE"),
        ],
    )
    .unwrap_err();
    assert!(e.contains("do not define LINK_SIZE"), "{e}");
    // CFLAGS comes first, so HOST_CFLAGS overrides it.
    check(
        T,
        &[
            ("PCRE2_SYS_STATIC", "1"),
            ("CFLAGS", "-DLINK_SIZE=2 -DPARENS_NEST_LIMIT=250"),
            ("HOST_CFLAGS", GOOD),
        ],
    )
    .unwrap();
}

#[test]
fn a_cross_build_reads_target_cflags() {
    check(CROSS, &[("PCRE2_SYS_STATIC", "1"), ("TARGET_CFLAGS", GOOD)]).unwrap();
    let e = check(CROSS, &[("PCRE2_SYS_STATIC", "1"), ("HOST_CFLAGS", GOOD)]).unwrap_err();
    assert!(e.contains("TARGET_CFLAGS"), "{e}");
}
