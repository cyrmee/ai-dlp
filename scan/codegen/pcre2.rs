//! The PCRE2 build settings this crate needs, checked by build.rs before anything is built.
//!
//! scan/.cargo/config.toml's `[env]` sets them: PCRE2_SYS_STATIC=1 and, in the C flags
//! pcre2-sys's C build (the cc crate) reads, `-D` settings such as LINK_SIZE=4. Cargo reads
//! a .cargo/config.toml only from the folder it runs in and the folders above it, never from
//! a dependency's, so a crate that depends on scan (a path dependency) builds PCRE2 with the
//! defaults unless its own .cargo/config.toml has the same `[env]`. With the defaults, large
//! value matchers fail to compile and every scan that needs one is declined. build.rs turns
//! that into a build error that says what to do.
//!
//! The required `-D` settings are read from scan/.cargo/config.toml itself, so they are
//! written in one place.

/// Set to 1, pcre2-sys builds PCRE2 from the sources it ships and links it statically.
pub const STATIC_VAR: &str = "PCRE2_SYS_STATIC";

/// The `-D` settings (NAME, VALUE) of the `HOST_CFLAGS = "..."` line of a
/// .cargo/config.toml's text. Its `TARGET_CFLAGS` line must be the same.
pub fn required_defines(config: &str) -> Result<Vec<(String, String)>, String> {
    let value_of = |key: &str| -> Result<&str, String> {
        let prefix = format!("{key} = \"");
        let found: Vec<&str> = config
            .lines()
            .filter_map(|line| line.trim().strip_prefix(prefix.as_str())?.strip_suffix('"'))
            .collect();
        match found[..] {
            [value] => Ok(value),
            _ => Err(format!(
                "{} lines `{key} = \"...\"`, there must be exactly one",
                found.len()
            )),
        }
    };
    let (host, target) = (value_of("HOST_CFLAGS")?, value_of("TARGET_CFLAGS")?);
    if host != target {
        return Err("HOST_CFLAGS and TARGET_CFLAGS differ".to_string());
    }
    let defines: Vec<(String, String)> = defines(host).into_iter().collect();
    if !defines.iter().any(|(name, _)| name == "LINK_SIZE") {
        return Err("HOST_CFLAGS sets no LINK_SIZE".to_string());
    }
    Ok(defines)
}

/// The env vars cc reads the C flags from, in the order it adds them (a later `-D` of a name
/// wins): CFLAGS, then HOST_CFLAGS (a native build) or TARGET_CFLAGS (a cross build), then
/// CFLAGS_<target, with `-` and `.` as `_`>, then CFLAGS_<target>. As cc 1.x's envflags().
pub fn cflags_vars(target: &str, host: &str) -> Vec<String> {
    let kind = if target == host { "HOST" } else { "TARGET" };
    let target_u = target.replace(['-', '.'], "_");
    vec![
        "CFLAGS".to_string(),
        format!("{kind}_CFLAGS"),
        format!("CFLAGS_{target_u}"),
        format!("CFLAGS_{target}"),
    ]
}

/// The macros a C compiler run with these flags starts with: `-DNAME=VALUE`, `-D NAME=VALUE`,
/// `-DNAME` (VALUE 1) and `-UNAME`, the last one for a name winning. Flags are split on
/// whitespace, as cc does unless told the flags are shell-escaped.
fn defines(flags: &str) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    let mut words = flags.split_ascii_whitespace();
    while let Some(word) = words.next() {
        let (op, rest) = if let Some(rest) = word.strip_prefix("-D") {
            ('D', rest)
        } else if let Some(rest) = word.strip_prefix("-U") {
            ('U', rest)
        } else {
            continue;
        };
        let rest = if rest.is_empty() {
            words.next().unwrap_or_default()
        } else {
            rest
        };
        let (name, value) = rest.split_once('=').unwrap_or((rest, "1"));
        if op == 'D' {
            out.insert(name.to_string(), value.to_string());
        } else {
            out.remove(name);
        }
    }
    out
}

/// Ok when PCRE2_SYS_STATIC is 1 and the C flags cc would give pcre2-sys (see cflags_vars)
/// define each required setting to its value; otherwise what is wrong and how to fix it.
pub fn check(
    env: impl Fn(&str) -> Option<String>,
    target: &str,
    host: &str,
    required: &[(String, String)],
) -> Result<(), String> {
    let vars = cflags_vars(target, host);
    let flags: Vec<String> = vars.iter().filter_map(|v| env(v)).collect();
    let have = defines(&flags.join(" "));
    let mut wrong = Vec::new();
    match env(STATIC_VAR).as_deref() {
        Some("1") => {}
        other => wrong.push(format!("{STATIC_VAR} is {other:?}, not \"1\"")),
    }
    for (name, value) in required {
        match have.get(name) {
            Some(v) if v == value => {}
            Some(v) => wrong.push(format!("the C flags define {name} as {v}, not {value}")),
            None => wrong.push(format!(
                "the C flags do not define {name} (it must be {value})"
            )),
        }
    }
    if wrong.is_empty() {
        return Ok(());
    }
    Err(format!(
        "aidlp-scan needs PCRE2 built from source with its settings, and this build does not \
         have them:\n  - {}\nscan/.cargo/config.toml's [env] sets them, but cargo reads a \
         .cargo/config.toml only from where it runs and the folders above, never from a \
         dependency's. A crate that depends on aidlp-scan must copy that [env] table into its \
         own .cargo/config.toml (copy the file's bytes, do not retype them). If you set any \
         of {} yourself, add the settings to it.",
        wrong.join("\n  - "),
        vars.join(", ")
    ))
}
