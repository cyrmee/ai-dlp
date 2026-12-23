//! Values that are source code or a placeholder by their shape, not a password: a type
//! (`Name<Type>`), a path (`module::NAME`), a reference, a call, `<<name>>`, `{name}`.
//! 0.6.0 took them for passwords wherever a name like `token` stood before them (`token:
//! Name<Type>`), and a value once found is learned: the type was then hidden in everything
//! the account sent, and every screenshot showing it was removed.
//!
//! Only the two rules that go by a setting's name are held back ([`is_code`]); a listed value,
//! a value of another rule and a random-looking one are never looked at here. When in doubt a
//! value is no code: digits are taken only where code has them.

use super::loose::token_like;
use crate::extract::ScanError;
use crate::pyre::Rx;
use std::sync::OnceLock;

/// The names in a type: no digits but in the primitive types (`u8`, `f32`), so that
/// `Winter<2024>` is none.
const TYPE_PART: &str =
    r"(?:[uif](?:8|16|32|64|128)\b|__[A-Z]\w?|[A-Za-z_]+(?![0-9])|[&\[\]<>:;,!*'() .=])";

/// Code whatever the rule: it holds the syntax of code, which a plain word does not.
fn syntax() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| {
        let alternatives = [
            // Name<Type>, &mut a::Name<'a, Type>, Name<Type (cut at a space)
            format!(r"[&*:]*(?:(?:mut|dyn) )?(?:[A-Za-z_]\w*::)*_*[A-Z][A-Za-z_]*<{TYPE_PART}*"),
            // &[u8], [Type; N], *const
            format!(r"[&*]*\[{TYPE_PART}+(?:; ?\w+)?\]"),
            // module::Name, ::module::NAME, Name::new
            r"[&*:]*[A-Za-z_]\w*(?:::[A-Za-z_]\w*)+(?:::)?!?".into(),
            // Token![struct, &text[a..b]
            r"[A-Za-z_]+!\[(?:[^0-9].*)?".into(),
            r"[&*]?[A-Za-z_]\w*\[(?:[A-Za-z_]\w*|\d+)?\.\.=?(?:[A-Za-z_]\w*|\d+)?\]?".into(),
            // self.0.as_ref(), a?.b, a.b()?.c
            r"[&*]*[A-Za-z_]\w*(?:\??\.\w+(?:\(\))?)*(?:\?\.[A-Za-z_]\w*|\.\w+\(\))\??".into(),
            // module::get(name).value(), a.b(c)?
            r"[&*:]*[A-Za-z_]\w*(?:(?:\.|::)[A-Za-z_]\w*)+\(\S*\)\??".into(),
            // &Name, (with its comma: an argument)
            r"&[A-Za-z_]+(?=,)".into(),
            // <<name>>, <name>, <user:name>@host, {name}, ${NAME}
            r"(?:\\{1,2}[nrt]?)?/?<{1,2}[A-Za-z][A-Za-z_:.\-]*>{1,2}(?:@[A-Za-z][A-Za-z0-9.\-]*(?:/[A-Za-z0-9_.\-/]*)?)?".into(),
            r"[:/]*\$?\{[A-Za-z_][A-Za-z_.]*\}(?:&[A-Za-z_]+=[A-Za-z_]*)*".into(),
        ];
        // What a cut-out line leaves at the end.
        let pattern = format!(r"^(?:{})[\\\]),;:]*$", alternatives.join("|"));
        Rx::text(&pattern).expect("the pattern compiles")
    })
}

/// Words alone, with a mark of code, Markdown or a path around them. gitleaks' own rule takes
/// a plain word for a password (`password: correcthorse`); the loose patterns never do.
fn words() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| {
        let alternatives = [
            // &name, *name, :Name, +name+
            r"[&*:+][A-Za-z_\-]+[+>]?",
            // <name, {name (cut at a space)
            r"<{1,2}[A-Za-z][A-Za-z_:\-]*",
            r":?\{[A-Za-z_][A-Za-z_.]*",
            // **word**, word`., word):
            r"[*_`~\u00ab]*[A-Za-z][A-Za-z_\-]*[*`~\u00bb\u2026)\].:]+",
            r"\u00ab[A-Za-z][A-Za-z_\-]*",
            // AES/Gcm-Name
            r"[A-Za-z]+(?:/[A-Za-z][A-Za-z_\-]*)+",
        ];
        let pattern = format!(r"^(?:{})[\\,;]*$", alternatives.join("|"));
        Rx::text(&pattern).expect("the pattern compiles")
    })
}

/// A path with what stands after one in code: `/run/x:ro`, `/usr/bin\n`, `/home/me/…`.
fn path() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| {
        Rx::text(
            r"^(?:~|\.{1,2})?((?:/[A-Za-z0-9_.\-]+)+)/?(?::(?:ro|rw|z|Z)|[:$\\\u2026]|\\[nrt][A-Za-z_]*)$",
        )
        .expect("the pattern compiles")
    })
}

/// `password.rs:12:…` in the output of grep or a compiler: the setting's name is a file's.
pub(super) fn is_line_number(name: &[u8], value: &[u8]) -> Result<bool, ScanError> {
    static F: OnceLock<Rx> = OnceLock::new();
    static N: OnceLock<Rx> = OnceLock::new();
    let file = F.get_or_init(|| {
        Rx::text(
            r"\.(?:rs|py|js|mjs|ts|tsx|jsx|go|java|kt|rb|php|c|cc|cpp|h|hpp|cs|swift|lua|vue|sh|bash|sql|md|txt|toml|ya?ml|json|xml|html|css|conf|cfg|ini|nft|service|lock|log)$",
        )
        .expect("the pattern compiles")
    });
    let number = N.get_or_init(|| {
        Rx::text(r"^~?\d{1,6}(?:-\d{1,6}[).,;:]*$|[:)].*$)").expect("the pattern compiles")
    });
    Ok(number.match_at(value, 0)?.is_some() && file.search_at(name, 0)?.is_some())
}

/// Whether `value`, found by `rule`, is code or a placeholder. Only for the rules that go by a
/// setting's name (`password-like`, `password-assignment`); false for any other.
pub fn is_code(rule: &str, value: &[u8]) -> Result<bool, ScanError> {
    let loose = match rule {
        "password-like" => true,
        "password-assignment" => false,
        _ => return Ok(false),
    };
    if value.len() > 400 {
        return Ok(false);
    }
    if syntax().match_at(value, 0)?.is_some() {
        return Ok(true);
    }
    if !loose {
        return Ok(false);
    }
    if words().match_at(value, 0)?.is_some() {
        return Ok(true);
    }
    if let Some(m) = path().match_at(value, 0)? {
        let (a, b) = m.get(1).unwrap_or((0, value.len()));
        for part in value[a..b].split(|&c| c == b'/') {
            if !part.is_empty() && token_like(part)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOTH: [&str; 2] = ["password-like", "password-assignment"];

    #[test]
    fn code_is_no_password() {
        for v in [
            "Vec<u8>",
            "Vec<u8>,",
            "&[u8],",
            "&[u8]",
            "[u8; 32]",
            "Option<&[u8]>",
            "Vec<usize",
            "&Name,",
            "std::env::var(name).unwrap()",
            "cfg.auth.get(key)?,",
            "\\n<user:access_token>",
            "HashMap<String,",
            "Secret<String>",
            "Result<Vec<u8>,",
            "__Visitor<__D>",
            "Option<Token![:]>",
            "syn::Token",
            "::windows_sys::core::PCWSTR",
            "alloc::vec::Vec::",
            "Token![struct",
            "&text[a..b];",
            "text[..12]",
            "self.0.as_ref(),",
            "opts?.token",
            "conn.password()?",
            "<<secret_name>>",
            "<user:token>@github.com/me/repo.git",
            "<token>\\",
            "{token}",
            "{token}\\",
            "${API_KEY}\\",
            "{key}&name=value",
        ] {
            for rule in BOTH {
                assert!(is_code(rule, v.as_bytes()).unwrap(), "{rule}: {v}");
            }
        }
        for v in [
            "&password",
            "*token",
            ":Name",
            "+set-token+",
            "<token",
            "<<token",
            ":{name",
            "**word**",
            "word**",
            "word`.",
            "Some):",
            "\u{ab}word",
            "AES/Gcm-sha",
            "/run/secrets:ro",
            "/usr/bin\\nexport",
            "/home/me/\u{2026}",
        ] {
            assert!(is_code("password-like", v.as_bytes()).unwrap(), "{v}");
            if !v.starts_with('/') {
                assert!(!is_code("url-password", v.as_bytes()).unwrap(), "{v}");
            }
        }
    }

    /// Passwords people use, and keys: no shape takes one. Built in parts, so that no scanner
    /// takes this file for one that holds them.
    #[test]
    fn passwords_are_no_code() {
        let made = [
            ["hunter", "2"],
            ["Winter", "2024!"],
            ["P@ss", "w0rd"],
            ["Tr0ub4dor", "&3"],
            ["Monkey", "!!"],
            ["let<me>", "in7"],
            ["Winter<", "2024>"],
            ["x7Kq2Vn9", "Rt4L"],
            ["a[b", "]c{1}d"],
            ["{a1", "b2c3}"],
            ["<x9", "K2>"],
            ["[pass", "9]"],
            ["/x7Kq2Vn9Rt4Lw8Zp3", "Hs6Yb1Mc5Dg0Fj7U:"],
            ["aaa:", "bbb9"],
            ["&Winter", "24"],
            ["*S3cret", "*"],
            ["qwerty", "$1"],
            ["Abc!", "[1"],
            ["pa.ss", ".w0rd9!"],
            ["\u{e9}t\u{e9}", "2024"],
            ["::1", "pass"],
            ["Admin", "@123"],
            ["12-", "34567"],
        ];
        for v in made.map(|p| p.concat()) {
            for rule in BOTH {
                assert!(!is_code(rule, v.as_bytes()).unwrap(), "{rule}: {v}");
            }
        }
        // Plain words stay gitleaks' business, however they are written.
        for v in [
            "correcthorse",
            "correct-horse",
            "admin/horse",
            "horse",
            "horse**",
            "&horse",
        ] {
            assert!(
                !is_code("password-assignment", v.as_bytes()).unwrap(),
                "{v}"
            );
        }
        assert!(!is_code("known-secret", b"Vec<u8>").unwrap());
    }

    #[test]
    fn line_numbers_after_a_files_name() {
        let at = |name: &str, v: &str| is_line_number(name.as_bytes(), v.as_bytes()).unwrap();
        assert!(at("src/password.rs", "12:use"));
        assert!(at("token.py", "9:import"));
        assert!(at("api_token.md", "120-145)."));
        assert!(!at("password", "12:use"));
        assert!(!at("db.password", "12-34"));
        assert!(!at("secret.yaml", "123456"));
        assert!(!at("secret.yaml", "12ab:cd"));
    }
}
