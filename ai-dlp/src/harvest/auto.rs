//! What is collected without a folder being listed: the env files anywhere in the home folder,
//! and the files in which common tools keep their logins.
//!
//! - It runs as the user, like the rest of the scan, and stays on the home folder's own disk.
//! - The AI tools' own logins (~/.claude, ~/.codex, ~/.gemini) are not read: they send them to
//!   their service to renew them, in a body, and a redacted one would log the user out.
//! - A value must have [`MIN_CHARS`] characters: nobody chose these files, and `test1` hidden in
//!   every conversation does more harm than good.
//! - `ai-dlp harvest auto off` writes [`OFF_LINE`] in harvest.conf: a comment to older versions.

use super::{Found, Gap, Gaps, PATTERNS, SKIP_DIRS, found as found_in, kept, strip};
use aidlp_scan::pyre::Rx;
use aidlp_scan::text::{decode_surrogateescape, py_len};
use proxy::pytext::{py_splitlines, py_splitlines_str};
use std::collections::VecDeque;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// The line of harvest.conf that turns this off.
pub const OFF_LINE: &str = "#auto: off";

/// Whether harvest.conf's text `list` leaves this on.
pub fn is_on(list: &str) -> bool {
    !py_splitlines_str(list)
        .into_iter()
        .any(|line| line.trim() == OFF_LINE)
}

const MIN_CHARS: usize = 6;
const MAX_DEPTH: usize = 8;
const MAX_FILES: usize = 5_000;

/// Where tools keep logins and settings, below the home folder. (.pgpass and .netrc are always
/// read.)
const LOGINS: &[&str] = &[
    ".aws/credentials",
    ".aws/config",
    ".azure/config",
    ".bash_profile",
    ".bashrc",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".config/containers/auth.json",
    ".config/fish/config.fish",
    ".config/gcloud/application_default_credentials.json",
    ".config/gh/hosts.yml",
    ".config/git/credentials",
    ".config/glab-cli/config.yml",
    ".config/hub",
    ".config/pip/pip.conf",
    ".config/rclone/rclone.conf",
    ".docker/config.json",
    ".git-credentials",
    ".gradle/gradle.properties",
    ".kube/config",
    ".m2/settings.xml",
    ".my.cnf",
    ".npmrc",
    ".profile",
    ".pypirc",
    ".s3cfg",
    ".terraform.d/credentials.tfrc.json",
    ".yarnrc.yml",
    ".zprofile",
    ".zshenv",
    ".zshrc",
    // Windows' places for the same.
    #[cfg(windows)]
    "AppData/Roaming/postgresql/pgpass.conf",
    #[cfg(windows)]
    "AppData/Roaming/GitHub CLI/hosts.yml",
    #[cfg(windows)]
    "AppData/Roaming/gcloud/application_default_credentials.json",
    #[cfg(windows)]
    "AppData/Roaming/rclone/rclone.conf",
    #[cfg(windows)]
    "AppData/Roaming/pip/pip.ini",
];

/// Other people's code, besides [`SKIP_DIRS`].
const NOT_MINE: &[&str] = &["Sdk", "snap", "miniconda3", "anaconda3", "AppData"];

struct AutoPatterns {
    files: Rx,
    npm: Rx,
    fish: Rx,
    maven: Rx,
    kube: Rx,
    docker: Rx,
}

static AUTO: LazyLock<AutoPatterns> = LazyLock::new(|| {
    let rx = |pattern: &str| Rx::text(pattern).expect("a fixed pattern");
    AutoPatterns {
        files: rx(
            r"^(\.env(\.[A-Za-z0-9_-]+)*|\.envrc|.+\.env|(docker-)?compose[A-Za-z0-9_.-]*\.ya?ml)$",
        ),
        // //registry.npmjs.org/:_authToken=...
        npm: rx(r"^\s*(?:\S*:)?_(?:authToken|auth|password)\s*=\s*[\x22']?([^\s\x22']+)"),
        // set -gx NAME value
        fish: rx(r"^\s*set\s+(?:-\S+\s+)*([A-Za-z0-9_]{1,120})\s+(\S.*)$"),
        maven: rx(r"<(?:password|passphrase)>\s*([^<\s]+)\s*</"),
        kube: rx(r"^\s*client-key-data:\s*(\S+)"),
        docker: rx(r#""auth"\s*:\s*"([A-Za-z0-9+/=]+)""#),
    }
});

/// Whether this account may not read `path`: it is another's.
pub(super) fn closed(path: &Path) -> bool {
    std::fs::File::open(path).is_err_and(|e| is_anothers(&e))
}

/// macOS keeps some of the user's own folders (Documents, Desktop) from programs without "Full
/// Disk Access", and says so with another number: those are not another account's, and what was
/// found there before must not be dropped.
fn is_anothers(e: &std::io::Error) -> bool {
    let kept_by_macos = cfg!(target_os = "macos") && e.raw_os_error() == Some(1) // EPERM
   ;
    e.kind() == ErrorKind::PermissionDenied && !kept_by_macos
}

/// The files to read, the tools' logins first (each with its name in [`LOGINS`], whatever it is a
/// link to), then the env files, nearest first. At most `entries` more folder entries are looked
/// at. What was not looked at is a gap, but for folders of other accounts.
pub(super) fn files(
    home: &Path,
    entries: &mut usize,
    gaps: &mut Gaps,
) -> Vec<(PathBuf, Option<String>)> {
    let mut out = Vec::new();
    let mut add_login = |name: String, gaps: &mut Gaps| {
        let path = home.join(&name);
        // Often a link into a folder of dotfiles.
        match std::fs::canonicalize(&path) {
            Ok(real) => out.push((real, Some(name))),
            Err(e) => failed(&e, Gap::File, &path, gaps),
        }
    };
    for name in LOGINS {
        add_login((*name).to_string(), gaps);
    }
    let environment = home.join(".config/environment.d");
    match std::fs::read_dir(&environment) {
        Ok(found) => {
            for entry in found.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(".conf") {
                    add_login(format!(".config/environment.d/{name}"), gaps);
                }
            }
        }
        Err(e) => failed(&e, Gap::Folder, &environment, gaps),
    }
    let disk = match std::fs::metadata(home) {
        Ok(meta) => crate::os::disk(&meta),
        Err(_) => {
            gaps.at(Gap::Folder, home);
            return out;
        }
    };
    let most = out.len() + MAX_FILES;
    let mut todo = VecDeque::from([(home.to_path_buf(), 0)]);
    while let Some((dir, depth)) = todo.pop_front() {
        let found = match std::fs::read_dir(&dir) {
            Ok(found) => found,
            Err(e) => {
                failed(&e, Gap::Folder, &dir, gaps);
                continue;
            }
        };
        for entry in found {
            if *entries == 0 || out.len() >= most {
                gaps.at(Gap::Walk, &dir);
                return out;
            }
            *entries -= 1;
            let (entry, kind) = match entry.and_then(|e| e.file_type().map(|kind| (e, kind))) {
                Ok(both) => both,
                Err(e) => {
                    failed(&e, Gap::Folder, &dir, gaps);
                    continue;
                }
            };
            let name = entry.file_name();
            if kind.is_dir() {
                let skip = name.as_encoded_bytes().starts_with(b".")
                    || SKIP_DIRS.iter().chain(NOT_MINE).any(|skip| name == *skip)
                    || (name == "mod" && dir.ends_with("pkg"));
                if depth < MAX_DEPTH
                    && !skip
                    && entry.metadata().is_ok_and(|m| crate::os::disk(&m) == disk)
                {
                    todo.push_back((entry.path(), depth + 1));
                }
            } else if kind.is_file() {
                let name = decode_surrogateescape(name.as_encoded_bytes());
                if found_in(&AUTO.files, &name) && !found_in(&PATTERNS.skip_files, &name) {
                    out.push((entry.path(), None));
                }
            }
        }
    }
    out
}

/// A failure is a gap, unless there is nothing there, or it is another account's.
fn failed(e: &std::io::Error, gap: Gap, path: &Path, gaps: &mut Gaps) {
    if !super::gone(e) && !is_anothers(e) {
        gaps.at(gap, path);
    }
}

/// The values in a file's text. `login`: its name in [`LOGINS`]; `name`: its own.
pub(super) fn values(login: Option<&str>, name: &[u8], text: &[u8]) -> Vec<Vec<u8>> {
    let known_as = login.map(|l| match l.rsplit('/').next().unwrap_or(l) {
        "pgpass.conf" => b".pgpass",
        name => name.as_bytes(),
    });
    let mut values = super::harvest_text(known_as.unwrap_or(name), text);
    let mut own = Found::default();
    let decoded = decode_surrogateescape(text);
    let group = |rx: &Rx, n: usize, line: &[u8]| {
        let m = rx.match_at(line, 0).ok().flatten()?;
        m.get(n).map(|(a, b)| line[a..b].to_vec())
    };
    let is = |file: &str| login == Some(file);
    if is(".docker/config.json") || is(".config/containers/auth.json") {
        for auth in super::groups(&AUTO.docker, &decoded) {
            own.insert(auth.to_vec());
            // user:password
            if let Some(login) = aidlp_scan::extract::b64_text(auth)
                && let Some(at) = login.iter().position(|&b| b == b':')
            {
                own.insert(login[at + 1..].to_vec());
            }
        }
    } else if is(".m2/settings.xml") {
        own.extend(super::groups(&AUTO.maven, &decoded).map(<[u8]>::to_vec));
    } else {
        let (npm, fish, kube) = (
            is(".npmrc"),
            is(".config/fish/config.fish"),
            is(".kube/config"),
        );
        for line in py_splitlines(&decoded) {
            if npm {
                own.extend(group(&AUTO.npm, 1, line).into_iter());
            } else if kube {
                own.extend(group(&AUTO.kube, 1, line).into_iter());
            } else if fish
                && let Some(key) = group(&AUTO.fish, 1, line)
                && let Some(value) = group(&AUTO.fish, 2, line)
            {
                let value = super::clean_value(strip(&value).0);
                if !value.contains(&b' ') && super::names_a_secret(&key, b"") {
                    own.insert(value.to_vec());
                }
            }
        }
    }
    values.extend(kept(&own));
    values.retain(|v| py_len(&decode_surrogateescape(v)) >= MIN_CHARS);
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A made-up value; nothing in this file is one.
    fn fake(n: usize) -> String {
        format!("Zq{n}{}{}", "vR8m", n * 7919 + 100_003)
    }

    fn put(home: &Path, file: &str, text: String) {
        let path = home.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn collected(home: &Path, auto: bool) -> Vec<String> {
        let harvest = crate::harvest::harvest_folders(&[], home, auto);
        assert!(harvest.gaps.is_empty());
        let text = |v: &Vec<u8>| String::from_utf8(v.clone()).unwrap();
        harvest.values.iter().map(text).collect()
    }

    #[test]
    fn env_files_and_logins_are_found_by_themselves() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let p = ["pass", "word"].concat();
        let login = aidlp_scan_base64(&format!("bob:{}", fake(1)));
        let key = "LS0tLS1C".repeat(9) + &fake(2);
        for (n, (file, text)) in [
            (
                ".docker/config.json",
                format!("{{\"auths\": {{\"r.example\": {{\"auth\": \"{login}\"}}}}}}"),
            ),
            (
                ".kube/config",
                format!(
                    "users:\n- name: a\n  user:\n    client-key-data: {key}\n    token: {}\n",
                    fake(3)
                ),
            ),
            (
                ".npmrc",
                format!("//registry.example/:_authToken={}\n", fake(4)),
            ),
            (
                ".config/fish/config.fish",
                format!("set -gx API_TOKEN {}\nset -gx EDITOR vim-9.1x\n", fake(5)),
            ),
            (
                ".m2/settings.xml",
                format!("<server><{p}>{}</{p}></server>", fake(6)),
            ),
            (
                ".bashrc",
                format!(
                    "export DB_{}='{}'\nexport PATH=/usr/bin:/x9y8z7\n",
                    p.to_uppercase(),
                    fake(7)
                ),
            ),
            (
                ".git-credentials",
                format!("https://bob:{}@git.example\n", fake(8)),
            ),
            (
                ".config/environment.d/x.conf",
                format!("MY_SECRET={}\n", fake(9)),
            ),
            (
                ".aws/credentials",
                format!(
                    "[default]\naws_access_key_id = {}\naws_secret_access_key = {}\n",
                    fake(90),
                    fake(10)
                ),
            ),
            (
                "a/b/c/.env.production.local",
                format!("API_KEY={}\n", fake(11)),
            ),
            ("work/prod.env", format!("APP_SECRET={}\n", fake(12))),
            (
                "work/docker-compose.yml",
                format!(
                    "services:\n  db:\n    environment:\n      DB_{}: {}\n",
                    p.to_uppercase(),
                    fake(13)
                ),
            ),
            // Not read: an AI tool's own login, examples, others' code, what is not an env file.
            (
                ".claude/.credentials.json",
                format!("{{\"accessToken\": \"{}\"}}", fake(91)),
            ),
            ("work/.env.example", format!("API_KEY={}\n", fake(92))),
            (
                "work/node_modules/x/.env",
                format!("API_KEY={}\n", fake(93)),
            ),
            ("go/pkg/mod/x/.env", format!("API_KEY={}\n", fake(94))),
            ("work/notes.txt", format!("API_KEY={}\n", fake(95))),
            // Too short, and a variable.
            (
                "short/.env",
                "API_KEY=ab1c\nDB_SECRET=${OTHER}\n".to_string(),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(n < 99);
            put(home, file, text);
        }
        let got = collected(home, true);
        for n in 1..=13 {
            let value = if n == 2 { key.clone() } else { fake(n) };
            assert!(got.contains(&value), "{n}");
        }
        assert!(got.contains(&login));
        assert_eq!(got.len(), 14, "nothing else");
        assert!(collected(home, false).is_empty());
    }

    /// `base64` of the CA module's, which is this crate's.
    fn aidlp_scan_base64(text: &str) -> String {
        crate::ca::base64(text.as_bytes())
    }

    #[test]
    fn the_setting() {
        assert!(is_on("# Folders\n~/x\n"));
        assert!(!is_on("~/x\n#auto: off\n"));
        assert!(super::super::listed_folders(OFF_LINE).unwrap().is_empty());
    }

    #[cfg(unix)]
    /// A linked login file is read in its own format, one of a listed folder too; a file over the
    /// size limit and a walk cut short are gaps.
    #[test]
    fn links_listed_folders_and_gaps() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let text = format!("//registry.example/:_authToken={}\n", fake(1));
        put(home, "dotfiles/npm-settings", text);
        std::os::unix::fs::symlink("dotfiles/npm-settings", home.join(".npmrc")).unwrap();
        assert_eq!(collected(home, true), [fake(1)]);

        let auth = aidlp_scan_base64(&format!("bob:{}", fake(2)));
        let text = format!("{{\"auths\": {{\"r\": {{\"auth\": \"{auth}\"}}}}}}");
        put(home, ".docker/config.json", text);
        let folders = [home.join(".docker")];
        let harvest = crate::harvest::harvest_folders(&folders, home, true);
        assert!(harvest.values.contains(&auth.into_bytes()));
        assert!(harvest.values.contains(&fake(2).into_bytes()));

        put(home, "big/.env", "#".repeat((256 << 10) + 1));
        let gaps = crate::harvest::harvest_folders(&[], home, true).gaps;
        assert_eq!(gaps.into_iter().collect::<Vec<_>>(), [Gap::Size]);
        let mut gaps = Gaps::default();
        files(home, &mut 1, &mut gaps);
        assert!(gaps.kinds.contains(&Gap::Walk));
    }

    #[cfg(unix)]
    #[test]
    fn what_cannot_be_read_is_no_gap() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), "closed/.env", format!("API_KEY={}\n", fake(1)));
        let closed = dir.path().join("closed");
        let mode =
            |m| std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o000);
        collected(dir.path(), true);
        mode(0o700);
        assert_eq!(collected(dir.path(), true), [fake(1)]);
    }
}
