//! What ai-dlp 0.6.0 answered. 0.6.0 is not in this branch: each run a test compares with was
//! recorded once, on 2026-12-23, and is played back here: what it printed, its exit code, and
//! the files it made, changed or deleted in the test's folder.
//!
//! [`super::Sandbox::old`] gives the command that stands for the next recorded run of
//! this test and folder; [`super::run`] plays it back. The recordings (`tests/reference/<test
//! file>.bin`) are written with a fixed pattern over them, as they hold made-up keys that
//! scanners would take for real ones.

use super::{Ran, checkout};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

/// Set on the command of a recorded run: `clock` when it ran at [`NOW_MS`], else empty.
pub const VAR: &str = "AIDLP_TEST_REFERENCE";

/// The time of the runs that go by the clock (`ai-dlp stats`): their events are made for it.
pub const NOW_MS: i64 = 1798020060000;

/// Placeholders in a recording for what differs from run to run.
const PLACES: [&[u8]; 4] = [
    b"\x01FOLDER\x01",
    b"\x01CHECKOUT\x01",
    b"\x01TODAY\x01",
    b"\x01VERSION\x01",
];

struct Known {
    /// `<test>/<folder's name>#<n>` of each test folder, and how many runs it had.
    folders: HashMap<PathBuf, (String, usize)>,
    /// How many folders of a name a test made.
    made: HashMap<String, usize>,
}

fn known() -> std::sync::MutexGuard<'static, Known> {
    static KNOWN: OnceLock<Mutex<Known>> = OnceLock::new();
    KNOWN
        .get_or_init(|| {
            Mutex::new(Known {
                folders: HashMap::new(),
                made: HashMap::new(),
            })
        })
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// A new test folder, made in the test's own thread.
pub fn folder_made(root: &Path, name: &str) {
    let test = std::thread::current().name().unwrap_or("-").to_string();
    let mut known = known();
    let n = known.made.entry(format!("{test}/{name}")).or_default();
    *n += 1;
    let key = format!("{test}/{name}#{n}");
    known.folders.insert(root.to_path_buf(), (key, 0));
}

/// Whether `cmd` stands for a recorded run.
pub fn is(cmd: &Command) -> bool {
    cmd.get_envs().any(|(name, _)| name == VAR)
}

/// What the run was given: its arguments, but the old program's, and its stdin. A test that
/// gives something else than was recorded fails. (Ports differ from run to run.)
fn given(cmd: &Command, stdin: Option<&[u8]>, values: &[Vec<u8>; 4]) -> String {
    let mut all = Vec::new();
    for arg in cmd.get_args().map(|a| a.as_encoded_bytes()) {
        all.extend_from_slice(match arg.strip_prefix(b"127.0.0.1:") {
            Some(_) => b"127.0.0.1:PORT",
            None => arg,
        });
        all.push(0);
    }
    all.extend_from_slice(stdin.unwrap_or_default());
    for (place, value) in PLACES.iter().zip(values) {
        all = replace(&all, value, place);
    }
    aidlp_scan::marker::fingerprint(b"reference", &all)
}

fn next_key(root: &Path) -> String {
    let mut known = known();
    let (key, runs) = known.folders.get_mut(root).expect("a test folder");
    *runs += 1;
    format!("{key}/{runs}")
}

fn replace(text: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.windows(from.len()).position(|w| w == from) {
        out.extend_from_slice(&rest[..at]);
        out.extend_from_slice(to);
        rest = &rest[at + from.len()..];
    }
    out.extend_from_slice(rest);
    out
}

/// What the placeholders stand for in this run.
fn values(root: &Path, cmd: &Command) -> [Vec<u8>; 4] {
    let var = cmd
        .get_envs()
        .find(|(name, _)| *name == VAR)
        .and_then(|v| v.1);
    let clock = var.is_some_and(|v| v.as_encoded_bytes().ends_with(b"clock"));
    let now = std::time::SystemTime::now();
    let secs = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let day = x509_parser::time::ASN1Time::from_timestamp(secs as i64).unwrap();
    let day = day.to_datetime().date();
    [
        root.as_os_str().as_encoded_bytes().to_vec(),
        checkout().as_os_str().as_encoded_bytes().to_vec(),
        match clock {
            // Its dates are of that day.
            true => b"\x02".to_vec(),
            false => format!(
                "{:04}-{:02}-{:02}",
                day.year(),
                u8::from(day.month()),
                day.day()
            )
            .into_bytes(),
        },
        aidlp_scan::VERSION.as_bytes().to_vec(),
    ]
}

/// The pattern over a recording (the same function puts it on and takes it off).
fn pattern(data: &mut [u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= (i as u8).wrapping_mul(31).wrapping_add(0x5a);
    }
}

/// The next field of a recording: its length (four bytes, the lowest first), then its bytes.
fn field<'a>(data: &mut &'a [u8]) -> &'a [u8] {
    let (len, rest) = data
        .split_first_chunk::<4>()
        .expect("a recording cut short");
    let (field, rest) = rest.split_at(u32::from_le_bytes(*len) as usize);
    *data = rest;
    field
}

fn recordings() -> &'static HashMap<String, Vec<u8>> {
    static ALL: OnceLock<HashMap<String, Vec<u8>>> = OnceLock::new();
    ALL.get_or_init(|| {
        let file = format!("ai-dlp/tests/reference/{}.bin", env!("CARGO_CRATE_NAME"));
        let mut data = std::fs::read(checkout().join(&file)).unwrap_or_default();
        pattern(&mut data);
        let mut all = HashMap::new();
        let mut rest = data.as_slice();
        while !rest.is_empty() {
            let key = String::from_utf8(field(&mut rest).to_vec()).unwrap();
            all.insert(key, field(&mut rest).to_vec());
        }
        all
    })
}

/// Plays back the run `cmd` stands for: its files, then what it printed.
pub fn play(cmd: &Command, stdin: Option<&[u8]>) -> Ran {
    let root = cmd.get_current_dir().expect("a test folder").to_path_buf();
    let values = values(&root, cmd);
    let key = next_key(&root);
    let mut data = recordings()
        .get(&key)
        .unwrap_or_else(|| panic!("0.6.0's run {key} was not recorded"))
        .as_slice();
    assert_eq!(
        field(&mut data),
        given(cmd, stdin, &values).as_bytes(),
        "{key}: 0.6.0 was given something else"
    );
    let mut next = || {
        let mut text = field(&mut data).to_vec();
        for (place, value) in PLACES.iter().zip(&values) {
            text = replace(&text, place, value);
        }
        text
    };
    let code = String::from_utf8(next()).unwrap().parse().unwrap();
    let (stdout, stderr) = (next(), next());
    let files: usize = String::from_utf8(next()).unwrap().parse().unwrap();
    for _ in 0..files {
        let path = root.join(PathBuf::from(std::ffi::OsString::from(
            String::from_utf8(next()).unwrap(),
        )));
        let kind = String::from_utf8(next()).unwrap();
        let content = next();
        let _ = std::fs::remove_file(&path);
        match kind.split_once(' ') {
            None if kind == "gone" => {
                let _ = std::fs::remove_dir_all(&path);
            }
            None => {
                let to = String::from_utf8(content).unwrap();
                std::os::unix::fs::symlink(to, &path).unwrap();
            }
            Some((what, mode)) => {
                match what {
                    "folder" => std::fs::create_dir_all(&path).unwrap(),
                    _ => std::fs::write(&path, content).unwrap(),
                }
                let mode = std::fs::Permissions::from_mode(u32::from_str_radix(mode, 8).unwrap());
                std::fs::set_permissions(&path, mode).unwrap();
            }
        }
    }
    Ran {
        code,
        stdout,
        stderr,
    }
}
