//! `ai-dlp log [ARGS...]` (linux/ai-dlp): `journalctl -u ai-dlp-proxy -o short-iso ARGS`,
//! the lines that hold `ai-dlp`, `Traceback` or `Error`, each as it comes (`-f` works).
//!
//! The exit code is the pipeline's under bash's `pipefail`: 1 when no line matched, else
//! journalctl's.

use crate::out::Out;
use crate::run::which_on_path;
use std::ffi::OsString;
use std::io::{BufRead, BufReader};
use std::os::unix::process::ExitStatusExt;
use std::process::{ChildStdout, Command, Stdio};

const WORDS: [&[u8]; 3] = [b"ai-dlp", b"Traceback", b"Error"];

pub fn log_command(args: &[OsString]) -> i32 {
    let failed = |why: String| {
        eprintln!("ai-dlp: cannot read the log: {why}");
        1
    };
    let Some(journalctl) = which_on_path("journalctl") else {
        return failed("journalctl not found".to_string());
    };
    let started = Command::new(journalctl)
        .args(["-u", "ai-dlp-proxy", "-o", "short-iso"])
        .args(args)
        .stdout(Stdio::piped())
        .spawn();
    let mut child = match started {
        Ok(child) => child,
        Err(e) => return failed(e.to_string()),
    };
    let mut out = Out::stdout();
    let pipe = child.stdout.take();
    let matched = pipe.is_some_and(|pipe| copy_matching(pipe, &mut out));
    if out.closed() {
        // The reader has gone: `journalctl -f` would only notice at its next line.
        let _ = child.kill();
        let _ = child.wait();
        return out.exit_code(0);
    }
    match child.wait() {
        Ok(_) if !matched => out.exit_code(1),
        Ok(status) => {
            let signal = || 128 + status.signal().unwrap_or(0);
            out.exit_code(status.code().unwrap_or_else(signal))
        }
        Err(e) => failed(e.to_string()),
    }
}

/// Prints the lines of `pipe` that hold one of [`WORDS`], until it ends or the reader of
/// `out` has gone; whether there was one.
fn copy_matching(pipe: ChildStdout, out: &mut Out) -> bool {
    let mut lines = BufReader::new(pipe);
    let mut line = Vec::new();
    let mut matched = false;
    while !out.closed() {
        line.clear();
        // An error ends the output, as its end does.
        if !lines.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
            break;
        }
        let text = line.strip_suffix(b"\n").unwrap_or(&line);
        let holds = |word: &&[u8]| text.windows(word.len()).any(|w| w == *word);
        if WORDS.iter().any(holds) {
            matched = true;
            out.line(text);
        }
    }
    matched
}
