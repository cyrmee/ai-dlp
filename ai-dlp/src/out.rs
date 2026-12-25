//! A command's stdout. When the reader has gone (`ai-dlp stats | head -1`), the write fails
//! with EPIPE (Rust ignores SIGPIPE): the command then stops writing and ends quietly, with
//! no error message. Any other write error is reported once on stderr, and the command ends
//! with exit 1 ([`Out::exit_code`]).

use std::io::{self, Write};

/// Line writes to stdout (or any writer, for tests).
pub struct Out<W: Write = io::Stdout> {
    w: W,
    /// No more writes: the reader has gone, or a write failed.
    closed: bool,
    /// A write failed for another reason than EPIPE.
    failed: bool,
}

impl Out<io::Stdout> {
    /// This process's stdout.
    pub fn stdout() -> Out<io::Stdout> {
        Out::new(io::stdout())
    }
}

impl<W: Write> Out<W> {
    pub fn new(w: W) -> Out<W> {
        Out {
            w,
            closed: false,
            failed: false,
        }
    }

    /// Writes `text` as it is (no newline added).
    pub fn write(&mut self, text: impl AsRef<[u8]>) {
        if self.closed {
            return;
        }
        if let Err(e) = self
            .w
            .write_all(text.as_ref())
            .and_then(|()| self.w.flush())
        {
            self.closed = true;
            if e.kind() != io::ErrorKind::BrokenPipe {
                self.failed = true;
                eprintln!("ai-dlp: cannot write the output: {e}");
            }
        }
    }

    /// Writes `line` and a newline (Python's `print(line)`).
    pub fn line(&mut self, line: impl AsRef<[u8]>) {
        let line = line.as_ref();
        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line);
        buf.push(b'\n');
        self.write(buf);
    }

    /// Whether writes have stopped (the reader has gone, or a write failed): a command that
    /// would go on producing output can stop.
    pub fn closed(&self) -> bool {
        self.closed
    }

    /// The command's exit code: `code`, or 1 when a write failed (not for EPIPE).
    pub fn exit_code(&self, code: i32) -> i32 {
        if self.failed { 1 } else { code }
    }

    /// The writer (tests).
    pub fn into_inner(self) -> W {
        self.w
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer whose reader goes after `room` bytes, or that fails with `kind`.
    struct Gone {
        room: usize,
        kind: io::ErrorKind,
        got: Vec<u8>,
    }

    impl Write for Gone {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.got.len() + buf.len() > self.room {
                return Err(io::Error::from(self.kind));
            }
            self.got.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn epipe_stops_quietly() {
        let mut out = Out::new(Gone {
            room: 4,
            kind: io::ErrorKind::BrokenPipe,
            got: Vec::new(),
        });
        out.line("abc");
        assert!(!out.closed());
        out.line("def");
        assert!(out.closed());
        out.line("ghi");
        assert_eq!(out.exit_code(3), 3);
        assert_eq!(out.into_inner().got, b"abc\n");
    }

    #[test]
    fn other_errors_end_with_1() {
        let mut out = Out::new(Gone {
            room: 0,
            kind: io::ErrorKind::StorageFull,
            got: Vec::new(),
        });
        out.line("x");
        assert!(out.closed());
        assert_eq!(out.exit_code(0), 1);
    }
}
