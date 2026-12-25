//! Runs the installed `ai-dlp`, each command on a thread of its own, and hands what it says
//! to the window as [`Answer`]s. A value typed in the window goes to a command on its stdin
//! only, never in an argument.

use crate::model::{Changes, Detail, History, Live, Settings, Whole};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The most of a command's output that is kept.
const OUTPUT_LIMIT: u64 = 256 << 20;

/// The programs to run.
#[derive(Clone, Debug)]
pub struct Program {
    pub ai_dlp: PathBuf,
}

impl Program {
    pub fn installed() -> Program {
        // By its full path: nothing else of that name is run.
        let ai_dlp = if cfg!(target_os = "macos") {
            "/Library/ai-dlp/bin/ai-dlp"
        } else if cfg!(windows) {
            r"C:\Program Files\ai-dlp\ai-dlp.exe"
        } else {
            "/usr/bin/ai-dlp"
        };
        Program {
            ai_dlp: ai_dlp.into(),
        }
    }
}

pub enum Answer {
    Settings(Result<Box<Settings>, String>),
    Live(Box<Live>),
    /// The feed ended; it is started again.
    FeedEnded,
    Detail(String, Detail),
    Whole(String, Box<Whole>),
    History(History),
    /// A command of [`Runner::run`] or [`Runner::save`] ended.
    Done(Done),
    /// Files or a folder chosen in the desktop's window; empty when none was.
    Picked(Pick, Vec<PathBuf>),
}

pub struct Done {
    pub what: &'static str,
    pub ok: bool,
    pub output: String,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Pick {
    SecretFiles,
    HarvestFolder,
}

/// Runs commands and collects their answers.
pub struct Runner {
    program: Program,
    /// Called when there is an answer to take.
    wake: Arc<dyn Fn() + Send + Sync>,
    send: Sender<Answer>,
    answers: Receiver<Answer>,
    feed: Arc<Mutex<Feed>>,
}

#[derive(Default)]
struct Feed {
    child: Option<Child>,
    closed: bool,
}

impl Runner {
    pub fn new(program: Program, wake: impl Fn() + Send + Sync + 'static) -> Runner {
        let (send, answers) = channel();
        Runner {
            program,
            wake: Arc::new(wake),
            send,
            answers,
            feed: Arc::default(),
        }
    }

    pub fn answers(&self) -> Vec<Answer> {
        self.answers.try_iter().collect()
    }

    /// Answers with what `work` gives, from a thread.
    fn spawn(&self, work: impl FnOnce(&Program) -> Answer + Send + 'static) {
        let (send, wake, program) = (self.send.clone(), self.wake.clone(), self.program.clone());
        std::thread::spawn(move || {
            let _ = send.send(work(&program));
            wake();
        });
    }

    pub fn load_settings(&self) {
        self.spawn(|program| Answer::Settings(settings(program).map(Box::new)));
    }

    pub fn load_detail(&self, id: &str) {
        let id = id.to_string();
        self.spawn(move |program| {
            let ran = run(
                command(&program.ai_dlp).args(["widget", "detail", &id]),
                None,
            );
            let detail = serde_json::from_str(&ran.stdout).unwrap_or_else(|_| Detail {
                error: ran.said(),
                ..Default::default()
            });
            Answer::Detail(id, detail)
        });
    }

    pub fn load_whole(&self, id: &str) {
        let id = id.to_string();
        self.spawn(move |program| {
            let ran = run(
                command(&program.ai_dlp).args(["widget", "request", &id]),
                None,
            );
            let whole = serde_json::from_str(&ran.stdout).unwrap_or_else(|_| Whole {
                error: "The installed ai-dlp is too old to show whole requests: update it.".into(),
                ..Whole::default()
            });
            Answer::Whole(id, Box::new(whole.laid_out()))
        });
    }

    pub fn load_history(&self) {
        self.spawn(|program| {
            let ran = run(command(&program.ai_dlp).args(["widget", "history"]), None);
            Answer::History(serde_json::from_str(&ran.stdout).unwrap_or_default())
        });
    }

    /// `ai-dlp ARGS`, with `input` on its stdin.
    pub fn run(&self, what: &'static str, args: Vec<OsString>, input: Option<String>) {
        self.spawn(move |program| {
            let ran = run(command(&program.ai_dlp).args(args), input);
            Answer::Done(ran.done(what))
        });
    }

    /// Writes `changes` as root, unless a file among them is not `loaded`'s any more.
    pub fn save(&self, what: &'static str, changes: Changes, loaded: Settings) {
        self.spawn(move |program| {
            let refused = |why: String| {
                Answer::Done(Done {
                    what,
                    ok: false,
                    output: why,
                })
            };
            match settings(program) {
                Err(why) => return refused(why),
                Ok(now) => {
                    let lost = (changes.domains.is_some() && now.domains != loaded.domains)
                        || (changes.rules.is_some() && now.rules != loaded.rules);
                    if lost {
                        return refused(
                            "The file was changed outside this window. Discard your changes to \
                             load it, then make them again."
                                .into(),
                        );
                    }
                }
            }
            // It asks for the password, as each system does (ai-dlp/src/elevate.rs).
            let mut cmd = command(&program.ai_dlp);
            Answer::Done(run(cmd.arg("configure"), Some(changes.text())).done(what))
        });
    }

    /// The desktop's file chooser.
    pub fn pick(&self, pick: Pick) {
        self.spawn(move |_| {
            let dialog = rfd::FileDialog::new();
            let picked = match pick {
                Pick::SecretFiles => dialog.pick_files(),
                Pick::HarvestFolder => dialog.pick_folder().map(|folder| vec![folder]),
            };
            Answer::Picked(pick, picked.unwrap_or_default())
        });
    }

    /// Follows `ai-dlp widget feed`: a [`Live`] whenever something changes.
    pub fn follow(&self, after: Duration) {
        let (send, wake) = (self.send.clone(), self.wake.clone());
        let (program, feed) = (self.program.clone(), self.feed.clone());
        std::thread::spawn(move || {
            std::thread::sleep(after);
            let stdout = {
                let mut feed = feed.lock().unwrap_or_else(|e| e.into_inner());
                if feed.closed {
                    return;
                }
                let started = spawn(
                    command(&program.ai_dlp)
                        .args(["widget", "feed"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null()),
                );
                feed.child = started.ok();
                feed.child.as_mut().and_then(|child| child.stdout.take())
            };
            let lines = stdout
                .into_iter()
                .flat_map(|out| BufReader::new(out).lines());
            for line in lines.map_while(Result::ok) {
                if let Ok(live) = serde_json::from_str(&line) {
                    let _ = send.send(Answer::Live(Box::new(live)));
                    wake();
                }
            }
            if let Some(mut child) = feed.lock().unwrap_or_else(|e| e.into_inner()).child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = send.send(Answer::FeedEnded);
            wake();
        });
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        let mut feed = self.feed.lock().unwrap_or_else(|e| e.into_inner());
        feed.closed = true;
        if let Some(mut child) = feed.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn settings(program: &Program) -> Result<Settings, String> {
    let ran = run(command(&program.ai_dlp).arg("settings"), None);
    // An older ai-dlp prints its usage for a command it does not know.
    serde_json::from_str(&ran.stdout).map_err(|_| match ran.code {
        None => ran.said(),
        _ => "The installed ai-dlp is too old for this app: update ai-dlp.".into(),
    })
}

/// `program`, which gets no console window of its own on Windows.
fn command(program: &Path) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::os::windows::process::CommandExt::creation_flags(&mut cmd, CREATE_NO_WINDOW);
    }
    cmd
}

struct Ran {
    /// None when the program could not be run, or a signal ended it.
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Ran {
    /// What it printed, without the empty lines around it.
    fn said(&self) -> String {
        let parts = [self.stdout.trim(), self.stderr.trim()];
        parts.map(str::to_string).join("\n").trim().to_string()
    }

    fn done(self, what: &'static str) -> Done {
        let ok = self.code == Some(0);
        let output = match (self.code, self.said()) {
            // The password window was closed, or the password was wrong.
            (Some(126 | 127), said)
                if said.is_empty()
                    || ["Not authorized", "Request dismissed"]
                        .iter()
                        .any(|w| said.contains(w)) =>
            {
                "Not authorized: nothing was changed.".into()
            }
            (code, said) if said.is_empty() && !ok => match code {
                Some(code) => format!("It failed (exit code {code})."),
                None => "It was stopped.".into(),
            },
            (_, said) => said,
        };
        Done { what, ok, output }
    }
}

fn run(cmd: &mut Command, input: Option<String>) -> Ran {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.stdin(match input {
        Some(_) => Stdio::piped(),
        None => Stdio::null(),
    });
    let mut child = match spawn(cmd) {
        Ok(child) => child,
        Err(e) => {
            let program = cmd.get_program().display();
            return Ran {
                code: None,
                stdout: String::new(),
                stderr: format!("Cannot run {program}: {e}"),
            };
        }
    };
    // Each pipe has its thread, so none can fill up while another is waited for.
    if let (Some(mut pipe), Some(input)) = (child.stdin.take(), input) {
        std::thread::spawn(move || pipe.write_all(input.as_bytes()));
    }
    let errors = child
        .stderr
        .take()
        .map(|pipe| std::thread::spawn(|| read(pipe)));
    let stdout = child.stdout.take().map(read).unwrap_or_default();
    let stderr = errors.and_then(|t| t.join().ok()).unwrap_or_default();
    Ran {
        code: child.wait().ok().and_then(|status| status.code()),
        stdout,
        stderr,
    }
}

/// Starts `cmd`, a little later when the program is just being replaced: ai-dlp's update.
fn spawn(cmd: &mut Command) -> std::io::Result<Child> {
    for _ in 0..40 {
        match cmd.spawn() {
            Err(e) if e.kind() == ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(50));
            }
            done => return done,
        }
    }
    cmd.spawn()
}

/// All of `pipe`; the part past the limit is read and dropped.
fn read(mut pipe: impl Read) -> String {
    let mut data = Vec::new();
    let _ = pipe.by_ref().take(OUTPUT_LIMIT).read_to_end(&mut data);
    let _ = std::io::copy(&mut pipe, &mut std::io::sink());
    String::from_utf8_lossy(&data).into_owned()
}
