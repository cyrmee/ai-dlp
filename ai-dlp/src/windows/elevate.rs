//! Running a helper as administrator (the functions of ../elevate.rs). Windows asks in a window
//! of its own (UAC), and starts the program apart from this one: with no input, and nobody to
//! read what it prints. So both go through a named pipe:
//!
//! - this process makes `\\.\pipe\ai-dlp-<random>`, which only this account, administrators and
//!   SYSTEM can open, from this machine alone, and one time;
//! - `ai-dlp elevated <random> admin NAME ...` is started as administrator. Only the process that
//!   Windows started is let in. It gets the input, runs the helper, and sends back what the
//!   helper printed and its exit code.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::process::{Command, ExitStatus, Stdio};
use windows_sys::Win32::Foundation::{
    ERROR_CANCELLED, ERROR_PIPE_CONNECTED, FALSE, GetLastError, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY,
    TokenElevation,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessId, INFINITE, OpenProcessToken, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

/// For the commands both systems share; Windows asks in a window either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tty {
    Stdin,
    Stdout,
}

/// The most that goes through the pipe in one piece.
const LIMIT: u64 = 64 << 20;

/// The exit code when Windows' question was answered with no.
const REFUSED: u32 = 126;

pub fn admin_argv(name: &str, rest: &[OsString]) -> Vec<OsString> {
    let exe = std::env::current_exe().unwrap_or_else(|_| "ai-dlp.exe".into());
    let mut argv = vec![exe.into_os_string(), "admin".into(), name.into()];
    argv.extend(rest.iter().cloned());
    argv
}

pub fn exit_code(result: io::Result<ExitStatus>) -> i32 {
    match result {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) => {
            eprintln!("ai-dlp: cannot run as administrator: {e}");
            126
        }
    }
}

/// Whether this process has an administrator's rights now.
pub fn is_admin() -> bool {
    let mut token = std::ptr::null_mut();
    // SAFETY: the token is a new handle, owned from here on; the answer is a struct of the size
    // given.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == FALSE {
            return false;
        }
        let token = OwnedHandle::from_raw_handle(token);
        let mut answer: TOKEN_ELEVATION = std::mem::zeroed();
        let mut size = 0;
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut answer).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        ) != FALSE
            && answer.TokenIsElevated != 0
    }
}

pub fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

/// `args` as one command line, from which a program reads the same arguments again.
pub fn command_line<S: AsRef<OsStr>>(args: &[S]) -> OsString {
    use std::os::windows::ffi::OsStringExt;
    const QUOTE: u16 = b'"' as u16;
    const SLASH: u16 = b'\\' as u16;
    let mut line: Vec<u16> = Vec::new();
    for arg in args {
        if !line.is_empty() {
            line.push(b' '.into());
        }
        line.push(QUOTE);
        let mut slashes = 0;
        for unit in arg.as_ref().encode_wide() {
            // Backslashes count twice before a quote, and once elsewhere.
            if unit == QUOTE {
                line.extend(std::iter::repeat_n(SLASH, slashes + 1));
            }
            slashes = if unit == SLASH { slashes + 1 } else { 0 };
            line.push(unit);
        }
        line.extend(std::iter::repeat_n(SLASH, slashes));
        line.push(QUOTE);
    }
    OsString::from_wide(&line)
}

fn send(to: &mut impl Write, data: &[u8]) -> io::Result<()> {
    to.write_all(&(data.len() as u64).to_le_bytes())?;
    to.write_all(data)
}

fn receive(from: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut length = [0; 8];
    from.read_exact(&mut length)?;
    let length = u64::from_le_bytes(length);
    if length > LIMIT {
        return Err(io::Error::other("too much through the pipe"));
    }
    let mut data = vec![0; length as usize];
    from.read_exact(&mut data)?;
    Ok(data)
}

fn pipe_name(id: &str) -> String {
    format!(r"\\.\pipe\ai-dlp-{id}")
}

fn random_id() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| io::Error::other("no random numbers"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Who may do what, from its text (SDDL). The caller frees it (`LocalFree`).
pub fn descriptor(text: &str) -> io::Result<PSECURITY_DESCRIPTOR> {
    let text = wide(text);
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: the text ends with a NUL; Windows writes a pointer to a new descriptor.
    let done = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    match done {
        FALSE => Err(io::Error::last_os_error()),
        _ => Ok(descriptor),
    }
}

/// The pipe's end that stays here.
fn make_pipe(id: &str) -> io::Result<File> {
    // SYSTEM, administrators, and who owns the pipe: nobody else.
    let descriptor = descriptor("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)")?;
    let name = wide(pipe_name(id));
    // SAFETY: the name ends with a NUL. The descriptor is freed after its last use; the pipe's
    // handle is new and owned from here on.
    unsafe {
        let security = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: FALSE,
        };
        let pipe = CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 << 10,
            64 << 10,
            0,
            &security,
        );
        let error = io::Error::last_os_error();
        LocalFree(descriptor);
        match pipe == INVALID_HANDLE_VALUE {
            true => Err(error),
            false => Ok(File::from(OwnedHandle::from_raw_handle(pipe))),
        }
    }
}

/// Runs `args` (this program, `admin`, a helper's name, ...) as administrator, with `input` on
/// its stdin, and prints what it printed.
pub fn elevate(args: &[&OsStr], input: Option<&[u8]>, _: Tty) -> io::Result<ExitStatus> {
    let (program, rest) = args
        .split_first()
        .ok_or_else(|| io::Error::other("no program"))?;
    if is_admin() {
        let (code, stdout, stderr) = run_helper(program, rest, input.unwrap_or_default())?;
        return show(code, &stdout, &stderr);
    }
    let id = random_id()?;
    let mut pipe = make_pipe(&id)?;
    let mut parameters: Vec<&OsStr> = vec![OsStr::new("elevated"), OsStr::new(&id)];
    parameters.extend(rest);
    let (verb, file) = (wide("runas"), wide(program));
    let parameters = wide(command_line(&parameters));
    // SAFETY: the texts end with a NUL and live until the call returns; the process's handle is
    // new and owned from here on.
    let process = unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = parameters.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == FALSE {
            if GetLastError() == ERROR_CANCELLED {
                eprintln!("ai-dlp: Not authorized");
                return Ok(ExitStatus::from_raw(REFUSED));
            }
            return Err(io::Error::last_os_error());
        }
        if info.hProcess.is_null() {
            return Err(io::Error::other("Windows does not say what it started"));
        }
        OwnedHandle::from_raw_handle(info.hProcess)
    };
    // A program that ends without a word must not leave this one waiting for it: then this one
    // connects itself, and sees below that it is not the one it waits for.
    let ended = process.try_clone()?;
    let own_name = pipe_name(&id);
    std::thread::spawn(move || {
        // SAFETY: the handle is this thread's own.
        unsafe { WaitForSingleObject(ended.as_raw_handle(), INFINITE) };
        let _ = File::open(own_name);
    });
    // SAFETY: both handles are open.
    unsafe {
        if ConnectNamedPipe(pipe.as_raw_handle(), std::ptr::null_mut()) == FALSE
            && GetLastError() != ERROR_PIPE_CONNECTED
        {
            return Err(io::Error::last_os_error());
        }
        let mut client = 0;
        if GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut client) == FALSE
            || client != GetProcessId(process.as_raw_handle())
        {
            return Err(io::Error::other("the helper did not answer"));
        }
    }
    send(&mut pipe, input.unwrap_or_default())?;
    let code = receive(&mut pipe)?;
    let code = u32::from_le_bytes(code.try_into().map_err(|_| io::Error::other("no code"))?);
    let (stdout, stderr) = (receive(&mut pipe)?, receive(&mut pipe)?);
    show(code, &stdout, &stderr)
}

fn show(code: u32, stdout: &[u8], stderr: &[u8]) -> io::Result<ExitStatus> {
    io::stdout().write_all(stdout)?;
    io::stderr().write_all(stderr)?;
    Ok(ExitStatus::from_raw(code))
}

/// The helper's exit code, and what it printed.
fn run_helper<S: AsRef<OsStr>>(
    program: &OsStr,
    args: &[S],
    input: &[u8],
) -> io::Result<(u32, Vec<u8>, Vec<u8>)> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let input = input.to_vec();
        std::thread::spawn(move || stdin.write_all(&input));
    }
    let done = child.wait_with_output()?;
    let code = done.status.code().unwrap_or(1) as u32;
    Ok((code, done.stdout, done.stderr))
}

/// `ai-dlp elevated ID admin NAME ...`: the end of the pipe that is an administrator's. Only one
/// of ai-dlp's own helpers is run, and only a pipe of ai-dlp's name is opened.
pub fn elevated(args: &[OsString]) -> i32 {
    let answered = || -> io::Result<()> {
        let (id, rest) = args
            .split_first()
            .ok_or_else(|| io::Error::other("no pipe"))?;
        let id = id.to_str().unwrap_or_default();
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::other("not a pipe of ai-dlp's"));
        }
        if rest.first().is_none_or(|first| first != "admin") {
            return Err(io::Error::other("not a helper"));
        }
        let mut pipe = File::options().read(true).write(true).open(pipe_name(id))?;
        let input = receive(&mut pipe)?;
        let exe = std::env::current_exe()?;
        let (code, stdout, stderr) = run_helper(exe.as_os_str(), rest, &input)?;
        send(&mut pipe, &code.to_le_bytes())?;
        send(&mut pipe, &stdout)?;
        send(&mut pipe, &stderr)?;
        // The other end reads all of it before this one closes.
        pipe.sync_all()
    };
    match answered() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ai-dlp: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program reads the line's arguments as they were.
    #[test]
    fn arguments_survive_a_command_line() {
        let args = ["a b", "", r"c:\x\", r#"say "hi""#, r#"\""#, r"\\srv\y z\\"];
        let line = command_line(&args);
        let line = line.to_str().unwrap();
        assert_eq!(
            line,
            r#""a b" "" "c:\x\\" "say \"hi\"" "\\\"" "\\srv\y z\\\\""#
        );
    }

    /// Both ends of the pipe, with the helper's place taken by a thread.
    #[test]
    fn a_message_goes_through_the_pipe() {
        let id = random_id().unwrap();
        let mut here = make_pipe(&id).unwrap();
        assert!(make_pipe(&id).is_err(), "a second one of that name");
        let there = std::thread::spawn(move || {
            let mut pipe = File::options()
                .read(true)
                .write(true)
                .open(pipe_name(&id))
                .unwrap();
            let got = receive(&mut pipe).unwrap();
            send(&mut pipe, &got).unwrap();
        });
        // SAFETY: the handle is open.
        unsafe { ConnectNamedPipe(here.as_raw_handle(), std::ptr::null_mut()) };
        let data = vec![7u8; 300_000];
        send(&mut here, &data).unwrap();
        assert_eq!(receive(&mut here).unwrap(), data);
        there.join().unwrap();
    }
}
