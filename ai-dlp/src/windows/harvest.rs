//! The scan for secret values, run as the one who is logged in (what ../admin/harvest_unix.rs is
//! elsewhere). SYSTEM runs `ai-dlp admin harvest` every 15 minutes (a scheduled task,
//! windows/install.ps1), and never looks in the user's folders itself: a link or a network path
//! there would be followed with SYSTEM's rights. It starts the scan with the user's own.

use crate::admin::{AdminPaths, INPUT_LIMIT, Owner, harvest::Scanned};
use crate::commands::harvest::NEED_LIST;
use crate::elevate::{command_line, wide};
use crate::run::{Captured, read_some};
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::ExitStatus;
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    FALSE, HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation, TRUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSActive, WTSEnumerateSessionsW, WTSFreeMemory,
    WTSQueryUserToken,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetExitCodeProcess,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;

/// The tokens of the people who are logged in and at the screen (or a remote one).
fn logged_in() -> Vec<OwnedHandle> {
    let mut found = Vec::new();
    // SAFETY: Windows gives a list of `count` structs, which is read before it is freed; each
    // token is a new handle, owned from here on.
    unsafe {
        let (mut list, mut count) = (std::ptr::null_mut::<WTS_SESSION_INFOW>(), 0);
        if WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut list, &mut count) == FALSE {
            return found;
        }
        for session in std::slice::from_raw_parts(list, count as usize) {
            let mut token = std::ptr::null_mut();
            if session.State == WTSActive
                && WTSQueryUserToken(session.SessionId, &mut token) != FALSE
            {
                found.push(OwnedHandle::from_raw_handle(token));
            }
        }
        WTSFreeMemory(list.cast());
    }
    found
}

/// The security identifier of a token's account, as text: `S-1-5-21-...`.
fn account(token: &OwnedHandle) -> Option<String> {
    // SAFETY: the buffer has the size given and is aligned for the struct; the identifier it
    // points at is inside it. The text ends with a NUL and is Windows' to free.
    unsafe {
        let mut buffer = [0u64; 32];
        let mut size = 0;
        let got = GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut size,
        );
        if got == FALSE {
            return None;
        }
        let sid = (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let mut text = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut text) == FALSE {
            return None;
        }
        let length = (0..200).take_while(|&n| *text.add(n) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Some(sid)
    }
}

fn profile(token: &OwnedHandle) -> io::Result<PathBuf> {
    let mut buffer = [0u16; 1024];
    let mut size = buffer.len() as u32;
    // SAFETY: the buffer has as many characters as said.
    if unsafe { GetUserProfileDirectoryW(token.as_raw_handle(), buffer.as_mut_ptr(), &mut size) }
        == FALSE
    {
        return Err(io::Error::last_os_error());
    }
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(0);
    Ok(OsString::from_wide(&buffer[..end]).into())
}

/// Runs the scan as the owner, who is the first one it ever ran for: another's scan would take
/// the owner's values off the list.
pub fn scan(admin: &AdminPaths, limit: Duration) -> Result<Scanned, (i32, String)> {
    let fail = |why: String| (1, why);
    let owner = match crate::admin::read_private(&admin.owner, 4 << 10) {
        Ok(text) => String::from_utf8_lossy(&text).trim().to_string(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(fail(crate::admin::error_text(&e, &admin.owner))),
    };
    let user = logged_in().into_iter().find_map(|token| {
        let sid = account(&token)?;
        (owner.is_empty() || owner == sid).then_some((token, sid))
    });
    let Some((token, sid)) = user else {
        // Nothing is known about the list then: it stays.
        return Err((
            0,
            "ai-dlp's user is not logged in; nothing was scanned".into(),
        ));
    };
    if owner.is_empty() {
        let lock = crate::admin::lock().map_err(|code| (code, String::new()))?;
        crate::admin::write_atomic(&lock, &admin.owner, sid.as_bytes(), 0o644, Owner::Root)
            .map_err(|e| fail(crate::admin::error_text(&e, &admin.owner)))?;
        super::share_requests_with(&sid);
    }
    let home = profile(&token).map_err(|e| fail(format!("no home folder: {e}")))?;
    let conf = home.join(".config").join("ai-dlp").join("harvest.conf");
    let args = [
        admin.admin_exe.clone().into_os_string(),
        "harvest-values".into(),
        NEED_LIST.into(),
        conf.clone().into_os_string(),
    ];
    let scan = run_as(&token, &args, limit)
        .map_err(|e| fail(format!("the scan could not be started: {e}")))?;
    Ok(Scanned::Ran {
        owner: "the user".into(),
        conf: conf.into_os_string(),
        scan,
    })
}

/// A pipe whose second end the started program takes over.
fn pipe() -> io::Result<(File, OwnedHandle)> {
    let (mut read, mut write) = (std::ptr::null_mut(), std::ptr::null_mut());
    let security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: TRUE,
    };
    // SAFETY: both handles are new and owned from here on; the first one stays here.
    unsafe {
        if CreatePipe(&mut read, &mut write, &security, 0) == FALSE {
            return Err(io::Error::last_os_error());
        }
        let (read, write) = (
            OwnedHandle::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        );
        SetHandleInformation(read.as_raw_handle(), HANDLE_FLAG_INHERIT, 0);
        Ok((File::from(read), write))
    }
}

/// Runs `args` as `token`'s account, with that account's own environment, no input and no window,
/// for at most `limit`.
fn run_as(token: &OwnedHandle, args: &[OsString], limit: Duration) -> io::Result<Captured> {
    let (stdout, stdout_end) = pipe()?;
    let (stderr, stderr_end) = pipe()?;
    let mut line = wide(command_line(args));
    let folder = wide(proxy::sys::system_folder());
    // SAFETY: the texts end with a NUL and live until the call returns, as the handles do; the
    // environment is Windows' to free. The process's two handles are new and owned from here on.
    let process = unsafe {
        let mut environment = std::ptr::null_mut();
        if CreateEnvironmentBlock(&mut environment, token.as_raw_handle(), FALSE) == FALSE {
            return Err(io::Error::last_os_error());
        }
        let mut start: STARTUPINFOW = std::mem::zeroed();
        start.cb = size_of::<STARTUPINFOW>() as u32;
        start.dwFlags = STARTF_USESTDHANDLES;
        start.hStdOutput = stdout_end.as_raw_handle();
        start.hStdError = stderr_end.as_raw_handle();
        let mut started: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessAsUserW(
            token.as_raw_handle(),
            std::ptr::null(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            TRUE,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            environment,
            folder.as_ptr(),
            &start,
            &mut started,
        );
        let error = io::Error::last_os_error();
        DestroyEnvironmentBlock(environment);
        if ok == FALSE {
            return Err(error);
        }
        drop(OwnedHandle::from_raw_handle(started.hThread));
        OwnedHandle::from_raw_handle(started.hProcess)
    };
    // Only the program has them now: the pipes end with it.
    drop((stdout_end, stderr_end));
    let read = |pipe: File| std::thread::spawn(move || read_some(pipe, INPUT_LIMIT as usize));
    let (stdout, stderr) = (read(stdout), read(stderr));
    let wait = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX - 1);
    // SAFETY: the handle is open.
    let status = unsafe {
        if WaitForSingleObject(process.as_raw_handle(), wait) == WAIT_OBJECT_0 {
            let mut code = 1;
            GetExitCodeProcess(process.as_raw_handle(), &mut code);
            Some(ExitStatus::from_raw(code))
        } else {
            TerminateProcess(process.as_raw_handle(), 1);
            None
        }
    };
    let (stdout, out_cut) = stdout.join().unwrap_or_default();
    let (stderr, err_cut) = stderr.join().unwrap_or_default();
    Ok(Captured {
        status,
        stdout,
        stderr,
        truncated: out_cut || err_cut,
    })
}
