use crate::passkey_pipe_peer::{
    known_folder, process_path, verified_same_logon, verify_protected_path, VerifiedPeer,
};
use std::{io, mem, path::Path};
use windows_sys::Win32::System::{
    Console::{GetStdHandle, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
    Pipes::GetNamedPipeServerProcessId,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
    System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    },
    UI::Shell::{FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_System},
};

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unverified native host browser",
    )
}

fn parent_pid(pid: u32) -> io::Result<u32> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut entry: PROCESSENTRY32W = unsafe { mem::zeroed() };
    entry.dwSize = mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut found = None;
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while more {
        if entry.th32ProcessID == pid {
            found = Some(entry.th32ParentProcessID);
            break;
        }
        more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    unsafe { CloseHandle(snapshot) };
    found.filter(|parent| *parent != 0).ok_or_else(denied)
}

fn parent_of(pid: u32, child: &VerifiedPeer) -> io::Result<(u32, VerifiedPeer)> {
    let parent_pid = parent_pid(pid)?;
    let parent = verified_same_logon(parent_pid)?;
    if parent.created_at()? >= child.created_at()? {
        return Err(denied());
    }
    Ok((parent_pid, parent))
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
}

fn verify_under(base: &Path, file: &Path) -> io::Result<()> {
    verify_protected_path(base)?;
    for path in file.ancestors().take_while(|path| !same_path(path, base)) {
        verify_protected_path(path)?;
    }
    Ok(())
}

fn approved_browser(browser: &str, image: &Path) -> io::Result<()> {
    let allowed: &[&str] = match browser {
        "chromium" => &[
            r"Google\Chrome\Application\chrome.exe",
            r"Microsoft\Edge\Application\msedge.exe",
        ],
        "firefox" => &[r"Mozilla Firefox\firefox.exe"],
        _ => return Err(denied()),
    };
    for base in [FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86]
        .iter()
        .filter_map(|folder| known_folder(folder).ok())
    {
        if let Some(path) = allowed
            .iter()
            .map(|suffix| base.join(suffix))
            .find(|path| same_path(path, image))
        {
            return verify_under(&base, &path);
        }
    }
    Err(denied())
}

pub(crate) fn verify_native_message_pipes(browser: &str) -> io::Result<VerifiedPeer> {
    let server_pid = |stream| {
        let handle = unsafe { GetStdHandle(stream) };
        let mut pid = 0;
        if unsafe { GetNamedPipeServerProcessId(handle, &mut pid) } == 0 || pid == 0 {
            return Err(denied());
        }
        Ok(pid)
    };
    let browser_pid = server_pid(STD_INPUT_HANDLE)?;
    if server_pid(STD_OUTPUT_HANDLE)? != browser_pid {
        return Err(denied());
    }
    let peer = verified_same_logon(browser_pid)?;
    approved_browser(browser, &process_path(peer.handle())?)?;
    Ok(peer)
}

pub(crate) fn verify_browser(
    pid: u32,
    host: &VerifiedPeer,
    browser: &str,
) -> io::Result<Vec<VerifiedPeer>> {
    let (parent_id, parent) = parent_of(pid, host)?;
    let image = process_path(parent.handle())?;
    // Some Chromium builds launch the host through the Windows command interpreter.
    if browser == "chromium" {
        let system = known_folder(&FOLDERID_System)?;
        let shell = system.join("cmd.exe");
        if same_path(&image, &shell) {
            verify_under(system.parent().unwrap_or(&system), &shell)?;
            let (_, grandparent) = parent_of(parent_id, &parent)?;
            approved_browser(browser, &process_path(grandparent.handle())?)?;
            return Ok(vec![parent, grandparent]);
        }
    }
    approved_browser(browser, &image)?;
    Ok(vec![parent])
}
