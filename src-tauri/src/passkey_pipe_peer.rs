use std::{
    ffi::{c_void, OsStr, OsString},
    io,
    mem::{size_of, zeroed},
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree, FILETIME, HANDLE, LUID},
    Security::{
        Authorization::{ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT},
        GetAce, GetTokenInformation, TokenStatistics, TokenUser, ACCESS_ALLOWED_ACE, ACE_HEADER,
        ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, TOKEN_QUERY,
        TOKEN_STATISTICS, TOKEN_USER,
    },
    System::{
        Com::CoTaskMemFree,
        Threading::{
            GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
            PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
    UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath},
};
use windows_sys::core::GUID;

const INSTALL_DIRECTORY: &str = "Key-Vault";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const SYSTEM: &str = "S-1-5-18";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
// Data, attributes, child deletion, owner/DACL changes, and generic write/all.
const WRITE_ACCESS: u32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x000D_0000 | 0x5000_0000;

pub struct VerifiedPeer(HANDLE);

impl VerifiedPeer {
    pub(crate) fn handle(&self) -> HANDLE {
        self.0
    }

    pub(crate) fn created_at(&self) -> io::Result<u64> {
        let mut created: FILETIME = unsafe { zeroed() };
        let mut exit: FILETIME = unsafe { zeroed() };
        let mut kernel: FILETIME = unsafe { zeroed() };
        let mut user: FILETIME = unsafe { zeroed() };
        if unsafe { GetProcessTimes(self.0, &mut created, &mut exit, &mut kernel, &mut user) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }
}

impl Drop for VerifiedPeer {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unverified passkey pipe peer",
    )
}

fn open_process_token(process: HANDLE) -> io::Result<VerifiedPeer> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(VerifiedPeer(token))
}

fn logon_id(process: HANDLE) -> io::Result<LUID> {
    let token = open_process_token(process)?;
    let mut statistics: TOKEN_STATISTICS = unsafe { zeroed() };
    let mut returned = 0;
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenStatistics,
            (&mut statistics as *mut TOKEN_STATISTICS).cast(),
            size_of::<TOKEN_STATISTICS>() as u32,
            &mut returned,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(statistics.AuthenticationId)
}

pub fn current_logon_sid() -> io::Result<OsString> {
    use windows_sys::Win32::Security::{TokenLogonSid, TOKEN_GROUPS};

    let token = open_process_token(unsafe { GetCurrentProcess() })?;
    let mut needed = 0;
    unsafe { GetTokenInformation(token.0, TokenLogonSid, null_mut(), 0, &mut needed) };
    if needed < size_of::<TOKEN_GROUPS>() as u32 {
        return Err(denied());
    }
    let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenLogonSid,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let groups = unsafe { &*buffer.as_ptr().cast::<TOKEN_GROUPS>() };
    if groups.GroupCount != 1 {
        return Err(denied());
    }
    sid_string(groups.Groups[0].Sid)
}

fn current_user_sid() -> io::Result<OsString> {
    let token = open_process_token(unsafe { GetCurrentProcess() })?;
    let mut needed = 0;
    unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut needed) };
    if needed < size_of::<TOKEN_USER>() as u32 {
        return Err(denied());
    }
    let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    sid_string(user.User.Sid)
}

fn same_logon(first: LUID, second: LUID) -> bool {
    first.LowPart == second.LowPart && first.HighPart == second.HighPart
}

fn install_base() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_ProgramFiles)
}

pub(crate) fn known_folder(folder: &GUID) -> io::Result<PathBuf> {
    let mut path = null_mut();
    let status = unsafe { SHGetKnownFolderPath(folder, 0, null_mut(), &mut path) };
    if status < 0 || path.is_null() {
        return Err(denied());
    }
    let value = PathBuf::from(unsafe { wide_string(path) });
    unsafe { CoTaskMemFree(path.cast()) };
    Ok(value)
}

unsafe fn wide_string(pointer: *const u16) -> OsString {
    let length = (0..)
        .take_while(|&index| unsafe { *pointer.add(index) != 0 })
        .count();
    OsString::from_wide(unsafe { std::slice::from_raw_parts(pointer, length) })
}

fn sid_string(sid: *mut c_void) -> io::Result<OsString> {
    let mut text = null_mut();
    if sid.is_null() || unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(denied());
    }
    let _allocation = LocalAllocation(text.cast());
    Ok(unsafe { wide_string(text) })
}

fn privileged_sid(sid: &OsStr) -> bool {
    sid == ADMINISTRATORS || sid == SYSTEM || sid == TRUSTED_INSTALLER
}

fn allowed_owner(owner: &OsStr, current_user: Option<&OsStr>) -> bool {
    privileged_sid(owner) || current_user == Some(owner)
}

fn verify_acl(path: &Path, current_user: Option<&OsStr>) -> io::Result<()> {
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut owner = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    let _allocation = LocalAllocation(descriptor);
    if status != 0 || dacl.is_null() || !allowed_owner(&sid_string(owner)?, current_user) {
        return Err(denied());
    }
    for index in 0..u32::from(unsafe { (*dacl).AceCount }) {
        let mut ace = null_mut();
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
            return Err(denied());
        }
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0
            || header.AceType == ACCESS_DENIED_ACE_TYPE
        {
            continue;
        }
        let callback_allow = header.AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE;
        if (!callback_allow && header.AceType != ACCESS_ALLOWED_ACE_TYPE)
            || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
        {
            return Err(denied());
        }
        // A conditional allow entry cannot grant rights outside its mask.
        // Keep rejecting conditional entries that could grant write access.
        let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = (&allowed.SidStart as *const u32).cast_mut().cast();
        if allowed.Mask & WRITE_ACCESS != 0 && (callback_allow || !privileged_sid(&sid_string(sid)?))
        {
            return Err(denied());
        }
    }
    Ok(())
}

pub(crate) fn verify_protected_path(path: &Path) -> io::Result<()> {
    verify_path(path, None)
}

fn verify_path(path: &Path, current_user: Option<&OsStr>) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    if std::fs::symlink_metadata(path)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(denied());
    }
    verify_acl(path, current_user)
}

pub(crate) fn process_path(process: HANDLE) -> io::Result<PathBuf> {
    let mut path = vec![0; 32_768];
    let mut length = path.len() as u32;
    if unsafe {
        QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, path.as_mut_ptr(), &mut length)
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(&path[..length as usize])))
}

fn verify_installed_path(base: &Path, image: &Path, exe: &str) -> io::Result<()> {
    let installed = base.join(INSTALL_DIRECTORY);
    let expected = installed.join(exe);
    if !image.as_os_str().eq_ignore_ascii_case(expected.as_os_str()) {
        return Err(denied());
    }
    let user = current_user_sid()?;
    verify_path(base, Some(&user))?;
    for path in expected.ancestors().take_while(|path| *path != base) {
        verify_path(path, Some(&user))?;
    }
    Ok(())
}

pub fn verify_installed_peer(pid: u32, expected_exe: &str) -> io::Result<VerifiedPeer> {
    Ok(verified_installed_image(pid, expected_exe)?.0)
}

pub(crate) fn verified_installed_image(pid: u32, expected_exe: &str) -> io::Result<(VerifiedPeer, PathBuf)> {
    let process = verified_same_logon(pid)?;
    let image = process_path(process.0)?;
    verify_installed_path(&install_base()?, &image, expected_exe)?;
    Ok((process, image))
}

pub(crate) fn verified_same_logon(pid: u32) -> io::Result<VerifiedPeer> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = VerifiedPeer(process);
    if !same_logon(
        logon_id(unsafe { GetCurrentProcess() })?,
        logon_id(process.0)?,
    ) {
        return Err(denied());
    }
    Ok(process)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the production installation in Program Files"]
    fn production_installation_is_protected() {
        let base = install_base().unwrap();
        for exe in [
            "key-vault-desktop.exe",
            "key-vault-passkey-provider.exe",
            r"cli\key-vault-cli.exe",
            r"connectors\code-rei-adapter-host.exe",
        ] {
            let path = base.join(INSTALL_DIRECTORY).join(exe);
            verify_installed_path(&base, &path, exe)
                .unwrap_or_else(|error| panic!("{exe}: {error}"));
        }
    }

    #[test]
    fn installed_owner_must_be_current_user_or_privileged() {
        let user = current_user_sid().unwrap();
        let guest = OsStr::new("S-1-5-32-546");
        assert!(allowed_owner(&user, Some(&user)));
        assert!(!allowed_owner(guest, Some(&user)));
        for privileged in [ADMINISTRATORS, SYSTEM, TRUSTED_INSTALLER] {
            assert!(allowed_owner(OsStr::new(privileged), Some(&user)));
        }
    }

    #[test]
    fn same_executable_name_outside_installation_is_rejected() {
        let base = install_base().unwrap();
        let result = verify_installed_path(
            &base,
            Path::new(r"C:\test\key-vault-desktop.exe"),
            "key-vault-desktop.exe",
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn current_process_is_outside_the_production_installation() {
        assert!(verify_installed_peer(std::process::id(), "key-vault-desktop.exe").is_err());
    }
}
