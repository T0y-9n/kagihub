use serde::Deserialize;
use sha2::{Digest, Sha256};

const INVALID_PROFILE: &str = "ENV_PROFILE_INVALID";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegisteredEnvProfile {
    program: String,
    args: Vec<String>,
    purpose: String,
    environment_name: String,
    entry_id: String,
    program_sha256: String,
}

pub(crate) struct EnvProfile {
    pub(crate) program: String,
    pub(crate) args: Vec<String>,
    pub(crate) purpose: String,
    pub(crate) environment_name: String,
    pub(crate) entry_id: String,
    pub(crate) program_sha256: [u8; 32],
}

pub(crate) fn parse_env_profile(data: &[u8]) -> Result<(EnvProfile, String), &'static str> {
    if data.len() > 32 * 1024 {
        return Err(INVALID_PROFILE);
    }
    let raw: RegisteredEnvProfile = serde_json::from_slice(data).map_err(|_| INVALID_PROFILE)?;
    if !valid_program(&raw.program)
        || raw.args.len() > 16
        || raw
            .args
            .iter()
            .any(|arg| arg.len() > 1024 || !visible_text(arg))
        || !label(&raw.purpose, 256)
        || !label(&raw.entry_id, 128)
        || !valid_environment_name(&raw.environment_name)
    {
        return Err(INVALID_PROFILE);
    }
    let program_sha256 = data_encoding::HEXLOWER_PERMISSIVE
        .decode(raw.program_sha256.as_bytes())
        .ok()
        .and_then(|digest| digest.try_into().ok())
        .ok_or(INVALID_PROFILE)?;
    let version = data_encoding::HEXLOWER.encode(&Sha256::digest(data));
    let profile = EnvProfile {
        program: raw.program,
        args: raw.args,
        purpose: raw.purpose,
        environment_name: raw.environment_name,
        entry_id: raw.entry_id,
        program_sha256,
    };
    Ok((profile, version))
}

fn visible_text(text: &str) -> bool {
    text.chars().all(|ch| {
        !ch.is_control()
            && !matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}

fn label(text: &str, max_len: usize) -> bool {
    !text.trim().is_empty() && text.len() <= max_len && visible_text(text)
}

fn valid_program(program: &str) -> bool {
    if !label(program, 260)
        || !matches!(program.as_bytes(), [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
    {
        return false;
    }
    let tail = &program[3..];
    tail.split(['\\', '/']).all(|part| {
        !part.is_empty()
            && !part.ends_with(['.', ' '])
            && !part.contains([':', '*', '?', '"', '<', '>', '|'])
            && !is_dos_device_name(part)
    }) && tail
        .rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("exe"))
}

fn is_dos_device_name(component: &str) -> bool {
    let stem = component
        .split_once('.')
        .map_or(component, |(stem, _)| stem);
    let stem = stem.trim_end_matches(' ').to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    stem.strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}

fn valid_environment_name(name: &str) -> bool {
    if name.len() > 64
        || !matches!(name.as_bytes(), [first, rest @ ..] if first.is_ascii_alphabetic()
            && rest.iter().all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_'))
    {
        return false;
    }
    !matches!(
        name.to_ascii_uppercase().as_str(),
        "PATH" | "PATHEXT" | "SYSTEMROOT" | "SYSTEMDRIVE" | "WINDIR" | "COMSPEC" | "TEMP" | "TMP"
    )
}

#[cfg(windows)]
pub(crate) fn protect_registered_program(profile: &EnvProfile) -> std::io::Result<std::fs::File> {
    use crate::passkey_pipe_peer::{known_folder, verify_protected_path};
    use std::path::Path;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86};

    let program = Path::new(&profile.program);
    let ancestors: Vec<_> = program.ancestors().collect();
    for folder in [FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86] {
        let Ok(root) = known_folder(&folder) else {
            continue;
        };
        let Some(depth) = ancestors
            .iter()
            .enumerate()
            .skip(1)
            .find_map(|(depth, path)| {
                let matches = path.components().count() == root.components().count()
                    && path
                        .components()
                        .zip(root.components())
                        .all(|(first, second)| {
                            first.as_os_str().eq_ignore_ascii_case(second.as_os_str())
                        });
                matches.then_some(depth)
            })
        else {
            continue;
        };
        for path in ancestors[..=depth].iter().rev() {
            verify_protected_path(path)?;
        }
        return open_matching_program(program, &profile.program_sha256);
    }
    Err(unauthorized_program())
}

#[cfg(windows)]
fn unauthorized_program() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "unverified registered program",
    )
}

#[cfg(windows)]
fn open_matching_program(
    path: &std::path::Path,
    expected: &[u8; 32],
) -> std::io::Result<std::fs::File> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    };

    // Keep the image open without sharing write or delete access until process creation.
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(unauthorized_program());
    }
    let mut hash = Sha256::new();
    std::io::copy(&mut file, &mut hash)?;
    let actual: [u8; 32] = hash.finalize().into();
    if &actual != expected {
        return Err(unauthorized_program());
    }
    Ok(file)
}

#[cfg(windows)]
fn windows_command_line(program: &str, args: &[String]) -> Vec<u16> {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;

    let mut line = vec![QUOTE];
    line.extend(program.encode_utf16());
    line.push(QUOTE);
    for arg in args {
        line.extend([u16::from(b' '), QUOTE]);
        let mut slashes = 0;
        for unit in arg.encode_utf16() {
            if unit == BACKSLASH {
                slashes += 1;
                continue;
            }
            // Windows counts pairs of backslashes separately from an escaped quote.
            let escapes = if unit == QUOTE {
                slashes * 2 + 1
            } else {
                slashes
            };
            line.resize(line.len() + escapes, BACKSLASH);
            line.push(unit);
            slashes = 0;
        }
        line.resize(line.len() + slashes * 2, BACKSLASH);
        line.push(QUOTE);
    }
    line.push(0);
    line
}

#[cfg(windows)]
fn windows_environment_block(
    system_root: &std::ffi::OsStr,
    name: &str,
    secret: &[u8],
) -> Option<zeroize::Zeroizing<Vec<u16>>> {
    use std::{ffi::OsStr, os::windows::ffi::OsStrExt};
    use zeroize::Zeroizing;

    let secret = std::str::from_utf8(secret).ok()?;
    if !valid_environment_name(name)
        || secret.contains('\0')
        || system_root.is_empty()
        || system_root.encode_wide().any(|unit| unit == 0)
    {
        return None;
    }

    let mut entries = [(name, OsStr::new(secret)), ("SystemRoot", system_root)];
    if name.to_ascii_uppercase().as_str() > "SYSTEMROOT" {
        entries.swap(0, 1);
    }
    let capacity = entries
        .iter()
        .map(|(name, value)| name.len() + value.encode_wide().count() + 2)
        .sum::<usize>()
        + 1;
    let mut block = Zeroizing::new(Vec::with_capacity(capacity));
    for (name, value) in entries {
        block.extend(name.encode_utf16());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        block.push(0);
    }
    block.push(0);
    Some(block)
}

#[cfg(windows)]
fn single_process_job() -> std::io::Result<std::os::windows::io::OwnedHandle> {
    use std::{
        io,
        mem::size_of_val,
        os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
        ptr,
    };
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    // An unnamed, non-inheritable job keeps its lifetime tied to this handle.
    let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let job = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.ActiveProcessLimit = 1;
    info.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let configured = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            ptr::from_ref(&info).cast(),
            size_of_val(&info) as u32,
        )
    };
    if configured == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

#[cfg(windows)]
struct StartupAttributes<'a> {
    list: windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST,
    _storage: Vec<usize>,
    _job_handles: &'a [windows_sys::Win32::Foundation::HANDLE; 1],
    _stdio_handles: Option<&'a [windows_sys::Win32::Foundation::HANDLE; 1]>,
}

#[cfg(windows)]
impl<'a> StartupAttributes<'a> {
    fn for_job(
        handles: &'a [windows_sys::Win32::Foundation::HANDLE; 1],
        stdio_handles: Option<&'a [windows_sys::Win32::Foundation::HANDLE; 1]>,
    ) -> std::io::Result<Self> {
        use std::{
            io,
            mem::{size_of, size_of_val},
            ptr,
        };
        use windows_sys::Win32::System::Threading::{
            InitializeProcThreadAttributeList, UpdateProcThreadAttribute,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
        };

        let count = if stdio_handles.is_some() { 2 } else { 1 };
        let mut bytes = 0;
        // The sizing call intentionally passes a null list.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut bytes) };
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        let list = storage.as_mut_ptr().cast();
        if unsafe { InitializeProcThreadAttributeList(list, count, 0, &mut bytes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let attributes = Self {
            list,
            _storage: storage,
            _job_handles: handles,
            _stdio_handles: stdio_handles,
        };
        let configured = unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                handles.as_ptr().cast(),
                size_of_val(handles),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if configured == 0 {
            return Err(io::Error::last_os_error());
        }
        if let Some(handles) = stdio_handles {
            let configured = unsafe {
                UpdateProcThreadAttribute(
                    list,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    handles.as_ptr().cast(),
                    size_of_val(handles),
                    ptr::null_mut(),
                    ptr::null(),
                )
            };
            if configured == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(attributes)
    }

    fn as_ptr(&self) -> windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST {
        self.list
    }
}

#[cfg(windows)]
struct RunningFixedProcess {
    _job: std::os::windows::io::OwnedHandle,
    process: std::os::windows::io::OwnedHandle,
    thread: std::os::windows::io::OwnedHandle,
}

#[cfg(windows)]
impl RunningFixedProcess {
    fn resume(&self) -> std::io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Threading::ResumeThread;

        if unsafe { ResumeThread(self.thread.as_raw_handle()) } == u32::MAX {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(windows)]
fn spawn_fixed_process(
    profile: &EnvProfile,
    environment: &[u16],
) -> std::io::Result<RunningFixedProcess> {
    use std::{
        fs::OpenOptions,
        io,
        mem::size_of_val,
        os::windows::{
            ffi::OsStrExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        path::Path,
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT},
        System::Threading::{
            CreateProcessW, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
            EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
            STARTUPINFOEXW,
        },
    };

    let directory = Path::new(&profile.program)
        .parent()
        .ok_or_else(|| io::Error::other("registered program has no parent directory"))?;
    let directory: Vec<_> = directory.as_os_str().encode_wide().chain([0]).collect();
    let application: Vec<_> = profile.program.encode_utf16().chain([0]).collect();
    let mut command_line = windows_command_line(&profile.program, &profile.args);

    let null: OwnedHandle = OpenOptions::new()
        .read(true)
        .write(true)
        .open(r"\\.\NUL")?
        .into();
    let null_handle = null.as_raw_handle();
    if unsafe { SetHandleInformation(null_handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        return Err(io::Error::last_os_error());
    }

    let job = single_process_job()?;
    let job_handles = [job.as_raw_handle()];
    let stdio_handles = [null_handle];
    let attributes = StartupAttributes::for_job(&job_handles, Some(&stdio_handles))?;

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of_val(&startup) as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = null_handle;
    startup.StartupInfo.hStdOutput = null_handle;
    startup.StartupInfo.hStdError = null_handle;
    startup.lpAttributeList = attributes.as_ptr();
    let mut process_info = PROCESS_INFORMATION::default();
    let created = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            CREATE_NO_WINDOW
                | CREATE_SUSPENDED
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            directory.as_ptr(),
            &startup.StartupInfo,
            &mut process_info,
        )
    };
    if created == 0 {
        return Err(io::Error::last_os_error());
    }
    let process = unsafe { OwnedHandle::from_raw_handle(process_info.hProcess) };
    let thread = unsafe { OwnedHandle::from_raw_handle(process_info.hThread) };
    Ok(RunningFixedProcess {
        _job: job,
        process,
        thread,
    })
}

#[cfg(windows)]
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum EnvProbeOutcome {
    Succeeded,
    Cancelled,
    Expired,
    Failed,
}

#[cfg(windows)]
fn stopped(deadline: std::time::Instant, cancelled: &dyn Fn() -> bool) -> Option<EnvProbeOutcome> {
    if cancelled() {
        Some(EnvProbeOutcome::Cancelled)
    } else if std::time::Instant::now() >= deadline {
        Some(EnvProbeOutcome::Expired)
    } else {
        None
    }
}

#[cfg(windows)]
pub(crate) fn run_approved_env_probe(
    profile: &EnvProfile,
    secret: zeroize::Zeroizing<Vec<u8>>,
    deadline: std::time::Instant,
    cancelled: &dyn Fn() -> bool,
) -> EnvProbeOutcome {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;

    if let Some(outcome) = stopped(deadline, cancelled) {
        return outcome;
    }
    let Ok(image_guard) = protect_registered_program(profile) else {
        return EnvProbeOutcome::Failed;
    };
    let mut system_root = [0; 260];
    let size = unsafe { GetWindowsDirectoryW(system_root.as_mut_ptr(), system_root.len() as u32) }
        as usize;
    if size == 0 || size >= system_root.len() {
        return EnvProbeOutcome::Failed;
    }
    let system_root = OsString::from_wide(&system_root[..size]);
    let Some(environment) =
        windows_environment_block(&system_root, &profile.environment_name, &secret)
    else {
        return EnvProbeOutcome::Failed;
    };
    drop(secret);
    if let Some(outcome) = stopped(deadline, cancelled) {
        return outcome;
    }
    let process = spawn_fixed_process(profile, &environment);
    drop(environment);
    drop(image_guard);
    let Ok(process) = process else {
        return EnvProbeOutcome::Failed;
    };
    if let Some(outcome) = stopped(deadline, cancelled) {
        return outcome;
    }
    if process.resume().is_err() {
        return EnvProbeOutcome::Failed;
    }
    wait_for_fixed_process(process, deadline, cancelled)
}

#[cfg(windows)]
fn wait_for_fixed_process(
    process: RunningFixedProcess,
    deadline: std::time::Instant,
    cancelled: &dyn Fn() -> bool,
) -> EnvProbeOutcome {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{
        Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{GetExitCodeProcess, WaitForSingleObject},
    };

    let handle = process.process.as_raw_handle();
    loop {
        if let Some(outcome) = stopped(deadline, cancelled) {
            return outcome;
        }
        match unsafe { WaitForSingleObject(handle, 10) } {
            WAIT_TIMEOUT => continue,
            WAIT_OBJECT_0 => {
                if let Some(outcome) = stopped(deadline, cancelled) {
                    return outcome;
                }
                let mut code = u32::MAX;
                return if unsafe { GetExitCodeProcess(handle, &mut code) } != 0 && code == 0 {
                    EnvProbeOutcome::Succeeded
                } else {
                    EnvProbeOutcome::Failed
                };
            }
            _ => return EnvProbeOutcome::Failed,
        }
    }
}

#[cfg(windows)]
impl Drop for StartupAttributes<'_> {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Threading::DeleteProcThreadAttributeList;

        unsafe { DeleteProcThreadAttributeList(self.list) };
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::{
        open_matching_program, single_process_job, windows_command_line, windows_environment_block,
        StartupAttributes,
    };
    use sha2::{Digest, Sha256};
    use std::{
        fs, io,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    struct Fixture(PathBuf);

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn environment_contains_only_system_root_and_the_registered_value() {
        use std::ffi::OsStr;

        let system_root = OsStr::new(r"C:\Windows");
        let block =
            windows_environment_block(system_root, "SERVICE_TOKEN", "試験\n値".as_bytes()).unwrap();
        let entries = String::from_utf16(&block).unwrap();
        assert_eq!(
            entries,
            "SERVICE_TOKEN=試験\n値\0SystemRoot=C:\\Windows\0\0"
        );
        let block = windows_environment_block(system_root, "zz_TOKEN", b"value").unwrap();
        assert_eq!(
            String::from_utf16(&block).unwrap(),
            "SystemRoot=C:\\Windows\0zz_TOKEN=value\0\0"
        );
        assert!(windows_environment_block(system_root, "SERVICE_TOKEN", b"v\0alue").is_none());
        assert!(windows_environment_block(system_root, "SERVICE_TOKEN", &[0xff]).is_none());
        assert!(windows_environment_block(system_root, "SystemRoot", b"value").is_none());
    }

    #[test]
    fn command_line_keeps_the_registered_arguments_separate() {
        use windows_sys::Win32::{Foundation::LocalFree, UI::Shell::CommandLineToArgvW};

        let program = r"C:\Program Files\Fixture\check.exe";
        let args = [
            "",
            "two words",
            r#"quote"inside"#,
            r"ends with \",
            r#"\\\""#,
            "日本語",
            "&|^%",
        ]
        .map(str::to_owned);
        let command_line = windows_command_line(program, &args);
        let mut count = 0;
        let argv = unsafe { CommandLineToArgvW(command_line.as_ptr(), &mut count) };
        assert!(!argv.is_null());
        let actual: Vec<_> = (0..count as usize)
            .map(|index| {
                let arg = unsafe { *argv.add(index) };
                let size = (0..)
                    .find(|offset| unsafe { *arg.add(*offset) } == 0)
                    .unwrap();
                String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(arg, size) })
            })
            .collect();
        unsafe { LocalFree(argv.cast()) };
        assert_eq!(
            actual,
            std::iter::once(program.to_owned())
                .chain(args)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn fixed_process_receives_the_registered_environment_and_null_stdio() -> io::Result<()> {
        use super::{spawn_fixed_process, EnvProfile};
        use std::{ffi::OsStr, os::windows::io::AsRawHandle};
        use windows_sys::Win32::{
            Foundation::WAIT_OBJECT_0,
            Storage::FileSystem::{GetFileType, FILE_TYPE_CHAR},
            System::{
                Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
                Threading::{GetExitCodeProcess, WaitForSingleObject},
            },
        };

        if std::env::var("KV_ENV_PROBE_CHILD").as_deref() == Ok("test-value") {
            assert!(std::env::var_os("PATH").is_none());
            assert!(std::env::var_os("SystemRoot").is_some());
            for stream in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                assert_eq!(unsafe { GetFileType(GetStdHandle(stream)) }, FILE_TYPE_CHAR);
            }
            return Ok(());
        }

        let profile = EnvProfile {
            program: std::env::current_exe()?.into_os_string().into_string().unwrap(),
            args: vec![
                "--exact".into(),
                "env_probe::windows_tests::fixed_process_receives_the_registered_environment_and_null_stdio".into(),
                "--nocapture".into(),
            ],
            purpose: "Verify protected process launch".into(),
            environment_name: "KV_ENV_PROBE_CHILD".into(),
            entry_id: "local-fixture".into(),
            program_sha256: [0; 32],
        };
        let system_root = std::env::var_os("SystemRoot").unwrap();
        let environment = windows_environment_block(
            OsStr::new(&system_root),
            &profile.environment_name,
            b"test-value",
        )
        .unwrap();
        let running = spawn_fixed_process(&profile, &environment)?;
        running.resume()?;
        let process = running.process.as_raw_handle();
        assert_eq!(
            unsafe { WaitForSingleObject(process, 5_000) },
            WAIT_OBJECT_0
        );
        let mut code = u32::MAX;
        assert_ne!(unsafe { GetExitCodeProcess(process, &mut code) }, 0);
        assert_eq!(code, 0);
        Ok(())
    }

    #[test]
    fn cancelled_and_expired_requests_stop_before_image_verification() {
        use super::{parse_env_profile, run_approved_env_probe, EnvProbeOutcome};
        use std::time::{Duration, Instant};
        use zeroize::Zeroizing;

        // The registration points at an image that cannot pass the installed-image check.
        let (profile, _) = parse_env_profile(br#"{"program":"C:\\missing\\fixture.exe","args":[],"purpose":"test","environmentName":"SERVICE_TOKEN","entryId":"fixture","programSha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#).unwrap();
        assert_eq!(
            run_approved_env_probe(
                &profile,
                Zeroizing::new(vec![0]),
                Instant::now() + Duration::from_secs(5),
                &|| true,
            ),
            EnvProbeOutcome::Cancelled
        );
        assert_eq!(
            run_approved_env_probe(&profile, Zeroizing::new(vec![0]), Instant::now(), &|| false),
            EnvProbeOutcome::Expired
        );
    }

    #[test]
    fn running_fixed_process_exits_when_cancelled_or_expired() -> io::Result<()> {
        use super::{spawn_fixed_process, wait_for_fixed_process, EnvProbeOutcome, EnvProfile};
        use crate::app_handoff::{
            app_handoff_set_vault_unlocked, unlock_test_session, unlocked_session_generation,
        };
        use std::{
            os::windows::io::AsRawHandle,
            time::{Duration, Instant},
        };
        use windows_sys::Win32::{
            Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
            System::Threading::WaitForSingleObject,
        };

        if std::env::var("KV_ENV_PROBE_WAIT").as_deref() == Ok("fixture") {
            std::thread::sleep(Duration::from_secs(30));
            return Ok(());
        }

        let profile = EnvProfile {
            program: std::env::current_exe()?
                .into_os_string()
                .into_string()
                .unwrap(),
            args: vec![
                "--exact".into(),
                "env_probe::windows_tests::running_fixed_process_exits_when_cancelled_or_expired"
                    .into(),
            ],
            purpose: "Verify process cancellation and expiration".into(),
            environment_name: "KV_ENV_PROBE_WAIT".into(),
            entry_id: "local-fixture".into(),
            program_sha256: [0; 32],
        };
        let system_root = std::env::var_os("SystemRoot").unwrap();
        let environment =
            windows_environment_block(&system_root, &profile.environment_name, b"fixture").unwrap();
        for expected in [EnvProbeOutcome::Cancelled, EnvProbeOutcome::Expired] {
            let (_guard, generation) = unlock_test_session();
            let running = spawn_fixed_process(&profile, &environment)?;
            let observed = running.process.try_clone()?;
            running.resume()?;
            assert_eq!(
                unsafe { WaitForSingleObject(observed.as_raw_handle(), 30) },
                WAIT_TIMEOUT
            );
            let started = Instant::now();
            let (duration, cancelled) = if expected == EnvProbeOutcome::Cancelled {
                (Duration::from_secs(5), true)
            } else {
                (Duration::from_millis(60), false)
            };
            let lock = cancelled.then(|| {
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(60));
                    app_handoff_set_vault_unlocked(false, generation + 1).unwrap();
                })
            });
            let reason = wait_for_fixed_process(running, started + duration, &|| {
                unlocked_session_generation() != Some(generation)
            });
            if let Some(lock) = lock {
                lock.join().unwrap();
            }
            assert_eq!(reason, expected);
            assert_eq!(
                unsafe { WaitForSingleObject(observed.as_raw_handle(), 1_000) },
                WAIT_OBJECT_0
            );
        }
        Ok(())
    }

    #[test]
    fn job_allows_one_process_and_terminates_on_close() -> io::Result<()> {
        use std::{mem::size_of_val, os::windows::io::AsRawHandle, ptr};
        use windows_sys::Win32::System::JobObjects::{
            JobObjectExtendedLimitInformation, QueryInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        let job = single_process_job()?;
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let size = size_of_val(&info) as u32;
        let result = unsafe {
            QueryInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                ptr::from_mut(&mut info).cast(),
                size,
                ptr::null_mut(),
            )
        };
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        assert_eq!(info.BasicLimitInformation.ActiveProcessLimit, 1);
        assert_eq!(
            info.BasicLimitInformation.LimitFlags,
            JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        );
        Ok(())
    }

    #[test]
    fn process_is_in_job_before_execution_and_dies_when_the_job_closes() -> io::Result<()> {
        use std::{
            mem::size_of_val,
            os::windows::{
                ffi::OsStrExt,
                io::{AsRawHandle, FromRawHandle, OwnedHandle},
            },
            ptr,
        };
        use windows_sys::Win32::{
            Foundation::WAIT_OBJECT_0,
            System::{
                JobObjects::IsProcessInJob,
                Threading::{
                    CreateProcessW, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW,
                    CREATE_SUSPENDED, EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION,
                    STARTUPINFOEXW,
                },
            },
        };

        let job = single_process_job()?;
        let handles = [job.as_raw_handle()];
        let attributes = StartupAttributes::for_job(&handles, None)?;
        let application: Vec<u16> = std::env::current_exe()?
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of_val(&startup) as u32;
        startup.lpAttributeList = attributes.as_ptr();
        let mut process_info = PROCESS_INFORMATION::default();
        let created = unsafe {
            CreateProcessW(
                application.as_ptr(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_SUSPENDED,
                ptr::null(),
                ptr::null(),
                &startup.StartupInfo,
                &mut process_info,
            )
        };
        if created == 0 {
            return Err(io::Error::last_os_error());
        }
        let process = unsafe { OwnedHandle::from_raw_handle(process_info.hProcess) };
        let _thread = unsafe { OwnedHandle::from_raw_handle(process_info.hThread) };
        let mut assigned = 0;
        let checked =
            unsafe { IsProcessInJob(process.as_raw_handle(), job.as_raw_handle(), &mut assigned) };
        if checked == 0 || assigned == 0 {
            let error = if checked == 0 {
                io::Error::last_os_error()
            } else {
                io::Error::other("suspended test process was not assigned to the job")
            };
            // The test created this suspended process and must reap it even on failure.
            unsafe { TerminateProcess(process.as_raw_handle(), 1) };
            unsafe { WaitForSingleObject(process.as_raw_handle(), 2_000) };
            return Err(error);
        }
        drop(attributes);
        drop(job);
        assert_eq!(
            unsafe { WaitForSingleObject(process.as_raw_handle(), 2_000) },
            WAIT_OBJECT_0
        );
        Ok(())
    }

    #[test]
    fn holds_a_matching_image_open_against_writes() -> io::Result<()> {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let fixture = Fixture(std::env::temp_dir().join(format!("kv-env-probe-{unique}.exe")));
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&fixture.0)?;
        io::Write::write_all(&mut file, b"registered executable fixture")?;
        drop(file);
        let sha = Sha256::digest(b"registered executable fixture").into();
        assert!(open_matching_program(&fixture.0, &[0; 32]).is_err());
        let guard = open_matching_program(&fixture.0, &sha)?;
        assert!(fs::OpenOptions::new().write(true).open(&fixture.0).is_err());
        drop(guard);
        assert!(fs::OpenOptions::new().write(true).open(&fixture.0).is_ok());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::parse_env_profile;

    const FIXTURE: &str = r#"{"program":"C:\\Program Files\\Fixture\\check.exe","args":["--check","a b"],"purpose":"Check one service","environmentName":"SERVICE_TOKEN","entryId":"personal-1","programSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;

    #[test]
    fn fixed_profile_binds_every_registered_field() {
        let (profile, version) = parse_env_profile(FIXTURE.as_bytes()).unwrap();
        assert_eq!(profile.program, r"C:\Program Files\Fixture\check.exe");
        assert_eq!(profile.args, ["--check", "a b"]);
        assert_eq!(profile.purpose, "Check one service");
        assert_eq!(profile.environment_name, "SERVICE_TOKEN");
        assert_eq!(profile.entry_id, "personal-1");
        assert_eq!(profile.program_sha256, [0xaa; 32]);
        assert_eq!(version.len(), 64);
        for changed in [
            FIXTURE.replace("check.exe", "other.exe"),
            FIXTURE.replace("--check", "--other"),
            FIXTURE.replace("Check one service", "Check another service"),
            FIXTURE.replace("SERVICE_TOKEN", "SERVICE_KEY"),
            FIXTURE.replace("personal-1", "personal-2"),
            FIXTURE.replacen("aaaaaaaa", "bbbbbbbb", 1),
        ] {
            assert_ne!(version, parse_env_profile(changed.as_bytes()).unwrap().1);
        }
    }

    #[test]
    fn rejects_ambiguous_program_paths_and_unregistered_secret_fields() {
        for changed in [
            FIXTURE.replace(r"C:\\Program Files\\Fixture\\check.exe", "check.exe"),
            FIXTURE.replace(
                r"C:\\Program Files\\Fixture\\check.exe",
                r"\\\\server\\share\\check.exe",
            ),
            FIXTURE.replace(r"Fixture\\check.exe", r"Fixture\\..\\check.exe"),
            FIXTURE.replace("check.exe", "check.cmd"),
            FIXTURE.replace("check.exe", "check.exe:other.exe"),
            FIXTURE.replace("SERVICE_TOKEN", "SERVICE=TOKEN"),
            FIXTURE.replace("SERVICE_TOKEN", "SystemRoot"),
            FIXTURE.replace("--check", r"--check\u0000"),
            FIXTURE.replacen("aaaaaaaa", "not-hex!", 1),
            FIXTURE.replacen('{', r#"{"secret":"fixture","#, 1),
        ] {
            assert!(parse_env_profile(changed.as_bytes()).is_err());
        }
    }

    #[test]
    fn rejects_dos_device_names_in_program_paths() {
        for name in ["NUL.exe", "com1.exe", "LPT².exe", "CON .exe"] {
            assert!(parse_env_profile(FIXTURE.replace("check.exe", name).as_bytes()).is_err());
        }
        let device_directory = FIXTURE.replace("Fixture", "AUX");
        assert!(parse_env_profile(device_directory.as_bytes()).is_err());
        let normal = FIXTURE.replace("check.exe", "console.exe");
        assert!(parse_env_profile(normal.as_bytes()).is_ok());
    }
}
