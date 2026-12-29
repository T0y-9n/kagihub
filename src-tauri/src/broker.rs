//! This app hosts the vault's rendezvous broker.
//!
//! **Why.** Until now only the Chrome extension actually fulfilled credential handoffs, because it was the
//! only place that could decrypt the vault. As a result, an AI could look up an ID and password only while
//! Chrome was open. It should work in the background without Chrome.
//!
//! Moving the delivery role into this app requires the right to talk to the broker. So instead of **creating
//! a new privilege, this app takes ownership itself**. If the side that holds the vault has the token from
//! the start, nobody needs to be granted the right to read `/v1/apps/pending`. The deciding point was that
//! this avoids opening a hole where one paired app could approve handoffs addressed to other apps.
//!
//! **First come, first served.** If a broker is already answering, never start another. If the other side
//! (for example Mail-Thunder) owns it, this app connects by pairing; if this app is first, the other side
//! pairs with it. Resident apps must not break whichever starts first.
//!
//! **The token is persisted.** Per-app tokens are derived from the broker token with HMAC, so regenerating it
//! on every start would force every app to be approved again. It is a rendezvous value, not a vault key, so
//! as in Mail-Thunder it is stored sealed with DPAPI (vault contents never come here).

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use sha2::Digest;

/// Default port from the broker contract.
pub const BROKER_PORT: u16 = 7341;

/// Environment variable for tests. When set, the broker the desktop starts and talks to uses that port
/// (to keep it apart from the real 7341).
#[cfg(debug_assertions)]
const BROKER_PORT_ENV: &str = "KV_DESKTOP_BROKER_PORT";

/// Returns the broker port. Development builds can select an isolated test port.
pub fn broker_port() -> u16 {
    #[cfg(debug_assertions)]
    {
        static PORT: std::sync::OnceLock<u16> = std::sync::OnceLock::new();
        *PORT.get_or_init(|| broker_port_from(std::env::var_os(BROKER_PORT_ENV).as_deref()))
    }
    #[cfg(not(debug_assertions))]
    {
        BROKER_PORT
    }
}

#[cfg(any(debug_assertions, test))]
fn broker_port_from(value: Option<&std::ffi::OsStr>) -> u16 {
    let Some(value) = value else { return BROKER_PORT };
    match value.to_str().and_then(|text| text.parse::<u16>().ok()) {
        Some(port) if port >= 1024 && value.to_str().is_some_and(|text| text.bytes().all(|b| b.is_ascii_digit())) => port,
        _ => 0,
    }
}
/// How long a broker that is still running may take to answer. The start runs on its own
/// thread (broker_startup.rs), so a long wait costs no white window. 15 s was too short:
/// on a busy PC the installed broker answered after 18.7 s and was killed (2026-12-02 16:49).
const START_WAIT: Duration = Duration::from_secs(90);
/// Where the broker's own output goes (set on the broker command; the default is native-state).
const BROKER_LOG_PATH_ENV: &str = "KV_BROKER_LOG_PATH";
const BROKER_LOG_FILENAME: &str = "broker.log";
/// How much of the broker's output a start failure carries in its message.
const FAILURE_LOG_TAIL_BYTES: usize = 600;
const HEALTH_TIMEOUT: Duration = Duration::from_millis(800);
const NATIVE_STATE_DIRECTORY: &str = "native-state";
const LEGACY_INSTALL_DIRECTORY: &str = "Key-Vault";
const ATOMIC_REPLACE_HELPER_FILENAME: &str = "key-vault-atomic-replace.exe";

/// State after startup. If `owned` is false, another app owns the broker.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrokerStatus {
    pub port: u16,
    pub running: bool,
    /// Whether this process started the broker.
    pub owned: bool,
    /// Why an attempt to start failed. Do not silently report it as merely absent.
    pub failure: Option<String>,
    /// The process that holds the port while this desktop does not (name and PID only).
    pub blocker: Option<Blocker>,
}

/// Who listens on the broker port when it is not this desktop's own broker.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Blocker {
    pub pid: u32,
    /// File name of the executable, when the OS lets this user read it.
    pub exe: Option<String>,
}

/// What the OS listening table says about a port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listener {
    Free,
    Held(Blocker),
    /// The table could not be read.
    Unknown,
}

/// Who listens on `port` (IPv4, any address). Reads the OS table; never connects.
#[cfg(windows)]
pub fn listener_on(port: u16) -> Listener {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_LISTENER,
    };
    const NO_ERROR: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const AF_INET: u32 = 2;
    let mut size: u32 = 0;
    // u32 storage keeps the table aligned; every field of the rows is a u32.
    let mut buffer: Vec<u32> = Vec::new();
    // The table can grow between the size query and the read, so ask again a few times.
    for _ in 0..4 {
        let table = if buffer.is_empty() {
            std::ptr::null_mut()
        } else {
            buffer.as_mut_ptr().cast::<std::ffi::c_void>()
        };
        let answer = unsafe {
            GetExtendedTcpTable(table, &mut size, 0, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0)
        };
        match answer {
            NO_ERROR if !buffer.is_empty() => {
                let bytes = buffer.len() * std::mem::size_of::<u32>();
                let count = buffer[0] as usize;
                let rows_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
                if rows_offset + count * std::mem::size_of::<MIB_TCPROW_OWNER_PID>() > bytes {
                    return Listener::Unknown;
                }
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        buffer
                            .as_ptr()
                            .cast::<u8>()
                            .add(rows_offset)
                            .cast::<MIB_TCPROW_OWNER_PID>(),
                        count,
                    )
                };
                // dwLocalPort keeps the port in network byte order in its low 16 bits.
                return rows
                    .iter()
                    .find(|row| u16::from_be(row.dwLocalPort as u16) == port)
                    .map_or(Listener::Free, |row| {
                        Listener::Held(Blocker {
                            pid: row.dwOwningPid,
                            exe: image_name_of(row.dwOwningPid),
                        })
                    });
            }
            // An empty table answers NO_ERROR to the size query.
            NO_ERROR => return Listener::Free,
            ERROR_INSUFFICIENT_BUFFER => {
                buffer = vec![0; (size as usize).div_ceil(std::mem::size_of::<u32>())];
            }
            _ => return Listener::Unknown,
        }
    }
    Listener::Unknown
}

#[cfg(not(windows))]
pub fn listener_on(_port: u16) -> Listener {
    Listener::Unknown
}

/// The file name of the program a process runs, when this user may ask the OS for it.
#[cfg(windows)]
fn image_name_of(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return None;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buffer = vec![0_u16; 1024];
    let mut length = buffer.len() as u32;
    let read = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut length) };
    unsafe { CloseHandle(handle) };
    if read == 0 {
        return None;
    }
    let path = String::from_utf16_lossy(&buffer[..length as usize]);
    path.rsplit(['\\', '/']).next().map(str::to_owned).filter(|name| !name.is_empty())
}

/// Whether `GET /v1/health` returns 200. A public route that needs no authentication.
pub fn broker_alive(port: u16) -> bool {
    // Windows retries the SYN of a refused loopback connect for about two seconds, so a connect to a
    // port nobody listens on always ran out HEALTH_TIMEOUT. The OS listening table answers at once.
    #[cfg(windows)]
    if port_has_listener(port) == Some(false) {
        return false;
    }
    let Ok(mut stream) = TcpStream::connect_timeout(
        &SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into(),
        HEALTH_TIMEOUT,
    ) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(HEALTH_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HEALTH_TIMEOUT));
    let request =
        format!("GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut head = [0u8; 32];
    let Ok(read) = stream.read(&mut head) else {
        return false;
    };
    head[..read].starts_with(b"HTTP/1.1 200")
}

/// Whether the OS lists a TCP (IPv4) listener on `port`, on any address. `None` when the table
/// cannot be read; the caller then probes as before. Reading the table never connects.
#[cfg(windows)]
fn port_has_listener(port: u16) -> Option<bool> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetTcpTable, MIB_TCPROW_LH, MIB_TCPTABLE, MIB_TCP_STATE_LISTEN,
    };
    const NO_ERROR: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    let mut size: u32 = 0;
    // u32 storage keeps the table aligned; every field of the rows is a u32.
    let mut buffer: Vec<u32> = Vec::new();
    // The table can grow between the size query and the read, so ask again a few times.
    for _ in 0..4 {
        let table = if buffer.is_empty() {
            std::ptr::null_mut()
        } else {
            buffer.as_mut_ptr().cast::<MIB_TCPTABLE>()
        };
        match unsafe { GetTcpTable(table, &mut size, 0) } {
            NO_ERROR if !buffer.is_empty() => {
                let bytes = buffer.len() * std::mem::size_of::<u32>();
                let count = buffer[0] as usize;
                let rows_offset = std::mem::offset_of!(MIB_TCPTABLE, table);
                if rows_offset + count * std::mem::size_of::<MIB_TCPROW_LH>() > bytes {
                    return None;
                }
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        buffer.as_ptr().cast::<u8>().add(rows_offset).cast::<MIB_TCPROW_LH>(),
                        count,
                    )
                };
                return Some(rows.iter().any(|row| {
                    // dwLocalPort keeps the port in network byte order in its low 16 bits.
                    let local_port = u16::from_be(row.dwLocalPort as u16);
                    let state = unsafe { row.Anonymous.dwState };
                    local_port == port && state == MIB_TCP_STATE_LISTEN as u32
                }));
            }
            // An empty table answers NO_ERROR to the size query.
            NO_ERROR => return Some(false),
            ERROR_INSUFFICIENT_BUFFER => {
                buffer = vec![0; (size as usize).div_ceil(std::mem::size_of::<u32>())];
            }
            _ => return None,
        }
    }
    None
}

/// The process handle is the authority to stop this specific child.
pub struct OwnedBroker {
    child: Child,
    /// Ends the broker and everything it started when this handle closes, however the desktop ends.
    #[cfg(windows)]
    _job: Option<std::os::windows::io::OwnedHandle>,
}

impl OwnedBroker {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The exit status if the broker has ended (for any reason), without waiting.
    pub fn try_exit(&mut self) -> Result<Option<std::process::ExitStatus>, String> {
        self.child
            .try_wait()
            .map_err(|error| format!("broker の状態を確認できません: {error}"))
    }

    fn check_running(&mut self) -> Result<(), String> {
        match self.child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => Err(format!("broker が起動中に終了しました ({status})")),
            Err(error) => Err(format!("broker の起動を確認できません: {error}")),
        }
    }
}

/// The broker log the command writes to: the command's own override, else native-state.
fn broker_log_path(command: &Command) -> Option<PathBuf> {
    let configured = command.get_envs().find_map(|(key, value)| {
        (key == std::ffi::OsStr::new(BROKER_LOG_PATH_ENV)).then(|| value.map(PathBuf::from))
    });
    match configured {
        Some(path) => path,
        None => local_app_data_root()
            .ok()
            .map(|root| native_state_root(&root).join(BROKER_LOG_FILENAME)),
    }
}

/// Opens the broker log fresh for this start; the broker's stdout and stderr both go there.
/// The log of the start before stays beside it: after a crash that is the one with the reason.
fn open_broker_log(path: &Path) -> Option<(std::fs::File, std::fs::File)> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).ok()?;
    }
    let _ = std::fs::rename(path, path.with_extension("log.1"));
    let out = std::fs::File::create(path).ok()?;
    let err = out.try_clone().ok()?;
    Some((out, err))
}

/// Appends the end of the broker's own output to a start failure, so the reason is not lost.
fn with_log_tail(failure: String, log: Option<&Path>) -> String {
    let Some(text) = log.and_then(|path| std::fs::read(path).ok()) else {
        return failure;
    };
    let start = text.len().saturating_sub(FAILURE_LOG_TAIL_BYTES);
    let tail = String::from_utf8_lossy(&text[start..]);
    let tail = tail.trim();
    if tail.is_empty() {
        failure
    } else {
        format!("{failure}: {tail}")
    }
}

impl Drop for OwnedBroker {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill() {
            if !matches!(self.child.try_wait(), Ok(Some(_))) {
                crate::desktop_log::note(&format!("the broker process could not be stopped: {error}"));
            }
            return;
        }
        if let Err(error) = self.child.wait() {
            crate::desktop_log::note(&format!("the end of the broker process could not be confirmed: {error}"));
        }
    }
}

pub type BrokerChildState = std::sync::Mutex<Option<OwnedBroker>>;

pub fn stop_on_exit(state: &BrokerChildState) {
    let child = state
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take();
    drop(child);
}

/// Use the broker if someone already owns one; otherwise start it ourselves.
pub fn ensure(script: Option<&Path>) -> (BrokerStatus, Option<OwnedBroker>) {
    ensure_on_port(script, broker_port(), load_or_create_token())
}

/// What a start attempt may be told besides the script: extra environment for the broker command
/// (a deployment setting; the trials use it to keep their state out of the real one) and a flag
/// that ends the attempt.
pub struct StartOptions<'a> {
    pub extra_env: &'a [(String, String)],
    pub cancel: &'a std::sync::atomic::AtomicBool,
}

fn ensure_on_port(
    script: Option<&Path>,
    port: u16,
    token: Result<String, String>,
) -> (BrokerStatus, Option<OwnedBroker>) {
    let never = std::sync::atomic::AtomicBool::new(false);
    ensure_with(
        script,
        port,
        token,
        &StartOptions {
            extra_env: &[],
            cancel: &never,
        },
    )
}

pub fn ensure_with(
    script: Option<&Path>,
    port: u16,
    token: Result<String, String>,
    options: &StartOptions<'_>,
) -> (BrokerStatus, Option<OwnedBroker>) {
    let result = token.and_then(|token| {
        let verify_listener = || {
            if crate::broker_client::broker_knows_token(port, &token) {
                Ok(None)
            } else {
                Err("待ち合わせ役は別のアプリが持っています".into())
            }
        };
        if broker_alive(port) {
            return verify_listener();
        }
        match start_broker(script, port, &token, options) {
            Ok(child) => Ok(Some(child)),
            // Another process may have started its listener while we were starting ours.
            Err(_) if broker_alive(port) => verify_listener(),
            Err(error) => Err(error),
        }
    });
    let (child, failure, running) = match result {
        Ok(child) => (child, None, true),
        Err(error) => (None, Some(error), false),
    };
    let blocker = match (&child, listener_on(port)) {
        (None, Listener::Held(blocker)) => Some(blocker),
        _ => None,
    };
    (
        BrokerStatus {
            port,
            running,
            owned: child.is_some(),
            failure,
            blocker,
        },
        child,
    )
}

fn start_broker(
    script: Option<&Path>,
    port: u16,
    token: &str,
    options: &StartOptions<'_>,
) -> Result<OwnedBroker, String> {
    let script = script
        .filter(|path| path.exists())
        .ok_or("broker の daemon.js が見つかりません (broker を build してください)")?;
    let mut command = broker_command(script)?;
    command.envs(options.extra_env.iter().map(|(name, value)| (name, value)));
    wait_serving(launch(command, script, port, token)?, port, token, options.cancel)
}

/// The command that starts the broker this desktop owns.
fn broker_command(script: &Path) -> Result<Command, String> {
    let node = node_command_for_script(script)
        .ok_or("broker 同梱の Node.js が見つかりません")?;
    let mut command = Command::new(node);
    crate::os_env::restrict_node_environment(&mut command);
    if !cfg!(debug_assertions) {
        remove_broker_runtime_overrides(&mut command);
    }
    command.env(
        "KV_BROKER_EXTENSION_ORIGIN",
        crate::native_fill_host::EXTENSION_ORIGIN.trim_end_matches('/'),
    );
    Ok(command)
}

fn remove_broker_runtime_overrides(command: &mut Command) {
    let overrides: Vec<_> = command
        .get_envs()
        .map(|(name, _)| name.to_owned())
        .chain(std::env::vars_os().map(|(name, _)| name))
        .filter(|name| {
            let name = name.to_string_lossy().to_ascii_uppercase();
            // The pairing ledger location is a documented deployment setting.
            (name.starts_with("KV_BROKER_") && name != "KV_BROKER_PAIRING_PATH")
                || name.starts_with("KV_SERVER_INSTALL_")
        })
        .collect();
    for name in overrides {
        command.env_remove(name);
    }
}

fn node_command_for_script(script: &Path) -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    let development_node = Some(PathBuf::from("node"));
    #[cfg(not(debug_assertions))]
    let development_node = None;
    script
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(|install_root| install_root.join("runtime").join("node.exe"))
        .filter(|path| path.is_file())
        .or(development_node)
}

#[cfg(windows)]
#[derive(Debug, PartialEq, Eq)]
struct PackagedBrokerEnvironment {
    package_id: String,
    release_path: PathBuf,
    helper_path: PathBuf,
    helper_sha256: String,
}

#[cfg(windows)]
fn file_sha256(path: &Path) -> Result<String, String> {
    let mut file = std::fs::File::open(path)
        .map_err(|error| format!("{} を読めません: {error}", path.display()))?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("{} のハッシュ計算に失敗しました: {error}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(data_encoding::HEXLOWER.encode(&hasher.finalize()))
}

#[cfg(windows)]
fn packaged_broker_environment_for(
    script: &Path,
    package_executable: &Path,
) -> Result<Option<PackagedBrokerEnvironment>, String> {
    let Some(release_path) = script
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
    else {
        return Ok(None);
    };
    if !release_path.join("runtime").join("node.exe").is_file() {
        return Ok(None);
    }
    if package_executable.parent() != Some(release_path.as_path()) {
        return Err("broker とデスクトップ実行ファイルの配布rootが一致しません".into());
    }
    let helper_path = release_path.join(ATOMIC_REPLACE_HELPER_FILENAME);
    if !helper_path.is_file() {
        return Err(format!(
            "署名台帳helperが見つかりません: {}",
            helper_path.display()
        ));
    }
    Ok(Some(PackagedBrokerEnvironment {
        package_id: file_sha256(package_executable)?,
        release_path,
        helper_sha256: file_sha256(&helper_path)?,
        helper_path,
    }))
}

#[cfg(windows)]
fn load_packaged_server_install_settings(
    program_data: &Path,
) -> Result<std::collections::BTreeMap<String, String>, &'static str> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    const INVALID: &str = "KagiHub: invalid protected server install settings";
    const UNSAFE: &str = "KagiHub: unsafe protected server install settings path";
    const MAX_BYTES: u64 = 64 * 1024;
    const ALLOWED: [&str; 4] = [
        "KV_SERVER_INSTALL_IDENTITIES",
        "KV_SERVER_INSTALL_DEDICATED_DESTINATIONS",
        "KV_SERVER_INSTALL_SSH_TIMEOUT_MS",
        "KV_SERVER_INSTALL_REQUEST_TTL_MS",
    ];

    let root = std::fs::symlink_metadata(program_data).map_err(|_| UNSAFE)?;
    if !root.is_dir() || root.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(UNSAFE);
    }
    let directory = program_data.join("Ryuko.KeyVault");
    let metadata = match std::fs::symlink_metadata(&directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Default::default());
        }
        Err(_) => return Err(UNSAFE),
    };
    if !metadata.is_dir() {
        return Err(UNSAFE);
    }
    crate::passkey_pipe_peer::verify_protected_path(&directory).map_err(|_| UNSAFE)?;

    let path = directory.join("server-install.json");
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Default::default());
        }
        Err(_) => return Err(UNSAFE),
    };
    if !metadata.is_file() {
        return Err(UNSAFE);
    }
    crate::passkey_pipe_peer::verify_protected_path(&path).map_err(|_| UNSAFE)?;
    let mut content = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| INVALID)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut content)
        .map_err(|_| INVALID)?;
    if content.len() as u64 > MAX_BYTES {
        return Err(INVALID);
    }
    let settings: std::collections::BTreeMap<String, String> =
        serde_json::from_slice(&content).map_err(|_| INVALID)?;
    if settings
        .iter()
        .any(|(key, value)| !ALLOWED.contains(&key.as_str()) || value.contains('\0'))
    {
        return Err(INVALID);
    }
    Ok(settings)
}

/// What a packaged desktop measured about itself and its helper when it first started a broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaunchIdentity {
    pub(crate) desktop_sha256: String,
    pub(crate) helper_sha256: String,
}

/// A restart is refused when the desktop file is the one that started first but the atomic-replace
/// helper beside it is not: something replaced the helper while this desktop ran.
pub(crate) fn check_restart_identity(
    first: &LaunchIdentity,
    now: &LaunchIdentity,
) -> Result<(), String> {
    if first.desktop_sha256 == now.desktop_sha256 && first.helper_sha256 != now.helper_sha256 {
        return Err(
            "署名台帳 helper が、このデスクトップを起動した後に差し替えられたため、broker を起こし直しません。鍵ハブを開き直してください。"
                .into(),
        );
    }
    Ok(())
}

/// The identity this process measured the first time it prepared a packaged broker start.
static FIRST_LAUNCH_IDENTITY: std::sync::Mutex<Option<LaunchIdentity>> = std::sync::Mutex::new(None);

#[cfg(windows)]
fn check_launch_identity(environment: &PackagedBrokerEnvironment) -> Result<(), String> {
    let now = LaunchIdentity {
        desktop_sha256: environment.package_id.clone(),
        helper_sha256: environment.helper_sha256.clone(),
    };
    let mut first = FIRST_LAUNCH_IDENTITY.lock().unwrap_or_else(|error| error.into_inner());
    match first.as_ref() {
        Some(first) => check_restart_identity(first, &now),
        None => {
            *first = Some(now);
            Ok(())
        }
    }
}

/// Measures the desktop and its helper now, if nothing did yet. A start that found the port taken
/// never reaches `launch`, and a helper replaced while it waited must not become the trusted one.
#[cfg(windows)]
pub fn remember_launch_identity(script: Option<&Path>) {
    let (Some(script), Ok(executable)) = (script, std::env::current_exe()) else {
        return;
    };
    if let Ok(Some(environment)) = packaged_broker_environment_for(script, &executable) {
        let _ = check_launch_identity(&environment);
    }
}

#[cfg(not(windows))]
pub fn remember_launch_identity(_script: Option<&Path>) {}

/// Puts a suspended broker into a job that ends it (and what it started) when the desktop's handle
/// closes, then lets it run. Without the job a desktop that was killed left its broker holding 7341.
#[cfg(windows)]
fn join_job_and_resume(child: &Child) -> Result<Option<std::os::windows::io::OwnedHandle>, String> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    #[link(name = "ntdll")]
    extern "system" {
        fn NtResumeProcess(process: *mut std::ffi::c_void) -> i32;
    }
    // No limit on the number of processes: the broker starts helpers of its own.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    let job = if job.is_null() {
        None
    } else {
        let job = unsafe { OwnedHandle::from_raw_handle(job) };
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let limited = unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                std::mem::size_of_val(&info) as u32,
            )
        };
        let assigned = limited != 0
            && unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } != 0;
        assigned.then_some(job)
    };
    if job.is_none() {
        // The broker is still stopped by the desktop's own exit path; only a hard kill is not covered.
        crate::desktop_log::note(&format!("the broker could not be put into the job: {}", std::io::Error::last_os_error()));
    }
    if unsafe { NtResumeProcess(child.as_raw_handle()) } < 0 {
        return Err("broker を動かし始められません".into());
    }
    Ok(job)
}

/// A broker process that has been started but has not been seen serving yet.
pub(crate) struct Launched {
    pub(crate) child: OwnedBroker,
    log: Option<PathBuf>,
}

fn spawn(command: Command, script: &Path, port: u16, token: &str) -> Result<OwnedBroker, String> {
    let never = std::sync::atomic::AtomicBool::new(false);
    wait_serving(launch(command, script, port, token)?, port, token, &never)
}

pub(crate) fn launch(
    mut command: Command,
    script: &Path,
    port: u16,
    token: &str,
) -> Result<Launched, String> {
    command
        .arg(script)
        .env("KV_BROKER_TOKEN", token)
        .env("KV_BROKER_PORT", port.to_string())
        .stdin(std::process::Stdio::null());
    // The broker's own output used to be discarded, so a broker that stopped left no reason
    // anywhere. It now goes to the broker log, and a failed start carries its last lines.
    let log = broker_log_path(&command);
    match log.as_deref().and_then(open_broker_log) {
        Some((out, err)) => {
            command.stdout(out).stderr(err);
        }
        None => {
            command
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let executable = std::env::current_exe()
            .map_err(|error| format!("デスクトップ実行ファイルを確認できません: {error}"))?;
        if let Some(environment) = packaged_broker_environment_for(script, &executable)? {
            check_launch_identity(&environment)?;
            if !cfg!(debug_assertions) {
                let program_data = crate::passkey_pipe_peer::known_folder(
                    &windows_sys::Win32::UI::Shell::FOLDERID_ProgramData,
                )
                .map_err(|_| "KagiHub: ProgramData is unavailable")?;
                command.envs(load_packaged_server_install_settings(&program_data)?);
                // Apps the installers registered pair without a person (spec 82-84).
                command.envs(crate::managed_apps::broker_environment());
            }
            command
                .env("KV_BROKER_PROTECTED_BOOTSTRAP", "1")
                .env("KV_BROKER_PACKAGE_ID", environment.package_id)
                .env("KV_BROKER_RELEASE_PATH", environment.release_path)
                .env("KV_BROKER_ATOMIC_REPLACE_PATH", environment.helper_path)
                .env("KV_BROKER_ATOMIC_REPLACE_SHA256", environment.helper_sha256);
        }
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // Started stopped, so it is in its job before it runs a single instruction.
        const CREATE_SUSPENDED: u32 = 0x0000_0004;
        command.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
    }
    let mut child = command.spawn().map_err(|error| {
        format!(
            "broker を起動できません (node {}): {error}",
            script.display()
        )
    })?;
    #[cfg(windows)]
    let job = match join_job_and_resume(&child) {
        Ok(job) => job,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    };
    Ok(Launched {
        child: OwnedBroker {
            child,
            #[cfg(windows)]
            _job: job,
        },
        log,
    })
}

/// Waits until the launched broker answers as this desktop's own. `cancel` ends the wait at once
/// (the child is dropped, which stops it).
pub(crate) fn wait_serving(
    launched: Launched,
    port: u16,
    token: &str,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<OwnedBroker, String> {
    let Launched { mut child, log } = launched;
    let started = Instant::now();
    let failed = |failure: String| with_log_tail(failure, log.as_deref());
    while started.elapsed() < START_WAIT {
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("broker の起動を中止しました".into());
        }
        child.check_running().map_err(failed)?;
        if broker_alive(port) {
            // **A 200 does not prove that this is our own broker.**
            // `/v1/health` is a public route without authentication and only one process can hold the port, so
            // the responder may be another app that got there first (Mail-Thunder, for example). This wait
            // ends the same way even when our node failed to start.
            // So before claiming ownership, check with the existing challenge server proof that **the peer
            // knows the same token** (broker_client). Returning `owned: true` and the token without checking
            // would **hand the window a token that does not work**, and nobody could tell why it gets 401.
            return if crate::broker_client::broker_knows_token(port, token) {
                child.check_running().map_err(failed)?;
                Ok(child)
            } else {
                Err("待ち合わせ役は別のアプリが持っています".into())
            };
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    child.check_running().map_err(failed)?;
    Err(failed("broker が起動しましたが応答しません".into()))
}

fn local_app_data_root() -> Result<PathBuf, String> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| "LOCALAPPDATA が読めません".to_string())
}

/// Where the desktop keeps its own state files.
#[allow(dead_code)] // the probes include this file without the desktop log
pub(crate) fn native_state_directory() -> Result<PathBuf, String> {
    Ok(native_state_root(&local_app_data_root()?))
}

fn native_state_root(local_app_data: &Path) -> PathBuf {
    local_app_data
        .join("com.ryuko.keyvault")
        .join(NATIVE_STATE_DIRECTORY)
}

fn legacy_state_root(local_app_data: &Path) -> PathBuf {
    local_app_data.join(LEGACY_INSTALL_DIRECTORY)
}

fn token_path_in(local_app_data: &Path) -> PathBuf {
    native_state_root(local_app_data).join("broker-token")
}

fn paired_app_token_path_in(local_app_data: &Path, app_id: &str) -> Result<PathBuf, String> {
    validate_app_id(app_id)?;
    Ok(native_state_root(local_app_data)
        .join("paired-app-tokens")
        .join(app_id))
}

fn validate_app_id(app_id: &str) -> Result<(), String> {
    if app_id.is_empty()
        || app_id.len() > 64
        || !app_id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err("paired app ID の形式が正しくありません".into());
    }
    Ok(())
}

#[cfg(windows)]
fn copy_verified_sealed(source: &Path, destination: &Path, label: &str) -> Result<(), String> {
    if !source.is_file() {
        return Ok(());
    }
    let source_sealed = std::fs::read_to_string(source)
        .map_err(|error| format!("旧 {label} を読めません: {error}"))?;
    let source_plain = open_sealed(source_sealed.trim())?;
    if destination.is_file() {
        let destination_sealed = std::fs::read_to_string(destination)
            .map_err(|error| format!("移行済み {label} を読めません: {error}"))?;
        let destination_plain = open_sealed(destination_sealed.trim())?;
        if source_plain != destination_plain {
            return Err(format!("旧 {label} と移行済み {label} が一致しません"));
        }
        return Ok(());
    }
    let parent = destination
        .parent()
        .ok_or_else(|| format!("{label} の保存先が正しくありません"))?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("{label} の移行先を作れません: {error}"))?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    let mut file = options
        .open(destination)
        .map_err(|error| format!("{label} を移行できません: {error}"))?;
    if let Err(error) = file
        .write_all(source_sealed.as_bytes())
        .and_then(|_| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(destination);
        return Err(format!("{label} を移行できません: {error}"));
    }
    Ok(())
}

#[cfg(windows)]
fn migrate_legacy_paired_app_token_from(local_app_data: &Path, app_id: &str) -> Result<(), String> {
    let destination = paired_app_token_path_in(local_app_data, app_id)?;
    if destination.is_file() {
        return Ok(());
    }
    copy_verified_sealed(
        &legacy_state_root(local_app_data)
            .join("paired-app-tokens")
            .join(app_id),
        &destination,
        "paired app token",
    )
}

/// Load a paired-app credential without ever serializing it through a Tauri command.
///
/// Windows DPAPI is the only accepted backend in this desktop slice. A plaintext
/// compatibility store would turn an unavailable secure backend into a credential leak.
#[cfg(windows)]
pub fn load_paired_app_token(app_id: &str) -> Result<Option<String>, String> {
    load_paired_app_token_from(&local_app_data_root()?, app_id)
}

#[cfg(windows)]
fn load_paired_app_token_from(
    local_app_data: &Path,
    app_id: &str,
) -> Result<Option<String>, String> {
    let path = paired_app_token_path_in(local_app_data, app_id)?;
    if !path.exists() {
        migrate_legacy_paired_app_token_from(local_app_data, app_id)?;
    }
    if !path.exists() {
        return Ok(None);
    }
    let sealed = std::fs::read_to_string(&path)
        .map_err(|error| format!("paired app token を読めません: {error}"))?;
    open_sealed(sealed.trim()).map(Some)
}

#[cfg(not(windows))]
pub fn load_paired_app_token(_app_id: &str) -> Result<Option<String>, String> {
    Err("paired app token の secure backend がありません".into())
}

#[cfg(windows)]
pub fn store_paired_app_token(app_id: &str, token: &str) -> Result<(), String> {
    store_paired_app_token_from(&local_app_data_root()?, app_id, token)
}

#[cfg(windows)]
fn store_paired_app_token_from(
    local_app_data: &Path,
    app_id: &str,
    token: &str,
) -> Result<(), String> {
    let path = paired_app_token_path_in(local_app_data, app_id)?;
    let sealed = seal(token)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("paired app token の保存先を作れません: {error}"))?;
    }
    std::fs::write(path, sealed)
        .map_err(|error| format!("paired app token を保存できません: {error}"))
}

#[cfg(not(windows))]
pub fn store_paired_app_token(_app_id: &str, _token: &str) -> Result<(), String> {
    Err("paired app token の secure backend がありません".into())
}

/// Open the saved token, or create and seal one if there is none.
///
/// If it cannot be read, do not silently create a new one: that would change every derived per-app token,
/// and connected apps would drop without knowing why.
pub(crate) fn load_or_create_token() -> Result<String, String> {
    load_or_create_token_from(&local_app_data_root()?)
}

#[cfg(windows)]
pub(crate) const BROKER_TOKEN_RECOVERY: &str = "接続用の保護ファイルを開けないため、ブラウザーの拡張と連携アプリにつながっていません。鍵ハブを開き直し、出てくる案内で、つなぎ直すかを選んでください。";

#[cfg(windows)]
fn load_or_create_token_from(local_app_data: &Path) -> Result<String, String> {
    let recovery = || BROKER_TOKEN_RECOVERY.to_owned();
    let path = token_path_in(local_app_data);
    let mut lock = lock_broker_token(&path)?;

    let read_token = |path: &Path| match std::fs::read_to_string(path) {
        Ok(sealed) => open_sealed(sealed.trim()).map(Some).map_err(|_| recovery()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(recovery()),
    };
    let saved = match read_token(&path)? {
        Some(saved) => Some(saved),
        None if lock.metadata().map_err(|_| recovery())?.len() != 0 => return Err(recovery()),
        None => read_token(&legacy_state_root(local_app_data).join("broker-token"))?,
    };
    if let Some(saved) = &saved {
        let token = saved.strip_prefix(TOKEN_GENERATION).unwrap_or(saved);
        if !is_broker_token(token) {
            return Err(recovery());
        }
        if saved.starts_with(TOKEN_GENERATION) {
            if lock.metadata().map_err(|_| recovery())?.len() == 0 {
                lock.write_all(b"2").and_then(|_| lock.sync_all()).map_err(|_| recovery())?;
            }
            return Ok(token.to_owned());
        }
    }
    issue_broker_token(&path, &mut lock)
}

#[cfg(windows)]
const TOKEN_GENERATION: &str = "v2:";

#[cfg(windows)]
fn is_broker_token(token: &str) -> bool {
    matches!(data_encoding::BASE64URL_NOPAD.decode(token.as_bytes()), Ok(bytes) if bytes.len() == 32)
}

/// Replaces a token that can't be opened with a new one. Every connected app has to be approved
/// again after this, so it runs only when the person asks for it. The old file is kept beside it.
#[cfg(windows)]
#[allow(dead_code)] // the probes include this file and never replace the token
pub(crate) fn replace_unreadable_token() -> Result<(), String> {
    replace_unreadable_token_from(&local_app_data_root()?)
}

#[cfg(windows)]
#[allow(dead_code)]
fn replace_unreadable_token_from(local_app_data: &Path) -> Result<(), String> {
    let recovery = || BROKER_TOKEN_RECOVERY.to_owned();
    let path = token_path_in(local_app_data);
    let mut lock = lock_broker_token(&path)?;
    match std::fs::read_to_string(&path) {
        Ok(sealed) if open_sealed(sealed.trim())
            .is_ok_and(|saved| saved.strip_prefix(TOKEN_GENERATION).is_some_and(is_broker_token)) => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => {
            let at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| recovery())?
                .as_millis();
            std::fs::rename(&path, path.with_extension(format!("unreadable-{at}"))).map_err(|_| recovery())?;
        }
    }
    issue_broker_token(&path, &mut lock).map(|_| ())
}

/// Holds the token file for this process while it is read or replaced.
#[cfg(windows)]
fn lock_broker_token(path: &Path) -> Result<std::fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt;

    let recovery = || BROKER_TOKEN_RECOVERY.to_owned();
    let directory = path.parent().ok_or_else(recovery)?;
    std::fs::create_dir_all(directory).map_err(|_| recovery())?;
    let lock_path = directory.join("broker-token.lock");
    let deadline = Instant::now() + Duration::from_secs(5);
    // Windows releases this exclusive handle if the writer exits.
    loop {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(&lock_path)
        {
            Ok(lock) => return Ok(lock),
            Err(error) if error.raw_os_error() == Some(32) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return Err(recovery()),
        }
    }
}

#[cfg(windows)]
fn issue_broker_token(path: &Path, lock: &mut std::fs::File) -> Result<String, String> {
    let recovery = || BROKER_TOKEN_RECOVERY.to_owned();
    let directory = path.parent().ok_or_else(recovery)?;
    let mut raw = [0u8; 32];
    getrandom(&mut raw);
    let token = data_encoding::BASE64URL_NOPAD.encode(&raw);
    let sealed = seal(&format!("{TOKEN_GENERATION}{token}")).map_err(|_| recovery())?;
    let temporary = directory.join("broker-token.new");
    let result = (|| -> std::io::Result<()> {
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(sealed.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
        return Err(recovery());
    }
    lock.write_all(b"2").and_then(|_| lock.sync_all()).map_err(|_| recovery())?;
    Ok(token)
}

#[cfg(not(windows))]
fn load_or_create_token_from(_local_app_data: &Path) -> Result<String, String> {
    Err("broker トークンの secure backend がありません".into())
}

fn getrandom(buffer: &mut [u8]) {
    use rand::RngCore;
    rand::thread_rng().fill_bytes(buffer);
}

#[cfg(windows)]
pub(crate) fn seal(plain: &str) -> Result<String, String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plain.len()).map_err(|_| "値が大きすぎます".to_string())?,
        pbData: plain.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &input,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(format!(
            "Windows による保護に失敗しました: {}",
            std::io::Error::last_os_error()
        ));
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe { LocalFree(output.pbData as _) };
    Ok(data_encoding::BASE64.encode(&bytes))
}

#[cfg(windows)]
pub(crate) fn open_sealed(sealed: &str) -> Result<String, String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use zeroize::Zeroize;
    let mut raw = data_encoding::BASE64
        .decode(sealed.as_bytes())
        .map_err(|_| "保存された broker トークンが壊れています".to_string())?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(raw.len()).map_err(|_| "値が大きすぎます".to_string())?,
        pbData: raw.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(format!(
            "保存された broker トークンを開けません: {}",
            std::io::Error::last_os_error()
        ));
    }
    let plaintext =
        unsafe { std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize) };
    let bytes = plaintext.to_vec();
    plaintext.zeroize();
    unsafe { LocalFree(output.pbData as _) };
    String::from_utf8(bytes).map_err(|error| {
        error.into_bytes().zeroize();
        "broker トークンが文字列として壊れています".into()
    })
}

#[cfg(not(windows))]
pub(crate) fn seal(_plain: &str) -> Result<String, String> {
    Err("secure backend がありません".into())
}

#[cfg(not(windows))]
pub(crate) fn open_sealed(_sealed: &str) -> Result<String, String> {
    Err("secure backend がありません".into())
}

/// Find the bundled broker script: next to the executable and, in debug builds, also under apps/key-vault
/// in Code:Rei.
pub fn locate_script() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(explicit) = std::env::var_os("KEYVAULT_BROKER_SCRIPT") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("broker").join("dist").join("daemon.js"));
            candidates.push(dir.join("resources").join("broker").join("dist").join("daemon.js"));
        }
    }
    #[cfg(debug_assertions)]
    if let Some(home) = std::env::var_os("USERPROFILE") {
        candidates.push(
            PathBuf::from(home)
                .join("Documents")
                .join("Code-Rei")
                .join("apps")
                .join("key-vault")
                .join("broker")
                .join("dist")
                .join("daemon.js"),
        );
    }
    candidates.into_iter().find(|path| path.is_file())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[cfg(windows)]
    fn temporary_local_app_data(label: &str) -> PathBuf {
        let nonce: u64 = rand::random();
        std::env::temp_dir().join(format!("key-vault-{label}-{}-{nonce}", std::process::id()))
    }

    #[cfg(windows)]
    pub(crate) struct RealBrokerTrial {
        root: PathBuf,
        script: PathBuf,
        port: u16,
    }

    #[cfg(windows)]
    impl RealBrokerTrial {
        pub(crate) fn new() -> Self {
            let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../broker/dist/daemon.js");
            assert!(script.is_file(), "build the workspace broker first");
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            assert_ne!(port, BROKER_PORT);
            let root = temporary_local_app_data("broker-lifecycle");
            std::fs::create_dir(&root).expect("create isolated broker state");
            Self { root, script, port }
        }

        pub(crate) fn root(&self) -> &Path {
            &self.root
        }

        pub(crate) fn script(&self) -> &Path {
            &self.script
        }

        pub(crate) fn port(&self) -> u16 {
            self.port
        }

        pub(crate) fn token(&self) -> String {
            load_or_create_token_from(&self.root).expect("create isolated broker token")
        }

        /// The environment that keeps a broker started by a trial away from the real state.
        pub(crate) fn extra_env(&self) -> Vec<(String, String)> {
            let root = self.root.to_string_lossy().into_owned();
            let at = |name: &str| self.root.join(name).to_string_lossy().into_owned();
            vec![
                ("KV_BROKER_PAIRING_PATH".into(), at("pairing.json")),
                ("KV_BROKER_SIGNING_STATE_PATH".into(), at("signing-queue")),
                ("KV_BROKER_LOG_PATH".into(), at("broker.log")),
                ("LOCALAPPDATA".into(), root.clone()),
                ("USERPROFILE".into(), root.clone()),
                ("HOME".into(), root),
            ]
        }

        /// The same trial seen from a child process (the child must not remove the folder).
        pub(crate) fn from_parts(root: PathBuf, script: PathBuf, port: u16) -> std::mem::ManuallyDrop<Self> {
            std::mem::ManuallyDrop::new(Self { root, script, port })
        }

        fn command(&self) -> Command {
            let mut command = Command::new(node_command_for_script(&self.script).expect("test Node.js"));
            self.isolate(&mut command);
            // A plain broker must not inherit an extension origin from the shell.
            command.env_remove("KV_BROKER_EXTENSION_ORIGIN");
            command
        }

        /// Starts the broker the way the desktop does, with its state in this trial; returns its port and token.
        pub(crate) fn start_as_desktop(&self) -> (OwnedBroker, u16, String) {
            let token = load_or_create_token_from(&self.root).expect("create isolated broker token");
            let owner = spawn(self.desktop_command(), &self.script, self.port, &token)
                .expect("start real broker");
            (owner, self.port, token)
        }

        /// The command the desktop itself uses, with only the broker state moved into this trial.
        fn desktop_command(&self) -> Command {
            let mut command = broker_command(&self.script).expect("test broker command");
            self.isolate(&mut command);
            command
        }

        fn isolate(&self, command: &mut Command) {
            command
                .env("KV_BROKER_PAIRING_PATH", self.root.join("pairing.json"))
                .env(
                    "KV_BROKER_SIGNING_STATE_PATH",
                    self.root.join("signing-queue"),
                )
                .env_remove("KV_SERVER_INSTALL_IDENTITIES")
                .env_remove("KV_SERVER_INSTALL_DEDICATED_DESTINATIONS");
        }
    }

    #[cfg(windows)]
    fn post_bootstrap(port: u16, origin: &str) -> String {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect broker");
        // The broker now runs netstat and PowerShell before answering; on a busy PC that takes seconds.
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("read timeout");
        let request = format!(
            "POST /v1/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        stream.write_all(request.as_bytes()).expect("send bootstrap");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("read bootstrap");
        response
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "build the broker with npm ci and npm run build in ../broker first"]
    fn the_desktop_broker_keeps_its_token_from_a_process_that_forges_the_extension_origin() {
        // This test process is not a browser. Since the 2026-12-01 red team the broker asks the OS who
        // owns the connection, so the exact extension Origin alone no longer hands out the token, and a
        // refused attempt does not spend the one shot (broker/test/spoof-redteam.test.ts covers a real Edge).
        let trial = RealBrokerTrial::new();
        let token = load_or_create_token_from(&trial.root).expect("create isolated broker token");
        let _owner = spawn(trial.desktop_command(), &trial.script, trial.port, &token)
            .expect("start real broker");
        let extension = crate::native_fill_host::EXTENSION_ORIGIN.trim_end_matches('/');
        let stranger = post_bootstrap(trial.port, "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert!(stranger.starts_with("HTTP/1.1 403"), "{stranger}");
        for _ in 0..2 {
            let forged = post_bootstrap(trial.port, extension);
            assert!(forged.starts_with("HTTP/1.1 403"), "{forged}");
            assert!(!forged.contains(&token), "bootstrap leaked the token to a non-browser process");
        }
    }

    /// Windows answers a connect to a port nobody listens on by retrying the SYN for about two seconds
    /// (measured 2.00 s on the user's PC), so every probe of a closed port used to sit out the whole
    /// HEALTH_TIMEOUT. The desktop probes 7341 once before starting the broker and again on every turn
    /// of the wait while node starts, all inside Tauri's setup, which keeps the window white.
    #[test]
    fn a_port_nobody_listens_on_is_known_dead_without_waiting_for_the_connect_timeout() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_ne!(port, BROKER_PORT);
        drop(listener);
        let started = Instant::now();
        assert!(!broker_alive(port));
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(100),
            "probing a closed port took {elapsed:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn the_listening_table_sees_a_listener_appear_and_go() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(port_has_listener(port), Some(true));
        drop(listener);
        assert_eq!(port_has_listener(port), Some(false));
    }

    #[cfg(windows)]
    impl Drop for RealBrokerTrial {
        fn drop(&mut self) {
            if let Err(error) = std::fs::remove_dir_all(&self.root) {
                eprintln!("could not remove isolated broker state: {error}");
            }
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "build the broker with npm ci and npm run build in ../broker first"]
    fn only_the_owner_stops_the_real_broker_on_exit() {
        let trial = RealBrokerTrial::new();
        let token = load_or_create_token_from(&trial.root).expect("create isolated broker token");
        let owner =
            spawn(trial.command(), &trial.script, trial.port, &token).expect("start real broker");
        let (guest, guest_child) = ensure_on_port(None, trial.port, Ok(token.clone()));
        assert!(guest.running && !guest.owned);
        assert!(guest_child.is_none());
        stop_on_exit(&BrokerChildState::new(guest_child));
        assert!(crate::broker_client::broker_knows_token(trial.port, &token));
        let owner = BrokerChildState::new(Some(owner));
        stop_on_exit(&owner);
        stop_on_exit(&owner);
        assert!(
            !broker_alive(trial.port),
            "owned broker still answers after its owner exits"
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "build the broker with npm ci and npm run build in ../broker first"]
    fn rejects_a_healthy_real_broker_with_a_different_token() {
        let trial = RealBrokerTrial::new();
        let other_token = load_or_create_token_from(&trial.root).expect("create isolated token");
        let _other = spawn(trial.command(), &trial.script, trial.port, &other_token)
            .expect("start real broker");
        assert!(broker_alive(trial.port), "the other broker answers the health endpoint");
        let desktop = RealBrokerTrial::new();
        let desktop_token = load_or_create_token_from(&desktop.root).expect("create desktop token");
        let (status, child) = ensure_on_port(None, trial.port, Ok(desktop_token));
        assert!(!status.running);
        assert!(!status.owned && child.is_none());
        assert!(status.failure.is_some());
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "build the broker with npm ci and npm run build in ../broker first"]
    fn reports_early_exit_of_the_real_broker_with_invalid_configuration() {
        let trial = RealBrokerTrial::new();
        let token = load_or_create_token_from(&trial.root).expect("create isolated broker token");
        let mut command = trial.command();
        command.env("KV_BROKER_EXTENSION_ORIGIN", "invalid-origin");
        let started = Instant::now();
        let error = spawn(command, &trial.script, trial.port, &token)
            .err()
            .expect("invalid configuration must fail");
        assert!(error.contains("broker が起動中に終了しました"), "{error}");
        assert!(
            started.elapsed() < START_WAIT,
            "waited for the startup timeout"
        );
    }

    /// 2026-12-02 16:49: on a busy PC the installed broker answered after 18.7 s, the desktop
    /// gave up at 15 s and killed it, and 7341 stayed closed with nothing on screen or on disk.
    #[cfg(windows)]
    #[test]
    #[ignore = "build the broker with npm ci and npm run build in ../broker first"]
    fn a_broker_that_answers_after_nineteen_seconds_is_kept_running() {
        let trial = RealBrokerTrial::new();
        let token = load_or_create_token_from(&trial.root).expect("create isolated broker token");
        let slow = trial.root.join("slow-daemon.mjs");
        let daemon = trial.script.canonicalize().expect("resolve broker daemon");
        let daemon_url = format!(
            "file:///{}",
            daemon.to_string_lossy().trim_start_matches(r"\\?\").replace('\\', "/")
        );
        std::fs::write(
            &slow,
            format!("setTimeout(() => {{ import({daemon_url:?}) }}, 19000)\n"),
        )
        .expect("write slow broker");
        let child = spawn(trial.command(), &slow, trial.port, &token)
            .expect("a slow but healthy broker must be kept");
        assert!(crate::broker_client::broker_knows_token(trial.port, &token));
        stop_on_exit(&BrokerChildState::new(Some(child)));
        assert!(!broker_alive(trial.port), "the kept broker is still owned and stoppable");
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "build the broker with npm ci and npm run build in ../broker first"]
    fn a_failed_start_keeps_the_brokers_own_reason_in_the_error_and_the_log() {
        let trial = RealBrokerTrial::new();
        let token = load_or_create_token_from(&trial.root).expect("create isolated broker token");
        let log = trial.root.join("broker.log");
        let mut command = trial.command();
        command
            .env("KV_BROKER_EXTENSION_ORIGIN", "invalid-origin")
            .env(BROKER_LOG_PATH_ENV, &log);
        let error = spawn(command, &trial.script, trial.port, &token)
            .err()
            .expect("invalid configuration must fail");
        assert!(error.contains("configuration is invalid"), "{error}");
        let written = std::fs::read_to_string(&log).expect("broker log written");
        assert!(written.contains("configuration is invalid"), "{written}");
    }

    #[test]
    fn desktop_broker_port_defaults_to_7341_and_reads_an_isolated_port() {
        assert_eq!(broker_port_from(None), 7341);
        assert_eq!(broker_port_from(Some(std::ffi::OsStr::new("47341"))), 47341);
        // A set but unusable value must not fall back to the real broker on 7341.
        for bad in ["", "abc", "0", "80", "1023", "65536", " 47341"] {
            assert_eq!(broker_port_from(Some(std::ffi::OsStr::new(bad))), 0, "{bad:?}");
        }
    }

    #[test]
    fn packaged_broker_removes_runtime_overrides_and_keeps_pairing_location() {
        let mut command = Command::new("node");
        command
            .env("Kv_Broker_Signing_State_Path", "fixture")
            .env("KV_BROKER_PACKAGE_ID", "fixture")
            .env("KV_BROKER_PAIRING_PATH", "configured-pairing")
            .env("KV_SERVER_INSTALL_SSH_TIMEOUT_MS", "3000")
            .env("KV_SERVER_INSTALL_REQUEST_TTL_MS", "4000")
            .env("KV_SERVER_INSTALL_IDENTITIES", "{}");
        remove_broker_runtime_overrides(&mut command);
        let actual = command
            .args(["-e", r#"
                const names = Object.keys(process.env).map(name => name.toUpperCase());
                if (names.includes('KV_BROKER_SIGNING_STATE_PATH') ||
                    names.includes('KV_BROKER_PACKAGE_ID') ||
                    process.env.KV_BROKER_PAIRING_PATH !== 'configured-pairing' ||
                    names.some(name => name.startsWith('KV_SERVER_INSTALL_'))) process.exit(1);
            "#])
            .status()
            .expect("launch real Node.js");
        assert!(actual.success());
    }

    #[cfg(windows)]
    #[test]
    fn packaged_broker_rejects_settings_from_a_user_owned_directory() {
        let root = temporary_local_app_data("server-install-settings");
        let directory = root.join("Ryuko.KeyVault");
        std::fs::create_dir(&root).expect("create isolated root");
        assert!(load_packaged_server_install_settings(&root)
            .expect("default settings")
            .is_empty());
        std::fs::create_dir(&directory).expect("create user-owned settings directory");
        let path = directory.join("server-install.json");
        std::fs::write(&path, r#"{"KV_SERVER_INSTALL_SSH_TIMEOUT_MS":"3000"}"#)
            .expect("write fixture settings");
        assert_eq!(
            load_packaged_server_install_settings(&root),
            Err("KagiHub: unsafe protected server install settings path")
        );
        std::fs::remove_file(path).expect("remove fixture settings");
        std::fs::remove_dir(directory).expect("remove fixture directory");
        std::fs::remove_dir(root).expect("remove fixture root");
    }

    #[test]
    fn serialized_status_never_contains_a_token_field() {
        let status = BrokerStatus {
            port: BROKER_PORT,
            running: true,
            owned: true,
            failure: None,
            blocker: None,
        };
        let serialized = serde_json::to_value(status).expect("serialize status");
        assert_eq!(serialized.get("token"), None);
    }

    #[test]
    fn packaged_broker_uses_the_bundled_node_runtime() {
        let root =
            std::env::temp_dir().join(format!("key-vault-packaged-node-{}", std::process::id()));
        let script = root.join("broker").join("dist").join("daemon.js");
        let runtime = root.join("runtime").join("node.exe");
        std::fs::create_dir_all(script.parent().expect("script parent")).expect("broker dir");
        std::fs::create_dir_all(runtime.parent().expect("runtime parent")).expect("runtime dir");
        std::fs::write(&script, "").expect("script");
        std::fs::write(&runtime, "").expect("runtime");

        assert_eq!(node_command_for_script(&script), Some(runtime));
        let missing = root.join("missing-install").join("broker").join("dist").join("daemon.js");
        if cfg!(debug_assertions) {
            assert_eq!(node_command_for_script(&missing), Some(PathBuf::from("node")));
        } else {
            assert_eq!(node_command_for_script(&missing), None);
        }
        std::fs::remove_dir_all(root).expect("remove fixture");
    }

    #[cfg(windows)]
    #[test]
    fn packaged_broker_passes_the_installed_atomic_replace_helper() {
        let root = std::env::temp_dir().join(format!(
            "key-vault-packaged-helper-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let script = root.join("broker").join("dist").join("daemon.js");
        let runtime = root.join("runtime").join("node.exe");
        let executable = root.join("key-vault-desktop.exe");
        let helper = root.join("key-vault-atomic-replace.exe");
        std::fs::create_dir_all(script.parent().expect("script parent")).expect("broker dir");
        std::fs::create_dir_all(runtime.parent().expect("runtime parent")).expect("runtime dir");
        std::fs::write(&script, "daemon").expect("script");
        std::fs::write(&runtime, "node").expect("runtime");
        std::fs::write(&executable, "desktop").expect("desktop");
        std::fs::write(&helper, "helper").expect("helper");

        let environment = packaged_broker_environment_for(&script, &executable)
            .expect("environment")
            .expect("packaged");
        assert_eq!(environment.release_path, root);
        assert_eq!(environment.helper_path, helper);
        assert_eq!(
            environment.package_id,
            file_sha256(&executable).expect("desktop hash")
        );
        assert_eq!(
            environment.helper_sha256,
            file_sha256(&environment.helper_path).expect("helper hash")
        );

        std::fs::remove_dir_all(environment.release_path).expect("remove fixture");
    }

    #[test]
    fn tauri_bundle_maps_the_release_helper_to_the_install_root() {
        let config_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tauri.conf.json");
        let config: serde_json::Value = serde_json::from_slice(
            &std::fs::read(config_path).expect("read the real Tauri configuration"),
        )
        .expect("parse the real Tauri configuration");
        let resources = config["bundle"]["resources"]
            .as_object()
            .expect("bundle.resources");

        assert_eq!(
            resources
                .get("target/release/key-vault-atomic-replace.exe")
                .and_then(serde_json::Value::as_str),
            Some("key-vault-atomic-replace.exe")
        );
    }

    #[test]
    fn tauri_before_build_command_builds_the_release_helper() {
        let config_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tauri.conf.json");
        let config: serde_json::Value = serde_json::from_slice(
            &std::fs::read(config_path).expect("read the real Tauri configuration"),
        )
        .expect("parse the real Tauri configuration");
        let command = config["build"]["beforeBuildCommand"]
            .as_str()
            .expect("build.beforeBuildCommand");

        assert!(command.contains("node scripts/desktop/build-atomic-replace.mjs"));

        let script_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("scripts")
            .join("desktop")
            .join("build-atomic-replace.mjs");
        let script = std::fs::read_to_string(script_path).expect("read the helper build script");
        for arg in ["'build'", "'--locked'", "'--release'", "'--bin', 'key-vault-atomic-replace'"] {
            assert!(script.contains(arg), "helper build script lacks {arg}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn tauri_resource_name_matches_the_helper_the_broker_opens() {
        let root = std::env::temp_dir().join(format!(
            "key-vault-tauri-helper-name-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let script = root.join("broker").join("dist").join("daemon.js");
        let runtime = root.join("runtime").join("node.exe");
        let executable = root.join("key-vault-desktop.exe");
        let helper = root.join("key-vault-atomic-replace.exe");
        std::fs::create_dir_all(script.parent().expect("script parent")).expect("broker dir");
        std::fs::create_dir_all(runtime.parent().expect("runtime parent")).expect("runtime dir");
        std::fs::write(&script, "daemon").expect("script");
        std::fs::write(&runtime, "node").expect("runtime");
        std::fs::write(&executable, "desktop").expect("desktop");
        std::fs::write(&helper, "helper").expect("helper");

        let environment = packaged_broker_environment_for(&script, &executable)
            .expect("environment")
            .expect("packaged");
        let config_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tauri.conf.json");
        let config: serde_json::Value = serde_json::from_slice(
            &std::fs::read(config_path).expect("read the real Tauri configuration"),
        )
        .expect("parse the real Tauri configuration");
        let resources = config["bundle"]["resources"]
            .as_object()
            .expect("bundle.resources");
        let configured_name = resources
            .get("target/release/key-vault-atomic-replace.exe")
            .and_then(serde_json::Value::as_str)
            .expect("atomic replace helper resource target");

        assert_eq!(
            environment
                .helper_path
                .file_name()
                .and_then(std::ffi::OsStr::to_str),
            Some(configured_name)
        );

        std::fs::remove_dir_all(environment.release_path).expect("remove test state");
    }

    #[cfg(windows)]
    #[test]
    fn a_sealed_token_comes_back_as_itself() {
        let sealed = seal("kv-token-example").expect("seal");
        assert_ne!(sealed, "kv-token-example");
        assert_eq!(open_sealed(&sealed).expect("open"), "kv-token-example");
    }

    #[cfg(windows)]
    #[test]
    fn native_state_paths_are_outside_the_legacy_install_directory() {
        let root = PathBuf::from(r"C:\Users\example\AppData\Local");
        assert_eq!(
            token_path_in(&root),
            root.join("com.ryuko.keyvault")
                .join("native-state")
                .join("broker-token")
        );
        assert_eq!(
            paired_app_token_path_in(&root, "mail-thunder").expect("valid app ID"),
            root.join("com.ryuko.keyvault")
                .join("native-state")
                .join("paired-app-tokens")
                .join("mail-thunder")
        );
    }

    #[cfg(windows)]
    #[test]
    fn broker_token_rotation_keeps_legacy_paired_app_credentials() {
        let root = temporary_local_app_data("native-state-migration");
        let legacy = legacy_state_root(&root);
        let paired = legacy.join("paired-app-tokens");
        std::fs::create_dir_all(&paired).unwrap();
        let legacy_broker = legacy.join("broker-token");
        let old = data_encoding::BASE64URL_NOPAD.encode(&[17u8; 32]);
        std::fs::write(&legacy_broker, seal(&old).unwrap()).unwrap();
        std::fs::write(paired.join("mail-thunder"), seal("app-value").unwrap()).unwrap();

        assert_ne!(load_or_create_token_from(&root).unwrap(), old);
        assert_eq!(
            load_paired_app_token_from(&root, "mail-thunder").unwrap().as_deref(),
            Some("app-value")
        );
        assert!(legacy_broker.is_file());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn an_unreadable_broker_token_is_set_aside_and_replaced_on_request() {
        let root = temporary_local_app_data("broker-token-replace");
        let legacy = legacy_state_root(&root);
        std::fs::create_dir_all(&legacy).unwrap();
        let old = load_or_create_token_from(&root).unwrap();
        replace_unreadable_token_from(&root).unwrap();
        assert_eq!(load_or_create_token_from(&root).unwrap(), old, "a readable token stays");

        let path = token_path_in(&root);
        std::fs::write(&path, "corrupt protected file").unwrap();
        std::fs::write(legacy.join("broker-token"), "corrupt legacy file").unwrap();
        assert!(load_or_create_token_from(&root).is_err());
        replace_unreadable_token_from(&root).unwrap();
        let new = load_or_create_token_from(&root).unwrap();
        assert_ne!(new, old);
        let kept: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|entry| entry.to_string_lossy().contains("broker-token.unreadable-"))
            .collect();
        assert_eq!(kept.len(), 1);
        assert_eq!(std::fs::read_to_string(&kept[0]).unwrap(), "corrupt protected file");

        std::fs::remove_file(&path).unwrap();
        assert!(load_or_create_token_from(&root).is_err(), "a lost token is not replaced silently");
        replace_unreadable_token_from(&root).unwrap();
        assert!(load_or_create_token_from(&root).is_ok());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_new_start_keeps_the_log_of_the_previous_one() {
        use std::io::Write;
        let root = temporary_local_app_data("broker-log");
        let path = root.join("state").join("broker.log");
        for text in ["first", "second", "third"] {
            let (mut out, _err) = open_broker_log(&path).unwrap();
            out.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "third");
        assert_eq!(std::fs::read_to_string(path.with_extension("log.1")).unwrap(), "second");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn broker_token_rotation_does_not_fall_back_to_a_readable_legacy_copy() {
        let root = temporary_local_app_data("native-state-conflict");
        let legacy = legacy_state_root(&root);
        let current = token_path_in(&root);
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::create_dir_all(current.parent().unwrap()).unwrap();
        let old = data_encoding::BASE64URL_NOPAD.encode(&[17u8; 32]);
        std::fs::write(legacy.join("broker-token"), seal(&old).unwrap()).unwrap();
        std::fs::write(&current, "invalid protected file").unwrap();

        assert_eq!(load_or_create_token_from(&root).unwrap_err(), BROKER_TOKEN_RECOVERY);
        assert_eq!(std::fs::read_to_string(current).unwrap(), "invalid protected file");
        std::fs::remove_dir_all(&root).unwrap();
    }


    #[cfg(windows)]
    #[test]
    fn broker_token_rotation_uses_one_generation_across_concurrent_starts() {
        let root = temporary_local_app_data("broker-token-rotation");
        let path = token_path_in(&root);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let old_token = data_encoding::BASE64URL_NOPAD.encode(&[17u8; 32]);
        std::fs::write(&path, seal(&old_token).unwrap()).unwrap();

        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| load_or_create_token_from(&root));
            let second = scope.spawn(|| load_or_create_token_from(&root));
            (first.join().unwrap().unwrap(), second.join().unwrap().unwrap())
        });

        assert_ne!(first, old_token);
        assert_eq!(first, second);
        assert_eq!(load_or_create_token_from(&root).unwrap(), first);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn broker_token_recovers_from_the_last_readable_protected_copy() {
        let root = temporary_local_app_data("broker-token-recovery");
        let token = load_or_create_token_from(&root).unwrap();
        let path = token_path_in(&root);
        let backup = std::fs::read(&path).unwrap();
        std::fs::write(&path, b"corrupt protected file").unwrap();

        let error = load_or_create_token_from(&root).unwrap_err();
        assert_eq!(error, BROKER_TOKEN_RECOVERY);
        assert_eq!(std::fs::read(&path).unwrap(), b"corrupt protected file");

        std::fs::remove_file(&path).unwrap();
        assert!(load_or_create_token_from(&root).is_err());
        assert!(!path.exists());

        std::fs::write(&path, backup).unwrap();
        assert_eq!(load_or_create_token_from(&root).unwrap(), token);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn broker_token_load_is_not_blocked_by_an_unrelated_legacy_app_token() {
        let root = temporary_local_app_data("broker-token-independent-migration");
        let legacy = legacy_state_root(&root);
        let legacy_paired = legacy.join("paired-app-tokens");
        std::fs::create_dir_all(&legacy_paired).expect("create legacy token state");
        std::fs::write(
            legacy.join("broker-token"),
            seal(&data_encoding::BASE64URL_NOPAD.encode(&[17u8; 32])).expect("seal broker token"),
        )
        .expect("write legacy broker token");
        std::fs::write(legacy_paired.join("unrelated-app"), "not-a-sealed-token")
            .expect("write unrelated invalid token");

        let result = load_or_create_token_from(&root);

        assert_ne!(
            result.expect("rotate the broker token"),
            data_encoding::BASE64URL_NOPAD.encode(&[17u8; 32])
        );
        assert!(legacy_paired.join("unrelated-app").is_file());
        std::fs::remove_dir_all(&root).expect("remove test state");
    }

    #[cfg(windows)]
    #[test]
    fn paired_app_token_load_is_not_blocked_by_an_unrelated_legacy_app_token() {
        let root = temporary_local_app_data("paired-token-independent-migration");
        let legacy_paired = legacy_state_root(&root).join("paired-app-tokens");
        std::fs::create_dir_all(&legacy_paired).expect("create legacy token state");
        std::fs::write(
            legacy_paired.join("mail-thunder"),
            seal("mail-token").expect("seal paired token"),
        )
        .expect("write paired token");
        std::fs::write(legacy_paired.join("unrelated-app"), "not-a-sealed-token")
            .expect("write unrelated invalid token");

        let result = load_paired_app_token_from(&root, "mail-thunder");

        assert_eq!(
            result.expect("load paired token").as_deref(),
            Some("mail-token")
        );
        assert!(legacy_paired.join("unrelated-app").is_file());
        std::fs::remove_dir_all(&root).expect("remove test state");
    }

    #[cfg(windows)]
    #[test]
    fn replacing_a_migrated_paired_app_token_keeps_the_new_value_authoritative() {
        let root = temporary_local_app_data("paired-token-replacement");
        let legacy_paired = legacy_state_root(&root).join("paired-app-tokens");
        std::fs::create_dir_all(&legacy_paired).expect("create legacy token state");
        std::fs::write(
            legacy_paired.join("mail-thunder"),
            seal("old-mail-token").expect("seal old paired token"),
        )
        .expect("write old paired token");

        let first_load = load_paired_app_token_from(&root, "mail-thunder");
        let store = store_paired_app_token_from(&root, "mail-thunder", "new-mail-token");
        let second_load = load_paired_app_token_from(&root, "mail-thunder");

        assert_eq!(
            first_load.expect("load old token").as_deref(),
            Some("old-mail-token")
        );
        store.expect("replace paired token");
        assert_eq!(
            second_load.expect("load replacement token").as_deref(),
            Some("new-mail-token")
        );
        assert!(legacy_paired.join("mail-thunder").is_file());
        std::fs::remove_dir_all(&root).expect("remove test state");
    }

    // ---- 7341 ownership (2026-12-17 [KV-BROKER-7341-OWNERSHIP-20261214]) ----

    #[cfg(windows)]
    pub(crate) fn process_alive(pid: u32) -> bool {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        const STILL_ACTIVE: u32 = 259;
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let mut code = 0_u32;
        let read = unsafe { GetExitCodeProcess(handle, &mut code) };
        unsafe { CloseHandle(handle) };
        read != 0 && code == STILL_ACTIVE
    }

    /// Ends one process by its PID (only ever one this trial started).
    #[cfg(windows)]
    pub(crate) fn kill_pid(pid: u32) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if !handle.is_null() {
            unsafe { TerminateProcess(handle, 1) };
            unsafe { CloseHandle(handle) };
        }
    }

    /// Waits for a condition instead of sleeping for a guessed time.
    pub(crate) fn wait_until(limit: Duration, mut condition: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            if condition() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// A desktop stand-in: a real process (this test executable) that starts a real broker the way
    /// the desktop does. The next tests kill it from outside. Does nothing when run on its own.
    #[cfg(windows)]
    #[test]
    #[ignore = "driven by the tests that end the desktop from outside"]
    fn standin_desktop() {
        let (Some(root), Some(port), Some(mode)) = (
            std::env::var_os("KV_TEST_STANDIN_ROOT"),
            std::env::var("KV_TEST_STANDIN_PORT").ok(),
            std::env::var("KV_TEST_STANDIN_MODE").ok(),
        ) else {
            return;
        };
        let root = PathBuf::from(root);
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../broker/dist/daemon.js");
        let trial = RealBrokerTrial::from_parts(root.clone(), script, port.parse().expect("port"));
        let mut command = trial.desktop_command();
        command.envs(trial.extra_env());
        let token = trial.token();
        let start_script = if mode == "starting" {
            // Never answers within the test: the desktop is ended while it still waits.
            let slow = root.join("never-daemon.mjs");
            std::fs::write(&slow, "setTimeout(() => {}, 600000)\n").expect("write slow broker");
            slow
        } else {
            trial.script.clone()
        };
        let launched = launch(command, &start_script, trial.port, &token).expect("launch broker");
        std::fs::write(root.join("broker.pid"), launched.child.pid().to_string()).expect("write pid");
        let never = std::sync::atomic::AtomicBool::new(false);
        let _owned = wait_serving(launched, trial.port, &token, &never);
        std::fs::write(root.join("serving"), "1").expect("write serving");
        std::thread::sleep(Duration::from_secs(600));
    }

    #[cfg(windows)]
    fn read_pid(path: &Path) -> Option<u32> {
        std::fs::read_to_string(path).ok()?.trim().parse().ok()
    }

    /// Starts the stand-in; returns it and the broker PID once the broker process exists.
    #[cfg(windows)]
    fn start_standin(trial: &RealBrokerTrial, mode: &str) -> (std::process::Child, u32) {
        let mut standin = Command::new(std::env::current_exe().expect("test exe"))
            .args([
                "--exact",
                "broker::tests::standin_desktop",
                "--ignored",
                "--test-threads=1",
            ])
            .env("KV_TEST_STANDIN_ROOT", &trial.root)
            .env("KV_TEST_STANDIN_PORT", trial.port.to_string())
            .env("KV_TEST_STANDIN_MODE", mode)
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("start the desktop stand-in");
        let pid_file = trial.root.join("broker.pid");
        if !wait_until(Duration::from_secs(60), || read_pid(&pid_file).is_some()) {
            let _ = standin.kill();
            panic!("the stand-in never started a broker");
        }
        let pid = read_pid(&pid_file).expect("broker pid");
        (standin, pid)
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "build the broker with npm ci and npm run build in ../broker first"]
    fn a_desktop_ended_from_outside_leaves_no_broker_behind() {
        let trial = RealBrokerTrial::new();
        let (mut standin, broker_pid) = start_standin(&trial, "serve");
        if !wait_until(Duration::from_secs(60), || trial.root.join("serving").is_file()) {
            let _ = standin.kill();
            kill_pid(broker_pid);
            panic!("the stand-in's broker never answered");
        }
        assert!(broker_alive(trial.port));
        standin.kill().expect("end the stand-in the hard way");
        let _ = standin.wait();
        let gone = wait_until(Duration::from_secs(10), || !process_alive(broker_pid));
        if !gone {
            kill_pid(broker_pid);
        }
        assert!(gone, "the broker outlived the desktop that started it");
        assert!(wait_until(Duration::from_secs(5), || !broker_alive(trial.port)));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "build the broker with npm ci and npm run build in ../broker first"]
    fn a_desktop_ended_while_its_broker_is_still_starting_leaves_no_broker_behind() {
        let trial = RealBrokerTrial::new();
        let (mut standin, broker_pid) = start_standin(&trial, "starting");
        assert!(process_alive(broker_pid), "the starting broker should be running");
        standin.kill().expect("end the stand-in the hard way");
        let _ = standin.wait();
        let gone = wait_until(Duration::from_secs(10), || !process_alive(broker_pid));
        if !gone {
            kill_pid(broker_pid);
        }
        assert!(gone, "the broker that was still starting outlived the desktop");
    }

    #[cfg(windows)]
    #[test]
    fn the_listening_table_names_the_process_that_holds_a_port() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected = std::env::current_exe().unwrap();
        let expected = expected.file_name().unwrap().to_string_lossy().to_ascii_lowercase();
        match listener_on(port) {
            Listener::Held(blocker) => {
                assert_eq!(blocker.pid, std::process::id());
                assert_eq!(blocker.exe.map(|name| name.to_ascii_lowercase()), Some(expected));
            }
            other => panic!("expected the holder to be named, got {other:?}"),
        }
        drop(listener);
        assert_eq!(listener_on(port), Listener::Free);
    }

    #[test]
    fn a_changed_helper_under_the_same_desktop_is_not_trusted_on_a_restart() {
        let first = LaunchIdentity {
            desktop_sha256: "d1".into(),
            helper_sha256: "h1".into(),
        };
        assert!(check_restart_identity(&first, &first.clone()).is_ok());
        let swapped = LaunchIdentity {
            helper_sha256: "h2".into(),
            ..first.clone()
        };
        assert!(check_restart_identity(&first, &swapped).is_err());
        // A different desktop file is an upgrade the installer made; the restart is a new start.
        let upgraded = LaunchIdentity {
            desktop_sha256: "d2".into(),
            helper_sha256: "h2".into(),
        };
        assert!(check_restart_identity(&first, &upgraded).is_ok());
    }
}
