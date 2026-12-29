use std::{
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};

const HOST_NAME: &str = "link.ryuko.keyvault.fill";

/// The desktop is a GUI-subsystem executable, so a console child (node, reg.exe)
/// opens its own console window unless told not to. Unlocking the vault runs
/// fill_key_public, and the user saw a shell flash each time (2026-11-28).
/// Inherited pipes still work: the flag only stops the console window.
fn without_console_window(command: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}
pub(crate) const EXTENSION_ORIGIN: &str = "chrome-extension://ldpehloghmdpjckjofcmliembdjnhmkb/";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FillKeyPublic {
    device_fill_key_id: String,
    algorithm: String,
    public_key_base64url: String,
}

/// Handles the two non-GUI invocations of the desktop executable.
///
/// Chrome launches the registered executable with the calling extension origin as argv[1].
/// Release startup registers the current user after the app is launched in that user's session.
/// --register-native-host remains available as a manual repair entry point.
type BrokerBootstrap = fn(&str) -> io::Result<serde_json::Value>;

pub fn run_mode_if_requested_with(bootstrap: Option<BrokerBootstrap>) -> Option<i32> {
    let arguments: Vec<OsString> = std::env::args_os().collect();
    Some(match launch_mode(&arguments)? {
        LaunchMode::Register => match register_current_user() {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("Native Messaging host registration failed: {error}");
                1
            }
        },
        LaunchMode::Refuse => 1,
        LaunchMode::Host(browser) => run_bundled_host(browser, bootstrap),
    })
}

/// The Firefox add-on's id (`browser_specific_settings.gecko.id` in the Firefox build of the extension).
/// Firefox names it as the second argument when it starts a Native Messaging host.
pub(crate) const FIREFOX_EXTENSION_ID: &str = "{6f1c2a4e-9d3b-4c7e-8a15-2b9e0d4f7c31}";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostBrowser {
    Chromium,
    Firefox,
}

#[derive(Debug, PartialEq, Eq)]
enum LaunchMode {
    Register,
    Host(HostBrowser),
    Refuse,
}

/// Reads how this executable was started. Chrome and Edge pass the caller origin as argv[1]. Firefox passes
/// the absolute path of the host manifest it read and then the add-on id. Anything else is a normal start.
fn launch_mode(arguments: &[OsString]) -> Option<LaunchMode> {
    let first = arguments.get(1)?.to_str()?;
    if first == "--register-native-host" {
        return Some(LaunchMode::Register);
    }
    if first.starts_with("chrome-extension://") {
        return Some(if first == EXTENSION_ORIGIN {
            LaunchMode::Host(HostBrowser::Chromium)
        } else {
            LaunchMode::Refuse
        });
    }
    let firefox_manifest = format!("{HOST_NAME}.firefox.json");
    if arguments.len() == 3 && first.ends_with(&firefox_manifest) {
        return Some(if arguments[2].to_str() == Some(FIREFOX_EXTENSION_ID) {
            LaunchMode::Host(HostBrowser::Firefox)
        } else {
            LaunchMode::Refuse
        });
    }
    None
}

#[cfg(windows)]
pub fn register_current_user() -> Result<(), String> {
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    let local_app_data = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is unavailable")?;
    let directory = PathBuf::from(local_app_data)
        .join("Key Vault")
        .join("native-messaging");
    register_under(&executable, &directory, "Software")
}

/// Writes the host manifest into `directory` and points both browsers at it under `HKCU\<registry_root>`.
/// Production passes `Software`; the tests pass a throwaway key so the real extension registration is untouched.
#[cfg(windows)]
fn register_under(executable: &std::path::Path, directory: &std::path::Path, registry_root: &str) -> Result<(), String> {
    fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    let manifest_path = directory.join(format!("{HOST_NAME}.json"));
    let manifest = serde_json::json!({
        "name": HOST_NAME,
        "description": "Key Vault use_only fill",
        "path": executable,
        "type": "stdio",
        "allowed_origins": [EXTENSION_ORIGIN],
    });
    fs::write(
        &manifest_path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&manifest).map_err(|error| error.to_string())?
        ),
    )
    .map_err(|error| error.to_string())?;

    for browser in ["Google\\Chrome", "Microsoft\\Edge"] {
        // Written through the registry API, not reg.exe: this runs in Tauri's setup while the window is
        // still white, and starting reg.exe twice held every launch for over a second (2026-12-02).
        let key = format!("{registry_root}\\{browser}\\NativeMessagingHosts\\{HOST_NAME}");
        set_default_value(&key, &manifest_path.to_string_lossy())
            .map_err(|status| format!("could not register the native host for {browser} ({status})"))?;
    }

    // Firefox names allowed callers by add-on id (`allowed_extensions`), not by origin, so it gets its own file.
    let firefox_manifest_path = directory.join(format!("{HOST_NAME}.firefox.json"));
    let firefox_manifest = serde_json::json!({
        "name": HOST_NAME,
        "description": "Key Vault use_only fill",
        "path": executable,
        "type": "stdio",
        "allowed_extensions": [FIREFOX_EXTENSION_ID],
    });
    fs::write(
        &firefox_manifest_path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&firefox_manifest).map_err(|error| error.to_string())?
        ),
    )
    .map_err(|error| error.to_string())?;
    let key = format!("{registry_root}\\Mozilla\\NativeMessagingHosts\\{HOST_NAME}");
    set_default_value(&key, &firefox_manifest_path.to_string_lossy())
        .map_err(|status| format!("could not register the native host for Firefox ({status})"))?;
    Ok(())
}

/// Sets the default REG_SZ value of `HKCU\<subkey>`, creating the key when needed. Kept here rather than
/// shared with os_env.rs because the probe binaries include this file on its own with #[path].
#[cfg(windows)]
fn set_default_value(subkey: &str, value: &str) -> Result<(), u32> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };
    let wide = |text: &str| text.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let path = wide(subkey);
    let data = wide(value);
    let mut key: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegCreateKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE, std::ptr::null(), &mut key, std::ptr::null_mut())
    };
    if status != ERROR_SUCCESS {
        return Err(status);
    }
    // A null value name is the key's default value, which is what Chrome and Edge read.
    let status = unsafe {
        RegSetValueExW(key, std::ptr::null(), 0, REG_SZ, data.as_ptr().cast(), (data.len() * 2) as u32)
    };
    unsafe { RegCloseKey(key) };
    if status == ERROR_SUCCESS { Ok(()) } else { Err(status) }
}

#[cfg(not(windows))]
pub fn register_current_user() -> Result<(), String> {
    Err("Native Messaging registration is not implemented on this platform".into())
}

fn read_native_request(input: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let length = u32::from_le_bytes(header) as usize;
    if length == 0 || length > 1024 * 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid native message length"));
    }
    let mut frame = vec![0; length + 4];
    frame[..4].copy_from_slice(&header);
    input.read_exact(&mut frame[4..])?;
    Ok(frame)
}

fn write_native_response(mut output: impl Write, reply: &serde_json::Value) -> io::Result<()> {
    let body = serde_json::to_vec(reply)?;
    output.write_all(&(body.len() as u32).to_le_bytes())?;
    output.write_all(&body)?;
    output.flush()
}

fn run_bundled_host(browser: HostBrowser, bootstrap: Option<BrokerBootstrap>) -> i32 {
    let frame = match read_native_request(&mut io::stdin().lock()) {
        Ok(frame) => frame,
        Err(_) => return 1,
    };
    let request = serde_json::from_slice::<serde_json::Value>(&frame[4..]);
    if let Ok(request) = request {
        if request["type"] == "broker.token" {
            let name = match browser {
                HostBrowser::Chromium => "chromium",
                HostBrowser::Firefox => "firefox",
            };
            let answer = bootstrap.and_then(|callback| {
                (request == serde_json::json!({ "type": "broker.token" })).then(|| callback(name))
            }).and_then(Result::ok)
                .unwrap_or_else(|| serde_json::json!({ "applied": false, "result_code": "HOST_UNAVAILABLE" }));
            return if write_native_response(io::stdout().lock(), &answer).is_ok() { 0 } else { 1 };
        }
    }
    let script = match locate_fill_host_script() {
        Some(path) => path,
        None => return 1,
    };
    let Some(node) = locate_node_executable() else {
        return 1;
    };
    let mut command = Command::new(node);
    crate::os_env::restrict_node_environment(&mut command);
    // The host relays My Number card requests back to this executable (--my-number-card, my_number_card.rs).
    if let Ok(executable) = std::env::current_exe() {
        command.env("KEY_VAULT_DESKTOP_EXE", executable);
    }
    let mut child = match without_console_window(&mut command)
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return 1,
    };
    if let Some(mut input) = child.stdin.take() {
        std::thread::spawn(move || {
            if input.write_all(&frame).is_ok() {
                let _ = io::copy(&mut io::stdin().lock(), &mut input);
            }
        });
    }
    match child.wait()
    {
        Ok(status) => status.code().unwrap_or(1),
        Err(_) => 1,
    }
}

#[tauri::command(async)]
pub fn fill_key_public() -> Result<FillKeyPublic, String> {
    let frame = request_fill_host(br#"{"type":"fill_key_public"}"#)?;
    parse_fill_key_public_response(&frame)
}

#[tauri::command]
pub async fn open_use_only_catalog(rows: Vec<serde_json::Value>) -> Result<Vec<serde_json::Value>, String> {
    if rows.len() > 20 {
        return Err("INVALID_REQUEST".into());
    }
    let request = serde_json::to_vec(&serde_json::json!({"type": "open_use_only_catalog", "rows": rows}))
        .map_err(|_| "INVALID_REQUEST".to_string())?;
    if request.len() > 1024 * 1024 {
        return Err("INVALID_REQUEST".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let frame = request_fill_host(&request)?;
        let output: serde_json::Value = serde_json::from_slice(fill_host_payload(&frame)?)
            .map_err(|_| "HOST_UNAVAILABLE".to_string())?;
        output.get("rows").and_then(|value| value.as_array()).cloned()
            .ok_or_else(|| "HOST_UNAVAILABLE".to_string())
    })
    .await
    .map_err(|_| "HOST_UNAVAILABLE".to_string())?
}

/// Far longer than the host needs; it only has to end a wait on a host that never answers.
const FILL_HOST_WAIT: Duration = Duration::from_secs(30);

fn request_fill_host(request: &[u8]) -> Result<Vec<u8>, String> {
    let script = locate_fill_host_script().ok_or_else(|| "HOST_UNAVAILABLE".to_string())?;
    let node = locate_node_executable().ok_or_else(|| "HOST_UNAVAILABLE".to_string())?;
    let mut command = Command::new(node);
    crate::os_env::restrict_node_environment(&mut command);
    let child = without_console_window(&mut command)
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "HOST_UNAVAILABLE".to_string())?;
    let length = u32::try_from(request.len()).map_err(|_| "HOST_UNAVAILABLE".to_string())?;
    let mut frame = Vec::with_capacity(4 + request.len());
    frame.extend_from_slice(&length.to_le_bytes());
    frame.extend_from_slice(request);
    exchange(child, frame, FILL_HOST_WAIT)
}

/// Gives `input` to the child and returns what it wrote, or stops it once `limit` has passed.
fn exchange(mut child: Child, input: Vec<u8>, limit: Duration) -> Result<Vec<u8>, String> {
    let unavailable = || "HOST_UNAVAILABLE".to_string();
    let deadline = Instant::now() + limit;
    let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(unavailable());
    };
    // The pipes block when the child stops reading or writing, so neither is used on this thread.
    let writer = std::thread::spawn(move || stdin.write_all(&input).is_ok());
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        stdout.read_to_end(&mut output).map(|_| output)
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(unavailable());
            }
        }
    };
    if !status.success() || !writer.join().unwrap_or(false) {
        return Err(unavailable());
    }
    reader.join().map_err(|_| unavailable())?.map_err(|_| unavailable())
}

fn fill_host_payload(frame: &[u8]) -> Result<&[u8], String> {
    if frame.len() < 4 {
        return Err("HOST_UNAVAILABLE".into());
    }
    let length =
        u32::from_le_bytes(frame[..4].try_into().map_err(|_| "HOST_UNAVAILABLE")?) as usize;
    if length > 1024 * 1024 || frame.len() != 4 + length {
        return Err("HOST_UNAVAILABLE".into());
    }
    Ok(&frame[4..])
}

fn parse_fill_key_public_response(frame: &[u8]) -> Result<FillKeyPublic, String> {
    let result: FillKeyPublic =
        serde_json::from_slice(fill_host_payload(frame)?).map_err(|_| "HOST_UNAVAILABLE".to_string())?;
    let public_key = BASE64URL_NOPAD
        .decode(result.public_key_base64url.as_bytes())
        .map_err(|_| "HOST_UNAVAILABLE".to_string())?;
    if result.algorithm != "ECDH-P256"
        || !is_uuid_v4(&result.device_fill_key_id)
        || public_key.len() != 65
        || public_key[0] != 0x04
    {
        return Err("HOST_UNAVAILABLE".into());
    }
    Ok(result)
}

fn is_uuid_v4(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-'
        && bytes[14] == b'4'
        && matches!(bytes[19], b'8' | b'9' | b'a' | b'b' | b'A' | b'B')
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 8 | 13 | 18 | 23) || byte.is_ascii_hexdigit())
}

fn locate_node_executable() -> Option<OsString> {
    #[cfg(debug_assertions)]
    if let Some(configured) = std::env::var_os("KEY_VAULT_NODE_EXECUTABLE") {
        return Some(configured);
    }
    if let Ok(executable) = std::env::current_exe() {
        if let Some(directory) = executable.parent() {
            for candidate in [
                directory.join("runtime").join("node.exe"),
                directory.join("resources").join("runtime").join("node.exe"),
            ] {
                if candidate.is_file() {
                    return Some(candidate.into_os_string());
                }
            }
        }
    }
    #[cfg(debug_assertions)]
    return Some("node.exe".into());
    #[cfg(not(debug_assertions))]
    return None;
}

fn locate_fill_host_script() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(configured) = std::env::var_os("KEY_VAULT_FILL_HOST_SCRIPT") {
        let path = PathBuf::from(configured);
        if path.is_file() {
            return Some(path);
        }
    }
    let executable = std::env::current_exe().ok()?;
    let directory = executable.parent()?;
    [
        directory.join("broker").join("dist").join("fill-host.js"),
        directory
            .join("resources")
            .join("broker")
            .join("dist")
            .join("fill-host.js"),
    ]
    .into_iter()
    .find(|path| path.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads the default value of `HKCU\<subkey>` with reg.exe, independently of the code under test.
    #[cfg(windows)]
    fn default_value(subkey: &str) -> Option<String> {
        let output = Command::new("reg.exe")
            .args(["QUERY", &format!("HKCU\\{subkey}"), "/ve"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.lines()
            .find_map(|line| line.split_once("REG_SZ").map(|(_, value)| value.trim().to_string()))
    }

    // 2026-12-02: the user saw a white window for seconds on every start. Tauri builds the window
    // and then runs setup on the event loop, and setup waited for reg.exe twice; starting a process
    // takes 0.6-1.0 s each on this PC (measured), so the window could not paint until both returned.
    #[cfg(windows)]
    #[test]
    fn registration_points_both_browsers_at_the_manifest_without_waiting_for_a_process() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let root = format!("Software\\KeyVaultRegistrationTest-{}-{nonce}", std::process::id());
        let directory = std::env::temp_dir().join(format!("key-vault-native-host-{nonce}"));
        let executable = std::env::current_exe().expect("test executable");

        let started = std::time::Instant::now();
        let result = register_under(&executable, &directory, &root);
        let elapsed = started.elapsed();

        let manifest_path = directory.join(format!("{HOST_NAME}.json"));
        let chrome = default_value(&format!("{root}\\Google\\Chrome\\NativeMessagingHosts\\{HOST_NAME}"));
        let edge = default_value(&format!("{root}\\Microsoft\\Edge\\NativeMessagingHosts\\{HOST_NAME}"));
        let firefox = default_value(&format!("{root}\\Mozilla\\NativeMessagingHosts\\{HOST_NAME}"));
        let manifest = fs::read_to_string(&manifest_path).unwrap_or_default();
        let firefox_manifest_path = directory.join(format!("{HOST_NAME}.firefox.json"));
        let firefox_manifest = fs::read_to_string(&firefox_manifest_path).unwrap_or_default();
        let _ = Command::new("reg.exe")
            .args(["DELETE", &format!("HKCU\\{root}"), "/f"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&directory);

        result.expect("registration");
        let expected = manifest_path.to_string_lossy().into_owned();
        assert_eq!(chrome.as_deref(), Some(expected.as_str()));
        assert_eq!(edge.as_deref(), Some(expected.as_str()));
        assert!(manifest.contains(EXTENSION_ORIGIN), "{manifest}");
        // Firefox reads its own key and needs `allowed_extensions` with the gecko id; Chromium's file stays as it was.
        let firefox_expected = firefox_manifest_path.to_string_lossy().into_owned();
        assert_eq!(firefox.as_deref(), Some(firefox_expected.as_str()));
        let firefox_json: serde_json::Value = serde_json::from_str(&firefox_manifest).expect("firefox manifest json");
        assert_eq!(firefox_json["name"], HOST_NAME);
        assert_eq!(firefox_json["allowed_extensions"], serde_json::json!([FIREFOX_EXTENSION_ID]));
        assert!(firefox_json.get("allowed_origins").is_none(), "{firefox_manifest}");
        assert_eq!(firefox_json["path"], executable.to_string_lossy().as_ref());
        assert!(
            elapsed < std::time::Duration::from_millis(300),
            "registration held startup for {elapsed:?}"
        );
    }

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    // Chrome passes the caller origin as argv[1]; Firefox passes the host manifest path and then the gecko id.
    #[test]
    fn launch_mode_tells_chromium_firefox_and_everything_else_apart() {
        let manifest = format!("C:\\Users\\u\\AppData\\Local\\Key Vault\\native-messaging\\{HOST_NAME}.firefox.json");
        assert_eq!(launch_mode(&args(&["kv.exe", EXTENSION_ORIGIN])), Some(LaunchMode::Host(HostBrowser::Chromium)));
        assert_eq!(launch_mode(&args(&["kv.exe", &manifest, FIREFOX_EXTENSION_ID])), Some(LaunchMode::Host(HostBrowser::Firefox)));
        assert_eq!(launch_mode(&args(&["kv.exe", "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/"])), Some(LaunchMode::Refuse));
        assert_eq!(launch_mode(&args(&["kv.exe", &manifest, "{00000000-0000-4000-8000-000000000000}"])), Some(LaunchMode::Refuse));
        assert_eq!(launch_mode(&args(&["kv.exe", "--register-native-host"])), Some(LaunchMode::Register));
        // A normal start, or a file handed to the app, is not a host launch.
        assert_eq!(launch_mode(&args(&["kv.exe"])), None);
        assert_eq!(launch_mode(&args(&["kv.exe", "C:\\vault.kdbx"])), None);
    }

    #[test]
    fn firefox_identity_is_exact() {
        assert_eq!(FIREFOX_EXTENSION_ID, "{6f1c2a4e-9d3b-4c7e-8a15-2b9e0d4f7c31}");
    }

    #[test]
    fn manifest_identity_is_exact() {
        assert_eq!(HOST_NAME, "link.ryuko.keyvault.fill");
        assert_eq!(
            EXTENSION_ORIGIN,
            "chrome-extension://ldpehloghmdpjckjofcmliembdjnhmkb/"
        );
    }

    #[test]
    fn public_fill_key_response_rejects_secret_or_malformed_fields() {
        let public_key = BASE64URL_NOPAD.encode(&[0x04; 65]);
        let body = serde_json::json!({
            "device_fill_key_id": "11111111-1111-4111-8111-111111111111",
            "algorithm": "ECDH-P256",
            "public_key_base64url": public_key,
        });
        let payload = serde_json::to_vec(&body).unwrap();
        let mut frame = Vec::from((payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        assert!(parse_fill_key_public_response(&frame).is_ok());

        let body_with_secret = serde_json::json!({
            "device_fill_key_id": "11111111-1111-4111-8111-111111111111",
            "algorithm": "ECDH-P256",
            "public_key_base64url": BASE64URL_NOPAD.encode(&[0x04; 65]),
            "private_key": "must-not-cross",
        });
        let payload = serde_json::to_vec(&body_with_secret).unwrap();
        let mut frame = Vec::from((payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        assert!(parse_fill_key_public_response(&frame).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn a_child_that_never_answers_is_stopped_at_the_deadline() {
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let start = |program: &str, arguments: &[&str]| {
            without_console_window(&mut Command::new(system.join(program)))
                .args(arguments)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap()
        };
        let echoed = exchange(start("findstr.exe", &["."]), b"hello\r\n".to_vec(), Duration::from_secs(20)).unwrap();
        assert_eq!(echoed, b"hello\r\n");

        let began = Instant::now();
        let silent = start("ping.exe", &["-n", "30", "127.0.0.1"]);
        assert!(exchange(silent, Vec::new(), Duration::from_millis(300)).is_err());
        assert!(began.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn nsis_postinstall_does_not_register_the_current_administrator() {
        let hooks = include_str!("../windows/native-host-hooks.nsh");
        let postinstall = hooks
            .split_once("!macro NSIS_HOOK_POSTINSTALL")
            .expect("postinstall macro")
            .1
            .split_once("!macroend")
            .expect("postinstall macro end")
            .0;

        assert!(!postinstall.contains("--register-native-host"));
    }
}
