//! Registers an environment-variable item with the OS, so that it can be managed, and easily removed,
//! from KagiHub.
//!
//! Only the Windows per-user environment (`HKCU\Environment`) is written. The machine-wide one
//! needs administrator rights and is left out on purpose.
//!
//! **The value passes through here once, at the moment the person presses the button, and is
//! wiped as soon as it is written.** Nothing here keeps or returns it: the vault's contents stay
//! out of Rust. Nothing here returns the value of a variable that is already set either, only
//! whether it exists, so an overwrite can be confirmed without showing what was there.
//!
//! The AI side (MCP, broker) has no route to these commands; they are invoked by the window only.

use serde::Serialize;

/// The per-user environment key under HKCU.
pub const USER_ENVIRONMENT: &str = "Environment";

/// Names a vault item may not take over: overwriting them, and later removing them, would
/// break the person's shell or profile rather than add a secret to it.
const RESERVED_NAMES: &[&str] = &[
    "PATH", "PATHEXT", "TEMP", "TMP", "USERPROFILE", "USERNAME", "USERDOMAIN", "APPDATA",
    "LOCALAPPDATA", "HOMEDRIVE", "HOMEPATH", "HOMESHARE", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR",
    "COMSPEC", "ONEDRIVE", "ONEDRIVECONSUMER", "ONEDRIVECOMMERCIAL", "PSMODULEPATH", "PROGRAMFILES",
    "PROGRAMDATA", "NODE_OPTIONS", "NODE_PATH",
];
const RESERVED_PREFIXES: &[&str] = &["KEYVAULT_", "KEY_VAULT_", "WEBVIEW2_"];

pub(crate) fn restrict_node_environment(command: &mut std::process::Command) {
    #[cfg(windows)]
    {
        if let Some(root) = windows_system_root() {
            command
                .env("SystemRoot", &root)
                .env("windir", &root)
                .env("PSModulePath", root.join(r"System32\WindowsPowerShell\v1.0\Modules"));
        } else {
            command
                .env_remove("SystemRoot")
                .env_remove("windir")
                .env_remove("PSModulePath");
        }
    }
    if !cfg!(debug_assertions) {
        let is_node_setting = |name: &std::ffi::OsStr| {
            name.to_string_lossy().to_ascii_uppercase().starts_with("NODE_")
        };
        let explicit: Vec<_> = command.get_envs()
            .filter(|(name, _)| is_node_setting(name))
            .map(|(name, _)| name.to_owned())
            .collect();
        for name in explicit.into_iter().chain(std::env::vars_os().map(|(name, _)| name)) {
            if is_node_setting(&name) {
                command.env_remove(name);
            }
        }
    }
}

#[cfg(windows)]
fn windows_system_root() -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

    let mut path = [0_u16; 260];
    let length = unsafe { GetSystemWindowsDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    if length == 0 || length >= path.len() {
        return None;
    }
    Some(std::ffi::OsString::from_wide(&path[..length]).into())
}

/// Run on Windows before Tauri creates the first WebView2 environment.
#[cfg(windows)]
pub(crate) fn clear_webview2_overrides() {
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().to_ascii_uppercase().starts_with("WEBVIEW2_") {
            std::env::remove_var(name);
        }
    }
}

/// A portable environment-variable name: letters, digits and `_`, not starting with a digit.
pub fn validate_name(name: &str) -> Result<(), String> {
    let mut chars = name.chars();
    let first_ok = matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_');
    if !first_ok || name.len() > 255 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err("ENV_NAME_INVALID".into());
    }
    let uppercase = name.to_ascii_uppercase();
    if RESERVED_NAMES.contains(&uppercase.as_str())
        || RESERVED_PREFIXES.iter().any(|prefix| uppercase.starts_with(prefix))
    {
        return Err("ENV_NAME_RESERVED".into());
    }
    Ok(())
}

/// Overwrites a buffer so the secret does not linger in freed memory.
fn wipe<T: Default + Copy>(buffer: &mut [T]) {
    for item in buffer.iter_mut() {
        // Volatile so the compiler cannot drop the writes to memory about to be freed.
        unsafe { std::ptr::write_volatile(item, T::default()) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn wipe_string(value: String) {
    let mut bytes = value.into_bytes();
    wipe(&mut bytes);
}

#[cfg(windows)]
mod registry {
    use super::wipe;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    pub fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0) };
        }
    }

    /// Opens `HKCU\<subkey>`; `None` when it does not exist.
    fn open(subkey: &str, access: u32) -> Result<Option<Key>, String> {
        let mut key: HKEY = std::ptr::null_mut();
        let path = wide(subkey);
        let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, access, &mut key) };
        match status {
            ERROR_SUCCESS => Ok(Some(Key(key))),
            ERROR_FILE_NOT_FOUND => Ok(None),
            _ => Err("ENV_REGISTRY_UNAVAILABLE".into()),
        }
    }

    pub fn exists(subkey: &str, name: &str) -> Result<bool, String> {
        let Some(key) = open(subkey, KEY_QUERY_VALUE)? else { return Ok(false) };
        let value_name = wide(name);
        let status = unsafe {
            RegQueryValueExW(key.0, value_name.as_ptr(), std::ptr::null(), std::ptr::null_mut(),
                std::ptr::null_mut(), std::ptr::null_mut())
        };
        match status {
            ERROR_SUCCESS => Ok(true),
            ERROR_FILE_NOT_FOUND => Ok(false),
            _ => Err("ENV_REGISTRY_UNAVAILABLE".into()),
        }
    }

    /// Writes a REG_SZ value, creating `HKCU\<subkey>` when needed. The UTF-16 copy is wiped.
    pub fn write(subkey: &str, name: &str, value: &str) -> Result<(), String> {
        let mut key: HKEY = std::ptr::null_mut();
        let path = wide(subkey);
        let status = unsafe {
            RegCreateKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE, std::ptr::null(), &mut key, std::ptr::null_mut())
        };
        if status != ERROR_SUCCESS {
            return Err("ENV_REGISTRY_UNAVAILABLE".into());
        }
        let key = Key(key);
        let value_name = wide(name);
        let mut data = wide(value);
        let status = unsafe {
            RegSetValueExW(key.0, value_name.as_ptr(), 0, REG_SZ, data.as_ptr().cast(), (data.len() * 2) as u32)
        };
        wipe(&mut data);
        if status == ERROR_SUCCESS { Ok(()) } else { Err("ENV_REGISTRY_UNAVAILABLE".into()) }
    }

    /// Removes the value; `false` when there was nothing to remove.
    pub fn remove(subkey: &str, name: &str) -> Result<bool, String> {
        let Some(key) = open(subkey, KEY_SET_VALUE)? else { return Ok(false) };
        let value_name = wide(name);
        match unsafe { RegDeleteValueW(key.0, value_name.as_ptr()) } {
            ERROR_SUCCESS => Ok(true),
            ERROR_FILE_NOT_FOUND => Ok(false),
            _ => Err("ENV_REGISTRY_UNAVAILABLE".into()),
        }
    }

    /// Tells running programs (Explorer above all) that the environment changed, so a terminal
    /// opened afterwards sees it. Programs already running keep their own copy.
    pub fn broadcast_environment_change() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE};
        let area = wide("Environment");
        let mut result = 0usize;
        unsafe {
            SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, area.as_ptr() as isize, SMTO_ABORTIFHUNG, 5000, &mut result)
        };
    }
}

/// Whether `name` is set under `HKCU\<subkey>`. The value itself is never read.
pub fn exists_at(subkey: &str, name: &str) -> Result<bool, String> {
    validate_name(name)?;
    #[cfg(windows)]
    return registry::exists(subkey, name);
    #[cfg(not(windows))]
    { let _ = subkey; Err("ENV_UNSUPPORTED".into()) }
}

/// Writes `name = value` under `HKCU\<subkey>`. When the name is already set and `overwrite` is
/// false, nothing is written and `ENV_EXISTS` comes back so the window can ask first. The value
/// is taken by ownership and wiped before returning, whatever the outcome.
pub fn register_at(subkey: &str, name: &str, value: String, overwrite: bool) -> Result<(), String> {
    let result = (|| {
        validate_name(name)?;
        if value.contains('\0') {
            return Err("ENV_VALUE_INVALID".to_string());
        }
        if !overwrite && exists_at(subkey, name)? {
            return Err("ENV_EXISTS".to_string());
        }
        #[cfg(windows)]
        return registry::write(subkey, name, &value);
        #[cfg(not(windows))]
        Err("ENV_UNSUPPORTED".to_string())
    })();
    wipe_string(value);
    result
}

/// Removes `name` from `HKCU\<subkey>`; `false` when it was not set.
pub fn unregister_at(subkey: &str, name: &str) -> Result<bool, String> {
    validate_name(name)?;
    #[cfg(windows)]
    return registry::remove(subkey, name);
    #[cfg(not(windows))]
    { let _ = subkey; Err("ENV_UNSUPPORTED".into()) }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvVarStatus {
    exists: bool,
    /// The computer the registration is on: the registry is per PC, the vault syncs across PCs.
    computer: String,
}

fn computer_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// This PC's name, so the window can tell a registration made here from one made on another PC.
#[tauri::command]
pub fn env_var_computer() -> String {
    computer_name()
}

#[tauri::command]
pub fn env_var_status(name: String) -> Result<EnvVarStatus, String> {
    Ok(EnvVarStatus { exists: exists_at(USER_ENVIRONMENT, &name)?, computer: computer_name() })
}

#[tauri::command(async)]
pub fn env_var_register(name: String, value: String, overwrite: bool) -> Result<EnvVarStatus, String> {
    register_at(USER_ENVIRONMENT, &name, value, overwrite)?;
    #[cfg(windows)]
    registry::broadcast_environment_change();
    Ok(EnvVarStatus { exists: true, computer: computer_name() })
}

#[tauri::command(async)]
pub fn env_var_unregister(name: String) -> Result<EnvVarStatus, String> {
    unregister_at(USER_ENVIRONMENT, &name)?;
    #[cfg(windows)]
    registry::broadcast_environment_change();
    Ok(EnvVarStatus { exists: false, computer: computer_name() })
}

#[cfg(all(test, windows))]
mod tests {
    use super::registry::wide;
    use super::*;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{RegDeleteTreeW, RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};

    /// A real key of its own under HKCU\Software\KeyVaultTest, removed when the test ends.
    /// The person's real HKCU\Environment is never written by these tests.
    struct TestKey { root: String, environment: String }
    impl TestKey {
        fn new() -> Self {
            let root = format!("Software\\KeyVaultTest\\{:016x}", rand::random::<u64>());
            let environment = format!("{root}\\Environment");
            Self { root, environment }
        }
    }
    impl Drop for TestKey {
        fn drop(&mut self) {
            let path = wide(&self.root);
            unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, path.as_ptr()) };
            let parent = wide("Software\\KeyVaultTest");
            // Removes the parent only when no other test still uses it (it fails while not empty).
            unsafe { windows_sys::Win32::System::Registry::RegDeleteKeyW(HKEY_CURRENT_USER, parent.as_ptr()) };
        }
    }

    /// Reads the value back the way any other program would (tests only).
    fn read(subkey: &str, name: &str) -> Option<String> {
        let (path, value_name) = (wide(subkey), wide(name));
        let mut buffer = vec![0u16; 4096];
        let mut size = (buffer.len() * 2) as u32;
        let status = unsafe {
            RegGetValueW(HKEY_CURRENT_USER, path.as_ptr(), value_name.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(),
                buffer.as_mut_ptr().cast(), &mut size)
        };
        if status != ERROR_SUCCESS { return None }
        let length = (size as usize / 2).saturating_sub(1);
        Some(String::from_utf16(&buffer[..length]).unwrap())
    }

    #[test]
    fn registers_reads_back_and_removes_a_variable() {
        let key = TestKey::new();
        assert_eq!(exists_at(&key.environment, "KV_TEST_TOKEN"), Ok(false));
        register_at(&key.environment, "KV_TEST_TOKEN", "値 with spaces=and%PERCENT%".into(), false).unwrap();
        assert_eq!(exists_at(&key.environment, "KV_TEST_TOKEN"), Ok(true));
        assert_eq!(read(&key.environment, "KV_TEST_TOKEN").as_deref(), Some("値 with spaces=and%PERCENT%"));
        assert_eq!(unregister_at(&key.environment, "KV_TEST_TOKEN"), Ok(true));
        assert_eq!(exists_at(&key.environment, "KV_TEST_TOKEN"), Ok(false));
        assert_eq!(read(&key.environment, "KV_TEST_TOKEN"), None);
    }

    #[test]
    fn refuses_to_overwrite_an_existing_variable_unless_told_to() {
        let key = TestKey::new();
        register_at(&key.environment, "KV_TEST_EXISTING", "before".into(), false).unwrap();
        assert_eq!(register_at(&key.environment, "KV_TEST_EXISTING", "after".into(), false), Err("ENV_EXISTS".into()));
        assert_eq!(read(&key.environment, "KV_TEST_EXISTING").as_deref(), Some("before"));
        register_at(&key.environment, "KV_TEST_EXISTING", "after".into(), true).unwrap();
        assert_eq!(read(&key.environment, "KV_TEST_EXISTING").as_deref(), Some("after"));
    }

    #[test]
    fn removing_a_variable_that_is_not_set_reports_false() {
        let key = TestKey::new();
        assert_eq!(unregister_at(&key.environment, "KV_TEST_ABSENT"), Ok(false));
    }

    #[test]
    fn webview2_startup_removes_inherited_overrides_in_its_own_process() {
        const CHILD: &str = "KV_TEST_WEBVIEW2_CHILD";
        const OVERRIDE: &str = "WebView2_TEST_OVERRIDE";
        const UNRELATED: &str = "KV_TEST_WEBVIEW2_UNRELATED";
        if std::env::var_os(CHILD).is_some() {
            assert!(std::env::var_os(OVERRIDE).is_some());
            clear_webview2_overrides();
            assert!(std::env::var_os(OVERRIDE).is_none());
            assert!(std::env::var_os(UNRELATED).is_some());
            return;
        }

        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "os_env::tests::webview2_startup_removes_inherited_overrides_in_its_own_process"])
            .env(CHILD, "1")
            .env(OVERRIDE, "1")
            .env(UNRELATED, "1")
            .output()
            .expect("start isolated environment test");
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stdout));
        assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
    }

    #[test]
    fn production_node_command_removes_inherited_node_settings() {
        let mut command = std::process::Command::new("node");
        command
            .env("NODE_OPTIONS", "test")
            .env("NODE_PATH", "test")
            .env("NODE_TLS_REJECT_UNAUTHORIZED", "fixture")
            .env("NoDe_Extra_CA_Certs", "fixture")
            .env("KEY_VAULT_TEST_UNRELATED", "fixture");
        restrict_node_environment(&mut command);
        for (name, value) in command.get_envs().filter(|(name, _)| {
            name.to_string_lossy().to_ascii_uppercase().starts_with("NODE_")
                || *name == "KEY_VAULT_TEST_UNRELATED"
        }) {
            let unrelated = name == "KEY_VAULT_TEST_UNRELATED";
            assert_eq!(value.is_some(), unrelated || cfg!(debug_assertions), "{name:?}");
        }
    }

    #[test]
    fn node_command_uses_the_windows_system_directory_from_the_os() {
        let mut command = std::process::Command::new("node");
        command.env("SystemRoot", r"C:\example");
        restrict_node_environment(&mut command);
        let root = windows_system_root().unwrap();
        assert!(root.join(r"System32\netstat.exe").is_file());
        let system_root = command
            .get_envs()
            .find(|(name, _)| *name == "SystemRoot")
            .and_then(|(_, value)| value);
        assert_eq!(system_root, Some(root.as_os_str()));
    }

    #[test]
    fn names_are_checked_before_anything_is_written() {
        let key = TestKey::new();
        for bad in ["", "1ABC", "A=B", "A B", "名前", "A-B", &"A".repeat(256)] {
            assert_eq!(register_at(&key.environment, bad, "x".into(), true), Err("ENV_NAME_INVALID".into()), "{bad}");
        }
        for reserved in [
            "Path", "PATH", "temp", "UserProfile", "OneDrive", "Node_Options", "NODE_PATH",
            "keyvault_broker_script", "Key_Vault_Node_Executable", "WebView2_Example",
        ] {
            assert_eq!(register_at(&key.environment, reserved, "x".into(), true), Err("ENV_NAME_RESERVED".into()), "{reserved}");
        }
        assert_eq!(register_at(&key.environment, "KV_NUL", "a\0b".into(), true), Err("ENV_VALUE_INVALID".into()));
        assert_eq!(exists_at(&key.environment, "KV_NUL"), Ok(false));
        assert_eq!(validate_name("OPENAI_API_KEY"), Ok(()));
        assert_eq!(validate_name("_private1"), Ok(()));
    }
}
