//! Code:Rei-managed apps that pair with the broker without a person.
//!
//! Each installer (the Key-Vault NSIS for its connector, the Mail-Thunder MSI for its main
//! executable) writes a REG_SZ value named after the app id under
//! `HKLM\SOFTWARE\Ryuko\Key-Vault\ManagedApps` (64-bit view) holding the installed executable
//! path. Only an administrator can write there. The desktop reads it when it starts the broker and
//! hands it over as `KV_BROKER_MANAGED_APPS`, with the Program Files folder as
//! `KV_BROKER_PROGRAM_FILES`; the broker checks the observed executable against it.

#[cfg(windows)]
pub(crate) const MANAGED_APPS_KEY: &str = r"SOFTWARE\Ryuko\Key-Vault\ManagedApps";

/// Environment for the broker, empty when no installer registered an app.
#[cfg(windows)]
pub(crate) fn broker_environment() -> Vec<(&'static str, String)> {
    use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
    let apps = registered_apps(HKEY_LOCAL_MACHINE, MANAGED_APPS_KEY);
    let Ok(program_files) = crate::passkey_pipe_peer::known_folder(
        &windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles,
    ) else {
        return Vec::new();
    };
    environment(&apps, &program_files.to_string_lossy())
}

#[cfg(windows)]
fn environment(apps: &[(String, String)], program_files: &str) -> Vec<(&'static str, String)> {
    if apps.is_empty() || program_files.is_empty() {
        return Vec::new();
    }
    let map: serde_json::Map<String, serde_json::Value> = apps
        .iter()
        .map(|(app_id, path)| (app_id.clone(), serde_json::Value::String(path.clone())))
        .collect();
    vec![
        ("KV_BROKER_MANAGED_APPS", serde_json::Value::Object(map).to_string()),
        ("KV_BROKER_PROGRAM_FILES", serde_json::json!([program_files]).to_string()),
    ]
}

/// Every REG_SZ value under `root\path` as (value name, data). Other value types are skipped;
/// a missing key reads as no apps.
#[cfg(windows)]
pub(crate) fn registered_apps(
    root: windows_sys::Win32::System::Registry::HKEY,
    path: &str,
) -> Vec<(String, String)> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, KEY_QUERY_VALUE, KEY_WOW64_64KEY, REG_SZ,
    };
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut key: HKEY = std::ptr::null_mut();
    let opened =
        unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &mut key) };
    if opened != ERROR_SUCCESS {
        return Vec::new();
    }
    let mut apps = Vec::new();
    for index in 0.. {
        let mut name = [0u16; 256];
        let mut name_len = name.len() as u32;
        let mut data = [0u16; 1100];
        let mut data_len = std::mem::size_of_val(&data) as u32;
        let mut kind = 0u32;
        let status = unsafe {
            RegEnumValueW(
                key,
                index,
                name.as_mut_ptr(),
                &mut name_len,
                std::ptr::null(),
                &mut kind,
                data.as_mut_ptr().cast(),
                &mut data_len,
            )
        };
        if status != ERROR_SUCCESS {
            // ERROR_NO_MORE_ITEMS ends the list; a value too long for the buffer is skipped.
            if status == windows_sys::Win32::Foundation::ERROR_MORE_DATA {
                continue;
            }
            break;
        }
        if kind != REG_SZ {
            continue;
        }
        let units = (data_len as usize / 2).min(data.len());
        let text = String::from_utf16_lossy(&data[..units]);
        let value = text.trim_end_matches('\0').to_owned();
        let app_id = String::from_utf16_lossy(&name[..name_len as usize]);
        if !value.is_empty() {
            apps.push((app_id, value));
        }
    }
    unsafe { RegCloseKey(key) };
    apps
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    // A real registry key under HKCU stands in for HKLM, which a test cannot write.
    #[test]
    fn registered_apps_reads_every_string_value_and_hands_them_to_the_broker() {
        let path = format!(r"Software\Ryuko\KeyVaultTest\ManagedApps-{}", std::process::id());
        let mut key: HKEY = std::ptr::null_mut();
        let created = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide(&path).as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            )
        };
        assert_eq!(created, 0);
        let set = |name: &str, kind: u32, bytes: &[u8]| unsafe {
            RegSetValueExW(key, wide(name).as_ptr(), 0, kind, bytes.as_ptr(), bytes.len() as u32)
        };
        let exe = r"C:\Program Files\Mail-Thunder\mail-thunder.exe";
        let exe_bytes: Vec<u8> = wide(exe).iter().flat_map(|unit| unit.to_le_bytes()).collect();
        assert_eq!(set("mail-thunder", REG_SZ, &exe_bytes), 0);
        assert_eq!(set("not-a-path", REG_DWORD, &7u32.to_le_bytes()), 0);
        unsafe { RegCloseKey(key) };

        let apps = registered_apps(HKEY_CURRENT_USER, &path);
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(&path).as_ptr()) };
        assert_eq!(apps, vec![("mail-thunder".to_owned(), exe.to_owned())]);

        let env = environment(&apps, r"C:\Program Files");
        assert_eq!(env[0].0, "KV_BROKER_MANAGED_APPS");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&env[0].1).unwrap(),
            serde_json::json!({ "mail-thunder": exe })
        );
        assert_eq!(env[1], ("KV_BROKER_PROGRAM_FILES", r#"["C:\\Program Files"]"#.to_owned()));
        assert!(registered_apps(HKEY_CURRENT_USER, r"Software\Ryuko\KeyVaultTest\Missing").is_empty());
        assert!(environment(&[], r"C:\Program Files").is_empty());
    }
}
