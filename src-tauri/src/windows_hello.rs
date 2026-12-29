#[cfg(windows)]
use windows_sys::Win32::Security::Cryptography::{MS_NGC_KEY_STORAGE_PROVIDER, NCRYPT_PROV_HANDLE};
use zeroize::Zeroizing;

#[cfg(windows)]
fn command_window_handle(window: &tauri::WebviewWindow) -> Result<isize, String> {
    window
        .hwnd()
        .map(|handle| handle.0 as isize)
        .map_err(|_| "WINDOW_HANDLE_UNAVAILABLE".to_string())
}

#[cfg(windows)]
#[tauri::command(async)]
pub fn windows_hello_available() -> bool {
    provider_available(MS_NGC_KEY_STORAGE_PROVIDER)
}

#[cfg(not(windows))]
#[tauri::command(async)]
pub fn windows_hello_available() -> bool {
    false
}

#[cfg(windows)]
#[tauri::command(async)]
pub fn windows_hello_enroll(window: tauri::WebviewWindow, vault_id: String) -> Result<(), String> {
    enroll_with_provider(
        MS_NGC_KEY_STORAGE_PROVIDER,
        &vault_id,
        Some(command_window_handle(&window)?),
    )
}

#[cfg(not(windows))]
#[tauri::command(async)]
pub fn windows_hello_enroll(_vault_id: String) -> Result<(), String> {
    Err("WINDOWS_HELLO_UNAVAILABLE".to_string())
}

#[cfg(windows)]
#[tauri::command(async)]
pub fn windows_hello_sign(
    window: tauri::WebviewWindow,
    vault_id: String,
    challenge: Vec<u8>,
) -> Result<Zeroizing<String>, String> {
    let signature = sign_with_provider(
        MS_NGC_KEY_STORAGE_PROVIDER,
        &vault_id,
        &challenge,
        Some(command_window_handle(&window)?),
    )?;
    Ok(Zeroizing::new(data_encoding::BASE64URL_NOPAD.encode(&signature)))
}

#[cfg(not(windows))]
#[tauri::command(async)]
pub fn windows_hello_sign(_vault_id: String, _challenge: Vec<u8>) -> Result<Zeroizing<String>, String> {
    Err("WINDOWS_HELLO_UNAVAILABLE".to_string())
}

#[cfg(windows)]
#[tauri::command(async)]
pub fn windows_hello_remove(vault_id: String) -> Result<(), String> {
    remove_with_provider(MS_NGC_KEY_STORAGE_PROVIDER, &vault_id)
}

#[cfg(not(windows))]
#[tauri::command(async)]
pub fn windows_hello_remove(_vault_id: String) -> Result<(), String> {
    Err("WINDOWS_HELLO_UNAVAILABLE".to_string())
}

#[cfg(windows)]
struct NcryptHandle(usize);

#[cfg(windows)]
impl Drop for NcryptHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                windows_sys::Win32::Security::Cryptography::NCryptFreeObject(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn security_status(operation: &str, status: i32) -> Result<(), String> {
    if status == 0 {
        Ok(())
    } else {
        Err(format!("{operation} failed (0x{:08X})", status as u32))
    }
}

#[cfg(windows)]
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn validated_vault_id(value: &str) -> Result<&str, String> {
    let bytes = value.as_bytes();
    if bytes.len() != 36
        || bytes.iter().enumerate().any(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte != b'-'
            } else {
                !byte.is_ascii_hexdigit()
            }
        })
    {
        return Err("VAULT_ID_INVALID".to_string());
    }
    Ok(value)
}

#[cfg(windows)]
fn current_user_sid() -> Result<String, String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, LocalFree, HANDLE},
        Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err("USER_TOKEN_UNAVAILABLE".to_string());
    }
    struct TokenHandle(HANDLE);
    impl Drop for TokenHandle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    let token = TokenHandle(token);
    let mut needed = 0u32;
    unsafe {
        GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed < std::mem::size_of::<TOKEN_USER>() as u32 {
        return Err("USER_SID_UNAVAILABLE".to_string());
    }
    let mut buffer = vec![0u8; needed as usize];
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
        return Err("USER_SID_UNAVAILABLE".to_string());
    }
    let user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_text) } == 0 || sid_text.is_null() {
        return Err("USER_SID_UNAVAILABLE".to_string());
    }
    struct LocalString(windows_sys::core::PWSTR);
    impl Drop for LocalString {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0.cast()) };
        }
    }
    let sid_text = LocalString(sid_text);
    let length = unsafe {
        let mut length = 0usize;
        while *sid_text.0.add(length) != 0 {
            length += 1;
        }
        length
    };
    String::from_utf16(unsafe { std::slice::from_raw_parts(sid_text.0, length) })
        .map_err(|_| "USER_SID_UNAVAILABLE".to_string())
}

/// Windows Hello (NGC) key names must be `<SID>//<domain>/<subdomain>/<name>`.
/// The two-part form `<SID>//KeyVault/<id>` was refused with
/// NTE_INVALID_PARAMETER at NCryptCreatePersistedKey, so enrolment always failed.
#[cfg(windows)]
fn key_name(vault_id: &str) -> Result<Vec<u16>, String> {
    Ok(wide(&format!(
        "{}//KeyVault/KeyVault/{}",
        current_user_sid()?,
        validated_vault_id(vault_id)?
    )))
}

#[cfg(windows)]
fn open_provider(provider_name: windows_sys::core::PCWSTR) -> Result<NcryptHandle, String> {
    use windows_sys::Win32::Security::Cryptography::NCryptOpenStorageProvider;
    let mut provider: NCRYPT_PROV_HANDLE = 0;
    security_status("NCryptOpenStorageProvider", unsafe {
        NCryptOpenStorageProvider(&mut provider, provider_name, 0)
    })?;
    Ok(NcryptHandle(provider))
}

#[cfg(windows)]
fn provider_available(provider_name: windows_sys::core::PCWSTR) -> bool {
    open_provider(provider_name).is_ok()
}

#[cfg(windows)]
fn set_property(
    handle: usize,
    name: windows_sys::core::PCWSTR,
    value: &[u8],
) -> Result<(), String> {
    use windows_sys::Win32::Security::Cryptography::NCryptSetProperty;
    security_status("NCryptSetProperty", unsafe {
        NCryptSetProperty(handle, name, value.as_ptr(), value.len() as u32, 0)
    })
}

/// Say the key may decrypt and sign. The TPM-backed Windows Hello key made
/// without this refused NCryptSignHash with TPM_RC_ATTRIBUTES (0x80280082);
/// the platform provider may sign PKCS#1 through the TPM decrypt operation.
#[cfg(windows)]
fn set_key_usage(handle: usize) -> Result<(), String> {
    use windows_sys::Win32::Security::Cryptography::{
        NCRYPT_ALLOW_DECRYPT_FLAG, NCRYPT_ALLOW_SIGNING_FLAG, NCRYPT_KEY_USAGE_PROPERTY,
    };
    let usage = (NCRYPT_ALLOW_DECRYPT_FLAG | NCRYPT_ALLOW_SIGNING_FLAG).to_ne_bytes();
    set_property(handle, NCRYPT_KEY_USAGE_PROPERTY, &usage)
}

/// Ask for Windows Hello on every use of the key. By default Windows reuses a
/// recent PIN or face check, so on 0.1.68 the vault opened from one click with
/// no prompt. "NgcCacheType" = NCRYPT_NGC_CACHE_TYPE_PROPERTY,
/// 1 = NCRYPT_NGC_CACHE_TYPE_PROPERTY_AUTH_MANDATORY_FLAG (Windows Hello only).
#[cfg(windows)]
fn set_verification_every_time(handle: usize) -> Result<(), String> {
    let name = wide("NgcCacheType");
    set_property(handle, name.as_ptr(), &1u32.to_ne_bytes())
}

#[cfg(windows)]
fn set_window(handle: usize, window: isize) -> Result<(), String> {
    use windows_sys::Win32::Security::Cryptography::NCRYPT_WINDOW_HANDLE_PROPERTY;
    let window = window as windows_sys::Win32::Foundation::HWND;
    set_property(handle, NCRYPT_WINDOW_HANDLE_PROPERTY, unsafe {
        std::slice::from_raw_parts(
            (&window as *const windows_sys::Win32::Foundation::HWND).cast::<u8>(),
            std::mem::size_of_val(&window),
        )
    })
}

#[cfg(windows)]
fn set_ui_policy(handle: usize) -> Result<(), String> {
    use windows_sys::Win32::Security::Cryptography::{
        NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG, NCRYPT_UI_POLICY, NCRYPT_UI_POLICY_PROPERTY,
    };
    // The Windows Hello (NGC) provider accepts only FORCE_HIGH_PROTECTION with
    // a description; PROTECT_KEY or a creation title / friendly name is
    // refused with NTE_BAD_DATA (0x80090005).
    let description = wide(crate::ui_text::ui(
        "Windows Hello で鍵ハブを開くため、本人確認をしてください。",
        "Verify it's you to open KagiHub with Windows Hello.",
    ));
    let policy = NCRYPT_UI_POLICY {
        dwVersion: 1,
        dwFlags: NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG,
        pszCreationTitle: std::ptr::null(),
        pszFriendlyName: std::ptr::null(),
        pszDescription: description.as_ptr(),
    };
    set_property(handle, NCRYPT_UI_POLICY_PROPERTY, unsafe {
        std::slice::from_raw_parts(
            (&policy as *const NCRYPT_UI_POLICY).cast::<u8>(),
            std::mem::size_of_val(&policy),
        )
    })
}

#[cfg(windows)]
fn open_key(
    provider_name: windows_sys::core::PCWSTR,
    vault_id: &str,
) -> Result<(NcryptHandle, NcryptHandle), String> {
    use windows_sys::Win32::Security::Cryptography::{NCryptOpenKey, NCRYPT_KEY_HANDLE};
    let provider = open_provider(provider_name)?;
    let name = key_name(vault_id)?;
    let mut key: NCRYPT_KEY_HANDLE = 0;
    security_status("NCryptOpenKey", unsafe {
        NCryptOpenKey(provider.0, &mut key, name.as_ptr(), 0, 0)
    })?;
    Ok((provider, NcryptHandle(key)))
}

#[cfg(windows)]
fn enroll_with_provider(
    provider_name: windows_sys::core::PCWSTR,
    vault_id: &str,
    window: Option<isize>,
) -> Result<(), String> {
    use windows_sys::Win32::Security::Cryptography::{
        NCryptCreatePersistedKey, NCryptFinalizeKey, BCRYPT_RSA_ALGORITHM, NCRYPT_KEY_HANDLE,
        NCRYPT_LENGTH_PROPERTY, NCRYPT_OVERWRITE_KEY_FLAG,
    };
    let provider = open_provider(provider_name)?;
    let name = key_name(vault_id)?;
    let mut key: NCRYPT_KEY_HANDLE = 0;
    security_status("NCryptCreatePersistedKey", unsafe {
        NCryptCreatePersistedKey(
            provider.0,
            &mut key,
            BCRYPT_RSA_ALGORITHM,
            name.as_ptr(),
            0,
            NCRYPT_OVERWRITE_KEY_FLAG,
        )
    })?;
    let key = NcryptHandle(key);
    let bits = 2048u32.to_ne_bytes();
    set_property(key.0, NCRYPT_LENGTH_PROPERTY, &bits)?;
    set_key_usage(key.0)?;
    // A window is given only for the Windows Hello provider; the software
    // provider in the tests has no such properties.
    if let Some(window) = window {
        set_verification_every_time(key.0)?;
        set_window(key.0, window)?;
        set_ui_policy(key.0)?;
    }
    security_status("NCryptFinalizeKey", unsafe { NCryptFinalizeKey(key.0, 0) })
}

#[cfg(windows)]
fn sign_with_provider(
    provider_name: windows_sys::core::PCWSTR,
    vault_id: &str,
    challenge: &[u8],
    window: Option<isize>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    use windows_sys::Win32::Security::Cryptography::{
        NCryptSignHash, BCRYPT_PKCS1_PADDING_INFO, BCRYPT_SHA256_ALGORITHM, NCRYPT_PAD_PKCS1_FLAG,
    };
    if challenge.len() != 32 {
        return Err("CHALLENGE_LENGTH_INVALID".to_string());
    }
    let (_provider, key) = open_key(provider_name, vault_id)?;
    if let Some(window) = window {
        set_window(key.0, window)?;
    }
    let padding = BCRYPT_PKCS1_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
    };
    let mut signature_length = 0u32;
    security_status("NCryptSignHash", unsafe {
        NCryptSignHash(
            key.0,
            (&padding as *const BCRYPT_PKCS1_PADDING_INFO).cast(),
            challenge.as_ptr(),
            challenge.len() as u32,
            std::ptr::null_mut(),
            0,
            &mut signature_length,
            NCRYPT_PAD_PKCS1_FLAG,
        )
    })?;
    let mut signature = Zeroizing::new(vec![0u8; signature_length as usize]);
    security_status("NCryptSignHash", unsafe {
        NCryptSignHash(
            key.0,
            (&padding as *const BCRYPT_PKCS1_PADDING_INFO).cast(),
            challenge.as_ptr(),
            challenge.len() as u32,
            signature.as_mut_ptr(),
            signature.len() as u32,
            &mut signature_length,
            NCRYPT_PAD_PKCS1_FLAG,
        )
    })?;
    signature.truncate(signature_length as usize);
    Ok(signature)
}

#[cfg(windows)]
fn remove_with_provider(
    provider_name: windows_sys::core::PCWSTR,
    vault_id: &str,
) -> Result<(), String> {
    use windows_sys::Win32::Security::Cryptography::NCryptDeleteKey;
    let (_provider, mut key) = open_key(provider_name, vault_id)?;
    security_status("NCryptDeleteKey", unsafe { NCryptDeleteKey(key.0, 0) })?;
    key.0 = 0;
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use sha2::{Digest, Sha256};
    use windows_sys::Win32::Security::Cryptography::MS_KEY_STORAGE_PROVIDER;

    use super::{
        enroll_with_provider, provider_available, remove_with_provider, sign_with_provider,
        validated_vault_id,
    };

    /// The Windows Hello (NGC) provider rejects a key name that is not
    /// `<SID>//<domain>/<subdomain>/<name>` with NTE_INVALID_PARAMETER at
    /// NCryptCreatePersistedKey. The software provider accepts any name, so
    /// only the real NGC provider catches this. The key is freed before
    /// NCryptFinalizeKey, so no Windows Hello window opens and nothing is kept.
    #[test]
    fn windows_hello_provider_accepts_the_vault_key_name() {
        use windows_sys::Win32::Security::Cryptography::{
            NCryptCreatePersistedKey, BCRYPT_RSA_ALGORITHM, MS_NGC_KEY_STORAGE_PROVIDER,
            NCRYPT_KEY_HANDLE, NCRYPT_OVERWRITE_KEY_FLAG,
        };
        let Ok(provider) = super::open_provider(MS_NGC_KEY_STORAGE_PROVIDER) else {
            eprintln!("Windows Hello provider is not present on this machine; skipped");
            return;
        };
        let name = super::key_name("abcdefab-cdef-abcd-efab-cdefabcdefab")
            .expect("the key name must be built from the user SID");
        let mut key: NCRYPT_KEY_HANDLE = 0;
        let status = unsafe {
            NCryptCreatePersistedKey(
                provider.0,
                &mut key,
                BCRYPT_RSA_ALGORITHM,
                name.as_ptr(),
                0,
                NCRYPT_OVERWRITE_KEY_FLAG,
            )
        };
        let key = super::NcryptHandle(key);
        assert_eq!(
            status as u32, 0,
            "Windows Hello refused the key name (0x{:08X})",
            status as u32
        );
        // The NGC provider refused NCRYPT_UI_PROTECT_KEY_FLAG and a creation
        // title with NTE_BAD_DATA (0x80090005), seen on 0.1.66 on 2026-12-07.
        // Setting a property does not open a window; finalize is never called.
        super::set_ui_policy(key.0).expect("Windows Hello must accept the UI policy");
        super::set_key_usage(key.0).expect("Windows Hello must accept the key usage");
        // Without this, an unlock right after a recent PIN opened the vault
        // with no Windows Hello prompt at all (0.1.68, 2026-12-07 16:04).
        super::set_verification_every_time(key.0)
            .expect("Windows Hello must accept asking every time");
    }

    /// Enrolment through the Windows Hello path must ask every time, before finalize.
    #[test]
    fn windows_hello_enrolment_asks_every_time() {
        let source = include_str!("windows_hello.rs");
        let body = &source[source.find("fn enroll_with_provider(").unwrap()..];
        let body = &body[..body.find("fn sign_with_provider(").unwrap()];
        let ask = body
            .find("set_verification_every_time(key.0)?")
            .expect("enrolment must ask for Windows Hello every time");
        assert!(ask < body.find("NCryptFinalizeKey(key.0").unwrap());
    }

    #[test]
    fn vault_id_must_be_uuid_shaped() {
        assert!(validated_vault_id("not/a/vault").is_err());
        assert!(validated_vault_id("abcdefab-cdef-abcd-efab-cdefabcdefab").is_ok());
    }

    #[test]
    fn software_provider_signatures_are_deterministic_and_removal_destroys_the_key() {
        assert!(provider_available(MS_KEY_STORAGE_PROVIDER));
        let value = (std::process::id() as u128)
            ^ std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock must follow the Unix epoch")
                .as_nanos();
        let value = format!("{value:032x}");
        let vault_id = format!(
            "{}-{}-{}-{}-{}",
            &value[0..8],
            &value[8..12],
            &value[12..16],
            &value[16..20],
            &value[20..32],
        );
        let first = Sha256::digest(b"Key Vault Windows Hello first challenge");
        let second = Sha256::digest(b"Key Vault Windows Hello second challenge");

        enroll_with_provider(MS_KEY_STORAGE_PROVIDER, &vault_id, None)
            .expect("the software provider must create a persisted RSA key");
        let first_signature: zeroize::Zeroizing<Vec<u8>> =
            sign_with_provider(MS_KEY_STORAGE_PROVIDER, &vault_id, &first, None)
                .expect("the software provider must sign the first challenge");
        let repeated_signature =
            sign_with_provider(MS_KEY_STORAGE_PROVIDER, &vault_id, &first, None)
                .expect("the software provider must repeat the first signature");
        let second_signature =
            sign_with_provider(MS_KEY_STORAGE_PROVIDER, &vault_id, &second, None)
                .expect("the software provider must sign the second challenge");

        // The key must say it may decrypt and sign. Without it the Windows
        // Hello (TPM) key refused NCryptSignHash with TPM_RC_ATTRIBUTES
        // (0x80280082) on 0.1.67 (2026-12-07).
        {
            use windows_sys::Win32::Security::Cryptography::{
                NCryptGetProperty, NCRYPT_ALLOW_DECRYPT_FLAG, NCRYPT_ALLOW_SIGNING_FLAG,
                NCRYPT_KEY_USAGE_PROPERTY,
            };
            let (_provider, key) = super::open_key(MS_KEY_STORAGE_PROVIDER, &vault_id)
                .expect("the enrolled key must open");
            let mut usage = 0u32;
            let mut got = 0u32;
            let status = unsafe {
                NCryptGetProperty(
                    key.0,
                    NCRYPT_KEY_USAGE_PROPERTY,
                    (&mut usage as *mut u32).cast(),
                    4,
                    &mut got,
                    0,
                )
            };
            assert_eq!(status, 0);
            assert_eq!(usage, NCRYPT_ALLOW_DECRYPT_FLAG | NCRYPT_ALLOW_SIGNING_FLAG);
        }
        assert_eq!(first_signature.as_slice(), repeated_signature.as_slice());
        assert_ne!(first_signature.as_slice(), second_signature.as_slice());
        remove_with_provider(MS_KEY_STORAGE_PROVIDER, &vault_id)
            .expect("the software provider must delete the persisted key");
        assert!(sign_with_provider(MS_KEY_STORAGE_PROVIDER, &vault_id, &first, None).is_err());
    }
}
