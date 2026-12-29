//! Windows passkey plugin management: register/unregister KagiHub as a passkey provider,
//! read its state, check that an operation request really comes from Windows, ask Windows Hello
//! for user verification, and tell Windows which passkeys the vault holds (metadata only).
//!
//! Every call here needs package identity (key-vault-passkey-provider.exe carries it through the
//! package registered from passkey-package/AppxManifest.xml); without it Windows answers
//! APPMODEL_ERROR_NO_PACKAGE (0x80073D54).

#![cfg(windows)]

use crate::passkey_plugin_ctap::{load_system_webauthn, PLUGIN_CLSID};
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::sync::OnceLock;
use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Security::Cryptography::{
    NCryptFreeObject, NCryptImportKey, NCryptOpenStorageProvider, NCryptVerifySignature, BCRYPT_KEY_BLOB, BCRYPT_PAD_PSS,
    BCRYPT_PSS_PADDING_INFO, BCRYPT_PUBLIC_KEY_BLOB, BCRYPT_RSAPUBLIC_MAGIC, BCRYPT_SHA256_ALGORITHM, NCRYPT_KEY_HANDLE,
    NCRYPT_PROV_HANDLE,
};
use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

/// Name shown in Settings > Accounts > Passkeys > Advanced options.
pub const PROVIDER_NAME: &str = "KagiHub";
/// "Required for a nested WebAuthN call originating from a plugin" (webauthnplugin.h). Key-Vault
/// makes no nested calls; an invalid TLD keeps it from ever matching a real site.
pub const PLUGIN_RP_ID: &str = "key-vault.invalid";

#[repr(C)]
struct AddOptions {
    name: *const u16,
    rclsid: *const GUID,
    plugin_rp_id: *const u16,
    light_theme_logo_svg: *const u16,
    dark_theme_logo_svg: *const u16,
    cb_authenticator_info: u32,
    pb_authenticator_info: *const u8,
    c_supported_rp_ids: u32,
    supported_rp_ids: *const *const u16,
}

#[repr(C)]
struct AddResponse {
    cb_op_sign_pub_key: u32,
    pb_op_sign_pub_key: *mut u8,
}

#[repr(C)]
struct UserVerificationRequest {
    hwnd: HWND,
    transaction_id: *const GUID,
    username: *const u16,
    display_hint: *const u16,
}

/// WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS: metadata Windows shows in its passkey picker. No key material.
#[repr(C)]
struct CredentialDetails {
    cb_credential_id: u32,
    pb_credential_id: *const u8,
    rp_id: *const u16,
    rp_name: *const u16,
    cb_user_id: u32,
    pb_user_id: *const u8,
    user_name: *const u16,
    user_display_name: *const u16,
}

type AddFn = unsafe extern "system" fn(*const AddOptions, *mut *mut AddResponse) -> HRESULT;
type FreeAddFn = unsafe extern "system" fn(*mut AddResponse);
type ClsidFn = unsafe extern "system" fn(*const GUID) -> HRESULT;
type StateFn = unsafe extern "system" fn(*const GUID, *mut i32) -> HRESULT;
type OpKeyFn = unsafe extern "system" fn(*const GUID, *mut u32, *mut *mut u8) -> HRESULT;
type FreeKeyFn = unsafe extern "system" fn(*mut u8);
type UvFn = unsafe extern "system" fn(*const UserVerificationRequest, *mut u32, *mut *mut u8) -> HRESULT;
type FreeUvFn = unsafe extern "system" fn(*mut u8);
type ListFn = unsafe extern "system" fn(*const GUID, *mut u32, *mut *mut CredentialDetails) -> HRESULT;
type FreeListFn = unsafe extern "system" fn(u32, *mut CredentialDetails);
type CredentialsFn = unsafe extern "system" fn(*const GUID, u32, *const CredentialDetails) -> HRESULT;

struct Api {
    add: AddFn,
    free_add: FreeAddFn,
    remove: ClsidFn,
    state: StateFn,
    op_key: OpKeyFn,
    free_key: FreeKeyFn,
    uv: UvFn,
    free_uv: FreeUvFn,
    add_credentials: CredentialsFn,
    remove_all_credentials: ClsidFn,
    /// Missing on a Windows that can add but not list; the replacement then has no way back.
    list_credentials: Option<(ListFn, FreeListFn)>,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn symbol(module: *mut c_void, name: &str) -> Option<unsafe extern "system" fn() -> isize> {
    let name = std::ffi::CString::new(name).ok()?;
    GetProcAddress(module, name.as_ptr() as *const u8)
}

fn api() -> Result<&'static Api, String> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let module = load_system_webauthn();
        if module.is_null() {
            return None;
        }
        Some(Api {
            add: std::mem::transmute(symbol(module, "WebAuthNPluginAddAuthenticator")?),
            free_add: std::mem::transmute(symbol(module, "WebAuthNPluginFreeAddAuthenticatorResponse")?),
            remove: std::mem::transmute(symbol(module, "WebAuthNPluginRemoveAuthenticator")?),
            state: std::mem::transmute(symbol(module, "WebAuthNPluginGetAuthenticatorState")?),
            op_key: std::mem::transmute(symbol(module, "WebAuthNPluginGetOperationSigningPublicKey")?),
            free_key: std::mem::transmute(symbol(module, "WebAuthNPluginFreePublicKeyResponse")?),
            uv: std::mem::transmute(symbol(module, "WebAuthNPluginPerformUserVerification")?),
            free_uv: std::mem::transmute(symbol(module, "WebAuthNPluginFreeUserVerificationResponse")?),
            add_credentials: std::mem::transmute(symbol(module, "WebAuthNPluginAuthenticatorAddCredentials")?),
            remove_all_credentials: std::mem::transmute(symbol(module, "WebAuthNPluginAuthenticatorRemoveAllCredentials")?),
            list_credentials: symbol(module, "WebAuthNPluginAuthenticatorGetAllCredentials")
                .zip(symbol(module, "WebAuthNPluginAuthenticatorFreeCredentialDetailsArray"))
                .map(|(list, free)| (std::mem::transmute(list), std::mem::transmute(free))),
        })
    })
    .as_ref()
    .ok_or_else(|| "PASSKEY_PLUGIN_API_MISSING".to_string())
}

fn check(hr: HRESULT, what: &str) -> Result<(), String> {
    if hr < 0 {
        Err(format!("{what} 0x{:08x}", hr as u32))
    } else {
        Ok(())
    }
}

/// CTAP2 authenticatorGetInfo for the plugin: FIDO_2_0, AAGUID, and the rk/up/uv options.
/// The AAGUID is the plugin CLSID's bytes, so relying parties see one stable authenticator model.
pub fn authenticator_info() -> Vec<u8> {
    let mut info = vec![0xa3, 0x01, 0x81, 0x68];
    info.extend_from_slice(b"FIDO_2_0");
    info.extend_from_slice(&[0x03, 0x50]);
    info.extend_from_slice(&aaguid());
    info.extend_from_slice(&[0x04, 0xa3, 0x62, b'r', b'k', 0xf5, 0x62, b'u', b'p', 0xf5, 0x62, b'u', b'v', 0xf5]);
    info
}

pub fn aaguid() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&PLUGIN_CLSID.data1.to_be_bytes());
    bytes[4..6].copy_from_slice(&PLUGIN_CLSID.data2.to_be_bytes());
    bytes[6..8].copy_from_slice(&PLUGIN_CLSID.data3.to_be_bytes());
    bytes[8..16].copy_from_slice(&PLUGIN_CLSID.data4);
    bytes
}

pub fn register() -> Result<(), String> {
    let api = api()?;
    let name = wide(PROVIDER_NAME);
    let rp_id = wide(PLUGIN_RP_ID);
    let info = authenticator_info();
    let options = AddOptions {
        name: name.as_ptr(),
        rclsid: &PLUGIN_CLSID,
        plugin_rp_id: rp_id.as_ptr(),
        light_theme_logo_svg: std::ptr::null(),
        dark_theme_logo_svg: std::ptr::null(),
        cb_authenticator_info: info.len() as u32,
        pb_authenticator_info: info.as_ptr(),
        c_supported_rp_ids: 0,
        supported_rp_ids: std::ptr::null(),
    };
    let mut response: *mut AddResponse = std::ptr::null_mut();
    let hr = unsafe { (api.add)(&options, &mut response) };
    if !response.is_null() {
        unsafe { (api.free_add)(response) };
    }
    check(hr, "PASSKEY_PLUGIN_REGISTER_FAILED")
}

pub fn unregister() -> Result<(), String> {
    let api = api()?;
    let _ = unsafe { (api.remove_all_credentials)(&PLUGIN_CLSID) };
    check(unsafe { (api.remove)(&PLUGIN_CLSID) }, "PASSKEY_PLUGIN_UNREGISTER_FAILED")
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProviderState {
    NotRegistered,
    /// Registered but not yet switched on by the user in Settings.
    Disabled,
    Enabled,
}

pub fn state() -> Result<ProviderState, String> {
    let api = api()?;
    let mut value = -1i32;
    let hr = unsafe { (api.state)(&PLUGIN_CLSID, &mut value) };
    // NTE_NOT_FOUND: Windows has no plugin under this CLSID.
    if hr as u32 == 0x8009_0011 {
        return Ok(ProviderState::NotRegistered);
    }
    check(hr, "PASSKEY_PLUGIN_STATE_FAILED")?;
    Ok(if value == 1 { ProviderState::Enabled } else { ProviderState::Disabled })
}

/// Checks pbRequestSignature: Windows signs the encoded request with the key it made at
/// registration, so a process that merely activates our COM class cannot make us sign.
pub fn request_is_from_windows(encoded_request: &[u8], signature: &[u8]) -> Result<bool, String> {
    let api = api()?;
    let mut length = 0u32;
    let mut key: *mut u8 = std::ptr::null_mut();
    check(unsafe { (api.op_key)(&PLUGIN_CLSID, &mut length, &mut key) }, "PASSKEY_PLUGIN_OP_KEY_FAILED")?;
    if key.is_null() {
        return Ok(false);
    }
    let blob = unsafe { std::slice::from_raw_parts(key, length as usize) }.to_vec();
    unsafe { (api.free_key)(key) };
    verify_signature(&blob, encoded_request, signature)
}

/// The sample's VerifySignatureHelper: SHA-256 of the data, RSA keys with PSS (salt 32), EC keys plain.
pub fn verify_signature(public_key_blob: &[u8], data: &[u8], signature: &[u8]) -> Result<bool, String> {
    if public_key_blob.len() < std::mem::size_of::<BCRYPT_KEY_BLOB>() || signature.is_empty() {
        return Ok(false);
    }
    let digest = Sha256::digest(data);
    unsafe {
        let mut provider: NCRYPT_PROV_HANDLE = 0;
        if NCryptOpenStorageProvider(&mut provider, std::ptr::null(), 0) < 0 {
            return Err("PASSKEY_PLUGIN_NCRYPT_FAILED".into());
        }
        let mut key: NCRYPT_KEY_HANDLE = 0;
        let imported = NCryptImportKey(provider, 0, BCRYPT_PUBLIC_KEY_BLOB, std::ptr::null(), &mut key, public_key_blob.as_ptr(), public_key_blob.len() as u32, 0);
        if imported < 0 {
            NCryptFreeObject(provider);
            return Ok(false);
        }
        let magic = u32::from_le_bytes(public_key_blob[0..4].try_into().unwrap_or_default());
        let pss = BCRYPT_PSS_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM, cbSalt: 32 };
        let (padding, flags) = if magic == BCRYPT_RSAPUBLIC_MAGIC {
            (&pss as *const BCRYPT_PSS_PADDING_INFO as *const c_void, BCRYPT_PAD_PSS)
        } else {
            (std::ptr::null(), 0)
        };
        let verified = NCryptVerifySignature(key, padding, digest.as_ptr(), digest.len() as u32, signature.as_ptr(), signature.len() as u32, flags);
        NCryptFreeObject(key);
        NCryptFreeObject(provider);
        Ok(verified == 0)
    }
}

/// Windows Hello prompt for user verification, owned by the window that asked for the passkey.
pub fn perform_user_verification(hwnd: HWND, transaction_id: &GUID, username: &str, hint: &str) -> Result<(), String> {
    let api = api()?;
    let username = wide(username);
    let hint = wide(hint);
    let request = UserVerificationRequest { hwnd, transaction_id, username: username.as_ptr(), display_hint: hint.as_ptr() };
    let mut length = 0u32;
    let mut response: *mut u8 = std::ptr::null_mut();
    let hr = unsafe { (api.uv)(&request, &mut length, &mut response) };
    if !response.is_null() {
        unsafe { (api.free_uv)(response) };
    }
    check(hr, "PASSKEY_PLUGIN_UV_FAILED")
}

pub struct CredentialMetadata {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
}

/// Lists vault passkeys in Windows' picker (ids and names only; the private keys stay in the vault).
pub fn add_credentials(credentials: &[CredentialMetadata]) -> Result<(), String> {
    if credentials.is_empty() {
        return Ok(());
    }
    let api = api()?;
    let strings = credential_strings(credentials);
    let details = credential_details(credentials, &strings);
    check(unsafe { (api.add_credentials)(&PLUGIN_CLSID, details.len() as u32, details.as_ptr()) }, "PASSKEY_PLUGIN_ADD_CREDENTIALS_FAILED")
}

fn credential_strings(credentials: &[CredentialMetadata]) -> Vec<[Vec<u16>; 4]> {
    credentials
        .iter()
        .map(|item| [wide(&item.rp_id), wide(&item.rp_name), wide(&item.user_name), wide(&item.user_display_name)])
        .collect()
}

/// The result points into both arguments, which must outlive its use.
fn credential_details(credentials: &[CredentialMetadata], strings: &[[Vec<u16>; 4]]) -> Vec<CredentialDetails> {
    credentials
        .iter()
        .zip(strings)
        .map(|(item, text)| CredentialDetails {
            cb_credential_id: item.credential_id.len() as u32,
            pb_credential_id: item.credential_id.as_ptr(),
            rp_id: text[0].as_ptr(),
            rp_name: text[1].as_ptr(),
            cb_user_id: item.user_id.len() as u32,
            pb_user_id: item.user_id.as_ptr(),
            user_name: text[2].as_ptr(),
            user_display_name: text[3].as_ptr(),
        })
        .collect()
}

unsafe fn text(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let length = (0..).take_while(|&at| *pointer.add(at) != 0).count();
    String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length))
}

unsafe fn bytes(pointer: *const u8, length: u32) -> Vec<u8> {
    if pointer.is_null() { Vec::new() } else { std::slice::from_raw_parts(pointer, length as usize).to_vec() }
}

/// Copies what Windows lists, so the list can be given back after its memory is freed.
unsafe fn read_credentials(details: *const CredentialDetails, count: u32) -> Vec<CredentialMetadata> {
    if details.is_null() {
        return Vec::new();
    }
    std::slice::from_raw_parts(details, count as usize)
        .iter()
        .map(|item| CredentialMetadata {
            credential_id: bytes(item.pb_credential_id, item.cb_credential_id),
            rp_id: text(item.rp_id),
            rp_name: text(item.rp_name),
            user_id: bytes(item.pb_user_id, item.cb_user_id),
            user_name: text(item.user_name),
            user_display_name: text(item.user_display_name),
        })
        .collect()
}

/// What Windows lists for this provider now, or None when it can't be read.
fn listed_credentials(api: &Api) -> Option<Vec<CredentialMetadata>> {
    let (list, free) = api.list_credentials?;
    let (mut count, mut details) = (0u32, std::ptr::null_mut());
    if unsafe { list(&PLUGIN_CLSID, &mut count, &mut details) } < 0 {
        return None;
    }
    let credentials = unsafe { read_credentials(details, count) };
    if !details.is_null() {
        unsafe { free(count, details) };
    }
    Some(credentials)
}

/// Puts `credentials` in place of the list Windows has. When Windows refuses them, the previous
/// list goes back, so a failed sync does not leave the picker empty.
pub fn replace_credentials(credentials: &[CredentialMetadata]) -> Result<(), String> {
    let before = listed_credentials(api()?);
    remove_all_credentials()?;
    add_credentials(credentials).inspect_err(|_| {
        if let Some(before) = &before {
            let _ = remove_all_credentials();
            let _ = add_credentials(before);
        }
    })
}

pub fn remove_all_credentials() -> Result<(), String> {
    let api = api()?;
    check(unsafe { (api.remove_all_credentials)(&PLUGIN_CLSID) }, "PASSKEY_PLUGIN_REMOVE_CREDENTIALS_FAILED")
}

#[cfg(test)]
#[path = "passkey_plugin_windows_tests.rs"]
mod tests;
