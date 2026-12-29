//! CTAP2 requests and responses for the Windows passkey plugin, read and written by
//! webauthn.dll itself (WebAuthNDecode*/WebAuthNEncode*), so this file never parses CBOR by hand.
//!
//! The functions are loaded at run time: they exist only on Windows 11 builds with the plugin
//! API (webauthn.dll API 9+), and the app must still start on older Windows.
//! Struct layouts follow microsoft/webauthn webauthn.h and webauthnplugin.h (MIT).

#![cfg(windows)]

use std::ffi::c_void;
use std::sync::OnceLock;
use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

#[repr(C)]
pub struct RpInfo {
    dw_version: u32,
    pwsz_id: *const u16,
    pwsz_name: *const u16,
    pwsz_icon: *const u16,
}

#[repr(C)]
pub struct UserInfo {
    dw_version: u32,
    cb_id: u32,
    pb_id: *const u8,
    pwsz_name: *const u16,
    pwsz_icon: *const u16,
    pwsz_display_name: *const u16,
}

#[repr(C)]
struct CoseParameters {
    count: u32,
    parameters: *const c_void,
}

#[repr(C)]
struct CredentialEx {
    dw_version: u32,
    cb_id: u32,
    pb_id: *const u8,
    pwsz_credential_type: *const u16,
    dw_transports: u32,
}

#[repr(C)]
struct CredentialList {
    count: u32,
    credentials: *const *const CredentialEx,
}

#[repr(C)]
struct AuthenticatorOptions {
    dw_version: u32,
    l_up: i32,
    l_uv: i32,
    l_require_resident_key: i32,
}

/// Leading fields of WEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST. webauthn.dll owns the struct, so
/// reading only the prefix is safe; the rest (extensions, PIN, hmac-secret…) is not used.
#[repr(C)]
struct MakeCredentialRequestHead {
    dw_version: u32,
    cb_rp_id: u32,
    pb_rp_id: *const u8,
    cb_client_data_hash: u32,
    pb_client_data_hash: *const u8,
    rp: *const RpInfo,
    user: *const UserInfo,
    credential_parameters: CoseParameters,
    exclude: CredentialList,
    cb_cbor_extensions: u32,
    pb_cbor_extensions: *const u8,
    options: *const AuthenticatorOptions,
}

/// Leading fields of WEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST.
#[repr(C)]
struct GetAssertionRequestHead {
    dw_version: u32,
    pwsz_rp_id: *const u16,
    cb_rp_id: u32,
    pb_rp_id: *const u8,
    cb_client_data_hash: u32,
    pb_client_data_hash: *const u8,
    allow: CredentialList,
    cb_cbor_extensions: u32,
    pb_cbor_extensions: *const u8,
    options: *const AuthenticatorOptions,
}

#[repr(C)]
struct Extensions {
    count: u32,
    extensions: *const c_void,
}

#[repr(C)]
struct Credential {
    dw_version: u32,
    cb_id: u32,
    pb_id: *const u8,
    pwsz_credential_type: *const u16,
}

/// WEBAUTHN_CREDENTIAL_ATTESTATION, version 8 (whole struct: the dll reads it by dwVersion).
#[repr(C)]
struct CredentialAttestation {
    dw_version: u32,
    pwsz_format_type: *const u16,
    cb_authenticator_data: u32,
    pb_authenticator_data: *const u8,
    cb_attestation: u32,
    pb_attestation: *const u8,
    dw_attestation_decode_type: u32,
    pv_attestation_decode: *const c_void,
    cb_attestation_object: u32,
    pb_attestation_object: *const u8,
    cb_credential_id: u32,
    pb_credential_id: *const u8,
    extensions: Extensions,
    dw_used_transport: u32,
    b_ep_att: i32,
    b_large_blob_supported: i32,
    b_resident_key: i32,
    b_prf_enabled: i32,
    cb_unsigned_extension_outputs: u32,
    pb_unsigned_extension_outputs: *const u8,
    p_hmac_secret: *const c_void,
    b_third_party_payment: i32,
    dw_transports: u32,
    cb_client_data_json: u32,
    pb_client_data_json: *const u8,
    cb_registration_response_json: u32,
    pb_registration_response_json: *const u8,
}

/// WEBAUTHN_ASSERTION, version 6.
#[repr(C)]
struct Assertion {
    dw_version: u32,
    cb_authenticator_data: u32,
    pb_authenticator_data: *const u8,
    cb_signature: u32,
    pb_signature: *const u8,
    credential: Credential,
    cb_user_id: u32,
    pb_user_id: *const u8,
    extensions: Extensions,
    cb_cred_large_blob: u32,
    pb_cred_large_blob: *const u8,
    dw_cred_large_blob_status: u32,
    p_hmac_secret: *const c_void,
    dw_used_transport: u32,
    cb_unsigned_extension_outputs: u32,
    pb_unsigned_extension_outputs: *const u8,
    cb_client_data_json: u32,
    pb_client_data_json: *const u8,
    cb_authentication_response_json: u32,
    pb_authentication_response_json: *const u8,
}

/// WEBAUTHN_CTAPCBOR_GET_ASSERTION_RESPONSE.
#[repr(C)]
struct GetAssertionResponse {
    assertion: Assertion,
    user: *const UserInfo,
    dw_number_of_credentials: u32,
    l_user_selected: i32,
    cb_large_blob_key: u32,
    pb_large_blob_key: *const u8,
    cb_unsigned_extension_outputs: u32,
    pb_unsigned_extension_outputs: *const u8,
}

const ATTESTATION_VERSION: u32 = 8;
const ASSERTION_VERSION: u32 = 6;
const CREDENTIAL_VERSION: u32 = 1;
const USER_VERSION: u32 = 1;
// The Windows SDK webauthn.h defines each decoded prefix used here in version 1.
const DECODED_STRUCTURE_MIN_VERSION: u32 = 1;

type DecodeMakeFn = unsafe extern "system" fn(u32, *const u8, *mut *mut MakeCredentialRequestHead) -> HRESULT;
type FreeMakeFn = unsafe extern "system" fn(*mut MakeCredentialRequestHead);
type DecodeGetFn = unsafe extern "system" fn(u32, *const u8, *mut *mut GetAssertionRequestHead) -> HRESULT;
type FreeGetFn = unsafe extern "system" fn(*mut GetAssertionRequestHead);
type EncodeMakeFn = unsafe extern "system" fn(*const CredentialAttestation, *mut u32, *mut *mut u8) -> HRESULT;
type EncodeGetFn = unsafe extern "system" fn(*const GetAssertionResponse, *mut u32, *mut *mut u8) -> HRESULT;

struct Api {
    decode_make: DecodeMakeFn,
    free_make: FreeMakeFn,
    decode_get: DecodeGetFn,
    free_get: FreeGetFn,
    encode_make: EncodeMakeFn,
    encode_get: EncodeGetFn,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn load_system_webauthn() -> HMODULE {
    unsafe {
        LoadLibraryExW(
            wide("webauthn.dll").as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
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
            decode_make: std::mem::transmute(symbol(module, "WebAuthNDecodeMakeCredentialRequest")?),
            free_make: std::mem::transmute(symbol(module, "WebAuthNFreeDecodedMakeCredentialRequest")?),
            decode_get: std::mem::transmute(symbol(module, "WebAuthNDecodeGetAssertionRequest")?),
            free_get: std::mem::transmute(symbol(module, "WebAuthNFreeDecodedGetAssertionRequest")?),
            encode_make: std::mem::transmute(symbol(module, "WebAuthNEncodeMakeCredentialResponse")?),
            encode_get: std::mem::transmute(symbol(module, "WebAuthNEncodeGetAssertionResponse")?),
        })
    })
    .as_ref()
    .ok_or_else(|| "PASSKEY_PLUGIN_API_MISSING".to_string())
}

unsafe fn bytes(pointer: *const u8, length: u32) -> Vec<u8> {
    if pointer.is_null() || length == 0 {
        return Vec::new();
    }
    std::slice::from_raw_parts(pointer, length as usize).to_vec()
}

unsafe fn text(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    while *pointer.add(length) != 0 {
        length += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length))
}

// Non-null decoded structures start with the SDK's DWORD dwVersion.
// Check it before reading fields that depend on the layout.
unsafe fn check_decoded_version<T>(pointer: *const T) -> Result<(), String> {
    if !pointer.is_null() && *pointer.cast::<u32>() < DECODED_STRUCTURE_MIN_VERSION {
        return Err("PASSKEY_PLUGIN_DECODE_VERSION_UNSUPPORTED".to_string());
    }
    Ok(())
}

unsafe fn credential_ids(list: &CredentialList) -> Result<Vec<Vec<u8>>, String> {
    let mut ids = Vec::new();
    if !list.credentials.is_null() {
        for index in 0..list.count as usize {
            let credential = *list.credentials.add(index);
            if !credential.is_null() {
                check_decoded_version(credential)?;
                ids.push(bytes((*credential).pb_id, (*credential).cb_id));
            }
        }
    }
    Ok(ids)
}

/// CTAP "uv" option: only a positive value requests verification.
unsafe fn wants_user_verification(options: *const AuthenticatorOptions) -> Result<bool, String> {
    check_decoded_version(options)?;
    Ok(!options.is_null() && (*options).l_uv > 0)
}

/// The desktop app's own pages run on rp "tauri.localhost" (its security-key unlock). Those
/// requests are for a USB/NFC key, never for the passkeys stored in the vault.
pub fn is_key_vault_own_rp(rp_id: &str) -> bool {
    rp_id.eq_ignore_ascii_case("tauri.localhost")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MakeCredentialInput {
    pub rp_id: String,
    pub rp_name: String,
    pub client_data_hash: Vec<u8>,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub exclude_credentials: Vec<Vec<u8>>,
    pub user_verification: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetAssertionInput {
    pub rp_id: String,
    pub client_data_hash: Vec<u8>,
    pub allow_credentials: Vec<Vec<u8>>,
    pub user_verification: bool,
}

pub fn decode_make_credential(encoded: &[u8]) -> Result<MakeCredentialInput, String> {
    let api = api()?;
    let mut decoded: *mut MakeCredentialRequestHead = std::ptr::null_mut();
    let hr = unsafe { (api.decode_make)(encoded.len() as u32, encoded.as_ptr(), &mut decoded) };
    if hr < 0 || decoded.is_null() {
        return Err(format!("PASSKEY_PLUGIN_DECODE_FAILED 0x{:08x}", hr as u32));
    }
    let result = (|| unsafe {
        check_decoded_version(decoded)?;
        let request = &*decoded;
        check_decoded_version(request.rp)?;
        check_decoded_version(request.user)?;
        let rp_id = String::from_utf8(bytes(request.pb_rp_id, request.cb_rp_id))
            .map_err(|_| "PASSKEY_PLUGIN_RP_ID_INVALID".to_string())?;
        Ok(MakeCredentialInput {
            rp_id,
            rp_name: if request.rp.is_null() { String::new() } else { text((*request.rp).pwsz_name) },
            client_data_hash: bytes(request.pb_client_data_hash, request.cb_client_data_hash),
            user_id: if request.user.is_null() { Vec::new() } else { bytes((*request.user).pb_id, (*request.user).cb_id) },
            user_name: if request.user.is_null() { String::new() } else { text((*request.user).pwsz_name) },
            user_display_name: if request.user.is_null() { String::new() } else { text((*request.user).pwsz_display_name) },
            exclude_credentials: credential_ids(&request.exclude)?,
            user_verification: wants_user_verification(request.options)?,
        })
    })();
    unsafe { (api.free_make)(decoded) };
    result
}

pub fn decode_get_assertion(encoded: &[u8]) -> Result<GetAssertionInput, String> {
    let api = api()?;
    let mut decoded: *mut GetAssertionRequestHead = std::ptr::null_mut();
    let hr = unsafe { (api.decode_get)(encoded.len() as u32, encoded.as_ptr(), &mut decoded) };
    if hr < 0 || decoded.is_null() {
        return Err(format!("PASSKEY_PLUGIN_DECODE_FAILED 0x{:08x}", hr as u32));
    }
    let result = (|| unsafe {
        check_decoded_version(decoded)?;
        let request = &*decoded;
        let rp_id = String::from_utf8(bytes(request.pb_rp_id, request.cb_rp_id))
            .map_err(|_| "PASSKEY_PLUGIN_RP_ID_INVALID".to_string())?;
        Ok(GetAssertionInput {
            rp_id,
            client_data_hash: bytes(request.pb_client_data_hash, request.cb_client_data_hash),
            allow_credentials: credential_ids(&request.allow)?,
            user_verification: wants_user_verification(request.options)?,
        })
    })();
    unsafe { (api.free_get)(decoded) };
    result
}

/// CTAP-encoded response owned by CoTaskMem. Hand `into_raw` to WEBAUTHN_PLUGIN_OPERATION_RESPONSE;
/// Windows frees it. Dropping it unused frees it here.
pub struct EncodedResponse {
    pointer: *mut u8,
    length: u32,
}

impl EncodedResponse {
    // Read by the tests; the provider hands the buffer to Windows with into_raw.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn as_slice(&self) -> &[u8] {
        if self.pointer.is_null() {
            return &[];
        }
        unsafe { std::slice::from_raw_parts(self.pointer, self.length as usize) }
    }

    pub fn into_raw(self) -> (*mut u8, u32) {
        let parts = (self.pointer, self.length);
        std::mem::forget(self);
        parts
    }
}

impl Drop for EncodedResponse {
    fn drop(&mut self) {
        if !self.pointer.is_null() {
            unsafe { CoTaskMemFree(self.pointer as *const c_void) };
        }
    }
}

/// "none" attestation: authenticatorData only, as the app builds it (webauthn.ts).
pub fn encode_make_credential(authenticator_data: &[u8], credential_id: &[u8]) -> Result<EncodedResponse, String> {
    let api = api()?;
    let none = wide("none");
    let attestation = CredentialAttestation {
        dw_version: ATTESTATION_VERSION,
        pwsz_format_type: none.as_ptr(),
        cb_authenticator_data: authenticator_data.len() as u32,
        pb_authenticator_data: authenticator_data.as_ptr(),
        cb_attestation: 0,
        pb_attestation: std::ptr::null(),
        dw_attestation_decode_type: 0,
        pv_attestation_decode: std::ptr::null(),
        cb_attestation_object: 0,
        pb_attestation_object: std::ptr::null(),
        cb_credential_id: credential_id.len() as u32,
        pb_credential_id: credential_id.as_ptr(),
        extensions: Extensions { count: 0, extensions: std::ptr::null() },
        dw_used_transport: 0,
        b_ep_att: 0,
        b_large_blob_supported: 0,
        b_resident_key: 1,
        b_prf_enabled: 0,
        cb_unsigned_extension_outputs: 0,
        pb_unsigned_extension_outputs: std::ptr::null(),
        p_hmac_secret: std::ptr::null(),
        b_third_party_payment: 0,
        dw_transports: 0,
        cb_client_data_json: 0,
        pb_client_data_json: std::ptr::null(),
        cb_registration_response_json: 0,
        pb_registration_response_json: std::ptr::null(),
    };
    let mut length = 0u32;
    let mut pointer: *mut u8 = std::ptr::null_mut();
    let hr = unsafe { (api.encode_make)(&attestation, &mut length, &mut pointer) };
    if hr < 0 || pointer.is_null() {
        return Err(format!("PASSKEY_PLUGIN_ENCODE_FAILED 0x{:08x}", hr as u32));
    }
    Ok(EncodedResponse { pointer, length })
}

pub fn encode_get_assertion(
    credential_id: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
    user_id: &[u8],
) -> Result<EncodedResponse, String> {
    let api = api()?;
    let public_key = wide("public-key");
    let user = UserInfo {
        dw_version: USER_VERSION,
        cb_id: user_id.len() as u32,
        pb_id: user_id.as_ptr(),
        pwsz_name: std::ptr::null(),
        pwsz_icon: std::ptr::null(),
        pwsz_display_name: std::ptr::null(),
    };
    let response = GetAssertionResponse {
        assertion: Assertion {
            dw_version: ASSERTION_VERSION,
            cb_authenticator_data: authenticator_data.len() as u32,
            pb_authenticator_data: authenticator_data.as_ptr(),
            cb_signature: signature.len() as u32,
            pb_signature: signature.as_ptr(),
            credential: Credential {
                dw_version: CREDENTIAL_VERSION,
                cb_id: credential_id.len() as u32,
                pb_id: credential_id.as_ptr(),
                pwsz_credential_type: public_key.as_ptr(),
            },
            cb_user_id: user_id.len() as u32,
            pb_user_id: user_id.as_ptr(),
            extensions: Extensions { count: 0, extensions: std::ptr::null() },
            cb_cred_large_blob: 0,
            pb_cred_large_blob: std::ptr::null(),
            dw_cred_large_blob_status: 0,
            p_hmac_secret: std::ptr::null(),
            dw_used_transport: 0,
            cb_unsigned_extension_outputs: 0,
            pb_unsigned_extension_outputs: std::ptr::null(),
            cb_client_data_json: 0,
            pb_client_data_json: std::ptr::null(),
            cb_authentication_response_json: 0,
            pb_authentication_response_json: std::ptr::null(),
        },
        user: if user_id.is_empty() { std::ptr::null() } else { &user },
        dw_number_of_credentials: 0,
        l_user_selected: 0,
        cb_large_blob_key: 0,
        pb_large_blob_key: std::ptr::null(),
        cb_unsigned_extension_outputs: 0,
        pb_unsigned_extension_outputs: std::ptr::null(),
    };
    let mut length = 0u32;
    let mut pointer: *mut u8 = std::ptr::null_mut();
    let hr = unsafe { (api.encode_get)(&response, &mut length, &mut pointer) };
    if hr < 0 || pointer.is_null() {
        return Err(format!("PASSKEY_PLUGIN_ENCODE_FAILED 0x{:08x}", hr as u32));
    }
    Ok(EncodedResponse { pointer, length })
}

/// The plugin's CLSID, also written in the package manifest (passkey-package/AppxManifest.xml).
pub const PLUGIN_CLSID: GUID = GUID::from_u128(0x6b1f4a52_2d7e_4c39_8f0a_9e3c5d71b204);

#[cfg(test)]
#[path = "passkey_plugin_ctap_tests.rs"]
mod tests;
