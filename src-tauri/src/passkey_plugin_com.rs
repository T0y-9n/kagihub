//! The COM object Windows calls when the user picks Key-Vault for a passkey (IPluginAuthenticator,
//! pluginauthenticator.h). It runs in key-vault-passkey-provider.exe, started by COM with
//! `-PluginActivated`. Each operation:
//!   1. checks the request signature (only Windows holds the signing key),
//!   2. decodes the CTAP2 request with webauthn.dll,
//!   3. gets the vault unlocked — starting the app if needed; unlocking with the My Number card
//!      and PIN counts as user verification, otherwise Windows Hello asks,
//!   4. hands rp_id + clientDataHash to the app over the passkey bridge, which signs inside the
//!      vault, and 5. encodes the app's answer as the CTAP2 response.

#![cfg(windows)]

use crate::passkey_plugin_bridge::{self as bridge, Answer};
use crate::passkey_plugin_ctap::{self as ctap, PLUGIN_CLSID};
use crate::passkey_plugin_windows as plugin;
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::Foundation::{CloseHandle, HWND, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

const S_OK: HRESULT = 0;
const E_NOINTERFACE: HRESULT = 0x8000_4002_u32 as i32;
const E_INVALIDARG: HRESULT = 0x8007_0057_u32 as i32;
const E_FAIL: HRESULT = 0x8000_4005_u32 as i32;
const CLASS_E_NOAGGREGATION: HRESULT = 0x8004_0110_u32 as i32;
const BUSY: HRESULT = 0x8007_00AA_u32 as i32;
const NTE_BAD_SIGNATURE: HRESULT = 0x8009_0006_u32 as i32;
const NTE_EXISTS: HRESULT = 0x8009_000F_u32 as i32;
const NTE_NOT_SUPPORTED: HRESULT = 0x8009_0029_u32 as i32;
const NTE_NOT_FOUND: HRESULT = 0x8009_0011_u32 as i32;
/// "allows Windows to distinguish between user cancellation and other errors" (Passkey Manager sample).
const NTE_USER_CANCELLED: HRESULT = 0x8009_0036_u32 as i32;
const REQUEST_TYPE_CTAP2_CBOR: i32 = 1;

const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
const IID_ICLASSFACTORY: GUID = GUID::from_u128(0x00000001_0000_0000_c000_000000000046);
const IID_IPLUGINAUTHENTICATOR: GUID = GUID::from_u128(0xd26bcf6f_b54c_43ff_9f06_d5bf148625f7);

#[repr(C)]
struct OperationRequest {
    hwnd: HWND,
    transaction_id: GUID,
    cb_request_signature: u32,
    pb_request_signature: *const u8,
    request_type: i32,
    cb_encoded_request: u32,
    pb_encoded_request: *const u8,
}

#[repr(C)]
struct OperationResponse {
    cb_encoded_response: u32,
    pb_encoded_response: *mut u8,
}

#[repr(C)]
struct CancelRequest {
    transaction_id: GUID,
    cb_request_signature: u32,
    pb_request_signature: *const u8,
}

type QueryInterface = unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT;
type AddRefRelease = unsafe extern "system" fn(*mut c_void) -> u32;

#[repr(C)]
struct AuthenticatorVtbl {
    query_interface: QueryInterface,
    add_ref: AddRefRelease,
    release: AddRefRelease,
    make_credential: unsafe extern "system" fn(*mut c_void, *const OperationRequest, *mut OperationResponse) -> HRESULT,
    get_assertion: unsafe extern "system" fn(*mut c_void, *const OperationRequest, *mut OperationResponse) -> HRESULT,
    cancel_operation: unsafe extern "system" fn(*mut c_void, *const CancelRequest) -> HRESULT,
    get_lock_status: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
}

#[repr(C)]
struct FactoryVtbl {
    query_interface: QueryInterface,
    add_ref: AddRefRelease,
    release: AddRefRelease,
    create_instance: unsafe extern "system" fn(*mut c_void, *mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    lock_server: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
}

/// Both objects live for the whole process (it exits when idle), so reference counts are not
/// needed: AddRef/Release only report a constant.
#[repr(C)]
struct ComObject<V: 'static> {
    vtbl: &'static V,
}
unsafe impl<V> Sync for ComObject<V> {}

static AUTHENTICATOR: ComObject<AuthenticatorVtbl> = ComObject {
    vtbl: &AuthenticatorVtbl {
        query_interface: authenticator_query_interface,
        add_ref: add_ref,
        release: release,
        make_credential,
        get_assertion,
        cancel_operation,
        get_lock_status,
    },
};

static FACTORY: ComObject<FactoryVtbl> = ComObject {
    vtbl: &FactoryVtbl { query_interface: factory_query_interface, add_ref: add_ref, release: release, create_instance, lock_server },
};

static LAST_ACTIVITY_MS: AtomicU64 = AtomicU64::new(0);
static OPERATION: Mutex<()> = Mutex::new(());
static ACTIVE_OPERATION: Mutex<Option<ActiveOperation>> = Mutex::new(None);

struct ActiveOperation {
    transaction_id: GUID,
    cancelled: bool,
}

pub fn class_factory() -> *mut c_void {
    &FACTORY as *const _ as *mut c_void
}

pub fn touch() {
    LAST_ACTIVITY_MS.store(bridge::now_ms(), Ordering::SeqCst);
}

/// True once no operation is running and nothing has called for `idle`.
pub fn is_idle(idle: Duration) -> bool {
    OPERATION.try_lock().is_ok() && bridge::now_ms().saturating_sub(LAST_ACTIVITY_MS.load(Ordering::SeqCst)) >= idle.as_millis() as u64
}

/// Waits for an operation that began just before the class object was withdrawn.
pub fn finish_operation() {
    drop(OPERATION.lock().unwrap_or_else(|error| error.into_inner()));
}

unsafe extern "system" fn add_ref(_this: *mut c_void) -> u32 {
    2
}

unsafe extern "system" fn release(_this: *mut c_void) -> u32 {
    1
}

unsafe fn answer_interface(this: *mut c_void, riid: *const GUID, out: *mut *mut c_void, own: &GUID) -> HRESULT {
    if out.is_null() || riid.is_null() {
        return E_INVALIDARG;
    }
    let riid = &*riid;
    if same_guid(riid, &IID_IUNKNOWN) || same_guid(riid, own) {
        *out = this;
        S_OK
    } else {
        *out = std::ptr::null_mut();
        E_NOINTERFACE
    }
}

fn same_guid(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

unsafe extern "system" fn authenticator_query_interface(this: *mut c_void, riid: *const GUID, out: *mut *mut c_void) -> HRESULT {
    answer_interface(this, riid, out, &IID_IPLUGINAUTHENTICATOR)
}

unsafe extern "system" fn factory_query_interface(this: *mut c_void, riid: *const GUID, out: *mut *mut c_void) -> HRESULT {
    answer_interface(this, riid, out, &IID_ICLASSFACTORY)
}

unsafe extern "system" fn create_instance(_this: *mut c_void, outer: *mut c_void, riid: *const GUID, out: *mut *mut c_void) -> HRESULT {
    touch();
    if !outer.is_null() {
        return CLASS_E_NOAGGREGATION;
    }
    authenticator_query_interface(&AUTHENTICATOR as *const _ as *mut c_void, riid, out)
}

unsafe extern "system" fn lock_server(_this: *mut c_void, _lock: i32) -> HRESULT {
    touch();
    S_OK
}

unsafe extern "system" fn get_lock_status(_this: *mut c_void, status: *mut i32) -> HRESULT {
    touch();
    if status.is_null() {
        return E_INVALIDARG;
    }
    let unlocked = bridge::picker_unlock_hint();
    *status = if unlocked { 1 } else { 0 };
    S_OK
}

unsafe extern "system" fn cancel_operation(_this: *mut c_void, request: *const CancelRequest) -> HRESULT {
    touch();
    let Some(request) = request.as_ref() else { return E_INVALIDARG };
    let Ok(mut active) = ACTIVE_OPERATION.lock() else { return E_FAIL };
    let Some(operation) = active.as_mut() else { return NTE_NOT_FOUND };
    if !same_guid(&operation.transaction_id, &request.transaction_id) {
        return NTE_NOT_FOUND;
    }
    operation.cancelled = true;
    S_OK
}

#[cfg(test)]
mod cancel_tests {
    use super::*;

    #[test]
    fn com_cancellation_requires_a_request_and_an_active_transaction() {
        let request = CancelRequest {
            transaction_id: GUID::from_u128(1),
            cb_request_signature: 0,
            pb_request_signature: std::ptr::null(),
        };
        unsafe {
            assert_eq!(cancel_operation(std::ptr::null_mut(), std::ptr::null()), E_INVALIDARG);
            assert_eq!(cancel_operation(std::ptr::null_mut(), &request), NTE_NOT_FOUND);
        }
        {
            let mut active = ACTIVE_OPERATION.lock().unwrap();
            *active = Some(ActiveOperation { transaction_id: GUID::from_u128(2), cancelled: false });
        }
        let other = unsafe { cancel_operation(std::ptr::null_mut(), &request) };
        let after_other = cancelled();
        let matching = CancelRequest { transaction_id: GUID::from_u128(2), ..request };
        let matching = unsafe { cancel_operation(std::ptr::null_mut(), &matching) };
        let after_matching = cancelled();
        *ACTIVE_OPERATION.lock().unwrap() = None;
        assert_eq!(other, NTE_NOT_FOUND);
        assert!(!after_other);
        assert_eq!(matching, S_OK);
        assert!(after_matching);
        assert!(!cancelled());
    }
}

unsafe extern "system" fn make_credential(_this: *mut c_void, request: *const OperationRequest, response: *mut OperationResponse) -> HRESULT {
    run_operation(request, response, true)
}

unsafe extern "system" fn get_assertion(_this: *mut c_void, request: *const OperationRequest, response: *mut OperationResponse) -> HRESULT {
    run_operation(request, response, false)
}

unsafe fn run_operation(request: *const OperationRequest, response: *mut OperationResponse, create: bool) -> HRESULT {
    touch();
    if request.is_null() || response.is_null() {
        return E_INVALIDARG;
    }
    *response = OperationResponse { cb_encoded_response: 0, pb_encoded_response: std::ptr::null_mut() };
    let Ok(_guard) = OPERATION.try_lock() else { return BUSY };
    let request = &*request;
    {
        let Ok(mut active) = ACTIVE_OPERATION.lock() else { return E_FAIL };
        *active = Some(ActiveOperation { transaction_id: request.transaction_id, cancelled: false });
    }
    let outcome = std::panic::catch_unwind(|| if create { make_credential_inner(request) } else { get_assertion_inner(request) });
    if let Ok(mut active) = ACTIVE_OPERATION.lock() {
        *active = None;
    }
    touch();
    match outcome {
        Ok(Ok(encoded)) => {
            let (pointer, length) = encoded.into_raw();
            *response = OperationResponse { cb_encoded_response: length, pb_encoded_response: pointer };
            S_OK
        }
        Ok(Err(hr)) => hr,
        Err(_) => E_FAIL,
    }
}

fn slice<'a>(pointer: *const u8, length: u32) -> &'a [u8] {
    if pointer.is_null() || length == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(pointer, length as usize) }
    }
}

/// Steps 1–2 shared by both operations: the request must be CTAP2 CBOR signed by Windows.
fn checked_request(request: &OperationRequest) -> Result<&[u8], HRESULT> {
    if request.request_type != REQUEST_TYPE_CTAP2_CBOR {
        return Err(NTE_NOT_SUPPORTED);
    }
    let encoded = slice(request.pb_encoded_request, request.cb_encoded_request);
    let signature = slice(request.pb_request_signature, request.cb_request_signature);
    match plugin::request_is_from_windows(encoded, signature) {
        Ok(true) => Ok(encoded),
        _ => Err(NTE_BAD_SIGNATURE),
    }
}

fn cancelled() -> bool {
    ACTIVE_OPERATION.lock().map_or(true, |active| active.as_ref().is_some_and(|operation| operation.cancelled))
}

fn app_exe() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(|dir| dir.join("key-vault-desktop.exe"))
}

fn app_is_running() -> bool {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = false;
        let mut more = Process32FirstW(snapshot, &mut entry) != 0;
        while more && !found {
            let length = entry.szExeFile.iter().position(|unit| *unit == 0).unwrap_or(entry.szExeFile.len());
            found = String::from_utf16_lossy(&entry.szExeFile[..length]).eq_ignore_ascii_case("key-vault-desktop.exe");
            more = Process32NextW(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
        found
    }
}

fn connect_to_app() -> Result<(std::fs::File, crate::passkey_pipe_peer::VerifiedPeer), HRESULT> {
    if !app_is_running() {
        if let Some(exe) = app_exe() {
            let _ = std::process::Command::new(exe).spawn();
        }
    }
    // A cold start of the app takes several seconds before its pipe is up.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match crate::passkey_pipe::connect() {
            Ok(connection) => return Ok(connection),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !cancelled() && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return Err(NTE_NOT_SUPPORTED),
        }
    }
}

fn verify_user(request: &OperationRequest, wanted: bool, username: &str) -> Result<(), HRESULT> {
    if wanted {
        plugin::perform_user_verification(request.hwnd, &request.transaction_id, username, "KagiHub")
            .map_err(|_| NTE_USER_CANCELLED)?;
    }
    Ok(())
}

fn relay_pipe(
    file: &std::fs::File,
    request: &OperationRequest,
    encoded: &[u8],
    bridged: &serde_json::Value,
    user_verified: bool,
    deadline: Instant,
) -> Result<Answer, HRESULT> {
    use crate::passkey_pipe::{write_message, PipeReader};
    let signature = slice(request.pb_request_signature, request.cb_request_signature);
    let packet = bridge::signed_pipe_request(bridged, encoded, signature, user_verified);
    write_message(file, &packet).map_err(|_| NTE_NOT_SUPPORTED)?;
    let answer = crate::passkey_pipe_frame::read_frame(PipeReader { file, deadline, cancelled: &cancelled })
        .map_err(|_| if cancelled() { NTE_USER_CANCELLED } else { NTE_NOT_SUPPORTED })?;
    let request_id = bridged["request_id"].as_str().ok_or(E_INVALIDARG)?;
    let body = serde_json::to_vec(&answer).map_err(|_| E_FAIL)?;
    let answer = bridge::parse_answer(&body, request_id, bridged["rp_id"].as_str().ok_or(E_INVALIDARG)?, bridged["type"] == "passkey.create")
        .map_err(|_| NTE_NOT_SUPPORTED)?;
    let _ = write_message(file, &serde_json::json!({ "received": request_id }));
    Ok(answer)
}

fn make_credential_inner(request: &OperationRequest) -> Result<ctap::EncodedResponse, HRESULT> {
    let encoded = checked_request(request)?;
    let input = ctap::decode_make_credential(encoded).map_err(|_| E_INVALIDARG)?;
    // Key-Vault's own security-key registration is for a USB/NFC key; refuse at once so Windows
    // offers the key instead of waiting here for a vault that is not ours to open.
    if ctap::is_key_vault_own_rp(&input.rp_id) {
        return Err(NTE_NOT_SUPPORTED);
    }
    if input.client_data_hash.len() != 32 || input.user_id.is_empty() {
        return Err(E_INVALIDARG);
    }
    let deadline = Instant::now() + bridge::ANSWER_TIMEOUT;
    let (file, _peer) = connect_to_app()?;
    let username = if input.user_name.is_empty() { input.user_display_name.clone() } else { input.user_name.clone() };
    verify_user(request, input.user_verification, &username)?;
    let bridged = bridge::create_request(&input, &bridge::new_request_id(), bridge::now_ms() + bridge::ANSWER_TIMEOUT.as_millis() as u64);
    match relay_pipe(&file, request, encoded, &bridged, input.user_verification, deadline)? {
        Answer::Created { credential_id, authenticator_data } => {
            let encoded = ctap::encode_make_credential(&authenticator_data, &credential_id).map_err(|_| E_FAIL)?;
            // Show the new passkey in Windows' picker; a failure here must not lose the registration.
            let _ = plugin::add_credentials(&[plugin::CredentialMetadata {
                credential_id,
                rp_id: input.rp_id.clone(),
                rp_name: input.rp_name.clone(),
                user_id: input.user_id.clone(),
                user_name: username,
                user_display_name: input.user_display_name.clone(),
            }]);
            Ok(encoded)
        }
        Answer::Excluded => Err(NTE_EXISTS),
        Answer::Declined | Answer::Signed { .. } => Err(NTE_USER_CANCELLED),
    }
}

fn get_assertion_inner(request: &OperationRequest) -> Result<ctap::EncodedResponse, HRESULT> {
    let encoded = checked_request(request)?;
    let input = ctap::decode_get_assertion(encoded).map_err(|_| E_INVALIDARG)?;
    // The lock screen's security-key unlock: the vault is locked and waits for the USB/NFC key, so
    // waiting for it to open here would stall both until Windows cancels.
    if ctap::is_key_vault_own_rp(&input.rp_id) {
        return Err(NTE_NOT_FOUND);
    }
    if input.client_data_hash.len() != 32 {
        return Err(E_INVALIDARG);
    }
    let deadline = Instant::now() + bridge::ANSWER_TIMEOUT;
    let (file, _peer) = connect_to_app()?;
    verify_user(request, input.user_verification, &input.rp_id)?;
    let bridged = bridge::get_request(&input, &bridge::new_request_id(), bridge::now_ms() + bridge::ANSWER_TIMEOUT.as_millis() as u64);
    match relay_pipe(&file, request, encoded, &bridged, input.user_verification, deadline)? {
        Answer::Signed { credential_id, authenticator_data, signature, user_handle } => {
            ctap::encode_get_assertion(&credential_id, &authenticator_data, &signature, &user_handle).map_err(|_| E_FAIL)
        }
        _ => Err(NTE_USER_CANCELLED),
    }
}

pub const CLSID: GUID = PLUGIN_CLSID;
