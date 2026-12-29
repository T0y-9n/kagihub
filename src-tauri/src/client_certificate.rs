use serde::Serialize;
use std::{
    ffi::c_void,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
use tauri::Manager;
use zeroize::Zeroizing;
use windows_sys::Win32::{
    Foundation::{GetLastError, CRYPT_E_NOT_FOUND, FILETIME, NTE_BAD_KEYSET, NTE_NOT_FOUND},
    Security::Cryptography::*,
};

const PASSWORD_ERROR: &str = "PFX のパスワードが違うか、証明書を読み取れません。";
const MAX_PFX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientCertificateInfo {
    subject: String,
    issuer: String,
    expires_at: String,
    sha1_fingerprint: String,
}

struct Store(HCERTSTORE);
impl Drop for Store {
    fn drop(&mut self) {
        unsafe {
            CertCloseStore(self.0, 0);
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn last_error(action: &str) -> String {
    format!("{action} (Windows error {})", unsafe { GetLastError() })
}

unsafe fn import_pfx(bytes: &[u8], password: &str, persist_key: bool) -> Result<Store, String> {
    if bytes.is_empty() || bytes.len() > MAX_PFX_BYTES {
        return Err("PFX は 1 バイト以上 4 MB 以下にしてください。".into());
    }
    let mut data = CRYPT_INTEGER_BLOB {
        cbData: bytes.len().try_into().map_err(|_| "PFX が大きすぎます。")?,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let password = Zeroizing::new(wide(password));
    let flags = CRYPT_USER_KEYSET
        | if persist_key {
            0
        } else {
            PKCS12_NO_PERSIST_KEY
        };
    let handle = unsafe { PFXImportCertStore(&mut data, password.as_ptr(), flags) };
    if handle.is_null() {
        Err(PASSWORD_ERROR.into())
    } else {
        Ok(Store(handle))
    }
}

/// A certificate context of its own, freed on drop.
struct Certificate(*const CERT_CONTEXT);
impl Drop for Certificate {
    fn drop(&mut self) {
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

unsafe fn has_property(context: *const CERT_CONTEXT, property: u32) -> bool {
    let mut size = 0u32;
    unsafe { CertGetCertificateContextProperty(context, property, std::ptr::null_mut(), &mut size) != 0 }
}

/// Every certificate of an imported PFX that came with its private key.
unsafe fn certificates_with_key(store: &Store) -> Vec<Certificate> {
    let mut found = Vec::new();
    let mut context = std::ptr::null();
    loop {
        context = unsafe { CertEnumCertificatesInStore(store.0, context) };
        if context.is_null() {
            return found;
        }
        // A persisted key is recorded as its location; PKCS12_NO_PERSIST_KEY leaves an open handle instead.
        if [CERT_KEY_PROV_INFO_PROP_ID, CERT_KEY_CONTEXT_PROP_ID, CERT_NCRYPT_KEY_HANDLE_PROP_ID]
            .into_iter()
            .any(|property| unsafe { has_property(context, property) })
        {
            found.push(Certificate(unsafe { CertDuplicateCertificateContext(context) }));
        }
    }
}

/// The holder's certificate. A PFX may also carry the issuing authorities, in any order; only the one with the
/// private key can sign in, and with several there is no telling which one is meant.
unsafe fn personal_certificate(store: &Store) -> Result<Certificate, String> {
    let mut found = unsafe { certificates_with_key(store) };
    if found.len() > 1 {
        return Err("PFX に秘密鍵つきの証明書が 2 枚以上あります。1 枚だけの PFX を使ってください。".into());
    }
    found.pop().ok_or_else(|| "PFX に秘密鍵つきの証明書がありません。".into())
}

/// Deletes every private key an import persisted.
unsafe fn discard_keys(store: &Store) -> Result<(), String> {
    let mut result = Ok(());
    for certificate in unsafe { certificates_with_key(store) } {
        let deleted = unsafe { key_location(certificate.0) }
            .and_then(|location| location.map_or(Ok(()), |location| unsafe { delete_key(&location) }));
        if deleted.is_err() {
            result = deleted;
        }
    }
    result
}

/// Adds the holder's certificate of a persisted import to `destination`; on failure no key of the import stays.
unsafe fn add_or_discard(source: &Store, destination: Result<Store, String>) -> Result<(), String> {
    let added = (|| {
        let certificate = unsafe { personal_certificate(source)? };
        unsafe { set_mark(certificate.0)? };
        let destination = destination?;
        if unsafe {
            CertAddCertificateContextToStore(destination.0, certificate.0, CERT_STORE_ADD_NEW, std::ptr::null_mut())
        } == 0
        {
            return Err(last_error("証明書を Windows に入れられません"));
        }
        Ok(())
    })();
    added.map_err(|error| match unsafe { discard_keys(source) } {
        Ok(()) => error,
        Err(left) => format!("{error} / {left}"),
    })
}

unsafe fn certificate_name(context: *const CERT_CONTEXT, issuer: bool) -> Result<String, String> {
    let flags = if issuer { CERT_NAME_ISSUER_FLAG } else { 0 };
    let size = unsafe {
        CertGetNameStringW(
            context,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            flags,
            std::ptr::null(),
            std::ptr::null_mut(),
            0,
        )
    };
    if size <= 1 {
        return Err("証明書の名義を読み取れません。".into());
    }
    let mut buffer = vec![0u16; size as usize];
    let read = unsafe {
        CertGetNameStringW(
            context,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            flags,
            std::ptr::null(),
            buffer.as_mut_ptr(),
            size,
        )
    };
    if read <= 1 {
        return Err(last_error("証明書の名義を読み取れません"));
    }
    buffer.truncate(read as usize - 1);
    Ok(String::from_utf16_lossy(&buffer))
}

unsafe fn sha1(context: *const CERT_CONTEXT) -> Result<Vec<u8>, String> {
    let mut size = 0u32;
    if unsafe {
        CertGetCertificateContextProperty(
            context,
            CERT_SHA1_HASH_PROP_ID,
            std::ptr::null_mut(),
            &mut size,
        )
    } == 0
    {
        return Err(last_error("SHA-1 指紋を読み取れません"));
    }
    let mut bytes = vec![0u8; size as usize];
    if unsafe {
        CertGetCertificateContextProperty(
            context,
            CERT_SHA1_HASH_PROP_ID,
            bytes.as_mut_ptr() as *mut c_void,
            &mut size,
        )
    } == 0
    {
        return Err(last_error("SHA-1 指紋を読み取れません"));
    }
    bytes.truncate(size as usize);
    Ok(bytes)
}

fn fingerprint(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}
fn parse_fingerprint(value: &str) -> Result<Vec<u8>, String> {
    let compact: String = value
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':' && *c != '-')
        .collect();
    if compact.len() != 40 || !compact.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("SHA-1 指紋の形が正しくありません。".into());
    }
    (0..20)
        .map(|index| {
            u8::from_str_radix(&compact[index * 2..index * 2 + 2], 16)
                .map_err(|_| "SHA-1 指紋の形が正しくありません。".into())
        })
        .collect()
}

fn filetime_day(value: FILETIME) -> String {
    let ticks = ((value.dwHighDateTime as u64) << 32) | value.dwLowDateTime as u64;
    let unix_seconds = (ticks / 10_000_000).saturating_sub(11_644_473_600);
    let days = (unix_seconds / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}")
}

fn read_info(bytes: &[u8], password: &str) -> Result<ClientCertificateInfo, String> {
    unsafe {
        let store = import_pfx(bytes, password, false)?;
        let certificate = personal_certificate(&store)?;
        let context = certificate.0;
        let cert = &*(*context).pCertInfo;
        Ok(ClientCertificateInfo {
            subject: certificate_name(context, false)?,
            issuer: certificate_name(context, true)?,
            expires_at: filetime_day(cert.NotAfter),
            sha1_fingerprint: fingerprint(&sha1(context)?),
        })
    }
}

unsafe fn my_store() -> Result<Store, String> {
    let name = wide("MY");
    let handle = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_CURRENT_USER,
            name.as_ptr() as *const c_void,
        )
    };
    if handle.is_null() {
        Err(last_error("Windows の証明書ストアを開けません"))
    } else {
        Ok(Store(handle))
    }
}

unsafe fn find_in_my(hash: &[u8]) -> Result<Option<*const CERT_CONTEXT>, String> {
    unsafe { find_in_store(&my_store()?, hash) }
}

unsafe fn find_in_store(store: &Store, hash: &[u8]) -> Result<Option<*const CERT_CONTEXT>, String> {
    let blob = CRYPT_INTEGER_BLOB {
        cbData: hash.len() as u32,
        pbData: hash.as_ptr() as *mut u8,
    };
    let context = unsafe {
        CertFindCertificateInStore(
            store.0,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_HASH,
            &blob as *const _ as *const c_void,
            std::ptr::null(),
        )
    };
    if !context.is_null() {
        return Ok(Some(context));
    }
    let status = unsafe { GetLastError() };
    if status == CRYPT_E_NOT_FOUND as u32 {
        Ok(None)
    } else {
        Err(format!("証明書を探せません (Windows error {status:#010x})"))
    }
}

static CERTIFICATES: Mutex<()> = Mutex::new(());
fn certificate_guard() -> std::sync::MutexGuard<'static, ()> {
    CERTIFICATES.lock().unwrap_or_else(|error| error.into_inner())
}

/// A user-defined certificate property (CERT_FIRST_USER_PROP_ID range) that Key Vault sets on the copy it adds to
/// CurrentUser\My. Only certificates carrying it are ever removed, so a certificate the bank's page put there itself
/// (often with a private key that cannot be exported) is never deleted through Key Vault.
const KEY_VAULT_MARK_PROP_ID: u32 = 0x8000 + 0x4b56;
const KEY_VAULT_MARK: &[u8] = b"key-vault-client-certificate-v1";

unsafe fn set_mark(context: *const CERT_CONTEXT) -> Result<(), String> {
    let blob = CRYPT_INTEGER_BLOB {
        cbData: KEY_VAULT_MARK.len() as u32,
        pbData: KEY_VAULT_MARK.as_ptr() as *mut u8,
    };
    if unsafe {
        CertSetCertificateContextProperty(context, KEY_VAULT_MARK_PROP_ID, 0, &blob as *const _ as *const c_void)
    } == 0
    {
        return Err(last_error("証明書に鍵ハブの印を付けられません"));
    }
    Ok(())
}

unsafe fn has_mark(context: *const CERT_CONTEXT) -> Result<bool, String> {
    let mut bytes = [0u8; KEY_VAULT_MARK.len()];
    let mut size = bytes.len() as u32;
    if unsafe {
        CertGetCertificateContextProperty(context, KEY_VAULT_MARK_PROP_ID, bytes.as_mut_ptr() as *mut c_void, &mut size)
    } == 0
    {
        let status = unsafe { GetLastError() };
        if status == CRYPT_E_NOT_FOUND as u32 || size as usize > bytes.len() {
            return Ok(false);
        }
        return Err(format!("証明書の印を読み取れません (Windows error {status:#010x})"));
    }
    Ok(size as usize == bytes.len() && bytes == KEY_VAULT_MARK)
}

/// Where Windows keeps the private key that came with a certificate (its CERT_KEY_PROV_INFO).
struct KeyLocation {
    provider: Vec<u16>,
    container: Vec<u16>,
    provider_type: u32,
    machine: bool,
}

fn wide_from_ptr(pointer: windows_sys::core::PWSTR) -> Vec<u16> {
    if pointer.is_null() {
        return vec![0];
    }
    let mut length = 0;
    while unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    let mut value = unsafe { std::slice::from_raw_parts(pointer, length) }.to_vec();
    value.push(0);
    value
}

unsafe fn key_location(context: *const CERT_CONTEXT) -> Result<Option<KeyLocation>, String> {
    let mut size = 0u32;
    if unsafe {
        CertGetCertificateContextProperty(context, CERT_KEY_PROV_INFO_PROP_ID, std::ptr::null_mut(), &mut size)
    } == 0
    {
        let status = unsafe { GetLastError() };
        return if status == CRYPT_E_NOT_FOUND as u32 {
            Ok(None)
        } else {
            Err(format!("秘密鍵の置き場を読み取れません (Windows error {status:#010x})"))
        };
    }
    if (size as usize) < std::mem::size_of::<CRYPT_KEY_PROV_INFO>() {
        return Err("秘密鍵の置き場の形式が正しくありません".into());
    }
    // u64 words keep the CRYPT_KEY_PROV_INFO header aligned; its strings live in the same buffer.
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    if unsafe {
        CertGetCertificateContextProperty(context, CERT_KEY_PROV_INFO_PROP_ID, buffer.as_mut_ptr() as *mut c_void, &mut size)
    } == 0
    {
        return Err(last_error("秘密鍵の置き場を読み取れません"));
    }
    let info = unsafe { &*(buffer.as_ptr() as *const CRYPT_KEY_PROV_INFO) };
    Ok(Some(KeyLocation {
        provider: wide_from_ptr(info.pwszProvName),
        container: wide_from_ptr(info.pwszContainerName),
        provider_type: info.dwProvType,
        machine: info.dwFlags & CRYPT_MACHINE_KEYSET != 0,
    }))
}

/// Whether a certificate in a Windows store can still reach its private key.
unsafe fn has_working_key(context: *const CERT_CONTEXT) -> Result<bool, String> {
    Ok(unsafe { key_location(context)? }.is_some_and(|location| unsafe { key_exists(&location) }))
}

/// Whether the private key container still exists (opened silently, never prompting the user).
unsafe fn key_exists(location: &KeyLocation) -> bool {
    if location.provider_type == 0 {
        let mut provider = 0usize;
        if unsafe { NCryptOpenStorageProvider(&mut provider, location.provider.as_ptr(), 0) } != 0 {
            return false;
        }
        let mut key = 0usize;
        let flags = NCRYPT_SILENT_FLAG | if location.machine { NCRYPT_MACHINE_KEY_FLAG } else { 0 };
        let status = unsafe { NCryptOpenKey(provider, &mut key, location.container.as_ptr(), 0, flags) };
        if status == 0 {
            unsafe { NCryptFreeObject(key) };
        }
        unsafe { NCryptFreeObject(provider) };
        status == 0
    } else {
        let mut handle = 0usize;
        let flags = CRYPT_SILENT | if location.machine { CRYPT_MACHINE_KEYSET } else { 0 };
        let opened = unsafe {
            CryptAcquireContextW(&mut handle, location.container.as_ptr(), location.provider.as_ptr(), location.provider_type, flags)
        };
        if opened != 0 {
            unsafe { CryptReleaseContext(handle, 0) };
        }
        opened != 0
    }
}

#[tauri::command(async)]
pub fn client_certificate_read(
    pfx: Zeroizing<Vec<u8>>,
    password: Zeroizing<String>,
) -> Result<ClientCertificateInfo, String> {
    read_info(&pfx, &password)
}

#[tauri::command(async)]
pub fn client_certificate_install(
    pfx: Zeroizing<Vec<u8>>,
    password: Zeroizing<String>,
) -> Result<ClientCertificateInfo, String> {
    let _guard = certificate_guard();
    let info = read_info(&pfx, &password)?;
    unsafe {
        let hash = parse_fingerprint(&info.sha1_fingerprint)?;
        if let Some(context) = find_in_my(&hash)? {
            let existing = Certificate(context);
            // An interrupted removal leaves our copy without its key; sites cannot use that one.
            if !has_mark(existing.0)? || has_working_key(existing.0)? {
                return Ok(info);
            }
            drop(existing);
            remove_by_fingerprint(&info.sha1_fingerprint)?;
        }
        let source = import_pfx(&pfx, &password, true)?;
        add_or_discard(&source, my_store())?;
        Ok(info)
    }
}

fn remove_by_fingerprint(value: &str) -> Result<bool, String> {
    remove_from_store(&unsafe { my_store()? }, value)
}

fn remove_from_store(store: &Store, value: &str) -> Result<bool, String> {
    let hash = parse_fingerprint(value)?;
    unsafe {
        let Some(context) = find_in_store(store, &hash)? else {
            return Ok(false);
        };
        let prepared = (|| {
            if !has_mark(context)? {
                return Ok(false);
            }
            // Keep the marked certificate as a retry record until the private key is gone.
            if let Some(location) = key_location(context)? {
                delete_key(&location)?;
            }
            Ok(true)
        })();
        if !matches!(prepared, Ok(true)) {
            CertFreeCertificateContext(context);
            return prepared;
        }
        if CertDeleteCertificateFromStore(context) == 0 {
            return Err(last_error("証明書を Windows から外せません"));
        }
    }
    Ok(true)
}

/// Deletes the private key container a certificate pointed to.
unsafe fn delete_key(location: &KeyLocation) -> Result<(), String> {
    if location.provider_type == 0 {
        let mut provider = 0usize;
        let status = unsafe { NCryptOpenStorageProvider(&mut provider, location.provider.as_ptr(), 0) };
        if status != 0 {
            return Err(format!("秘密鍵の置き場を開けません (Windows error {status:#010x})"));
        }
        let mut key = 0usize;
        let flags = NCRYPT_SILENT_FLAG | if location.machine { NCRYPT_MACHINE_KEY_FLAG } else { 0 };
        let opened = unsafe { NCryptOpenKey(provider, &mut key, location.container.as_ptr(), 0, flags) };
        let status = if opened == 0 {
            // NCryptDeleteKey frees the key handle when it succeeds.
            let deleted = unsafe { NCryptDeleteKey(key, NCRYPT_SILENT_FLAG) };
            if deleted != 0 {
                unsafe { NCryptFreeObject(key) };
            }
            deleted
        } else {
            opened
        };
        unsafe { NCryptFreeObject(provider) };
        if status != 0 && !matches!(status, NTE_BAD_KEYSET | NTE_NOT_FOUND) {
            return Err(format!("秘密鍵を Windows から消せません (Windows error {status:#010x})"));
        }
    } else {
        let mut handle = 0usize;
        let flags = CRYPT_DELETEKEYSET | CRYPT_SILENT | if location.machine { CRYPT_MACHINE_KEYSET } else { 0 };
        if unsafe {
            CryptAcquireContextW(&mut handle, location.container.as_ptr(), location.provider.as_ptr(), location.provider_type, flags)
        } == 0
        {
            let status = unsafe { GetLastError() } as i32;
            if !matches!(status, NTE_BAD_KEYSET | NTE_NOT_FOUND) {
                return Err(format!("秘密鍵を Windows から消せません (Windows error {status:#010x})"));
            }
        }
    }
    Ok(())
}

#[tauri::command(async)]
pub fn client_certificate_remove(sha1_fingerprint: String) -> Result<bool, String> {
    let _guard = certificate_guard();
    remove_by_fingerprint(&sha1_fingerprint)
}

#[tauri::command(async)]
pub fn client_certificate_is_installed(sha1_fingerprint: String) -> Result<bool, String> {
    let hash = parse_fingerprint(&sha1_fingerprint)?;
    unsafe {
        let Some(context) = find_in_my(&hash)? else {
            return Ok(false);
        };
        CertFreeCertificateContext(context);
        Ok(true)
    }
}

fn remove_marked_certificates_from(store: &Store) -> Result<u32, String> {
    let mut context = std::ptr::null();
    let mut fingerprints = Vec::new();
    let mut errors = Vec::new();
    loop {
        // Enumeration frees the preceding context. Delete only after enumeration is complete.
        context = unsafe { CertEnumCertificatesInStore(store.0, context) };
        if context.is_null() {
            let status = unsafe { GetLastError() };
            if status != CRYPT_E_NOT_FOUND as u32 {
                errors.push(format!("証明書ストアを読み取れません (Windows error {status:#010x})"));
            }
            break;
        }
        match unsafe { has_mark(context) } {
            Ok(true) => match unsafe { sha1(context) } {
                Ok(hash) => fingerprints.push(fingerprint(&hash)),
                Err(error) => errors.push(error),
            },
            Ok(false) => {}
            Err(error) => errors.push(error),
        }
    }

    let mut count = 0;
    for value in fingerprints {
        match remove_from_store(store, &value) {
            Ok(true) => count += 1,
            Ok(false) => {}
            Err(error) => errors.push(error),
        }
    }
    if errors.is_empty() {
        Ok(count)
    } else {
        Err(errors.join(" / "))
    }
}

fn policy_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_local_data_dir()
        .map(|directory| directory.join("client-certificate-remove-on-lock"))
        .map_err(|error| format!("証明書の設定の保存先を開けません: {error}"))
}

fn read_policy(path: &Path) -> io::Result<Option<bool>> {
    match fs::read(path) {
        Ok(bytes) if bytes == b"true" => Ok(Some(true)),
        Ok(bytes) if bytes == b"false" => Ok(Some(false)),
        Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidData, "invalid certificate cleanup setting")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn write_policy(path: &Path, enabled: bool) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".certificate-policy-{:016x}.tmp", rand::random::<u64>()));
    let result = (|| {
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
        file.write_all(if enabled { b"true" } else { b"false" })?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn initialize_policy(path: &Path, legacy: Option<bool>) -> io::Result<bool> {
    if let Some(enabled) = read_policy(path)? {
        return Ok(enabled);
    }
    if let Some(enabled) = legacy {
        write_policy(path, enabled)?;
        return Ok(enabled);
    }
    Ok(false)
}

#[tauri::command(async)]
pub fn client_certificate_remove_on_lock(app: tauri::AppHandle, legacy: Option<bool>) -> Result<bool, String> {
    let _guard = certificate_guard();
    initialize_policy(&policy_path(&app)?, legacy)
        .map_err(|error| format!("証明書の設定を読み込めません: {error}"))
}

#[tauri::command(async)]
pub fn client_certificate_set_remove_on_lock(app: tauri::AppHandle, enabled: bool) -> Result<(), String> {
    let _guard = certificate_guard();
    write_policy(&policy_path(&app)?, enabled)
        .map_err(|error| format!("証明書の設定を保存できません: {error}"))
}

#[tauri::command(async)]
pub fn client_certificate_remove_session_installed(app: tauri::AppHandle) -> Result<u32, String> {
    cleanup_if_enabled(&app)
}

fn cleanup_if_enabled(app: &tauri::AppHandle) -> Result<u32, String> {
    let _guard = certificate_guard();
    let enabled = read_policy(&policy_path(app)?)
        .map_err(|error| format!("証明書の設定を読み込めません: {error}"))?;
    if enabled != Some(true) {
        return Ok(0);
    }
    remove_marked_certificates_from(&unsafe { my_store()? })
}

pub fn cleanup_at_lifecycle_boundary(app: &tauri::AppHandle) {
    if let Err(error) = cleanup_if_enabled(app) {
        crate::desktop_log::note(&format!("client certificate cleanup: {error}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        process::Command,
        time::{SystemTime, UNIX_EPOCH},
    };

    // The tests that use the real CurrentUser\My store run one at a time.
    static SERIAL: Mutex<()> = Mutex::new(());
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    struct TestCleanup {
        subject: String,
        path: std::path::PathBuf,
    }
    impl Drop for TestCleanup {
        fn drop(&mut self) {
            let subject = self.subject.replace(char::from(39), "''");
            let script = format!("Get-ChildItem Cert:\\CurrentUser\\My | Where-Object {{ $_.Subject.StartsWith('{subject}') }} | ForEach-Object {{ Remove-Item -LiteralPath $_.PSPath -DeleteKey -Force }}");
            let _ = Command::new("pwsh")
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .status();
            let _ = fs::remove_file(&self.path);
        }
    }

    #[test]
    fn real_pfx_is_read_installed_found_and_removed() {
        let _serial = serial();
        let (subject, password, path, _cleanup) = made_pfx("Test");
        let bytes = fs::read(&path).unwrap();
        let info = read_info(&bytes, &password).unwrap();
        assert_eq!(format!("CN={}", info.subject), subject);
        assert_eq!(parse_fingerprint(&info.sha1_fingerprint).unwrap().len(), 20);
        assert!(read_info(&bytes, "wrong-password")
            .unwrap_err()
            .contains("パスワード"));
        assert!(!client_certificate_is_installed(info.sha1_fingerprint.clone()).unwrap());
        let installed_info = client_certificate_install(bytes.into(), password.clone().into()).unwrap();
        assert!(client_certificate_is_installed(installed_info.sha1_fingerprint.clone()).unwrap());
        assert!(client_certificate_remove(installed_info.sha1_fingerprint.clone()).unwrap());
        assert!(!client_certificate_is_installed(installed_info.sha1_fingerprint.clone()).unwrap());
        let installed_info =
            client_certificate_install(fs::read(&path).unwrap().into(), password.into()).unwrap();
        assert!(client_certificate_remove(installed_info.sha1_fingerprint.clone()).unwrap());
        assert!(!client_certificate_is_installed(installed_info.sha1_fingerprint.clone()).unwrap());
        let _ = remove_by_fingerprint(&installed_info.sha1_fingerprint);
    }

    /// Builds root, intermediate and personal certificates in memory and writes them to a PFX in the given order.
    /// Nothing touches a Windows store or key container here.
    const MAKE_PFX: &str = r#"
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
$sha=[Security.Cryptography.HashAlgorithmName]::SHA256; $pad=[Security.Cryptography.RSASignaturePadding]::Pkcs1
$from=[DateTimeOffset]::UtcNow.AddDays(-1); $to=[DateTimeOffset]::UtcNow.AddDays(30)
$keys=@{}; $certs=@{}
foreach($name in 'root','intermediate','leaf','second'){
  $keys[$name]=[Security.Cryptography.RSA]::Create(2048)
  $subject=if($name -eq 'leaf'){$env:KV_TEST_SUBJECT}else{"$($env:KV_TEST_SUBJECT)-$name"}
  $request=[Security.Cryptography.X509Certificates.CertificateRequest]::new($subject,$keys[$name],$sha,$pad)
  $ca=$name -in 'root','intermediate'
  $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($ca,$false,0,$true))
  if($name -eq 'root'){ $certs[$name]=$request.CreateSelfSigned($from,$to); continue }
  $issuer=if($name -eq 'intermediate'){'root'}else{'intermediate'}
  $signer=[Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA($keys[$issuer],$pad)
  $serial=[byte[]]::new(8); [Security.Cryptography.RandomNumberGenerator]::Fill($serial); $serial[0]=$serial[0] -band 0x7f -bor 1
  $certs[$name]=$request.Create($certs[$issuer].SubjectName,$signer,$from,$to,$serial)
 }
$pbe=[Security.Cryptography.PbeParameters]::new([Security.Cryptography.PbeEncryptionAlgorithm]::TripleDes3KeyPkcs12,[Security.Cryptography.HashAlgorithmName]::SHA1,2000)
$certBag=[Security.Cryptography.Pkcs.Pkcs12SafeContents]::new(); $keyBag=[Security.Cryptography.Pkcs.Pkcs12SafeContents]::new()
$index=0
foreach($name in $env:KV_TEST_ORDER.Split(',')){
  $index++; $bag=$certBag.AddCertificate($certs[$name])
  if($name -in $env:KV_TEST_KEYS.Split(',')){
    $id=[Security.Cryptography.Pkcs.Pkcs9LocalKeyId]::new([byte[]]@($index)); $bag.Attributes.Add($id)|Out-Null
    $keyBag.AddShroudedKey($keys[$name],$env:KV_TEST_PASSWORD,$pbe).Attributes.Add($id)|Out-Null
  }
 }
$builder=[Security.Cryptography.Pkcs.Pkcs12Builder]::new()
$builder.AddSafeContentsUnencrypted($certBag); $builder.AddSafeContentsUnencrypted($keyBag)
$builder.SealWithMac($env:KV_TEST_PASSWORD,[Security.Cryptography.HashAlgorithmName]::SHA1,2000)
[IO.File]::WriteAllBytes($env:KV_TEST_PATH,$builder.Encode())
"#;

    fn made_chain_pfx(tag: &str, order: &str, keys: &str) -> (String, String, std::path::PathBuf, TestCleanup) {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let subject = format!("CN=KeyVault-{tag}-{nonce}");
        let password = format!("kv-{nonce}-password");
        let path = std::env::temp_dir().join(format!("key-vault-{tag}-{nonce}.pfx"));
        let cleanup = TestCleanup { subject: subject.clone(), path: path.clone() };
        let made = Command::new("pwsh")
            .args(["-NoProfile", "-NonInteractive", "-Command", MAKE_PFX])
            .env("KV_TEST_SUBJECT", &subject)
            .env("KV_TEST_PASSWORD", &password)
            .env("KV_TEST_PATH", &path)
            .env("KV_TEST_ORDER", order)
            .env("KV_TEST_KEYS", keys)
            .status()
            .unwrap();
        assert!(made.success(), "実 PFX の準備に失敗");
        (subject, password, path, cleanup)
    }

    fn made_pfx(tag: &str) -> (String, String, std::path::PathBuf, TestCleanup) {
        made_chain_pfx(tag, "leaf", "leaf")
    }

    const CHAIN_ORDERS: [&str; 3] = ["leaf,intermediate,root", "root,intermediate,leaf", "intermediate,leaf,root"];

    #[test]
    fn the_certificate_with_the_private_key_is_read_from_a_chain_in_any_order() {
        for order in CHAIN_ORDERS {
            let (subject, password, path, _cleanup) = made_chain_pfx("Chain", order, "leaf");
            let info = read_info(&fs::read(&path).unwrap(), &password).unwrap();
            assert_eq!(format!("CN={}", info.subject), subject, "{order}");
            assert_eq!(format!("CN={}", info.issuer), format!("{subject}-intermediate"), "{order}");
        }
    }

    #[test]
    fn a_pfx_without_exactly_one_private_key_is_refused() {
        for (order, keys) in [("leaf,intermediate,root", ""), ("leaf,second,intermediate,root", "leaf,second")] {
            let (_, password, path, _cleanup) = made_chain_pfx("Keys", order, keys);
            assert!(read_info(&fs::read(&path).unwrap(), &password).is_err(), "鍵: {keys:?}");
        }
    }

    #[test]
    fn installing_a_chain_adds_the_personal_certificate_and_removing_it_deletes_its_key() {
        let _serial = serial();
        for order in CHAIN_ORDERS {
            let (subject, password, path, _cleanup) = made_chain_pfx("ChainIn", order, "leaf");
            let info = client_certificate_install(fs::read(&path).unwrap().into(), password.into()).unwrap();
            assert_eq!(format!("CN={}", info.subject), subject, "{order}");
            let location = location_in_my(&info.sha1_fingerprint);
            assert!(unsafe { key_exists(&location) }, "{order}");
            assert!(client_certificate_remove(info.sha1_fingerprint.clone()).unwrap());
            assert!(!client_certificate_is_installed(info.sha1_fingerprint).unwrap());
            assert!(!unsafe { key_exists(&location) }, "{order}");
        }
    }

    /// Deletes the keys a test import persisted, also when the test fails.
    struct KeyCleanup(Vec<KeyLocation>);
    impl Drop for KeyCleanup {
        fn drop(&mut self) {
            for location in &self.0 {
                let _ = unsafe { delete_key(location) };
            }
        }
    }

    #[test]
    fn a_failed_install_leaves_no_private_key_behind() {
        let _serial = serial();
        // The first case fails while choosing, the second because Windows already has the certificate.
        for (order, keys) in [("intermediate,leaf,second,root", "leaf,second"), ("root,intermediate,leaf", "leaf")] {
            let (_, password, path, _cleanup) = made_chain_pfx("Discard", order, keys);
            unsafe {
                let source = import_pfx(&fs::read(&path).unwrap(), &password, true).unwrap();
                let saved = KeyCleanup(
                    certificates_with_key(&source).iter().map(|item| key_location(item.0).unwrap().unwrap()).collect(),
                );
                assert_eq!(saved.0.len(), keys.split(',').count());
                assert!(saved.0.iter().all(|location| key_exists(location)), "取り込みは鍵を保存する");
                let memory = Store(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, std::ptr::null()));
                assert!(!memory.0.is_null());
                for item in certificates_with_key(&source) {
                    assert_ne!(
                        CertAddCertificateContextToStore(memory.0, item.0, CERT_STORE_ADD_NEW, std::ptr::null_mut()),
                        0
                    );
                }
                assert!(add_or_discard(&source, Ok(memory)).is_err(), "{order}");
                assert!(!saved.0.iter().any(|location| key_exists(location)), "{order}: 鍵が残った");
            }
        }
    }

    #[test]
    fn a_marked_copy_that_lost_its_key_is_installed_again() {
        let _serial = serial();
        let (_, password, path, _cleanup) = made_pfx("Repair");
        let pfx = fs::read(&path).unwrap();
        let info = client_certificate_install(pfx.clone().into(), password.clone().into()).unwrap();
        unsafe { delete_key(&location_in_my(&info.sha1_fingerprint)).unwrap() };
        client_certificate_install(pfx.into(), password.into()).unwrap();
        let location = location_in_my(&info.sha1_fingerprint);
        let restored = unsafe { key_exists(&location) };
        assert!(client_certificate_remove(info.sha1_fingerprint).unwrap());
        assert!(restored, "鍵の無い控えを入れ直していない");
        assert!(!unsafe { key_exists(&location) });
    }

    fn location_in_my(fingerprint: &str) -> KeyLocation {
        unsafe {
            let context = find_in_my(&parse_fingerprint(fingerprint).unwrap()).unwrap().expect("証明書が My に無い");
            let location = key_location(context).unwrap().expect("秘密鍵の在りかが無い");
            CertFreeCertificateContext(context);
            location
        }
    }

    #[test]
    fn removing_an_installed_certificate_also_deletes_its_private_key() {
        let _serial = serial();
        let (_subject, password, path, _cleanup) = made_pfx("KeyGone");
        let info = client_certificate_install(fs::read(&path).unwrap().into(), password.into()).unwrap();
        let location = location_in_my(&info.sha1_fingerprint);
        assert!(unsafe { key_exists(&location) }, "入れた直後は秘密鍵が在る");
        assert!(client_certificate_remove(info.sha1_fingerprint.clone()).unwrap());
        assert!(!unsafe { key_exists(&location) }, "外した後も秘密鍵が Windows に残っている");
    }

    #[test]
    fn cleanup_removes_the_certificate_when_its_key_is_already_missing() {
        let _serial = serial();
        let (_, password, path, _cleanup) = made_pfx("MissingKey");
        let info = client_certificate_install(fs::read(&path).unwrap().into(), password.into()).unwrap();
        let location = location_in_my(&info.sha1_fingerprint);
        unsafe { delete_key(&location).unwrap() };
        assert!(client_certificate_is_installed(info.sha1_fingerprint.clone()).unwrap());

        assert!(client_certificate_remove(info.sha1_fingerprint.clone()).unwrap());
        assert!(!client_certificate_is_installed(info.sha1_fingerprint).unwrap());
    }

    #[test]
    fn sweep_removes_marked_copies_and_keys_from_a_windows_store() {
        let _serial = serial();
        let store = unsafe {
            Store(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, std::ptr::null()))
        };
        assert!(!store.0.is_null());
        let (_, first_password, first_path, _first_cleanup) = made_pfx("Sweep1");
        let (_, second_password, second_path, _second_cleanup) = made_pfx("Sweep2");
        let (_, other_password, other_path, _other_cleanup) = made_pfx("SweepOther");
        let first = client_certificate_install(fs::read(first_path).unwrap().into(), first_password.into()).unwrap();
        let second = client_certificate_install(fs::read(second_path).unwrap().into(), second_password.into()).unwrap();
        let other = client_certificate_install(fs::read(other_path).unwrap().into(), other_password.into()).unwrap();
        let first_key = location_in_my(&first.sha1_fingerprint);
        let second_key = location_in_my(&second.sha1_fingerprint);
        let other_key = location_in_my(&other.sha1_fingerprint);
        for (certificate, keep_mark) in [(&first, true), (&second, true), (&other, false)] {
            let hash = parse_fingerprint(&certificate.sha1_fingerprint).unwrap();
            unsafe {
                let source = find_in_my(&hash).unwrap().unwrap();
                let mut added = std::ptr::null_mut();
                let result = CertAddCertificateContextToStore(store.0, source, CERT_STORE_ADD_NEW, &mut added);
                CertFreeCertificateContext(source);
                assert_ne!(result, 0);
                if !keep_mark {
                    let result = CertSetCertificateContextProperty(added, KEY_VAULT_MARK_PROP_ID, 0, std::ptr::null());
                    assert_ne!(result, 0);
                }
                CertFreeCertificateContext(added);
            }
        }
        unsafe { delete_key(&first_key).unwrap() };
        assert_eq!(remove_marked_certificates_from(&store).unwrap(), 2);
        assert_eq!(remove_marked_certificates_from(&store).unwrap(), 0);
        assert!(!unsafe { key_exists(&second_key) });
        assert!(unsafe { key_exists(&other_key) });
        assert!(unsafe { find_in_store(&store, &parse_fingerprint(&other.sha1_fingerprint).unwrap()) }
            .unwrap().map(|context| unsafe { CertFreeCertificateContext(context) != 0 }).unwrap_or(false));
    }

    #[test]
    fn native_policy_imports_the_legacy_setting_once_and_defaults_to_off() {
        let path = std::env::temp_dir().join(format!("key-vault-policy-{:016x}", rand::random::<u64>()));
        assert!(!initialize_policy(&path, None).unwrap());
        assert_eq!(read_policy(&path).unwrap(), None);
        assert!(initialize_policy(&path, Some(true)).unwrap());
        assert_eq!(read_policy(&path).unwrap(), Some(true));
        assert!(initialize_policy(&path, Some(false)).unwrap());
        write_policy(&path, false).unwrap();
        assert!(!initialize_policy(&path, Some(true)).unwrap());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_certificate_key_vault_did_not_install_is_never_removed() {
        let _serial = serial();
        let (subject, password, path, _cleanup) = made_pfx("NotOurs");
        // Someone else (the bank's page, the user) puts the same certificate in My, outside Key Vault.
        let escaped = path.to_string_lossy().replace('\'', "''");
        let script = format!("$p=ConvertTo-SecureString '{password}' -AsPlainText -Force; Import-PfxCertificate -FilePath '{escaped}' -CertStoreLocation 'Cert:\\CurrentUser\\My' -Password $p | Out-Null");
        assert!(Command::new("pwsh").args(["-NoProfile", "-NonInteractive", "-Command", &script]).status().unwrap().success());
        let info = read_info(&fs::read(&path).unwrap(), &password).unwrap();
        let location = location_in_my(&info.sha1_fingerprint);
        // Key Vault's install sees it is already there and leaves it alone.
        client_certificate_install(fs::read(&path).unwrap().into(), password.into()).unwrap();
        assert!(!client_certificate_remove(info.sha1_fingerprint.clone()).unwrap(), "鍵ハブが入れていない証明書を外した");
        assert!(client_certificate_is_installed(info.sha1_fingerprint.clone()).unwrap());
        assert!(unsafe { key_exists(&location) });
        assert!(client_certificate_is_installed(info.sha1_fingerprint).unwrap(), "{subject} が外れた");
    }
}
