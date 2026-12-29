//! Fill-session file for the Native Messaging host. This is not vault contents:
//! device token + ids only, no credential plaintext, no vault password, no .kvkey.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const SCHEMA_VERSION: u8 = 1;
// The browser host accepts a 1 MiB frame. Permit the small envelope it adds on disk.
const MAX_REQUEST_FILE_BYTES: usize = 1024 * 1024 + 4096;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FillSessionFile {
    schema_version: u8,
    device_id: String,
    user_id: String,
    sync_base_url: String,
    device_token: String,
    expires_at: String,
}

#[derive(Serialize)]
struct StoredFillSessionFile<'a> {
    schema_version: u8,
    device_id: &'a str,
    user_id: &'a str,
    sync_base_url: &'a str,
    device_token_sealed: String,
    expires_at: &'a str,
}

fn fill_dir() -> Result<PathBuf, String> {
    let appdata = std::env::var("APPDATA").map_err(|_| "FILL_SESSION_UNAVAILABLE".to_string())?;
    Ok(PathBuf::from(appdata).join("Key Vault"))
}

fn fill_session_path() -> Result<PathBuf, String> {
    Ok(fill_dir()?.join("use-only-fill-session.json"))
}

pub(crate) fn valid_request_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn write_json_atomically(path: &Path, body: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "PASSKEY_BRIDGE_UNAVAILABLE".to_string())?;
    fs::create_dir_all(parent).map_err(|_| "PASSKEY_BRIDGE_UNAVAILABLE".to_string())?;
    let temporary = parent.join(format!(".passkey-{:016x}.tmp", rand::random::<u64>()));
    fs::write(&temporary, body).map_err(|_| "PASSKEY_BRIDGE_UNAVAILABLE".to_string())?;
    let result = fs::rename(&temporary, path).map_err(|_| "PASSKEY_BRIDGE_UNAVAILABLE".to_string());
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

fn write_passkey_unlocked_to(
    directory: &Path,
    unlocked: bool,
    updated_at_ms: u64,
) -> Result<(), String> {
    let path = directory.join("passkey-unlocked.json");
    if !unlocked {
        return match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err("PASSKEY_BRIDGE_UNAVAILABLE".into()),
        };
    }
    let body = serde_json::to_vec(&serde_json::json!({
        "schema_version": 1,
        "updated_at_ms": updated_at_ms,
    }))
    .map_err(|_| "PASSKEY_BRIDGE_UNAVAILABLE".to_string())?;
    write_json_atomically(&path, &body)
}

fn read_request_file(path: &Path, request_id: &str) -> io::Result<Option<Value>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() > MAX_REQUEST_FILE_BYTES as u64 {
        return Ok(None);
    }

    // Bound the actual read as well: the file may grow after the metadata check.
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_REQUEST_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_REQUEST_FILE_BYTES {
        return Ok(None);
    }

    let value = serde_json::from_slice::<Value>(&bytes).ok().filter(|request| {
        request["schema_version"].as_u64() == Some(u64::from(SCHEMA_VERSION))
            && request["request_id"].as_str() == Some(request_id)
    });
    Ok(value)
}

enum PendingRequest {
    Ready,
    Ignore,
    Reject,
}

fn read_pending_request_from(
    directory: &Path,
    unavailable: &str,
    classify: impl Fn(&Value) -> PendingRequest,
) -> Result<Option<Value>, String> {
    let mut names = match fs::read_dir(directory) {
        Ok(rows) => rows
            .filter_map(Result::ok)
            .filter_map(|row| row.file_type().ok()?.is_file().then(|| row.file_name()))
            .collect::<Vec<_>>(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(unavailable.to_owned()),
    };
    names.sort();

    for name in names {
        let Some(request_id) = name.to_str().and_then(|name| name.strip_suffix(".json")) else {
            continue;
        };
        if !valid_request_id(request_id) {
            continue;
        }
        let path = directory.join(&name);
        match read_request_file(&path, request_id) {
            Ok(Some(request)) => match classify(&request) {
                PendingRequest::Ready => return Ok(Some(request)),
                PendingRequest::Ignore => continue,
                PendingRequest::Reject => {}
            },
            Ok(None) => {}
            Err(_) => continue,
        }
        // Keep rejected payloads out of the active queue without copying their contents.
        let rejected = path.with_extension(format!("rejected-{:016x}", rand::random::<u64>()));
        let _ = fs::rename(&path, rejected);
    }
    Ok(None)
}

fn read_pending_passkey_from(directory: &Path) -> Result<Option<Value>, String> {
    read_pending_request_from(
        &directory.join("passkey-requests"),
        "PASSKEY_BRIDGE_UNAVAILABLE",
        |request| {
            if request.get("source").is_some() {
                PendingRequest::Ignore
            } else {
                PendingRequest::Ready
            }
        },
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultSessionRequest<'a> {
    schema_version: u8,
    request_id: &'a str,
    #[serde(rename = "type")]
    kind: &'a str,
    device_fill_key_id: &'a str,
    public_key_base64url: &'a str,
    expires_at_ms: u64,
    // Signed answers and the connection number (extension/desktop-trust.js). An older extension sends none of
    // these; its request still reaches the window, which tells the person to update the extension.
    #[serde(default, rename = "step")]
    _step: Option<&'a str>,
    #[serde(default, rename = "challenge")]
    _challenge: Option<&'a str>,
    #[serde(default, rename = "commitment")]
    _commitment: Option<&'a str>,
    #[serde(default, rename = "nonce")]
    _nonce: Option<&'a str>,
}

fn read_pending_vault_session_from(directory: &Path) -> Result<Option<Value>, String> {
    read_pending_request_from(
        &directory.join("vault-session-requests"),
        "VAULT_SESSION_BRIDGE_UNAVAILABLE",
        |request| match VaultSessionRequest::deserialize(request) {
            Ok(request)
                if request.schema_version == SCHEMA_VERSION
                    && valid_request_id(request.request_id)
                    && request.kind == "vault.session_request"
                    && !request.device_fill_key_id.is_empty()
                    && !request.public_key_base64url.is_empty()
                    && request.expires_at_ms > 0 =>
            {
                PendingRequest::Ready
            }
            _ => PendingRequest::Reject,
        },
    )
}

fn read_pending_password_capture_from(directory: &Path) -> Result<Option<Value>, String> {
    read_pending_request_from(
        &directory.join("password-capture-requests"),
        "PASSWORD_CAPTURE_BRIDGE_UNAVAILABLE",
        |request| {
            if request["type"] == "vault.password_capture"
                && request.get("capsule").is_some()
                && request["expires_at_ms"].as_u64().is_some()
                && !contains_vault_value(request)
            {
                PendingRequest::Ready
            } else {
                PendingRequest::Reject
            }
        },
    )
}

fn write_password_capture_response_to(directory: &Path, request_id: &str, response: Value) -> Result<(), String> {
    if !valid_request_id(request_id)
        || response.get("schema_version") != Some(&Value::from(1))
        || response.get("request_id") != Some(&Value::from(request_id))
        || !matches!(response.get("status").and_then(Value::as_str), Some("accepted" | "discarded" | "locked"))
        || contains_vault_value(&response)
    { return Err("PASSWORD_CAPTURE_BRIDGE_INVALID".into()); }
    let body = serde_json::to_vec(&response).map_err(|_| "PASSWORD_CAPTURE_BRIDGE_INVALID".to_string())?;
    write_json_atomically(&directory.join("password-capture-responses").join(format!("{request_id}.json")), &body)
}

fn write_vault_session_response_to(
    directory: &Path,
    request_id: &str,
    response: Value,
) -> Result<(), String> {
    let status = response.get("status").and_then(Value::as_str);
    let valid_status = matches!(
        status,
        Some("ok" | "pairing" | "consent_required" | "denied" | "locked")
    );
    let valid_ok = status != Some("ok")
        || (response.get("capsule").is_some()
            && response.get("expires_at").and_then(Value::as_u64).is_some());
    if !valid_request_id(request_id)
        || response.get("schema_version") != Some(&Value::from(1))
        || response.get("request_id") != Some(&Value::from(request_id))
        || !valid_status
        || !valid_ok
        || contains_vault_value(&response)
    {
        return Err("VAULT_SESSION_BRIDGE_INVALID".into());
    }
    let body =
        serde_json::to_vec(&response).map_err(|_| "VAULT_SESSION_BRIDGE_INVALID".to_string())?;
    write_json_atomically(
        &directory
            .join("vault-session-responses")
            .join(format!("{request_id}.json")),
        &body,
    )
}

fn contains_vault_value(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(contains_vault_value),
        Value::Object(items) => items.iter().any(|(key, child)| {
            let key = key.to_ascii_lowercase();
            key == "value"
                || key == "private_key"
                || key.contains("password")
                || key.contains("kvkey")
                || contains_vault_value(child)
        }),
        _ => false,
    }
}

fn validate_passkey_response(request_id: &str, response: &Value) -> Result<(), String> {
    if !valid_request_id(request_id)
        || response.get("schema_version") != Some(&Value::from(1))
        || response.get("request_id") != Some(&Value::from(request_id))
        || !matches!(
            response.get("status").and_then(Value::as_str),
            Some("ok" | "fallback")
        )
        || contains_vault_value(response)
    {
        return Err("PASSKEY_BRIDGE_INVALID".into());
    }
    Ok(())
}

fn write_passkey_response_to(
    directory: &Path,
    request_id: &str,
    response: Value,
) -> Result<(), String> {
    validate_passkey_response(request_id, &response)?;
    let body = serde_json::to_vec(&response).map_err(|_| "PASSKEY_BRIDGE_INVALID".to_string())?;
    write_json_atomically(
        &directory
            .join("passkey-responses")
            .join(format!("{request_id}.json")),
        &body,
    )
}

fn assert_session(session: &FillSessionFile) -> Result<(), String> {
    if session.schema_version != SCHEMA_VERSION {
        return Err("FILL_SESSION_INVALID".into());
    }
    if session.device_id.is_empty()
        || session.user_id.is_empty()
        || session.sync_base_url.is_empty()
        || session.device_token.is_empty()
        || session.expires_at.is_empty()
    {
        return Err("FILL_SESSION_INVALID".into());
    }
    let sync_base_url =
        url::Url::parse(&session.sync_base_url).map_err(|_| "FILL_SESSION_INVALID".to_string())?;
    if !sync_base_url.username().is_empty() || sync_base_url.password().is_some() {
        return Err("FILL_SESSION_INVALID".into());
    }
    let allowed = match sync_base_url.scheme() {
        "https" => sync_base_url.host().is_some(),
        "http" => matches!(
            sync_base_url.host(),
            Some(url::Host::Ipv4(address)) if address == std::net::Ipv4Addr::LOCALHOST
        ),
        _ => false,
    };
    if !allowed {
        return Err("FILL_SESSION_INVALID".into());
    }
    Ok(())
}

#[tauri::command]
pub fn write_fill_session(session: FillSessionFile) -> Result<(), String> {
    assert_session(&session)?;
    let directory = fill_dir()?;
    fs::create_dir_all(&directory).map_err(|_| "FILL_SESSION_UNAVAILABLE".to_string())?;
    let stored = StoredFillSessionFile {
        schema_version: SCHEMA_VERSION,
        device_id: &session.device_id,
        user_id: &session.user_id,
        sync_base_url: &session.sync_base_url,
        device_token_sealed: crate::broker::seal(&session.device_token)?,
        expires_at: &session.expires_at,
    };
    let body = serde_json::to_vec(&stored).map_err(|_| "FILL_SESSION_INVALID".to_string())?;
    fs::write(fill_session_path()?, body).map_err(|_| "FILL_SESSION_UNAVAILABLE".to_string())
}

#[tauri::command]
pub fn clear_fill_session() -> Result<(), String> {
    let path = fill_session_path()?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("FILL_SESSION_UNAVAILABLE".into()),
    }
}

#[tauri::command]
pub fn passkey_set_unlocked(unlocked: bool) -> Result<(), String> {
    #[cfg(windows)]
    crate::passkey_pipe_app::set_unlocked(unlocked);
    let updated_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "PASSKEY_BRIDGE_UNAVAILABLE".to_string())?
        .as_millis() as u64;
    write_passkey_unlocked_to(&fill_dir()?, unlocked, updated_at_ms)
}

#[tauri::command]
pub fn passkey_pending() -> Result<Option<Value>, String> {
    #[cfg(windows)]
    if let Some(request) = crate::passkey_pipe_app::pending() {
        return Ok(Some(request));
    }
    read_pending_passkey_from(&fill_dir()?)
}

#[tauri::command]
pub fn passkey_respond(request_id: String, response: Value, windows_request: bool) -> Result<(), String> {
    validate_passkey_response(&request_id, &response)?;
    if windows_request {
        #[cfg(windows)]
        if crate::passkey_pipe_app::respond(&request_id, &response) {
            return Ok(());
        }
        return Err("PASSKEY_BRIDGE_UNAVAILABLE".into());
    }
    if response["response"]["kind"] == "ctap" {
        return Err("PASSKEY_BRIDGE_INVALID".into());
    }
    write_browser_passkey_response_to(&fill_dir()?, &request_id, response)
}

fn write_browser_passkey_response_to(directory: &Path, request_id: &str, response: Value) -> Result<(), String> {
    let path = directory.join("passkey-requests").join(format!("{request_id}.json"));
    let request = read_request_file(&path, request_id)
        .map_err(|_| "PASSKEY_BRIDGE_UNAVAILABLE".to_string())?
        .ok_or_else(|| "PASSKEY_BRIDGE_INVALID".to_string())?;
    if !is_browser_passkey_request(&request, request_id) {
        return Err("PASSKEY_BRIDGE_INVALID".into());
    }
    write_passkey_response_to(directory, request_id, response)
}

fn is_browser_passkey_request(request: &Value, request_id: &str) -> bool {
    request.get("schema_version") == Some(&Value::from(1))
        && request["request_id"].as_str() == Some(request_id)
        && request.get("source").is_none()
        && request["origin"].as_str().is_some()
}

#[tauri::command]
pub fn vault_session_pending() -> Result<Option<Value>, String> {
    read_pending_vault_session_from(&fill_dir()?)
}

#[tauri::command]
pub fn vault_session_respond(request_id: String, response: Value) -> Result<(), String> {
    write_vault_session_response_to(&fill_dir()?, &request_id, response)
}

#[tauri::command]
pub fn password_capture_pending() -> Result<Option<Value>, String> {
    read_pending_password_capture_from(&fill_dir()?)
}

#[tauri::command]
pub fn password_capture_respond(request_id: String, response: Value) -> Result<(), String> {
    write_password_capture_response_to(&fill_dir()?, &request_id, response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passkey_test_dir() -> PathBuf {
        std::env::temp_dir().join(format!(
            "key-vault-passkey-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ))
    }

    #[test]
    fn fill_session_rejects_non_https_and_non_loopback_http_urls() {
        for sync_base_url in [
            "http://evil.example/127.0.0.1",
            "http://127.0.0.1.evil.example",
            "http://127.0.0.1@evil.example",
            "http://localhost:8787",
            "ftp://127.0.0.1",
            "file:///C:/x",
            "not a url",
        ] {
            let session = FillSessionFile {
                schema_version: SCHEMA_VERSION,
                device_id: "device-20261117".into(),
                user_id: "user-20261117".into(),
                sync_base_url: sync_base_url.into(),
                device_token: "t".repeat(43),
                expires_at: "2026-11-18T00:00:00Z".into(),
            };
            assert_eq!(
                assert_session(&session),
                Err("FILL_SESSION_INVALID".into()),
                "unexpectedly accepted {sync_base_url}"
            );
        }
    }

    #[test]
    fn fill_session_accepts_https_and_ipv4_loopback_http_urls() {
        for sync_base_url in ["http://127.0.0.1:8787", "https://vault.example.test"] {
            let session = FillSessionFile {
                schema_version: SCHEMA_VERSION,
                device_id: "device-20261117".into(),
                user_id: "user-20261117".into(),
                sync_base_url: sync_base_url.into(),
                device_token: "t".repeat(43),
                expires_at: "2026-11-18T00:00:00Z".into(),
            };
            assert_eq!(
                assert_session(&session),
                Ok(()),
                "unexpectedly rejected {sync_base_url}"
            );
        }
    }

    #[test]
    fn invalid_request_files_do_not_hide_an_ordinary_pending_request() {
        let directory = passkey_test_dir();
        let requests = directory.join("vault-session-requests");
        fs::create_dir_all(&requests).unwrap();
        let malformed = requests.join("15f47ef0-f0be-4fe4-ad15-35d0db97b5eb.json");
        let oversized = requests.join("26f47ef0-f0be-4fe4-ad15-35d0db97b5eb.json");
        let incomplete_id = "30f47ef0-f0be-4fe4-ad15-35d0db97b5eb";
        let incomplete = requests.join(format!("{incomplete_id}.json"));
        let ready = "37f47ef0-f0be-4fe4-ad15-35d0db97b5eb";
        fs::write(&malformed, b"{").unwrap();
        fs::write(&oversized, vec![b' '; MAX_REQUEST_FILE_BYTES + 1]).unwrap();
        fs::write(&incomplete, serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "request_id": incomplete_id,
            "type": "vault.session_request",
        })).unwrap()).unwrap();
        fs::write(requests.join(format!("{ready}.json")), serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "request_id": ready,
            "type": "vault.session_request",
            "device_fill_key_id": "fixture-key",
            "public_key_base64url": "AQ",
            "expires_at_ms": 42,
        })).unwrap()).unwrap();

        let pending = read_pending_vault_session_from(&directory);
        let active_files = [malformed.exists(), oversized.exists(), incomplete.exists()];
        let rejected_files = fs::read_dir(&requests).unwrap().filter_map(Result::ok).filter(|row| {
            row.path().extension().and_then(|value| value.to_str())
                .is_some_and(|value| value.starts_with("rejected-"))
        }).count();
        fs::remove_dir_all(directory).unwrap();

        assert_eq!(active_files, [false, false, false]);
        assert_eq!(rejected_files, 3);
        assert_eq!(pending.unwrap().unwrap()["request_id"], ready);
    }

    #[test]
    fn a_connection_request_reaches_the_window_and_its_answer_is_written() {
        let directory = passkey_test_dir();
        let requests = directory.join("vault-session-requests");
        fs::create_dir_all(&requests).unwrap();
        let id = "47f47ef0-f0be-4fe4-ad15-35d0db97b5eb";
        fs::write(requests.join(format!("{id}.json")), serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "request_id": id,
            "type": "vault.session_request",
            "device_fill_key_id": "fixture-key",
            "public_key_base64url": "AQ",
            "expires_at_ms": 42,
            "step": "pair_start",
            "challenge": "challenge",
            "commitment": "commitment",
        })).unwrap()).unwrap();
        let pending = read_pending_vault_session_from(&directory);
        let written = write_vault_session_response_to(&directory, id, serde_json::json!({
            "schema_version": 1, "request_id": id, "status": "pairing", "expires_at": 42,
            "app_nonce": "nonce", "app_public_key": "AQ", "signature": "AQ",
        }));
        fs::remove_dir_all(directory).unwrap();

        assert_eq!(pending.unwrap().unwrap()["commitment"], "commitment");
        assert_eq!(written, Ok(()));
    }

    #[test]
    fn passkey_request_and_response_use_real_short_lived_files() {
        let directory = passkey_test_dir();
        let requests = directory.join("passkey-requests");
        fs::create_dir_all(&requests).expect("create request directory");
        let random_id = rand::random::<u128>();
        let request_id = format!(
            "{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}",
            random_id >> 96,
            (random_id >> 80) & 0xffff,
            (random_id >> 68) & 0xfff,
            (random_id >> 52) & 0xfff,
            random_id & 0xffffffffffff
        );
        fs::write(
            requests.join(format!("{request_id}.json")),
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 1,
                "request_id": request_id,
                "type": "passkey.get",
                "origin": "https://login.example.test",
                "rp_id": "login.example.test",
                "challenge": "AQ",
                "user_verification": true,
                "allow_credentials": []
            }))
            .expect("serialize request"),
        )
        .expect("write request");

        let pending = read_pending_passkey_from(&directory)
            .expect("read request")
            .expect("pending request");
        assert_eq!(pending["request_id"], request_id);
        let mut old_windows_request = pending.clone();
        old_windows_request["source"] = serde_json::json!("windows");
        fs::write(
            requests.join(format!("{request_id}.json")),
            serde_json::to_vec(&old_windows_request).unwrap(),
        )
        .expect("write old provider request");
        assert!(read_pending_passkey_from(&directory).unwrap().is_none());
        let fallback = serde_json::json!({
            "schema_version": 1,
            "request_id": request_id,
            "status": "fallback",
        });
        assert!(passkey_respond(request_id.clone(), fallback.clone(), true).is_err());
        assert!(write_browser_passkey_response_to(&directory, &request_id, fallback.clone()).is_err());
        assert!(!directory.join("passkey-responses").exists());
        fs::write(
            requests.join(format!("{request_id}.json")),
            serde_json::to_vec(&pending).unwrap(),
        )
        .expect("restore browser request");
        write_browser_passkey_response_to(&directory, &request_id, fallback)
        .expect("write response");
        assert!(directory
            .join("passkey-responses")
            .join(format!("{request_id}.json"))
            .is_file());

        fs::remove_dir_all(directory).expect("remove passkey files");
    }

    #[test]
    fn passkey_unlock_heartbeat_is_created_and_removed_without_vault_values() {
        let directory = passkey_test_dir();
        let observed_at = 1_800_000_000_000;
        write_passkey_unlocked_to(&directory, true, observed_at).expect("write heartbeat");
        let body =
            fs::read_to_string(directory.join("passkey-unlocked.json")).expect("read heartbeat");
        let heartbeat: Value = serde_json::from_str(&body).expect("parse heartbeat");
        assert_eq!(heartbeat["updated_at_ms"], observed_at);
        write_passkey_unlocked_to(&directory, true, observed_at + 1).expect("refresh heartbeat");
        let refreshed: Value = serde_json::from_slice(
            &fs::read(directory.join("passkey-unlocked.json")).expect("read refreshed heartbeat"),
        )
        .expect("parse refreshed heartbeat");
        assert_eq!(refreshed["updated_at_ms"], observed_at + 1);
        write_passkey_unlocked_to(&directory, false, observed_at + 1).expect("remove heartbeat");
        assert!(!directory.join("passkey-unlocked.json").exists());
        fs::remove_dir_all(directory).expect("remove passkey directory");
    }

    #[test]
    fn password_capture_uses_real_short_lived_files_without_plaintext() {
        let directory = passkey_test_dir();
        let requests = directory.join("password-capture-requests");
        fs::create_dir_all(&requests).expect("create request directory");
        let request_id = "12345678-1234-4abc-abcd-1234567890ab";
        fs::write(requests.join(format!("{request_id}.json")), serde_json::to_vec(&serde_json::json!({
            "schema_version": 1, "request_id": request_id, "type": "vault.password_capture",
            "capsule": { "ciphertext": "opaque" }, "expires_at_ms": 1_900_000_000_000u64
        })).expect("serialize request")).expect("write request");
        let pending = read_pending_password_capture_from(&directory).expect("read request").expect("pending request");
        assert_eq!(pending["capsule"]["ciphertext"], "opaque");
        write_password_capture_response_to(&directory, request_id, serde_json::json!({
            "schema_version": 1, "request_id": request_id, "status": "accepted"
        })).expect("write response");
        assert!(directory.join("password-capture-responses").join(format!("{request_id}.json")).is_file());
        fs::remove_dir_all(directory).expect("remove capture files");
    }

    #[test]
    fn passkey_response_rejects_vault_values_at_the_rust_boundary() {
        let directory = passkey_test_dir();
        let random_id = rand::random::<u128>();
        let request_id = format!(
            "{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}",
            random_id >> 96,
            (random_id >> 80) & 0xffff,
            (random_id >> 68) & 0xfff,
            (random_id >> 52) & 0xfff,
            random_id & 0xffffffffffff
        );
        assert_eq!(
            write_passkey_response_to(
                &directory,
                &request_id,
                serde_json::json!({
                    "schema_version": 1,
                    "request_id": request_id,
                    "status": "ok",
                    "response": { "private_key": "forbidden" }
                })
            ),
            Err("PASSKEY_BRIDGE_INVALID".into())
        );
        assert!(!directory.exists());
    }
}
