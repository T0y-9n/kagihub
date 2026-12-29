//! Windows passkey requests and their CTAP replies. Private keys remain in the vault.

use crate::passkey_plugin_ctap::{GetAssertionInput, MakeCredentialInput};
use data_encoding::BASE64URL_NOPAD;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// How long the app has to answer, including the user unlocking the vault with the card and PIN.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(180);

// This unauthenticated hint is only for Windows' picker. It never grants access or sets UV.
pub fn picker_unlock_hint() -> bool {
    let Some(appdata) = std::env::var_os("APPDATA") else { return false };
    let path = PathBuf::from(appdata).join("Key Vault").join("passkey-unlocked.json");
    let Ok(body) = fs::read(path) else { return false };
    let Ok(value) = serde_json::from_slice::<Value>(&body) else { return false };
    let Some(updated) = value["updated_at_ms"].as_u64() else { return false };
    value["schema_version"] == 1 && updated.abs_diff(now_ms()) <= 5_000
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_millis() as u64).unwrap_or(0)
}

/// A v4-shaped id; fill_session.rs accepts only this 36-character form as a file name.
pub fn new_request_id() -> String {
    let mut bytes: [u8; 16] = rand::random();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32])
}

fn b64(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

pub fn create_request(input: &MakeCredentialInput, request_id: &str, expires_at_ms: u64) -> Value {
    json!({
        "schema_version": 1,
        "request_id": request_id,
        "expires_at_ms": expires_at_ms,
        "source": "windows",
        "type": "passkey.create",
        "rp_id": input.rp_id,
        "rp_name": input.rp_name,
        "client_data_hash": b64(&input.client_data_hash),
        "user_verification": input.user_verification,
        "username": if input.user_name.is_empty() { &input.user_display_name } else { &input.user_name },
        "user_handle": b64(&input.user_id),
        "exclude_credentials": input.exclude_credentials.iter().map(|id| b64(id)).collect::<Vec<_>>(),
    })
}

pub fn get_request(input: &GetAssertionInput, request_id: &str, expires_at_ms: u64) -> Value {
    json!({
        "schema_version": 1,
        "request_id": request_id,
        "expires_at_ms": expires_at_ms,
        "source": "windows",
        "type": "passkey.get",
        "rp_id": input.rp_id,
        "client_data_hash": b64(&input.client_data_hash),
        "user_verification": input.user_verification,
        "allow_credentials": input.allow_credentials.iter().map(|id| b64(id)).collect::<Vec<_>>(),
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Created { credential_id: Vec<u8>, authenticator_data: Vec<u8> },
    Signed { credential_id: Vec<u8>, authenticator_data: Vec<u8>, signature: Vec<u8>, user_handle: Vec<u8> },
    /// The vault already holds a passkey from the request's exclude list (CTAP2_ERR_CREDENTIAL_EXCLUDED).
    Excluded,
    /// The user cancelled, the vault stayed locked, or the app could not answer.
    Declined,
}

fn field(response: &Value, name: &str) -> Result<Vec<u8>, String> {
    let value = response.get(name).and_then(Value::as_str).ok_or_else(|| "PASSKEY_BRIDGE_INVALID".to_string())?;
    BASE64URL_NOPAD.decode(value.as_bytes()).map_err(|_| "PASSKEY_BRIDGE_INVALID".to_string())
}

/// Reads one answer file. `expect_create` says which request it answers, so a get answer can
/// never be encoded as a registration (or the other way round).
pub fn parse_answer(body: &[u8], request_id: &str, rp_id: &str, expect_create: bool) -> Result<Answer, String> {
    let answer: Value = serde_json::from_slice(body).map_err(|_| "PASSKEY_BRIDGE_INVALID".to_string())?;
    if answer.get("schema_version") != Some(&Value::from(1)) || answer.get("request_id") != Some(&Value::from(request_id)) {
        return Err("PASSKEY_BRIDGE_INVALID".into());
    }
    match answer.get("status").and_then(Value::as_str) {
        Some("fallback") if answer.get("reason").and_then(Value::as_str) == Some("excluded") && expect_create => Ok(Answer::Excluded),
        Some("fallback") => Ok(Answer::Declined),
        Some("ok") => {
            let response = answer.get("response").ok_or_else(|| "PASSKEY_BRIDGE_INVALID".to_string())?;
            if response.get("kind").and_then(Value::as_str) != Some("ctap") {
                return Err("PASSKEY_BRIDGE_INVALID".into());
            }
            let credential_id = field(response, "credential_id")?;
            let authenticator_data = field(response, "authenticator_data")?;
            let rp_id_hash = Sha256::digest(rp_id.as_bytes());
            if authenticator_data.len() < 37 || authenticator_data[..32] != rp_id_hash[..] || credential_id.is_empty() {
                return Err("PASSKEY_BRIDGE_INVALID".into());
            }
            if expect_create {
                if response.get("signature").is_some() {
                    return Err("PASSKEY_BRIDGE_INVALID".into());
                }
                Ok(Answer::Created { credential_id, authenticator_data })
            } else {
                Ok(Answer::Signed {
                    credential_id,
                    authenticator_data,
                    signature: field(response, "signature")?,
                    user_handle: field(response, "user_handle")?,
                })
            }
        }
        _ => Err("PASSKEY_BRIDGE_INVALID".into()),
    }
}

pub fn signed_pipe_request(
    request: &Value,
    encoded: &[u8],
    signature: &[u8],
    user_verified: bool,
) -> Value {
    json!({
        "request": request,
        "encoded": b64(encoded),
        "signature": b64(signature),
        "user_verified": user_verified,
    })
}

pub fn verified_pipe_request(packet: &Value) -> Result<Value, String> {
    use crate::{passkey_plugin_ctap as ctap, passkey_plugin_windows as windows};
    let invalid = || "PASSKEY_BRIDGE_INVALID".to_string();
    let request = packet.get("request").ok_or_else(invalid)?;
    let request_id = request.get("request_id").and_then(Value::as_str).ok_or_else(invalid)?;
    let expires = request.get("expires_at_ms").and_then(Value::as_u64).ok_or_else(invalid)?;
    let now = now_ms();
    if expires <= now || expires > now.saturating_add(ANSWER_TIMEOUT.as_millis() as u64) {
        return Err(invalid());
    }
    let encoded = field(packet, "encoded")?;
    let signature = field(packet, "signature")?;
    if !windows::request_is_from_windows(&encoded, &signature)? {
        return Err(invalid());
    }
    let expected = match request.get("type").and_then(Value::as_str) {
        Some("passkey.create") => create_request(&ctap::decode_make_credential(&encoded)?, request_id, expires),
        Some("passkey.get") => get_request(&ctap::decode_get_assertion(&encoded)?, request_id, expires),
        _ => return Err(invalid()),
    };
    if request != &expected || packet.get("user_verified") != request.get("user_verification") {
        return Err(invalid());
    }
    Ok(expected)
}

#[cfg(test)]
#[path = "passkey_plugin_bridge_tests.rs"]
mod tests;
