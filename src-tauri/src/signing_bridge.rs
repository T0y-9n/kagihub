use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{json, Map, Value};
use sha2::Digest;

use crate::{app_pairing, broker, broker_client};

const APP_ID: &str = "key-vault-desktop";
const DISPLAY_NAME: &str = "Key Vault Desktop";
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_DEADLINE_AHEAD_MS: u64 = 120_000;
const MAX_ISSUED_AHEAD_MS: u64 = 5_000;
const SIGNING_DOMAIN: &[u8] = b"code-rei-ipc-request-v1\0";

const CORRELATION_KEYS: &[&str] = &[
    "schema_version",
    "signer_session_id",
    "lease_session_id",
    "unlock_epoch",
    "signer_binding_revision",
    "signer_binding_sha256",
    "ipc_schema_version",
    "request_id",
    "client_id",
    "key_id",
    "nonce",
    "issued_at_unix_ms",
    "expires_at_unix_ms",
    "method",
    "path",
    "body_sha256",
    "canonical_request_sha256",
    "kernel_instance_id",
    "kernel_generation",
    "deadline_unix_ms",
];

const COMPACT_REQUEST_KEYS: &[&str] = &[
    "schema_version",
    "kind",
    "signer_session_id",
    "lease_session_id",
    "unlock_epoch",
    "signer_binding_revision",
    "signer_binding_sha256",
    "ipc_schema_version",
    "request_id",
    "client_id",
    "key_id",
    "nonce",
    "issued_at_unix_ms",
    "expires_at_unix_ms",
    "method",
    "path",
    "body_sha256",
    "canonical_request_sha256",
    "kernel_instance_id",
    "kernel_generation",
    "deadline_unix_ms",
    "request_body_bytes_base64url",
];

const RESULT_KEYS: &[&str] = &[
    "schema_version",
    "kind",
    "signer_session_id",
    "lease_session_id",
    "unlock_epoch",
    "signer_binding_revision",
    "signer_binding_sha256",
    "ipc_schema_version",
    "request_id",
    "client_id",
    "key_id",
    "nonce",
    "issued_at_unix_ms",
    "expires_at_unix_ms",
    "method",
    "path",
    "body_sha256",
    "canonical_request_sha256",
    "kernel_instance_id",
    "kernel_generation",
    "deadline_unix_ms",
    "device_id",
    "public_key_sha256",
    "signature_base64url",
    "result_sha256",
];

const SESSION_LOCKED_KEYS: &[&str] = &["schema_version", "kind"];
const SESSION_LOCKED_GENERATION_KEYS: &[&str] = &[
    "schema_version",
    "kind",
    "unlock_epoch",
    "signer_binding_revision",
];

const SESSION_UNLOCKED_KEYS: &[&str] = &[
    "schema_version",
    "kind",
    "signer_session_id",
    "unlock_epoch",
    "signer_binding_revision",
    "signer_binding_sha256",
    "key_id",
    "public_key_base64url",
];

const REFUSAL_KEYS: &[&str] = &[
    "schema_version",
    "kind",
    "signer_session_id",
    "lease_session_id",
    "unlock_epoch",
    "signer_binding_revision",
    "signer_binding_sha256",
    "ipc_schema_version",
    "request_id",
    "client_id",
    "key_id",
    "nonce",
    "issued_at_unix_ms",
    "expires_at_unix_ms",
    "method",
    "path",
    "body_sha256",
    "canonical_request_sha256",
    "kernel_instance_id",
    "kernel_generation",
    "deadline_unix_ms",
    "applied",
    "reason",
    "result_sha256",
];

#[derive(Clone, Debug, PartialEq, Eq)]
enum PairingState {
    NotPaired,
    Pending { pairing_id: String },
    Paired { token: String, verified: bool },
}

#[derive(Debug)]
struct BridgeInner {
    pairing: PairingState,
    repair_stale_pairing: bool,
    credential_error: Option<String>,
    pending: HashMap<String, Value>,
    pending_failures: HashSet<(String, String)>,
}

pub struct SigningBridgeState {
    inner: Mutex<BridgeInner>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingStatus {
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pairing_id: Option<String>,
}

/// Requests the signer already saw stay known when the pairing is prepared again after the
/// broker was replaced; losing them would fail a result the signer is about to send.
/// Whether the window paired while `prepare` was busy, with a result `prepare` did not reach itself.
fn paired_meanwhile(before: &PairingState, current: &PairingState, prepared: &PairingState) -> bool {
    let verified = |state: &PairingState| matches!(state, PairingState::Paired { verified: true, .. });
    current != before && verified(current) && !verified(prepared)
}

fn carry_in_flight(previous: &mut BridgeInner, next: &mut BridgeInner) {
    next.pending = std::mem::take(&mut previous.pending);
    next.pending_failures = std::mem::take(&mut previous.pending_failures);
}

impl SigningBridgeState {
    /// An unpaired state to register before the broker is up. Commands do not read it until the
    /// broker start thread has run `prepare` (they wait on broker_startup first).
    pub fn starting() -> Self {
        Self {
            inner: Mutex::new(BridgeInner {
                pairing: PairingState::NotPaired,
                repair_stale_pairing: false,
                credential_error: None,
                pending: HashMap::new(),
                pending_failures: HashSet::new(),
            }),
        }
    }

    /// Loads the saved pairing and repairs a stale one against the broker. Talks to the broker,
    /// so it runs on the broker start thread, never on the main thread.
    pub fn prepare(&self) {
        let before = self.inner.lock().unwrap_or_else(|error| error.into_inner()).pairing.clone();
        let (pairing, credential_error) = match broker::load_paired_app_token(APP_ID) {
            Ok(Some(token)) => match validate_token(&token) {
                Ok(()) => (
                    PairingState::Paired {
                        token,
                        verified: false,
                    },
                    None,
                ),
                Err(error) => (PairingState::NotPaired, Some(error)),
            },
            Ok(None) => (PairingState::NotPaired, None),
            Err(error) => (PairingState::NotPaired, Some(error)),
        };
        let had_saved_pairing = matches!(pairing, PairingState::Paired { .. });
        let mut inner = BridgeInner {
            pairing,
            repair_stale_pairing: false,
            credential_error,
            pending: HashMap::new(),
            pending_failures: HashSet::new(),
        };
        if had_saved_pairing {
            // Transport pairing is independent of vault decryption. Repair a
            // stale binary-bound token during native startup so signer setup
            // cannot be skipped by an unrelated XServer/device-state error.
            // Three steps are sufficient: request, root-token approval, claim.
            for _ in 0..3 {
                match signing_pairing_step_inner(&mut inner) {
                    Ok(PairingStatus {
                        state: "PAIRED", ..
                    }) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
        let mut current = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if paired_meanwhile(&before, &current.pairing, &inner.pairing) {
            return;
        }
        carry_in_flight(&mut current, &mut inner);
        *current = inner;
    }
}

#[tauri::command(async)]
pub fn signing_pairing_step(
    state: tauri::State<'_, SigningBridgeState>,
) -> Result<PairingStatus, String> {
    crate::broker_startup::wait_until_ready();
    let mut inner = state
        .inner
        .lock()
        .map_err(|_| "SIGNING_BRIDGE_STATE_POISONED".to_string())?;
    signing_pairing_step_inner(&mut inner)
}

fn signing_pairing_step_inner(inner: &mut BridgeInner) -> Result<PairingStatus, String> {
    signing_pairing_step_with_proof(inner, || {
        let root_token = broker::load_or_create_token()?;
        Ok(broker_client::broker_knows_token(
            broker::broker_port(),
            &root_token,
        ))
    })
}

fn desktop_pairing_request(pairing_id: Option<&str>) -> Result<(u16, String), String> {
    let port = broker::broker_port();
    let root_token = broker::load_or_create_token()?;
    let result = broker_client::desktop_pairing(port, &root_token, pairing_id)
        .map_err(|error| error.0)?;
    // A verified 404 is the response from a broker without the dedicated route.
    if result.0 != 404 {
        return Ok(result);
    }
    match pairing_id {
        Some(id) => broker_client::read_app_pairing(port, id),
        None => {
            let body = json!({ "appId": APP_ID, "displayName": DISPLAY_NAME }).to_string();
            broker_client::request_app_pairing(port, &body)
        }
    }
    .map_err(|error| error.0)
}

fn signing_pairing_step_with_proof(
    inner: &mut BridgeInner,
    prove_broker: impl FnOnce() -> Result<bool, String>,
) -> Result<PairingStatus, String> {
    if let Some(error) = inner.credential_error.as_deref() {
        return Err(error.to_string());
    }
    // A request or claim can start with no saved app token. Prove the broker
    // against the local root token before entering that unauthenticated flow.
    if !matches!(inner.pairing, PairingState::Paired { verified: true, .. })
        && !prove_broker()?
    {
        return Err("SIGNING_BROKER_UNVERIFIED".into());
    }
    let unverified_token = match &inner.pairing {
        PairingState::Paired {
            token,
            verified: false,
        } => Some(token.clone()),
        _ => None,
    };
    if let Some(token) = unverified_token {
        let token_proof_matches =
            broker_client::broker_knows_app_token(broker::broker_port(), APP_ID, &token);
        let executable_hash_matches = broker_pairing_matches_current_executable()?;
        if !verify_loaded_pairing(inner, |_| {
            pairing_is_current(token_proof_matches, executable_hash_matches)
        }) {
            // A saved token can be well-formed but stale after this executable is
            // updated: the broker derives app tokens from the registered binary
            // hash. Re-enter the existing pairing path instead of reporting a
            // permanent PAIRED state that every signed request then rejects.
        }
    }
    if matches!(inner.pairing, PairingState::NotPaired) && inner.repair_stale_pairing {
        let pending = app_pairing::app_pairing_pending()?;
        if let Some(pairing_id) = pending_pairing_for_hash(&pending, &current_executable_sha256()?)?
        {
            inner.pairing = PairingState::Pending { pairing_id };
        }
    }
    match &inner.pairing {
        PairingState::Paired { .. } => Ok(PairingStatus {
            state: "PAIRED",
            pairing_id: None,
        }),
        PairingState::NotPaired => {
            let (status, response) = desktop_pairing_request(None)?;
            if status != 202 {
                return Err(format!("pair-request が {status} で返りました"));
            }
            let pairing_id = parse_pair_request(&response)?;
            inner.pairing = PairingState::Pending {
                pairing_id: pairing_id.clone(),
            };
            Ok(PairingStatus {
                state: "PENDING_LOCAL_APPROVAL",
                pairing_id: Some(pairing_id),
            })
        }
        PairingState::Pending { pairing_id } => {
            let pairing_id = pairing_id.clone();
            let (status, response) = desktop_pairing_request(Some(&pairing_id))?;
            if status != 200 {
                return Err(format!("pairing status が {status} で返りました"));
            }
            let value: Value = serde_json::from_str(&response)
                .map_err(|_| "PAIRING_RESPONSE_INVALID".to_string())?;
            let object = exact_object(&value)?;
            match text(object, "state")? {
                "PENDING_LOCAL_APPROVAL" | "LOCKED" => {
                    require_exact_keys(object, &["state", "expiresAt"])?;
                    safe_non_negative(object, "expiresAt")?;
                    if inner.repair_stale_pairing {
                        // The approval request has its own authenticated transport.
                        app_pairing::app_pairing_decide_inner(&pairing_id, true)?;
                    }
                    Ok(PairingStatus {
                        state: "PENDING_LOCAL_APPROVAL",
                        pairing_id: Some(pairing_id),
                    })
                }
                "APPROVED" => {
                    // The broker serves an approved claim once. On failure, retry
                    // through a new request for the existing pairing record.
                    inner.pairing = PairingState::NotPaired;
                    require_exact_keys(object, &["state", "appId", "token"])?;
                    if text(object, "appId")? != APP_ID {
                        return Err("PAIRING_APP_ID_MISMATCH".into());
                    }
                    let token = text(object, "token")?.to_string();
                    validate_token(&token)?;
                    if !broker_client::broker_knows_app_token(broker::broker_port(), APP_ID, &token) {
                        return Err("SIGNING_BROKER_UNVERIFIED".into());
                    }
                    broker::store_paired_app_token(APP_ID, &token)?;
                    inner.pairing = PairingState::Paired {
                        token,
                        verified: true,
                    };
                    inner.repair_stale_pairing = false;
                    Ok(PairingStatus {
                        state: "PAIRED",
                        pairing_id: None,
                    })
                }
                "DENIED" | "EXPIRED" => {
                    require_exact_keys(object, &["state"])?;
                    inner.pairing = PairingState::NotPaired;
                    Err("PAIRING_NOT_APPROVED".into())
                }
                _ => Err("PAIRING_STATE_INVALID".into()),
            }
        }
    }
}

fn pairing_is_current(token_proof_matches: bool, executable_hash_matches: bool) -> bool {
    token_proof_matches && executable_hash_matches
}

fn current_executable_sha256() -> Result<String, String> {
    let path = std::env::current_exe()
        .map_err(|error| format!("実行ファイルの場所を確認できません: {error}"))?;
    let mut file = std::fs::File::open(&path)
        .map_err(|error| format!("実行ファイルを確認できません: {error}"))?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("実行ファイルを確認できません: {error}"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn broker_pairing_matches_current_executable() -> Result<bool, String> {
    let root_token = broker::load_or_create_token()?;
    let body =
        broker_client::authenticated_get(broker::broker_port(), &root_token, "/v1/apps/paired")
            .map_err(|error| error.0)?;
    let value: Value =
        serde_json::from_str(&body).map_err(|_| "PAIRED_APP_LIST_INVALID".to_string())?;
    let current_hash = current_executable_sha256()?;
    pairing_record_matches_hash(&value, &current_hash)
}

fn pairing_record_matches_hash(value: &Value, current_hash: &str) -> Result<bool, String> {
    let apps = value
        .as_object()
        .and_then(|object| object.get("apps"))
        .and_then(Value::as_array)
        .ok_or_else(|| "PAIRED_APP_LIST_INVALID".to_string())?;
    let mut matched = apps.iter().filter(|app| {
        app.as_object()
            .and_then(|object| object.get("appId"))
            .and_then(Value::as_str)
            == Some(APP_ID)
    });
    let Some(app) = matched.next() else {
        return Ok(false);
    };
    if matched.next().is_some() {
        return Err("PAIRED_APP_ID_DUPLICATED".into());
    }
    let object = app
        .as_object()
        .ok_or_else(|| "PAIRED_APP_RECORD_INVALID".to_string())?;
    if object
        .get("revokedAt")
        .is_some_and(|value| !value.is_null())
    {
        return Ok(false);
    }
    let registered_hash = object
        .get("binarySha256")
        .and_then(Value::as_str)
        .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| "PAIRED_APP_RECORD_INVALID".to_string())?;
    Ok(registered_hash.eq_ignore_ascii_case(current_hash))
}

fn pending_pairing_for_hash(items: &[Value], current_hash: &str) -> Result<Option<String>, String> {
    let mut matched = items.iter().filter(|item| {
        let Some(object) = item.as_object() else {
            return false;
        };
        object.get("appId").and_then(Value::as_str) == Some(APP_ID)
            && object
                .get("binarySha256")
                .and_then(Value::as_str)
                .is_some_and(|hash| hash.eq_ignore_ascii_case(current_hash))
    });
    let Some(item) = matched.next() else {
        return Ok(None);
    };
    if matched.next().is_some() {
        return Err("PAIRING_APP_ID_DUPLICATED".into());
    }
    let pairing_id = item
        .as_object()
        .and_then(|object| object.get("pairingId"))
        .and_then(Value::as_str)
        .ok_or_else(|| "PAIRING_RESPONSE_INVALID".to_string())?;
    validate_opaque_id(pairing_id)?;
    Ok(Some(pairing_id.to_string()))
}

fn verify_loaded_pairing(inner: &mut BridgeInner, verify: impl FnOnce(&str) -> bool) -> bool {
    let verified = match &mut inner.pairing {
        PairingState::Paired { verified: true, .. } => return true,
        PairingState::Paired { token, .. } => verify(token),
        _ => return false,
    };
    if verified {
        if let PairingState::Paired { verified, .. } = &mut inner.pairing {
            *verified = true;
        }
        true
    } else {
        inner.pairing = PairingState::NotPaired;
        inner.repair_stale_pairing = true;
        false
    }
}

#[tauri::command(async)]
pub fn signing_pending(
    app: tauri::AppHandle,
    state: tauri::State<'_, SigningBridgeState>,
) -> Result<Vec<Value>, String> {
    crate::broker_startup::wait_until_ready();
    let token = {
        let inner = state
            .inner
            .lock()
            .map_err(|_| "SIGNING_BRIDGE_STATE_POISONED".to_string())?;
        match &inner.pairing {
            PairingState::Paired { token, .. } => token.clone(),
            _ => return Err("SIGNING_NOT_PAIRED".into()),
        }
    };
    let body = broker_client::authenticated_app_call_coded(
        broker::broker_port(),
        APP_ID,
        &token,
        "GET",
        "/v1/signing/requests/pending",
        None,
    )?;
    let value: Value =
        serde_json::from_str(&body).map_err(|_| "SIGNING_PENDING_INVALID".to_string())?;
    let object = exact_object(&value)?;
    require_exact_keys(object, &["requests"])?;
    let requests = object
        .get("requests")
        .and_then(Value::as_array)
        .ok_or_else(|| "SIGNING_PENDING_INVALID".to_string())?;
    if requests.len() > 128 {
        return Err("SIGNING_PENDING_TOO_LARGE".into());
    }
    let mut failures = HashSet::new();
    let checked = checked_pending_requests(requests, |request_id, code| {
        failures.insert((request_id.to_owned(), code));
    });
    let mut inner = state
        .inner
        .lock()
        .map_err(|_| "SIGNING_BRIDGE_STATE_POISONED".to_string())?;
    inner.pending = checked
        .iter()
        .filter_map(|request| Some((request["request_id"].as_str()?.to_owned(), request.clone())))
        .collect();
    let previous_failures = std::mem::replace(&mut inner.pending_failures, failures);
    let new_failures: Vec<_> = inner
        .pending_failures
        .difference(&previous_failures)
        .cloned()
        .collect();
    drop(inner);
    for (request_id, code) in new_failures {
        let _ = signing_note_failure(app.clone(), request_id, code);
    }
    Ok(checked)
}

fn checked_pending_requests(
    requests: &[Value],
    mut on_failure: impl FnMut(&str, String),
) -> Vec<Value> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default();
    requests
        .iter()
        .filter(|request| {
            match validate_signing_request(request)
                .and_then(|()| validate_signing_request_time(request, now_ms))
            {
                Ok(()) => true,
                Err(code) => {
                    let request_id = request["request_id"]
                        .as_str()
                        .filter(|id| is_uuid(id))
                        .unwrap_or("unknown");
                    on_failure(request_id, code);
                    false
                }
            }
        })
        .cloned()
        .collect()
}

fn validate_signing_request_time(request: &Value, now_ms: u64) -> Result<(), String> {
    let issued = request["issued_at_unix_ms"]
        .as_u64()
        .ok_or("SIGNING_DEADLINE_INVALID")?;
    let deadline = request["deadline_unix_ms"]
        .as_u64()
        .ok_or("SIGNING_DEADLINE_INVALID")?;
    if deadline < issued
        || deadline > now_ms.saturating_add(MAX_DEADLINE_AHEAD_MS)
        || issued > now_ms.saturating_add(MAX_ISSUED_AHEAD_MS)
    {
        return Err("SIGNING_DEADLINE_INVALID".into());
    }
    Ok(())
}

#[tauri::command(async)]
pub fn signing_submit_result(
    app: tauri::AppHandle,
    state: tauri::State<'_, SigningBridgeState>,
    terminal: Value,
) -> Result<Value, String> {
    crate::broker_startup::wait_until_ready();
    validate_terminal(&terminal)?;
    let request_id = terminal
        .get("request_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "SIGNING_TERMINAL_INVALID".to_string())?
        .to_string();
    let (token, request) = {
        let inner = state
            .inner
            .lock()
            .map_err(|_| "SIGNING_BRIDGE_STATE_POISONED".to_string())?;
        let token = match &inner.pairing {
            PairingState::Paired { token, .. } => token.clone(),
            _ => return Err("SIGNING_NOT_PAIRED".into()),
        };
        let request = inner
            .pending
            .get(&request_id)
            .cloned()
            .ok_or_else(|| "SIGNING_REQUEST_NOT_PENDING".to_string())?;
        (token, request)
    };
    for key in CORRELATION_KEYS {
        if terminal.get(*key) != request.get(*key) {
            return Err("SIGNING_CORRELATION_MISMATCH".into());
        }
    }
    let body =
        serde_json::to_string(&terminal).map_err(|_| "SIGNING_TERMINAL_INVALID".to_string())?;
    let response = broker_client::authenticated_app_call_coded(
        broker::broker_port(),
        APP_ID,
        &token,
        "POST",
        &format!("/v1/signing/requests/{request_id}/result"),
        Some(&body),
    )?;
    let response_value: Value = serde_json::from_str(&response)
        .map_err(|_| "SIGNING_RESULT_RESPONSE_INVALID".to_string())?;
    let response_object = exact_object(&response_value)?;
    require_exact_keys(response_object, &["created", "terminal"])?;
    if response_object
        .get("created")
        .and_then(Value::as_bool)
        .is_none()
        || response_object.get("terminal") != Some(&terminal)
    {
        return Err("SIGNING_RESULT_RESPONSE_INVALID".into());
    }
    state
        .inner
        .lock()
        .map_err(|_| "SIGNING_BRIDGE_STATE_POISONED".to_string())?
        .pending
        .remove(&request_id);
    let audit_recorded = terminal["kind"] != "key_vault.signing.result"
        || record_signing_audit(&app, &request).is_ok();
    let mut response_value = response_value;
    response_value["audit_recorded"] = json!(audit_recorded);
    Ok(response_value)
}

#[tauri::command(async)]
pub fn signing_publish_session(
    state: tauri::State<'_, SigningBridgeState>,
    session: Value,
) -> Result<Value, String> {
    crate::broker_startup::wait_until_ready();
    validate_signer_session(&session)?;
    let token = {
        let inner = state
            .inner
            .lock()
            .map_err(|_| "SIGNING_BRIDGE_STATE_POISONED".to_string())?;
        match &inner.pairing {
            PairingState::Paired { token, .. } => token.clone(),
            _ => return Err("SIGNING_NOT_PAIRED".into()),
        }
    };
    let body =
        serde_json::to_string(&session).map_err(|_| "SIGNING_SESSION_INVALID".to_string())?;
    let response = broker_client::authenticated_app_call_coded(
        broker::broker_port(),
        APP_ID,
        &token,
        "PUT",
        "/v1/signing/session",
        Some(&body),
    )?;
    let response_value: Value = serde_json::from_str(&response)
        .map_err(|_| "SIGNING_SESSION_RESPONSE_INVALID".to_string())?;
    if response_value != session && !locked_session_response_matches(&session, &response_value) {
        return Err("SIGNING_SESSION_RESPONSE_INVALID".into());
    }
    Ok(response_value)
}

fn locked_session_response_matches(request: &Value, response: &Value) -> bool {
    request.get("kind") == Some(&json!("key_vault.signer_session.locked"))
        && response == &json!({ "schema_version": 1, "kind": "key_vault.signer_session.locked" })
}

fn parse_pair_request(body: &str) -> Result<String, String> {
    let value: Value =
        serde_json::from_str(body).map_err(|_| "PAIRING_RESPONSE_INVALID".to_string())?;
    let object = exact_object(&value)?;
    require_exact_keys(object, &["pairingId", "state", "expiresAt"])?;
    if text(object, "state")? != "PENDING_LOCAL_APPROVAL" {
        return Err("PAIRING_STATE_INVALID".into());
    }
    safe_non_negative(object, "expiresAt")?;
    let pairing_id = text(object, "pairingId")?;
    validate_opaque_id(pairing_id)?;
    Ok(pairing_id.to_string())
}

fn validate_signer_session(value: &Value) -> Result<(), String> {
    let object = exact_object(value)?;
    match text(object, "kind")? {
        "key_vault.signer_session.locked" => {
            if object.contains_key("unlock_epoch") || object.contains_key("signer_binding_revision")
            {
                require_exact_keys(object, SESSION_LOCKED_GENERATION_KEYS)?;
                safe_positive(object, "unlock_epoch")?;
                safe_positive(object, "signer_binding_revision")?;
            } else {
                require_exact_keys(object, SESSION_LOCKED_KEYS)?;
            }
            if object.get("schema_version") != Some(&json!(1)) {
                return Err("SIGNING_SESSION_INVALID".into());
            }
        }
        "key_vault.signer_session.unlocked" => {
            require_exact_keys(object, SESSION_UNLOCKED_KEYS)?;
            if object.get("schema_version") != Some(&json!(1)) {
                return Err("SIGNING_SESSION_INVALID".into());
            }
            uuid(text(object, "signer_session_id")?)?;
            safe_positive(object, "unlock_epoch")?;
            safe_positive(object, "signer_binding_revision")?;
            hash(text(object, "signer_binding_sha256")?)?;
            let key_id = text(object, "key_id")?;
            if key_id.is_empty()
                || key_id.len() > 64
                || !key_id
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            {
                return Err("SIGNING_KEY_ID_INVALID".into());
            }
            let public_key = canonical_base64url(object, "public_key_base64url", 32, 32)?;
            if public_key.len() != 32 {
                return Err("SIGNING_PUBLIC_KEY_INVALID".into());
            }
        }
        _ => return Err("SIGNING_SESSION_INVALID".into()),
    }
    Ok(())
}

fn validate_signing_request(value: &Value) -> Result<(), String> {
    let object = exact_object(value)?;
    let legacy = match text(object, "kind")? {
        "key_vault.signing.request" => true,
        "key_vault.signing.request.compact" => false,
        _ => return Err("SIGNING_REQUEST_INVALID".into()),
    };
    if object.len() != COMPACT_REQUEST_KEYS.len() + usize::from(legacy)
        || COMPACT_REQUEST_KEYS
            .iter()
            .any(|key| !object.contains_key(*key))
    {
        return Err("UNKNOWN_OR_MISSING_FIELD".into());
    }
    validate_correlation(object)?;
    let raw = canonical_base64url(object, "request_body_bytes_base64url", 1, 65_536)?;
    let canonical = canonical_ipc_signing_bytes(object)?;
    if legacy
        && canonical_base64url(object, "canonical_request_bytes_base64url", 1, 262_144)?
            != canonical
    {
        return Err("SIGNING_REQUEST_HASH_MISMATCH".into());
    }
    if sha256(&raw) != text(object, "body_sha256")?
        || sha256(&canonical) != text(object, "canonical_request_sha256")?
    {
        return Err("SIGNING_REQUEST_HASH_MISMATCH".into());
    }
    validate_route_and_body(object, &raw)
}

// Keep the framing aligned with rei-ipc::SignedRequestEnvelope::canonical_signing_bytes.
fn canonical_ipc_signing_bytes(object: &Map<String, Value>) -> Result<Vec<u8>, String> {
    fn append_string(bytes: &mut Vec<u8>, value: &str) -> Result<(), String> {
        let length = u32::try_from(value.len()).map_err(|_| "SIGNING_REQUEST_INVALID")?;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(value.as_bytes());
        Ok(())
    }

    let mut bytes = SIGNING_DOMAIN.to_vec();
    let version = u32::try_from(safe_positive(object, "ipc_schema_version")?)
        .map_err(|_| "SIGNING_REQUEST_INVALID")?;
    bytes.extend_from_slice(&version.to_be_bytes());
    for field in ["request_id", "client_id", "key_id", "nonce"] {
        append_string(&mut bytes, text(object, field)?)?;
    }
    for field in ["issued_at_unix_ms", "expires_at_unix_ms"] {
        bytes.extend_from_slice(&safe_non_negative(object, field)?.to_be_bytes());
    }
    for field in ["method", "path", "kernel_instance_id"] {
        append_string(&mut bytes, text(object, field)?)?;
    }
    bytes.extend_from_slice(&safe_positive(object, "kernel_generation")?.to_be_bytes());
    append_string(&mut bytes, text(object, "body_sha256")?)?;
    Ok(bytes)
}

fn validate_terminal(value: &Value) -> Result<(), String> {
    let object = exact_object(value)?;
    match text(object, "kind")? {
        "key_vault.signing.result" => {
            require_exact_keys(object, RESULT_KEYS)?;
            validate_correlation(object)?;
            uuid(text(object, "device_id")?)?;
            hash(text(object, "public_key_sha256")?)?;
            let signature = canonical_base64url(object, "signature_base64url", 64, 64)?;
            if signature.len() != 64 || text(object, "signature_base64url")?.len() != 86 {
                return Err("SIGNING_SIGNATURE_INVALID".into());
            }
        }
        "key_vault.signing.refusal" => {
            require_exact_keys(object, REFUSAL_KEYS)?;
            validate_correlation(object)?;
            if object.get("applied") != Some(&Value::Bool(false)) {
                return Err("SIGNING_REFUSAL_INVALID".into());
            }
            match text(object, "reason")? {
                "LOCKED"
                | "STALE_EPOCH"
                | "DEVICE_REVOKED"
                | "KEY_REVOKED"
                | "EPOCH_BELOW_MINIMUM" => {}
                _ => return Err("SIGNING_REFUSAL_INVALID".into()),
            }
        }
        _ => return Err("SIGNING_TERMINAL_INVALID".into()),
    }
    let claimed = text(object, "result_sha256")?;
    hash(claimed)?;
    let mut projection = object.clone();
    projection.remove("result_sha256");
    let expected = hash_object_v2(&Value::Object(projection))?;
    if expected != claimed {
        return Err("SIGNING_RESULT_HASH_MISMATCH".into());
    }
    Ok(())
}

fn validate_correlation(object: &Map<String, Value>) -> Result<(), String> {
    let version = object.get("schema_version").and_then(Value::as_u64);
    if !matches!(version, Some(1 | 2))
        || object.get("ipc_schema_version").and_then(Value::as_u64) != version
        || text(object, "method")? != signing_method(text(object, "path")?)
    {
        return Err("SIGNING_CORRELATION_INVALID".into());
    }
    for key in [
        "signer_session_id",
        "lease_session_id",
        "request_id",
        "client_id",
        "kernel_instance_id",
    ] {
        uuid(text(object, key)?)?;
    }
    for key in [
        "signer_binding_sha256",
        "body_sha256",
        "canonical_request_sha256",
    ] {
        hash(text(object, key)?)?;
    }
    let key_id = text(object, "key_id")?;
    if key_id.is_empty()
        || key_id.len() > 64
        || !key_id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err("SIGNING_KEY_ID_INVALID".into());
    }
    let nonce = text(object, "nonce")?;
    if !(16..=256).contains(&nonce.len())
        || !nonce.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err("SIGNING_NONCE_INVALID".into());
    }
    for key in [
        "unlock_epoch",
        "signer_binding_revision",
        "kernel_generation",
    ] {
        safe_positive(object, key)?;
    }
    for key in [
        "issued_at_unix_ms",
        "expires_at_unix_ms",
        "deadline_unix_ms",
    ] {
        safe_non_negative(object, key)?;
    }
    if object.get("expires_at_unix_ms") != object.get("deadline_unix_ms") {
        return Err("SIGNING_DEADLINE_MISMATCH".into());
    }
    let path = text(object, "path")?;
    if path.is_empty() || path.len() > 512 || !allowed_route(path) {
        return Err("SIGNING_ROUTE_INVALID".into());
    }
    Ok(())
}

fn validate_route_and_body(object: &Map<String, Value>, raw: &[u8]) -> Result<(), String> {
    let body: Value =
        serde_json::from_slice(raw).map_err(|_| "SIGNING_BODY_INVALID".to_string())?;
    let body = exact_object(&body)?;
    if body.get("request_id") != object.get("request_id") {
        return Err("SIGNING_BODY_REQUEST_ID_MISMATCH".into());
    }
    let path = text(object, "path")?;
    let segments: Vec<&str> = path.split('/').collect();
    let command = body.get("command").unwrap_or(&Value::Null);
    let approval = command["kind"] == "commander_response.write.v2"
        && command.get("approval_kind").is_some();
    let hello_version = object.get("ipc_schema_version") == Some(&json!(2));
    if (approval || hello_version)
        && (!approval
            || !hello_version
            || segments.len() != 5
            || segments[1..3] != ["v2", "mailbox"]
            || segments[4] != "respond"
            || !matches!(
                command["approval_kind"].as_str(),
                Some("deletion" | "production_replacement" | "force_merge" | "money_or_contract")
            ))
    {
        return Err("SIGNING_APPROVAL_BINDING_INVALID".into());
    }
    if segments.len() == 5 && segments[1..3] == ["v1", "mailbox"] && segments[4] == "respond" {
        uuid(segments[3])?;
        let message = body
            .get("message")
            .and_then(Value::as_object)
            .ok_or_else(|| "SIGNING_DYNAMIC_ID_MISMATCH".to_string())?;
        if message.get("in_reply_to").and_then(Value::as_str) != Some(segments[3]) {
            return Err("SIGNING_DYNAMIC_ID_MISMATCH".into());
        }
    }
    let dynamic = if segments.len() == 6 && segments[1..4] == ["v2", "mailbox", "deliveries"] {
        Some(("attempt_id", segments[4]))
    } else if segments.len() == 5 && segments[1..3] == ["v2", "mailbox"] {
        let field = if segments[4] == "respond" {
            "in_reply_to_message_id"
        } else {
            "message_id"
        };
        Some((field, segments[3]))
    } else {
        None
    };
    if let Some((field, id)) = dynamic {
        uuid(id)?;
        let response_id = match body.get("command") {
            Some(command) if field == "in_reply_to_message_id" => match command["kind"].as_str() {
                Some("commander_response.write.v2") => {
                    command["response"]["message"]["in_reply_to"].as_str()
                }
                Some("grant-authority.respond") => command["request_message_id"].as_str(),
                _ => None,
            },
            _ => body.get(field).and_then(Value::as_str),
        };
        if response_id != Some(id) {
            return Err("SIGNING_DYNAMIC_ID_MISMATCH".into());
        }
    }
    Ok(())
}

// The only kernel route signed as GET (signing-routes.json get_routes); every other route is POST.
fn signing_method(path: &str) -> &'static str {
    if path == "/v1/memory/search" {
        "GET"
    } else {
        "POST"
    }
}

fn allowed_route(path: &str) -> bool {
    if matches!(
        path,
        "/v1/memory/search"
            | "/v1/memory/proposals"
            | "/v1/maintenance/realm-bootstrap"
            | "/v1/learned-advice/authority/query"
            | "/v1/upstreams/observations"
            | "/v1/upstreams/observations/head"
            | "/v1/board-projection/cursor/query"
            | "/v1/board-projection/cursor/rebase"
            | "/v1/board-projection/batches"
            | "/v1/board-projection/cancellation-authority/query"
            | "/v1/board-projection/restore"
            | "/v1/context/admissions"
            | "/v1/context/presentations"
            | "/v1/context/transports"
            | "/v1/context/acknowledgements"
            | "/v1/mailbox/commander-responder-lease/acquire"
            | "/v1/mailbox/commander-responder-lease/renew"
            | "/v1/mailbox/commander-responder-lease/release"
            | "/v1/mailbox/pull-work"
            | "/v2/mailbox/pull-work"
            | "/v1/mailbox/provider-presentations"
            | "/v2/mailbox/provider-presentations"
            | "/v1/board-session/bind"
            | "/v1/client-sessions/open"
            // Lifecycle commands, same set as LIFECYCLE_PATHS in Code:Rei.
            | "/v1/goals/create"
            | "/v1/tasks/create"
            | "/v1/tasks/ready"
            | "/v1/tasks/claim"
            | "/v1/runs/create"
            | "/v1/runs/start"
            | "/v1/runs/children/bind"
            | "/v1/runs/children/update"
            | "/v1/runs/children/query"
            | "/v1/runs/children/list"
            | "/v1/channel/signal-registration/trusted-key/verify"
            | "/v1/channel/signal-registration/nonce/consume"
    ) {
        return true;
    }
    let segments: Vec<&str> = path.split('/').collect();
    (segments.len() == 5
        && segments[1] == "v2"
        && segments[2] == "mailbox"
        && is_uuid(segments[3])
        && matches!(
            segments[4],
            "responder-takeover" | "identity-rebind-adjudication" | "respond"
        ))
        || (segments.len() == 5
            && segments[1..3] == ["v1", "mailbox"]
            && is_uuid(segments[3])
            && segments[4] == "respond")
        || (segments.len() == 6
            && segments[1..4] == ["v2", "mailbox", "deliveries"]
            && is_uuid(segments[4])
            && matches!(segments[5], "delivered" | "ack"))
}

fn exact_object(value: &Value) -> Result<&Map<String, Value>, String> {
    value
        .as_object()
        .ok_or_else(|| "STRICT_OBJECT_REQUIRED".to_string())
}

fn require_exact_keys(object: &Map<String, Value>, keys: &[&str]) -> Result<(), String> {
    if object.len() != keys.len() || object.keys().any(|key| !keys.contains(&key.as_str())) {
        return Err("UNKNOWN_OR_MISSING_FIELD".into());
    }
    Ok(())
}

fn text<'a>(object: &'a Map<String, Value>, key: &str) -> Result<&'a str, String> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key}_INVALID"))
}

fn safe_positive(object: &Map<String, Value>, key: &str) -> Result<u64, String> {
    let value = safe_non_negative(object, key)?;
    if value == 0 {
        Err(format!("{key}_INVALID"))
    } else {
        Ok(value)
    }
}

fn safe_non_negative(object: &Map<String, Value>, key: &str) -> Result<u64, String> {
    let value = object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{key}_INVALID"))?;
    if value > MAX_SAFE_INTEGER {
        Err(format!("{key}_INVALID"))
    } else {
        Ok(value)
    }
}

fn hash(value: &str) -> Result<(), String> {
    if value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        Ok(())
    } else {
        Err("SHA256_INVALID".into())
    }
}

const AUDIT_LOG: &str = "signing-audit.jsonl";
const KEPT_AUDIT_ROWS: usize = 500;
static AUDIT_LOG_LOCK: Mutex<()> = Mutex::new(());

fn signing_audit_row(request: &Value, at_unix_ms: u64) -> Result<Value, String> {
    let object = exact_object(request)?;
    let request_id = text(object, "request_id")?;
    let client_id = text(object, "client_id")?;
    let path = text(object, "path")?;
    let body_sha256 = text(object, "body_sha256")?;
    uuid(request_id)?;
    uuid(client_id)?;
    hash(body_sha256)?;
    if !allowed_route(path) || at_unix_ms > MAX_SAFE_INTEGER {
        return Err("SIGNING_AUDIT_ROW_INVALID".to_string());
    }
    let mut row = json!({ "request_id": request_id, "client_id": client_id, "path": path,
        "body_sha256": body_sha256, "at_unix_ms": at_unix_ms });
    if let Some(verified) = object.get("windows_hello_verified") {
        let verified = verified.as_bool().ok_or("SIGNING_AUDIT_ROW_INVALID")?;
        let kind = object.get("approval_kind").and_then(Value::as_str);
        if verified != kind.is_some()
            || object.get("approval_kind").is_some_and(|value| {
                !matches!(
                    value.as_str(),
                    Some(
                        "deletion" | "production_replacement" | "force_merge" | "money_or_contract"
                    )
                )
            })
        {
            return Err("SIGNING_AUDIT_ROW_INVALID".into());
        }
        row["windows_hello_verified"] = json!(verified);
        if let Some(kind) = kind {
            row["approval_kind"] = json!(kind);
        }
    }
    Ok(row)
}

fn signing_audit_path(app: &tauri::AppHandle) -> Result<std::path::PathBuf, String> {
    use tauri::Manager;
    app.path()
        .app_local_data_dir()
        .map(|directory| directory.join(AUDIT_LOG))
        .map_err(|_| "SIGNING_AUDIT_LOG_UNAVAILABLE".to_string())
}

fn read_signing_audit(path: &std::path::Path) -> Result<Vec<Value>, String> {
    let data = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err("SIGNING_AUDIT_LOG_UNAVAILABLE".to_string()),
    };
    data.lines()
        .rev()
        .take(KEPT_AUDIT_ROWS)
        .map(|line| {
            let row: Value = serde_json::from_str(line)
                .map_err(|_| "SIGNING_AUDIT_ROW_INVALID".to_string())?;
            let at = row["at_unix_ms"].as_u64()
                .ok_or_else(|| "SIGNING_AUDIT_ROW_INVALID".to_string())?;
            signing_audit_row(&row, at)
        })
        .collect()
}

fn record_signing_audit(app: &tauri::AppHandle, request: &Value) -> Result<(), String> {
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok().and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .ok_or_else(|| "SIGNING_AUDIT_TIME_INVALID".to_string())?;
    let mut metadata = signing_audit_row(request, at)?;
    let requires_hello = request["ipc_schema_version"] == 2;
    if requires_hello {
        let raw = canonical_base64url(
            exact_object(request)?,
            "request_body_bytes_base64url",
            1,
            65_536,
        )?;
        let body: Value = serde_json::from_slice(&raw).map_err(|_| "SIGNING_BODY_INVALID")?;
        metadata["approval_kind"] = body["command"]["approval_kind"].clone();
    }
    // The app submits a successful version-2 signing result only after Hello completes.
    metadata["windows_hello_verified"] = json!(requires_hello);
    let row = signing_audit_row(&metadata, at)?;
    let path = signing_audit_path(app)?;
    let _guard = AUDIT_LOG_LOCK.lock().map_err(|_| "SIGNING_AUDIT_LOG_UNAVAILABLE".to_string())?;
    if read_signing_audit(&path)?.iter().any(|previous| previous["request_id"] == row["request_id"]) {
        return Ok(());
    }
    crate::startup_timing::append_kept(&path, &row.to_string(), KEPT_AUDIT_ROWS)
        .map_err(|_| "SIGNING_AUDIT_LOG_UNAVAILABLE".to_string())
}

#[tauri::command(async)]
pub fn signing_audit_recent(app: tauri::AppHandle) -> Result<Vec<Value>, String> {
    let _guard = AUDIT_LOG_LOCK.lock().map_err(|_| "SIGNING_AUDIT_LOG_UNAVAILABLE".to_string())?;
    read_signing_audit(&signing_audit_path(&app)?)
}

const FAILURE_LOG: &str = "signing-failures.log";
const KEPT_FAILURES: usize = 500;

/// One line of signing-failures.log. Only a request id and an error code are kept, never request
/// contents, so the file can be read by whoever is finding out why Code:Rei got EXPIRED.
fn failure_line(at_epoch_ms: u128, request_id: &str, code: &str) -> Result<String, String> {
    let code_ok = !code.is_empty()
        && code.len() <= 64
        && code.as_bytes()[0].is_ascii_uppercase()
        && code
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_');
    if !code_ok || (request_id != "unknown" && !is_uuid(request_id)) {
        return Err("SIGNING_FAILURE_INVALID".into());
    }
    Ok(format!(
        "at_epoch_ms={at_epoch_ms} request_id={request_id} code={code}"
    ))
}

#[tauri::command]
pub fn notify_signing_approval_waiting(window: tauri::WebviewWindow) -> Result<(), String> {
    use tauri_plugin_notification::NotificationExt;

    if window.label() != "main" {
        return Err("SIGNING_NOTICE_WINDOW_INVALID".into());
    }
    window
        .notification()
        .builder()
        .body(crate::ui_text::ui("鍵ハブで承認が待っています", "An approval is waiting in KagiHub"))
        .show()
        .map_err(|_| "SIGNING_NOTICE_UNAVAILABLE".into())
}

/// Records why this desktop could not answer one Code:Rei signing request (2026-12-05: every
/// request on the user's PC ended in EXPIRED and the page had kept no reason).
#[tauri::command(async)]
pub fn signing_note_failure(
    app: tauri::AppHandle,
    request_id: String,
    code: String,
) -> Result<(), String> {
    use tauri::Manager;
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0);
    let line = failure_line(at, &request_id, &code)?;
    let directory = app
        .path()
        .app_local_data_dir()
        .map_err(|_| "SIGNING_FAILURE_LOG_UNAVAILABLE".to_string())?;
    crate::startup_timing::append_kept(&directory.join(FAILURE_LOG), &line, KEPT_FAILURES)
        .map_err(|_| "SIGNING_FAILURE_LOG_UNAVAILABLE".to_string())
}

fn uuid(value: &str) -> Result<(), String> {
    if is_uuid(value) {
        Ok(())
    } else {
        Err("UUID_INVALID".into())
    }
}

fn is_uuid(value: &str) -> bool {
    if value.len() != 36 {
        return false;
    }
    value.bytes().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) {
            byte == b'-'
        } else {
            byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()
        }
    }) && matches!(value.as_bytes()[14], b'1'..=b'8')
        && matches!(value.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
}

fn validate_opaque_id(value: &str) -> Result<(), String> {
    if value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        Ok(())
    } else {
        Err("PAIRING_ID_INVALID".into())
    }
}

fn validate_token(value: &str) -> Result<(), String> {
    validate_opaque_id(value)?;
    let bytes = data_encoding::BASE64URL_NOPAD
        .decode(value.as_bytes())
        .map_err(|_| "PAIRING_TOKEN_INVALID".to_string())?;
    if bytes.len() == 32 && data_encoding::BASE64URL_NOPAD.encode(&bytes) == value {
        Ok(())
    } else {
        Err("PAIRING_TOKEN_INVALID".into())
    }
}

fn canonical_base64url(
    object: &Map<String, Value>,
    key: &str,
    min: usize,
    max: usize,
) -> Result<Vec<u8>, String> {
    let encoded = text(object, key)?;
    if encoded.contains('=') {
        return Err(format!("{key}_INVALID"));
    }
    let bytes = data_encoding::BASE64URL_NOPAD
        .decode(encoded.as_bytes())
        .map_err(|_| format!("{key}_INVALID"))?;
    if !(min..=max).contains(&bytes.len())
        || data_encoding::BASE64URL_NOPAD.encode(&bytes) != encoded
    {
        return Err(format!("{key}_INVALID"));
    }
    Ok(bytes)
}

fn sha256(value: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(value))
}

fn hash_object_v2(value: &Value) -> Result<String, String> {
    let wrapped = json!({ "canonicalization": "code_rei_canonical_json_v2", "value": value });
    Ok(sha256(canonical_json(&wrapped)?.as_bytes()))
}

fn canonical_json(value: &Value) -> Result<String, String> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => {
            serde_json::to_string(value).map_err(|_| "CANONICAL_JSON_INVALID".into())
        }
        Value::Number(number) => {
            let integer = number
                .as_u64()
                .ok_or_else(|| "CANONICAL_NUMBER_INVALID".to_string())?;
            if integer > MAX_SAFE_INTEGER {
                return Err("CANONICAL_NUMBER_INVALID".into());
            }
            Ok(integer.to_string())
        }
        Value::Array(items) => {
            let parts = items
                .iter()
                .map(canonical_json)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(format!("[{}]", parts.join(",")))
        }
        Value::Object(object) => {
            let mut keys: Vec<&String> = object.keys().collect();
            keys.sort();
            let mut parts = Vec::with_capacity(keys.len());
            for key in keys {
                let encoded_key =
                    serde_json::to_string(key).map_err(|_| "CANONICAL_JSON_INVALID".to_string())?;
                parts.push(format!("{encoded_key}:{}", canonical_json(&object[key])?));
            }
            Ok(format!("{{{}}}", parts.join(",")))
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn signing_request_requires_canonical_bytes_bound_to_its_body() {
        if let Ok(port) = std::env::var("KV_SIGNING_FORMAT_TEST_PORT") {
            let token = std::env::var("KV_SIGNING_FORMAT_TEST_TOKEN").unwrap();
            let body = broker_client::authenticated_app_get(
                port.parse().unwrap(),
                APP_ID,
                &token,
                "/v1/signing/requests/pending",
            )
            .unwrap();
            let value: Value = serde_json::from_str(&body).unwrap();
            let requests = value["requests"].as_array().unwrap();
            let checked = checked_pending_requests(requests, |_, reason| {
                panic!("the live broker returned an invalid request: {reason}");
            });
            assert_eq!(checked, *requests);
            assert_eq!(checked.len(), 1);
            assert_eq!(checked[0]["kind"], "key_vault.signing.request.compact");
        }

        let request_id = "10000000-0000-4000-8000-000000000001";
        let raw = serde_json::to_vec(&json!({"request_id": request_id})).unwrap();
        let base64 = data_encoding::BASE64URL_NOPAD;
        let mut request = json!({
            "schema_version": 1,
            "ipc_schema_version": 1,
            "kind": "key_vault.signing.request",
            "request_id": request_id,
            "signer_session_id": "20000000-0000-4000-8000-000000000002",
            "lease_session_id": "30000000-0000-4000-8000-000000000003",
            "client_id": "40000000-0000-4000-8000-000000000004",
            "kernel_instance_id": "50000000-0000-4000-8000-000000000005",
            "signer_binding_sha256": "1".repeat(64),
            "key_id": "device-ed25519",
            "nonce": "nonce-0123456789abcdef",
            "unlock_epoch": 1,
            "signer_binding_revision": 1,
            "kernel_generation": 1,
            "issued_at_unix_ms": 100,
            "expires_at_unix_ms": 200,
            "deadline_unix_ms": 200,
            "method": "POST",
            "path": "/v2/mailbox/pull-work",
            "body_sha256": sha256(&raw),
            "request_body_bytes_base64url": base64.encode(&raw),
        });
        let mut canonical = canonical_ipc_signing_bytes(request.as_object().unwrap()).unwrap();
        request["canonical_request_bytes_base64url"] = json!(base64.encode(&canonical));
        request["canonical_request_sha256"] = json!(sha256(&canonical));
        assert_eq!(validate_signing_request(&request), Ok(()));

        let mut compact = request.clone();
        compact["kind"] = json!("key_vault.signing.request.compact");
        assert_eq!(
            validate_signing_request(&compact),
            Err("UNKNOWN_OR_MISSING_FIELD".into())
        );
        compact
            .as_object_mut()
            .unwrap()
            .remove("canonical_request_bytes_base64url");
        assert_eq!(validate_signing_request(&compact), Ok(()));
        compact["canonical_request_sha256"] = json!("f".repeat(64));
        assert_eq!(
            validate_signing_request(&compact),
            Err("SIGNING_REQUEST_HASH_MISMATCH".into())
        );

        let valid = request.clone();
        *canonical.last_mut().unwrap() ^= 1;
        request["canonical_request_bytes_base64url"] = json!(base64.encode(&canonical));
        request["canonical_request_sha256"] = json!(sha256(&canonical));
        assert_eq!(
            validate_signing_request(&request),
            Err("SIGNING_REQUEST_HASH_MISMATCH".into()),
        );
        let mut failures = Vec::new();
        let checked = checked_pending_requests(&[request, valid.clone()], |id, code| {
            failures.push((id.to_owned(), code));
        });
        assert_eq!(checked, vec![valid.clone()]);
        assert_eq!(
            failures,
            vec![(
                request_id.to_owned(),
                "SIGNING_REQUEST_HASH_MISMATCH".to_owned()
            )]
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let mut distant = valid.clone();
        distant["issued_at_unix_ms"] = json!(now);
        distant["expires_at_unix_ms"] = json!(now + 3_600_000);
        distant["deadline_unix_ms"] = json!(now + 3_600_000);
        let distant_bytes = canonical_ipc_signing_bytes(distant.as_object().unwrap()).unwrap();
        distant["canonical_request_bytes_base64url"] = json!(base64.encode(&distant_bytes));
        distant["canonical_request_sha256"] = json!(sha256(&distant_bytes));
        failures.clear();
        let checked = checked_pending_requests(&[distant, valid.clone()], |id, code| {
            failures.push((id.to_owned(), code));
        });
        assert_eq!(checked, vec![valid]);
        assert_eq!(
            failures,
            vec![(request_id.to_owned(), "SIGNING_DEADLINE_INVALID".to_owned())]
        );
    }

    #[test]
    fn response_route_checks_the_nested_command_before_the_legacy_field() {
        let reply_to = "10000000-0000-4000-8000-000000000001";
        let request = json!({
            "request_id": "20000000-0000-4000-8000-000000000002",
            "path": format!("/v2/mailbox/{reply_to}/respond"),
        });
        let mut body = json!({
            "request_id": request["request_id"],
            "in_reply_to_message_id": reply_to,
            "command": {
                "kind": "commander_response.write.v2",
                "response": {"message": {"in_reply_to": reply_to}},
            },
        });
        let request = request.as_object().unwrap();
        assert!(validate_route_and_body(request, &serde_json::to_vec(&body).unwrap()).is_ok());
        body["command"]["response"]["message"]["in_reply_to"] = json!(null);
        assert_eq!(
            validate_route_and_body(request, &serde_json::to_vec(&body).unwrap()),
            Err("SIGNING_DYNAMIC_ID_MISMATCH".into()),
        );
    }

    #[test]
    fn signing_audit_only_records_request_metadata() {
        let request = json!({
            "request_id": "225c540e-4c9a-4089-bca2-7c52b267d742",
            "client_id": "23e45678-1111-4111-8111-111111111111",
            "path": "/v2/mailbox/pull-work",
            "body_sha256": "a".repeat(64),
            "request_body_bytes_base64url": "body-that-must-not-enter-the-log",
            "signature_base64url": "signature-that-must-not-enter-the-log"
        });
        let row = signing_audit_row(&request, 1_796_410_126_043).unwrap();
        assert_eq!(
            row,
            json!({
                "request_id": request["request_id"],
                "client_id": request["client_id"],
                "path": request["path"],
                "body_sha256": request["body_sha256"],
                "at_unix_ms": 1_796_410_126_043_i64
            })
        );
        let mut approved = request.clone();
        approved["approval_kind"] = json!("deletion");
        approved["windows_hello_verified"] = json!(true);
        let approved_row = signing_audit_row(&approved, 1).unwrap();
        assert_eq!(approved_row["approval_kind"], "deletion");
        assert_eq!(approved_row["windows_hello_verified"], true);
        assert!(approved_row.get("request_body_bytes_base64url").is_none());
        approved["windows_hello_verified"] = json!(false);
        assert!(signing_audit_row(&approved, 1).is_err());

        let mut invalid = request.clone();
        invalid["path"] = json!("/anything");
        assert!(signing_audit_row(&invalid, 0).is_err());
    }

    use super::*;

    #[test]
    fn a_failure_line_keeps_only_the_request_id_and_the_code() {
        assert_eq!(
            failure_line(1_796_410_126_043, "225c540e-4c9a-4089-bca2-7c52b267d742", "SIGNING_STEP_TIMEOUT").unwrap(),
            "at_epoch_ms=1796410126043 request_id=225c540e-4c9a-4089-bca2-7c52b267d742 code=SIGNING_STEP_TIMEOUT"
        );
        assert_eq!(
            failure_line(1, "unknown", "SIGNING_REQUEST_INVALID").unwrap(),
            "at_epoch_ms=1 request_id=unknown code=SIGNING_REQUEST_INVALID"
        );
        for (request_id, code) in [
            ("not-a-uuid", "SIGNING_STEP_TIMEOUT"),
            ("unknown", "lowercase"),
            ("unknown", "CODE WITH SPACE"),
            ("unknown", ""),
            ("unknown", "_LEADING"),
        ] {
            assert!(failure_line(1, request_id, code).is_err(), "{request_id} {code}");
        }
    }

    fn paired_inner(token: &str, verified: bool) -> BridgeInner {
        BridgeInner {
            pairing: PairingState::Paired {
                token: token.to_string(),
                verified,
            },
            repair_stale_pairing: false,
            credential_error: None,
            pending: HashMap::new(),
            pending_failures: HashSet::new(),
        }
    }

    #[test]
    fn preparing_again_keeps_the_requests_the_signer_already_saw() {
        let mut previous = paired_inner("old", true);
        previous
            .pending
            .insert("request-1".into(), json!({ "request_id": "request-1" }));
        previous.pending_failures.insert(("request-2".into(), "CODE".into()));
        let mut next = paired_inner("new", false);
        carry_in_flight(&mut previous, &mut next);
        assert!(next.pending.contains_key("request-1"));
        assert!(next.pending_failures.contains(&("request-2".to_string(), "CODE".to_string())));
        assert!(matches!(next.pairing, PairingState::Paired { verified: false, .. }));
    }

    #[test]
    fn pairing_stops_before_contacting_a_broker_without_proof() {
        let mut inner = paired_inner("fixture", false);
        inner.pairing = PairingState::NotPaired;
        let result = signing_pairing_step_with_proof(&mut inner, || Ok(false));
        assert_eq!(result.unwrap_err(), "SIGNING_BROKER_UNVERIFIED");
        assert!(matches!(inner.pairing, PairingState::NotPaired));

        inner.pairing = PairingState::Pending {
            pairing_id: "fixture".into(),
        };
        let result = signing_pairing_step_with_proof(&mut inner, || Ok(false));
        assert_eq!(result.unwrap_err(), "SIGNING_BROKER_UNVERIFIED");
        assert!(matches!(inner.pairing, PairingState::Pending { .. }));
    }

    #[test]
    fn reading_verified_pairing_status_does_not_open_a_new_transport() {
        let mut inner = paired_inner("fixture", true);
        let status = signing_pairing_step_with_proof(&mut inner, || {
            panic!("reading verified pairing status must not contact the broker")
        })
        .unwrap();
        assert_eq!(status.state, "PAIRED");
    }

    #[test]
    fn loaded_pairing_is_not_trusted_until_the_live_broker_proves_it() {
        let mut inner = paired_inner(&"a".repeat(43), false);
        let mut calls = 0;
        assert!(verify_loaded_pairing(&mut inner, |token| {
            calls += 1;
            token == "a".repeat(43)
        }));
        assert_eq!(calls, 1);
        assert!(matches!(
            inner.pairing,
            PairingState::Paired { verified: true, .. }
        ));
        assert!(!inner.repair_stale_pairing);

        assert!(verify_loaded_pairing(&mut inner, |_| {
            panic!("a verified token must not be re-probed on every pump tick")
        }));
    }

    #[test]
    fn stale_well_formed_token_reenters_the_existing_pairing_path() {
        let mut inner = paired_inner(&"a".repeat(43), false);
        assert!(!verify_loaded_pairing(&mut inner, |_| false));
        assert!(matches!(inner.pairing, PairingState::NotPaired));
        assert!(inner.repair_stale_pairing);
    }

    #[test]
    fn old_binary_token_proof_does_not_make_an_updated_executable_current() {
        assert!(!pairing_is_current(true, false));
        assert!(pairing_is_current(true, true));
        assert!(!pairing_is_current(false, true));
    }

    #[test]
    fn paired_record_hash_detects_an_updated_executable_without_exposing_a_token() {
        let current_hash = "2".repeat(64);
        let old = json!({
            "apps": [{
                "appId": APP_ID,
                "displayName": DISPLAY_NAME,
                "binaryPath": "C:\\Program Files\\Key-Vault\\key-vault-desktop.exe",
                "binarySha256": "1".repeat(64),
                "pairedAt": 1,
                "revokedAt": null,
                "persisted": true
            }]
        });
        assert_eq!(pairing_record_matches_hash(&old, &current_hash), Ok(false));

        let current = json!({
            "apps": [{
                "appId": APP_ID,
                "displayName": DISPLAY_NAME,
                "binaryPath": "C:\\Program Files\\Key-Vault\\key-vault-desktop.exe",
                "binarySha256": current_hash,
                "pairedAt": 2,
                "revokedAt": null,
                "persisted": true
            }]
        });
        assert_eq!(
            pairing_record_matches_hash(&current, &"2".repeat(64)),
            Ok(true)
        );
        assert!(!current.to_string().contains("token"));
    }

    #[test]
    fn stale_repair_resumes_its_existing_pending_request_after_restart() {
        let current_hash = "2".repeat(64);
        let pairing_id = "p".repeat(43);
        let pending = vec![json!({
            "pairingId": pairing_id,
            "appId": APP_ID,
            "displayName": DISPLAY_NAME,
            "binaryPath": "C:\\Program Files\\Key-Vault\\key-vault-desktop.exe",
            "binarySha256": current_hash,
            "createdAt": 1,
            "expiresAt": 2
        })];
        assert_eq!(
            pending_pairing_for_hash(&pending, &"2".repeat(64)),
            Ok(Some("p".repeat(43)))
        );
        assert_eq!(
            pending_pairing_for_hash(&pending, &"1".repeat(64)),
            Ok(None)
        );
    }

    #[test]
    fn pairing_status_never_serializes_a_token() {
        let status = PairingStatus {
            state: "PAIRED",
            pairing_id: None,
        };
        let value = serde_json::to_value(status).expect("serialize");
        assert_eq!(value, json!({ "state": "PAIRED" }));
    }

    #[test]
    fn broker_refusal_expired_is_not_a_signer_terminal() {
        let value = json!({ "kind": "key_vault.signing.broker_refusal" });
        assert_eq!(
            validate_terminal(&value),
            Err("SIGNING_TERMINAL_INVALID".into())
        );
    }

    #[test]
    fn public_session_rejects_token_private_key_and_dek() {
        let locked = json!({
            "schema_version": 1,
            "kind": "key_vault.signer_session.locked",
        });
        assert_eq!(validate_signer_session(&locked), Ok(()));
        let locked_with_generation = json!({
            "schema_version": 1,
            "kind": "key_vault.signer_session.locked",
            "unlock_epoch": 2,
            "signer_binding_revision": 2,
        });
        assert_eq!(validate_signer_session(&locked_with_generation), Ok(()));
        let with_token = json!({
            "schema_version": 1,
            "kind": "key_vault.signer_session.locked",
            "token": "should-not-be-here",
        });
        assert_eq!(
            validate_signer_session(&with_token),
            Err("UNKNOWN_OR_MISSING_FIELD".into())
        );
        let with_dek = json!({
            "schema_version": 1,
            "kind": "key_vault.signer_session.unlocked",
            "signer_session_id": "10000000-0000-4000-8000-000000000001",
            "unlock_epoch": 1,
            "signer_binding_revision": 1,
            "signer_binding_sha256": "a".repeat(64),
            "key_id": "device-ed25519",
            "public_key_base64url": data_encoding::BASE64URL_NOPAD.encode(&[7u8; 32]),
            "dek": "no",
        });
        assert_eq!(
            validate_signer_session(&with_dek),
            Err("UNKNOWN_OR_MISSING_FIELD".into())
        );
        for len in [31_usize, 33, 64] {
            let mut bad = with_dek.clone();
            bad.as_object_mut().expect("object").remove("dek");
            bad["public_key_base64url"] =
                json!(data_encoding::BASE64URL_NOPAD.encode(&vec![7u8; len]));
            assert_eq!(
                validate_signer_session(&bad),
                Err("public_key_base64url_INVALID".into())
            );
        }
    }

    #[test]
    fn accepted_kernel_routes_match_code_rei_production_signer() {
        assert!(allowed_route("/v1/maintenance/realm-bootstrap"));
        assert!(allowed_route("/v1/learned-advice/authority/query"));
        assert!(allowed_route("/v1/upstreams/observations"));
        assert!(allowed_route("/v1/upstreams/observations/head"));
        assert!(allowed_route("/v1/board-projection/cursor/query"));
        assert!(allowed_route("/v1/mailbox/pull-work"));
        assert!(allowed_route("/v2/mailbox/pull-work"));
        assert!(allowed_route(
            "/v2/mailbox/10000000-0000-4000-8000-000000000001/respond"
        ));
        assert!(allowed_route(
            "/v1/mailbox/10000000-0000-4000-8000-000000000001/respond"
        ));
        assert!(!allowed_route("/v1/mailbox/pull-work/"));
        assert!(!allowed_route(
            "/v2/mailbox/10000000-0000-4000-8000-000000000001/respond/"
        ));
    }

    // CR-BUG-0170: held to the same list as the Code:Rei adapter host and the broker.
    #[test]
    fn accepted_kernel_routes_match_signing_routes_contract() {
        let contract: Value =
            serde_json::from_str(include_str!("../../signing-routes.json")).expect("contract");
        let concrete =
            |route: &str| route.replace("{uuid}", "10000000-0000-4000-8000-000000000001");
        let list = |key: &str| -> Vec<String> {
            contract[key]
                .as_array()
                .expect("array")
                .iter()
                .map(|route| route.as_str().expect("string").to_string())
                .collect()
        };
        let refused: Vec<String> = list("routes")
            .into_iter()
            .filter(|route| !allowed_route(&concrete(route)))
            .collect();
        assert_eq!(refused, Vec::<String>::new());
        let accepted: Vec<String> = list("rejected")
            .into_iter()
            .filter(|route| allowed_route(&concrete(route)))
            .collect();
        assert_eq!(accepted, Vec::<String>::new());
        let get_routes = list("get_routes");
        let wrong_method: Vec<String> = list("routes")
            .into_iter()
            .filter(|route| {
                let expected = if get_routes.contains(route) { "GET" } else { "POST" };
                signing_method(&concrete(route)) != expected
            })
            .collect();
        assert_eq!(wrong_method, Vec::<String>::new());
    }

    #[test]
    fn a_pairing_the_window_finished_during_prepare_is_kept() {
        let paired = |token: &str, verified| PairingState::Paired { token: token.into(), verified };
        let (old, new) = (paired("old", true), paired("new", true));
        assert!(paired_meanwhile(&PairingState::NotPaired, &new, &PairingState::NotPaired));
        assert!(paired_meanwhile(&old, &new, &paired("old", false)));
        assert!(!paired_meanwhile(&old, &old, &PairingState::NotPaired), "a new broker may not know it");
        assert!(!paired_meanwhile(&PairingState::NotPaired, &new, &new));
        assert!(!paired_meanwhile(&PairingState::NotPaired, &paired("new", false), &PairingState::NotPaired));
    }
}
