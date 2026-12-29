use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::{
    aead, digest, hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{broker, broker_client};

const APP_UNLOCK: &str = "app_unlock";
const SITE_LOGIN: &str = "site_login";
const VAULT_CLI_LIST: &str = "vault_cli_list";
const VAULT_CLI_GET: &str = "vault_cli_get";
const MAIL_ACCOUNT: &str = "mail_account";
const MAIL_PROVISION: &str = "mail_account_provision";
const SERVER_SECRET_INSTALL: &str = "server_secret_install";
const APP_SIGNATURE: &str = "app_signature";
const APP_SIGNATURE_MESSAGE_MAX_BYTES: usize = 4096;
#[cfg(windows)]
use crate::install_ssh_agent::{InstallSignRequest, InstallSigning};
#[cfg(not(windows))]
type InstallSigning = ();
const OPAQUE_MIN: usize = 22;
const OPAQUE_MAX: usize = 43;
static APP_SESSION_STATE: AtomicU64 = AtomicU64::new(0);
static APP_SESSION_CHANGED: tokio::sync::Notify = tokio::sync::Notify::const_new();

#[cfg(any(windows, test))]
pub(crate) fn unlocked_session_generation() -> Option<u64> {
    let state = APP_SESSION_STATE.load(Ordering::SeqCst);
    (state & 1 == 1).then_some(state >> 1)
}

#[cfg(any(windows, test))]
pub(crate) async fn wait_for_session_end(generation: u64) {
    loop {
        let changed = APP_SESSION_CHANGED.notified();
        if unlocked_session_generation() != Some(generation) {
            return;
        }
        changed.await;
    }
}

fn app_session_state_is_current(expected: u64, current: u64) -> bool {
    expected & 1 == 1 && expected == current
}

fn next_app_session_state(current: u64, generation: u64, unlocked: bool) -> Option<u64> {
    if generation > u64::MAX >> 1 || generation <= current >> 1 {
        return None;
    }
    Some((generation << 1) | u64::from(unlocked))
}

fn store_app_session_state(generation: u64, unlocked: bool) -> Result<(), String> {
    if generation > u64::MAX >> 1 {
        return Err("APP_HANDOFF_SESSION_GENERATION_INVALID".into());
    }
    let mut current = APP_SESSION_STATE.load(Ordering::SeqCst);
    loop {
        let Some(next) = next_app_session_state(current, generation, unlocked) else {
            return Ok(());
        };
        match APP_SESSION_STATE.compare_exchange_weak(
            current,
            next,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => {
                APP_SESSION_CHANGED.notify_waiters();
                return Ok(());
            }
            Err(observed) => current = observed,
        }
    }
}

#[tauri::command]
pub fn app_handoff_set_vault_unlocked(unlocked: bool, generation: u64) -> Result<(), String> {
    store_app_session_state(generation, unlocked)
}

#[cfg(test)]
pub(crate) fn unlock_test_session() -> (std::sync::MutexGuard<'static, ()>, u64) {
    static SESSION: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = SESSION.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let generation = (APP_SESSION_STATE.load(Ordering::SeqCst) >> 1) + 1;
    app_handoff_set_vault_unlocked(true, generation).unwrap();
    (guard, generation)
}

/// Body the broker's `/v1/vault/holder-state` takes, from the current session state (not a caller's
/// value): an older generation's report arriving late cannot reopen a vault that was locked since.
fn holder_state_body(state: u64) -> String {
    json!({ "unlocked": state & 1 == 1 }).to_string()
}

/// Tells the broker whether this vault is open now, so `kv status` does not wait for Code:Rei signing
/// to start (over a minute after an update, 12-06 07:54). Called on unlock/lock and every few seconds
/// while open; the broker forgets a report after 30 seconds.
#[tauri::command(async)]
pub fn app_handoff_report_vault_holder() -> Result<(), String> {
    crate::broker_startup::wait_until_ready();
    let token = broker::load_or_create_token()?;
    let body = holder_state_body(APP_SESSION_STATE.load(Ordering::SeqCst));
    broker_client::authenticated_put(broker::broker_port(), &token, "/v1/vault/holder-state", &body)
        .map(|_| ())
        .map_err(|error| error.0)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Grant {
    deliver_url: String,
    deliver_key_b64: String,
    delivery_protocol: Option<u8>,
    execution_token: String,
    expires_at: i64,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn valid_app_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn valid_opaque(value: &str) -> bool {
    (OPAQUE_MIN..=OPAQUE_MAX).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn handoff_path(app_id: &str, handoff_id: &str) -> Result<String, String> {
    if !valid_app_id(app_id) || !valid_opaque(handoff_id) {
        return Err("APP_HANDOFF_ID_INVALID".into());
    }
    Ok(format!("/v1/apps/{app_id}/handoff/{handoff_id}/result"))
}

fn token() -> Result<String, String> {
    broker::load_or_create_token()
}

fn valid_server_install_destination(value: &str) -> bool {
    let Some((user, destination)) = value.split_once('@') else {
        return false;
    };
    let Some((host, path)) = destination.split_once(':') else {
        return false;
    };
    let mut user_bytes = user.bytes();
    let Some(first) = user_bytes.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first == b'_')
        && user.len() <= 32
        && user_bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
        && !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
        && path.starts_with('/')
        && path[1..].split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-'
                })
        })
}

#[tauri::command(async)]
pub fn app_handoff_pending() -> Result<Vec<Value>, String> {
    crate::broker_startup::wait_until_ready();
    let pending =
        broker_client::pending_handoffs(broker::broker_port(), &token()?).map_err(|error| error.0)?;
    let handoffs = pending
        .get("handoffs")
        .and_then(Value::as_array)
        .ok_or_else(|| "APP_HANDOFF_PENDING_INVALID".to_string())?;
    accepted_handoffs(handoffs, now_ms())
}

/// The broker holds at most this many requests over all apps (store.ts MAX_TOTAL_PENDING_HANDOFFS).
const MAX_PENDING_HANDOFFS: usize = 15;

/// Requests past the limit wait for the next look instead of hiding the ones before them.
fn accepted_handoffs(handoffs: &[Value], now: i64) -> Result<Vec<Value>, String> {
    let mut accepted = Vec::new();
    for handoff in handoffs.iter().take(MAX_PENDING_HANDOFFS) {
        if !handoff.is_object() {
            return Err("APP_HANDOFF_PENDING_INVALID".into());
        }
        if accepts_pending(handoff, now) {
            accepted.push(handoff.clone());
        }
    }
    Ok(accepted)
}

#[tauri::command(async)]
pub fn app_handoff_install_host_keys(handoff_id: String, migrate: bool) -> Result<Value, String> {
    if !valid_opaque(&handoff_id) {
        return Err("APP_HANDOFF_SERVER_SECRET_INVALID".into());
    }
    let session = APP_SESSION_STATE.load(Ordering::SeqCst);
    if session & 1 == 0 {
        return Err("APP_HANDOFF_VAULT_LOCKED".into());
    }
    let body = broker_client::authenticated_install_host_keys(
        broker::broker_port(),
        &token()?,
        &handoff_id,
        migrate,
    )
    .map_err(|error| error.0)?;
    if APP_SESSION_STATE.load(Ordering::SeqCst) != session {
        return Err("APP_HANDOFF_VAULT_LOCKED".into());
    }
    serde_json::from_str(&body).map_err(|_| "APP_HANDOFF_SERVER_SECRET_INVALID".into())
}

/// Pending requests handled by the desktop UI. Provisioning always needs a human selection.
fn accepts_pending(handoff: &Value, now: i64) -> bool {
    let Some(object) = handoff.as_object() else {
        return false;
    };
    let purpose = object.get("purpose").and_then(Value::as_str).unwrap_or("");
    if purpose != APP_UNLOCK
        && purpose != SITE_LOGIN
        && purpose != MAIL_ACCOUNT
        && purpose != MAIL_PROVISION
        && purpose != SERVER_SECRET_INSTALL
        && purpose != VAULT_CLI_LIST
        && purpose != VAULT_CLI_GET
        && purpose != APP_SIGNATURE
    {
        return false;
    }
    let text = |key: &str| object.get(key).and_then(Value::as_str).unwrap_or("");
    let matcher = object.get("match").and_then(Value::as_object);
    let match_text = |key: &str| {
        matcher
            .and_then(|value| value.get(key))
            .and_then(Value::as_str)
            .unwrap_or("")
    };
    let hosts: Vec<&str> = matcher
        .and_then(|value| value.get("hosts"))
        .and_then(Value::as_array)
        .map(|values| values.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let profile_hint = match_text("profileHint");
    let email = match_text("email");
    let request_id = text("requestId");
    let expires_at = object.get("expiresAt").and_then(Value::as_i64).unwrap_or(0);
    let target_valid = if purpose == SERVER_SECRET_INSTALL {
        matcher.is_some()
            && match_text("profileHint").len() <= 512
            && object
                .get("target")
                .and_then(Value::as_object)
                .is_some_and(|target| {
                    target.len() == 1
                        && target
                            .get("dest")
                            .and_then(Value::as_str)
                            .is_some_and(valid_server_install_destination)
                })
    } else {
        !object.contains_key("target")
    };
    let message_valid = match (purpose, object.get("message")) {
        (APP_SIGNATURE, Some(Value::String(message))) => {
            !message.is_empty() && message.len() <= APP_SIGNATURE_MESSAGE_MAX_BYTES
        }
        (APP_SIGNATURE, _) => false,
        (_, message) => message.is_none(),
    };
    valid_app_id(text("appId"))
        && message_valid
        && valid_opaque(text("handoffId"))
        && !request_id.is_empty()
        && request_id.len() <= 128
        && !(purpose == APP_UNLOCK && profile_hint.trim().is_empty())
        && profile_hint.len() <= 512
        && !(purpose == SITE_LOGIN && hosts.is_empty())
        && !(purpose == MAIL_ACCOUNT
            && email.trim().is_empty()
            && hosts.iter().all(|host| host.trim().is_empty()))
        && !(purpose == MAIL_PROVISION && email.trim().is_empty())
        && email.len() <= 512
        && target_valid
        && expires_at > now
        && object
            .get("appIdentity")
            .map_or(true, |identity| identity.is_null() || identity.is_object())
}

#[tauri::command(async)]
pub fn app_handoff_report_candidates(
    app_id: String,
    handoff_id: String,
    candidate_count: u32,
) -> Result<(), String> {
    crate::broker_startup::wait_until_ready();
    let path = handoff_path(&app_id, &handoff_id)?;
    let body = json!({ "status": "seen", "candidateCount": candidate_count }).to_string();
    broker_client::authenticated_post(broker::broker_port(), &token()?, &path, &body)
        .map_err(|error| error.0)?;
    Ok(())
}

fn deny_handoff(port: u16, token: &str, app_id: &str, handoff_id: &str) -> Result<(), String> {
    let path = handoff_path(app_id, handoff_id)?;
    broker_client::authenticated_post(port, token, &path, r#"{"status":"denied"}"#)
        .map_err(|error| error.0)?;
    Ok(())
}

/// Tells the broker that the person closed a request without approving it.
#[tauri::command(async)]
pub fn app_handoff_deny(app_id: String, handoff_id: String) -> Result<(), String> {
    crate::broker_startup::wait_until_ready();
    deny_handoff(broker::broker_port(), &token()?, &app_id, &handoff_id)
}

fn deliver_url(value: &str) -> Result<url::Url, String> {
    let parsed = url::Url::parse(value).map_err(|_| "APP_HANDOFF_DELIVER_URL_INVALID")?;
    if parsed.scheme() != "http"
        || parsed.host_str() != Some("127.0.0.1")
        || parsed.port().is_none()
        || parsed.username() != ""
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.path() != "/v1/keyvault/deliver"
    {
        return Err("APP_HANDOFF_DELIVER_URL_INVALID".into());
    }
    Ok(parsed)
}

fn result_body(status: &str, execution_token: &str, error_code: Option<&str>) -> String {
    match error_code {
        Some(code) => {
            json!({ "status": status, "executionToken": execution_token, "errorCode": code })
                .to_string()
        }
        None => json!({ "status": status, "executionToken": execution_token }).to_string(),
    }
}

fn result_report_failure_code(error: &str) -> String {
    let status = error.split_whitespace().find_map(|part| {
        part.parse::<u16>()
            .ok()
            .filter(|value| (400..600).contains(value))
    });
    match status {
        Some(value) => format!("APP_HANDOFF_RESULT_REPORT_HTTP_{value}"),
        None => "APP_HANDOFF_RESULT_REPORT_FAILED".into(),
    }
}

fn report_failed(port: u16, token: &str, path: &str, execution_token: &str, error_code: &str) {
    let body = result_body("failed", execution_token, Some(error_code));
    let _ = broker_client::authenticated_post(port, token, path, &body);
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MailProvision {
    api_key: String,
    server_name: Option<String>,
    site_origin: String,
}

impl MailProvision {
    fn attach_to(
        self,
        payload: &mut Value,
        pending: &Value,
        app_id: &str,
        handoff_id: &str,
        request_id: &str,
    ) -> Result<(), String> {
        if !pending["handoffs"].as_array().is_some_and(|requests| {
            requests.iter().any(|request| {
                accepts_pending(request, now_ms())
                    && request["appId"] == app_id
                    && request["purpose"] == MAIL_PROVISION
                    && request["requestId"] == request_id
                    && request["handoffId"] == handoff_id
            })
        }) {
            return Err("APP_HANDOFF_PROVISION_INVALID".into());
        }
        payload["api"] = json!({ "apiKey": self.api_key });
        if let Some(name) = self.server_name.filter(|name| !name.is_empty()) {
            payload["api"]["serverName"] = json!(name);
        }
        payload["siteOrigin"] = json!(self.site_origin);
        Ok(())
    }
}

/// A signature the desktop UI made after the person approved the text.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppSignature {
    algorithm: String,
    public_key: String,
    signed_at: i64,
    message_sha256: String,
    value: String,
}

impl AppSignature {
    fn into_payload(self) -> Result<Value, String> {
        let bytes = |text: &str, length: usize| {
            data_encoding::BASE64URL_NOPAD
                .decode(text.as_bytes())
                .is_ok_and(|decoded| decoded.len() == length)
        };
        if self.algorithm != "Ed25519"
            || !bytes(&self.public_key, 32)
            || !bytes(&self.value, 64)
            || self.signed_at <= 0
        {
            return Err("APP_HANDOFF_SIGNATURE_INVALID".into());
        }
        Ok(json!({
            "purpose": APP_SIGNATURE,
            "signature": {
                "algorithm": self.algorithm,
                "publicKey": self.public_key,
                "signedAt": self.signed_at,
                "messageSha256": self.message_sha256,
                "value": self.value,
            }
        }))
    }
}

/// Signatures go only to signature requests, for the text the broker holds. Credentials never go to one.
fn signature_matches_request(payload: &Value, request: &Value) -> bool {
    let signs = payload["purpose"] == APP_SIGNATURE;
    if signs != (request["purpose"] == APP_SIGNATURE) {
        return false;
    }
    !signs
        || request["message"].as_str().is_some_and(|message| {
            payload["signature"]["messageSha256"]
                == data_encoding::HEXLOWER
                    .encode(digest::digest(&digest::SHA256, message.as_bytes()).as_ref())
        })
}

#[tauri::command]
pub async fn app_handoff_deliver(
    app_id: String,
    handoff_id: String,
    request_id: String,
    username: Option<String>,
    password: Option<String>,
    target: Option<Value>,
    secret: Option<Value>,
    provision: Option<MailProvision>,
    signature: Option<AppSignature>,
) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        app_handoff_deliver_sync(
            broker::broker_port(),
            app_id,
            handoff_id,
            request_id,
            username,
            password,
            target,
            secret,
            provision,
            signature,
            None,
        )
    })
    .await
    .map_err(|_| "APP_HANDOFF_TASK_FAILED".to_string())?
}

#[cfg(windows)]
#[tauri::command]
pub(crate) async fn app_handoff_deliver_dedicated(
    app_id: String,
    handoff_id: String,
    request_id: String,
    target: Value,
    secret: Value,
    public_key: String,
    signer: tauri::ipc::Channel<InstallSignRequest>,
) -> Result<Value, String> {
    let signing = crate::install_ssh_agent::renderer_signer(public_key, signer);
    tauri::async_runtime::spawn_blocking(move || {
        app_handoff_deliver_sync(
            broker::broker_port(), app_id, handoff_id, request_id, None, None,
            Some(target), Some(secret), None, None, Some(signing),
        )
    })
    .await
    .map_err(|_| "APP_HANDOFF_TASK_FAILED".to_string())?
}

// The real Tauri command uses the resident broker::broker_port() (default 7341); only tests pass an isolated
// port to the same delivery code.
fn app_handoff_deliver_sync(
    port: u16,
    app_id: String,
    handoff_id: String,
    request_id: String,
    username: Option<String>,
    password: Option<String>,
    target: Option<Value>,
    secret: Option<Value>,
    provision: Option<MailProvision>,
    signature: Option<AppSignature>,
    install_signing: Option<InstallSigning>,
) -> Result<Value, String> {
    let server_install = target.is_some() || secret.is_some();
    let payload = match signature {
        Some(signature) => {
            if server_install || username.is_some() || password.is_some() || provision.is_some() {
                return Err("APP_HANDOFF_SIGNATURE_INVALID".into());
            }
            signature.into_payload()?
        }
        None => delivery_payload(username, password, target, secret).map_err(|_| {
            if server_install {
                "APP_HANDOFF_SERVER_SECRET_INVALID"
            } else {
                "APP_HANDOFF_CREDENTIAL_INVALID"
            }
        })?,
    };
    if request_id.trim().is_empty() || request_id.len() > 128 {
        return Err(if server_install {
            "APP_HANDOFF_SERVER_SECRET_INVALID"
        } else {
            "APP_HANDOFF_CREDENTIAL_INVALID"
        }
        .into());
    }
    let session_snapshot = APP_SESSION_STATE.load(Ordering::SeqCst);
    if session_snapshot & 1 == 0 {
        return Err("APP_HANDOFF_VAULT_LOCKED".into());
    }
    deliver_app_handoff_inner(
        port,
        &token()?,
        app_id,
        handoff_id,
        request_id,
        payload,
        provision,
        session_snapshot,
        install_signing,
    )
}

fn delivery_payload(
    username: Option<String>,
    password: Option<String>,
    target: Option<Value>,
    secret: Option<Value>,
) -> Result<Value, String> {
    match (username, password, target, secret) {
        (Some(username), Some(password), None, None) if !password.is_empty() => Ok(json!({
            "credential": { "username": username, "password": password, "totpSeed": Value::Null },
            "siteOrigin": ""
        })),
        (None, None, Some(target), Some(secret)) => {
            target
                .as_object()
                .filter(|object| {
                    object.len() == 1
                        || (object.len() == 3
                            && object.get("hostKeyVersion").and_then(Value::as_u64) == Some(1)
                            && object
                                .get("hostPublicKey")
                                .and_then(Value::as_str)
                                .is_some_and(|key| {
                                    !key.is_empty()
                                        && key.len() <= 4096
                                        && !key.contains(['\r', '\n'])
                                }))
                })
                .and_then(|object| object.get("dest"))
                .and_then(Value::as_str)
                .filter(|value| valid_server_install_destination(value))
                .ok_or_else(|| "APP_HANDOFF_SERVER_SECRET_INVALID".to_string())?;
            let value = secret
                .as_object()
                .filter(|object| object.len() == 1)
                .and_then(|object| object.get("value"))
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| "APP_HANDOFF_SERVER_SECRET_INVALID".to_string())?;
            Ok(json!({
                "purpose": SERVER_SECRET_INSTALL,
                "target": target,
                "secret": { "value": value }
            }))
        }
        _ => Err("APP_HANDOFF_DELIVERY_INVALID".into()),
    }
}

fn deliver_app_handoff_inner(
    port: u16,
    token: &str,
    app_id: String,
    handoff_id: String,
    request_id: String,
    mut payload: Value,
    provision: Option<MailProvision>,
    session_snapshot: u64,
    install_signing: Option<InstallSigning>,
) -> Result<Value, String> {
    let path = handoff_path(&app_id, &handoff_id)?;
    let pending = broker_client::pending_handoffs(port, token).map_err(|error| error.0)?;
    let request = pending["handoffs"]
        .as_array()
        .and_then(|requests| {
            requests.iter().find(|request| {
                request["appId"] == app_id
                    && request["handoffId"] == handoff_id
                    && request["requestId"] == request_id
            })
        })
        .ok_or_else(|| "APP_HANDOFF_REQUEST_NOT_PENDING".to_string())?;
    if !signature_matches_request(&payload, request) {
        return Err("APP_HANDOFF_PURPOSE_MISMATCH".into());
    }
    let pinned_install = request["hostKeyVersion"].as_u64() == Some(1);
    if payload["purpose"] == SERVER_SECRET_INSTALL
        && (payload["target"]["dest"] != request["target"]["dest"]
            || pinned_install != (payload["target"]["hostKeyVersion"].as_u64() == Some(1)))
    {
        return Err("APP_HANDOFF_SERVER_SECRET_INVALID".into());
    }
    // Without protocol 2 the app would receive the ID and the password unencrypted. Ending the request here
    // also keeps an automatic delivery from being tried again on every poll.
    if request.get("deliveryProtocol").and_then(Value::as_u64) != Some(2) {
        let _ = broker_client::authenticated_post(port, token, &path, r#"{"status":"denied"}"#);
        return Err("APP_HANDOFF_DELIVERY_PROTOCOL_INVALID".into());
    }
    if let Some(provision) = provision {
        if payload.get("credential").is_none()
            || provision.api_key.trim().is_empty()
        {
            return Err("APP_HANDOFF_PROVISION_INVALID".into());
        }
        // Bind API material to the broker's authenticated pending purpose before granting delivery.
        provision.attach_to(&mut payload, &pending, &app_id, &handoff_id, &request_id)?;
    }
    let approval = json!({ "status": "approve", "deliveryProtocol": 2 });
    let approve = broker_client::authenticated_post(port, token, &path, &approval.to_string())
        .map_err(|error| error.0)?;
    let grant: Grant =
        serde_json::from_str(&approve).map_err(|_| "APP_HANDOFF_GRANT_INVALID".to_string())?;
    if !valid_opaque(&grant.execution_token) || grant.expires_at <= now_ms() {
        return Err("APP_HANDOFF_GRANT_INVALID".into());
    }
    if grant.delivery_protocol != Some(2) {
        report_failed(port, token, &path, &grant.execution_token, "INTERNAL_ERROR");
        return Err("APP_HANDOFF_DELIVERY_PROTOCOL_INVALID".into());
    }
    // Locking can happen while the broker approval call is waiting. Do not let
    // the already-authorized response turn into a credential delivery afterward.
    if !app_session_state_is_current(session_snapshot, APP_SESSION_STATE.load(Ordering::SeqCst)) {
        report_failed(port, token, &path, &grant.execution_token, "LOCKED");
        return Err("APP_HANDOFF_VAULT_LOCKED".into());
    }
    // Once granted, every early return tells the broker, or the app waits until the grant expires.
    let fail = |error: String| {
        report_failed(port, token, &path, &grant.execution_token, "INTERNAL_ERROR");
        error
    };
    let url = deliver_url(&grant.deliver_url).map_err(fail)?;
    let encoded_key = Zeroizing::new(grant.deliver_key_b64);
    let deliver_key = data_encoding::BASE64URL_NOPAD
        .decode(encoded_key.as_bytes())
        .map(Zeroizing::new)
        .ok()
        .filter(|key| key.len() == 32)
        .ok_or_else(|| fail("APP_HANDOFF_GRANT_INVALID".into()))?;
    #[cfg(not(windows))]
    if install_signing.is_some() {
        return Err("APP_HANDOFF_SERVER_SECRET_INVALID".into());
    }
    #[cfg(windows)]
    let install_agent = if let Some(signing) = install_signing {
        let agent = (|| {
            if !pinned_install || app_id != "code-rei-server-install"
                || payload["purpose"] != SERVER_SECRET_INSTALL
            {
                return None;
            }
            let (user, _) = payload["target"]["dest"].as_str()?.split_once('@')?;
            let (_, encoded_host) = payload["target"]["hostPublicKey"].as_str()?.split_once(' ')?;
            let host = data_encoding::BASE64.decode(encoded_host.as_bytes()).ok()?;
            let expires = grant.expires_at.min(request["expiresAt"].as_i64()?);
            let remaining = u64::try_from(expires.checked_sub(now_ms())?).ok()?;
            if remaining == 0 {
                return None;
            }
            crate::install_ssh_agent::InstallSshAgent::start(
                signing,
                host,
                user.into(),
                session_snapshot >> 1,
                std::time::Instant::now().checked_add(Duration::from_millis(remaining))?,
            ).ok()
        })();
        let Some(agent) = agent else {
            report_failed(port, token, &path, &grant.execution_token, "INTERNAL_ERROR");
            return Err("APP_HANDOFF_SERVER_SECRET_INVALID".into());
        };
        payload["target"]["dedicatedKey"] = json!({
            "nonce": agent.nonce(),
            "publicKey": agent.public_key(),
        });
        Some(agent)
    } else {
        None
    };
    let body = Zeroizing::new(delivery_body(&request_id, &handoff_id, payload).map_err(fail)?);
    let timestamp = now_ms();
    if !app_session_state_is_current(session_snapshot, APP_SESSION_STATE.load(Ordering::SeqCst)) {
        report_failed(port, token, &path, &grant.execution_token, "LOCKED");
        return Err("APP_HANDOFF_VAULT_LOCKED".into());
    }
    let binding = DeliveryBinding {
        app_id: &app_id,
        handoff_id: &handoff_id,
        request_id: &request_id,
    };
    #[cfg(windows)]
    let timeout = if install_agent.is_some() {
        Duration::from_millis(grant.expires_at.saturating_sub(timestamp).max(0) as u64)
            .saturating_add(Duration::from_secs(2))
    } else {
        Duration::from_secs(5)
    };
    #[cfg(not(windows))]
    let timeout = Duration::from_secs(5);
    let sent = post_protected_delivery(&url, &binding, timestamp, &deliver_key, &body, timeout);
    let accepted = match sent {
        Ok(accepted) => accepted,
        Err(()) => {
            report_failed(
                port,
                token,
                &path,
                &grant.execution_token,
                "DELIVER_UNREACHABLE",
            );
            return Err("APP_HANDOFF_DELIVER_UNREACHABLE".into());
        }
    };
    if !accepted {
        report_failed(
            port,
            token,
            &path,
            &grant.execution_token,
            "DELIVER_REJECTED",
        );
        if pinned_install {
            let result_path = format!("/v1/server-install/{handoff_id}/result");
            if let Ok(body) = broker_client::authenticated_get(port, token, &result_path) {
                if let Ok(result) = serde_json::from_str::<Value>(&body) {
                    match result["code"].as_str() {
                        Some(
                            code @ ("HOST_KEY_CHANGED"
                            | "HOST_KEY_UNKNOWN"
                            | "HOST_KEY_REQUIRED"
                            | "SSH_AUTH_FAILED"
                            | "SSH_UNREACHABLE"
                            | "SSH_IDENTITY_NOT_CONFIGURED"),
                        ) => return Err(code.into()),
                        _ => {}
                    }
                }
            }
        }
        return Err("APP_HANDOFF_DELIVER_REJECTED".into());
    }
    broker_client::authenticated_post(
        port,
        token,
        &path,
        &result_body("delivered", &grant.execution_token, None),
    )
    .map_err(|error| result_report_failure_code(&error.0))?;
    Ok(json!({ "ok": true }))
}

fn delivery_body(request_id: &str, handoff_id: &str, payload: Value) -> Result<String, String> {
    let Value::Object(mut body) = payload else {
        return Err("APP_HANDOFF_DELIVERY_BODY_INVALID".to_string());
    };
    body.insert("requestId".into(), json!(request_id));
    body.insert("handoffId".into(), json!(handoff_id));
    Ok(Value::Object(body).to_string())
}

const PROTECTED_DELIVERY_PROTOCOL: &str = "key-vault/app-delivery/v2";

struct DeliveryBinding<'a> {
    app_id: &'a str,
    request_id: &'a str,
    handoff_id: &'a str,
}

impl DeliveryBinding<'_> {
    fn authenticated_data(&self, delivery_id: &str, timestamp: i64) -> String {
        json!([
            PROTECTED_DELIVERY_PROTOCOL,
            2,
            self.app_id,
            self.request_id,
            self.handoff_id,
            delivery_id,
            timestamp,
        ])
        .to_string()
    }
}

fn delivery_subkey(key: &[u8], purpose: &[u8]) -> Result<Zeroizing<[u8; 32]>, ()> {
    struct KeyLength;
    impl hkdf::KeyType for KeyLength {
        fn len(&self) -> usize {
            32
        }
    }
    if key.len() != 32 {
        return Err(());
    }
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, PROTECTED_DELIVERY_PROTOCOL.as_bytes());
    let prk = salt.extract(key);
    let info = [purpose];
    let mut subkey = Zeroizing::new([0; 32]);
    prk.expand(&info, KeyLength)
        .and_then(|output| output.fill(&mut *subkey))
        .map_err(|_| ())?;
    Ok(subkey)
}

fn seal_protected_delivery(
    key: &[u8],
    binding: &DeliveryBinding<'_>,
    body: &str,
    timestamp: i64,
    delivery_id: &str,
    nonce: [u8; 12],
) -> Result<Value, ()> {
    let subkey = delivery_subkey(key, b"body")?;
    let cipher =
        aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &*subkey).map_err(|_| ())?);
    let mut ciphertext = Zeroizing::new(body.as_bytes().to_vec());
    cipher
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(
                binding
                    .authenticated_data(delivery_id, timestamp)
                    .as_bytes(),
            ),
            &mut *ciphertext,
        )
        .map_err(|_| ())?;
    Ok(json!({
        "version": 2,
        "deliveryId": delivery_id,
        "timestamp": timestamp,
        "nonce": data_encoding::BASE64URL_NOPAD.encode(&nonce),
        "ciphertext": data_encoding::BASE64URL_NOPAD.encode(ciphertext.as_slice()),
    }))
}

fn verify_protected_receipt(
    key: &[u8],
    binding: &DeliveryBinding<'_>,
    delivery: &Value,
    receipt: &Value,
) -> bool {
    if receipt["version"] != 2
        || receipt["deliveryId"] != delivery["deliveryId"]
        || receipt["timestamp"] != delivery["timestamp"]
    {
        return false;
    }
    let (Some(delivery_id), Some(timestamp), Some(proof)) = (
        delivery["deliveryId"].as_str(),
        delivery["timestamp"].as_i64(),
        receipt["proof"].as_str(),
    ) else {
        return false;
    };
    let Ok(proof) = data_encoding::BASE64URL_NOPAD.decode(proof.as_bytes()) else {
        return false;
    };
    let Ok(subkey) = delivery_subkey(key, b"receipt") else {
        return false;
    };
    let serialized = json!([delivery["nonce"], delivery["ciphertext"]]).to_string();
    let digest = ring::digest::digest(&ring::digest::SHA256, serialized.as_bytes());
    let mut material = binding
        .authenticated_data(delivery_id, timestamp)
        .into_bytes();
    material.extend_from_slice(digest.as_ref());
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, &*subkey),
        &material,
        &proof,
    )
    .is_ok()
}

fn delivery_request(url: &url::Url, app_id: &str, handoff_id: &str) -> ureq::Request {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(5))
        .try_proxy_from_env(false)
        .redirects(0)
        .build()
        .post(url.as_str())
        .set("Content-Type", "application/json")
        .set("X-KV-App", app_id)
        .set("X-KV-Handoff", handoff_id)
}

fn post_protected_delivery(
    url: &url::Url,
    binding: &DeliveryBinding<'_>,
    timestamp: i64,
    key: &[u8],
    body: &str,
    timeout: Duration,
) -> Result<bool, ()> {
    let random = SystemRandom::new();
    let mut nonce = [0; 12];
    random.fill(&mut nonce).map_err(|_| ())?;
    let mut id = [0; 16];
    random.fill(&mut id).map_err(|_| ())?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let id = data_encoding::HEXLOWER.encode(&id);
    let id = format!(
        "{}-{}-{}-{}-{}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    );
    let delivery = seal_protected_delivery(key, binding, body, timestamp, &id, nonce)?;
    let response = delivery_request(url, binding.app_id, binding.handoff_id)
        .timeout(timeout)
        .set("X-KV-Request", binding.request_id)
        .set("X-KV-Delivery-Protocol", "2")
        .send_string(&delivery.to_string());
    match response {
        Ok(response) if (200..300).contains(&response.status()) => Ok(response
            .into_json::<Value>()
            .ok()
            .is_some_and(|receipt| verify_protected_receipt(key, binding, &delivery, &receipt))),
        Ok(_) => Ok(false),
        Err(_) => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::thread;

    #[test]
    fn protected_delivery_matches_the_node_receiver() {
        let key = [7; 32];
        let binding = DeliveryBinding {
            app_id: "key-vault-cli",
            request_id: "request",
            handoff_id: "handoff",
        };
        let nonce: [u8; 12] = data_encoding::BASE64URL_NOPAD
            .decode(b"YlYg1DKRz24PHLvo")
            .unwrap()
            .try_into()
            .unwrap();
        let delivery = seal_protected_delivery(
            &key,
            &binding,
            "{}",
            1_800_000_000_000,
            "2f90c1cc-dc7a-49a4-aa59-c4d725c6eec1",
            nonce,
        )
        .unwrap();
        assert_eq!(delivery["ciphertext"], "XvgyHhztA1Wegp3Fnb1BG2CW");
        let receipt = json!({
            "version": 2,
            "deliveryId": delivery["deliveryId"],
            "timestamp": delivery["timestamp"],
            "proof": "VG73PwtoXgWVv3CKCuM50-smEaSe0UkXuYKL2Wg7TKM",
        });
        assert!(verify_protected_receipt(
            &key, &binding, &delivery, &receipt
        ));
        assert!(!verify_protected_receipt(
            &[8; 32], &binding, &delivery, &receipt
        ));
        assert!(!verify_protected_receipt(
            &key,
            &binding,
            &delivery,
            &json!({"accepted": true})
        ));
    }

    #[test]
    fn protected_ciphertext_is_bound_to_request_and_handoff() {
        let key = [7; 32];
        let binding = DeliveryBinding {
            app_id: "key-vault-cli",
            request_id: "request",
            handoff_id: "handoff",
        };
        let delivery_id = "2f90c1cc-dc7a-49a4-aa59-c4d725c6eec1";
        let timestamp = 1_800_000_000_000;
        let nonce = [5; 12];
        let envelope =
            seal_protected_delivery(&key, &binding, "payload", timestamp, delivery_id, nonce)
                .unwrap();
        let subkey = delivery_subkey(&key, b"body").unwrap();
        let cipher = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &*subkey).unwrap(),
        );
        let decrypt = |request_id, handoff_id| {
            let mut bytes = data_encoding::BASE64URL_NOPAD
                .decode(envelope["ciphertext"].as_str().unwrap().as_bytes())
                .unwrap();
            let aad = DeliveryBinding { app_id: binding.app_id, request_id, handoff_id }
                .authenticated_data(delivery_id, timestamp);
            cipher
                .open_in_place(
                    aead::Nonce::assume_unique_for_key(nonce),
                    aead::Aad::from(aad.as_bytes()),
                    &mut bytes,
                )
                .map(|body| body.to_vec())
        };
        assert_eq!(decrypt("request", "handoff").unwrap(), b"payload");
        assert!(decrypt("other-request", "handoff").is_err());
        assert!(decrypt("request", "other-handoff").is_err());
    }

    #[test]
    fn holder_state_body_follows_the_current_session_state_only() {
        // An odd state is an unlocked generation, an even one a locked generation (store_app_session_state).
        assert_eq!(holder_state_body((7 << 1) | 1), r#"{"unlocked":true}"#);
        assert_eq!(holder_state_body(8 << 1), r#"{"unlocked":false}"#);
        assert_eq!(holder_state_body(0), r#"{"unlocked":false}"#);
    }

    #[test]
    fn only_exact_ids_and_loopback_delivery_route_are_accepted() {
        assert!(valid_app_id("mail-thunder"));
        assert!(!valid_app_id("Mail-Thunder"));
        assert!(valid_opaque(&"a".repeat(43)));
        assert!(!valid_opaque("../other"));
        assert!(deliver_url("http://127.0.0.1:43123/v1/keyvault/deliver").is_ok());
        assert!(deliver_url("http://localhost:43123/v1/keyvault/deliver").is_err());
        assert!(deliver_url("http://127.0.0.1:43123/v1/keyvault/deliver?x=1").is_err());
    }

    #[test]
    fn result_report_failures_use_a_stable_code_without_native_details() {
        assert_eq!(
            result_report_failure_code("/v1/apps/mail-thunder/handoff/id が 401 で返りました"),
            "APP_HANDOFF_RESULT_REPORT_HTTP_401"
        );
        assert_eq!(
            result_report_failure_code("broker response proof is missing"),
            "APP_HANDOFF_RESULT_REPORT_FAILED"
        );
    }

    #[test]
    fn delivery_requires_the_same_unlocked_session_generation_after_approval() {
        let unlocked_generation_7 = 15;
        let locked_generation_7 = 14;
        let unlocked_generation_8 = 17;
        assert!(app_session_state_is_current(
            unlocked_generation_7,
            unlocked_generation_7
        ));
        assert!(!app_session_state_is_current(
            unlocked_generation_7,
            locked_generation_7
        ));
        assert!(!app_session_state_is_current(
            unlocked_generation_7,
            unlocked_generation_8
        ));
        assert!(!app_session_state_is_current(
            locked_generation_7,
            locked_generation_7
        ));
    }

    #[test]
    fn late_session_state_updates_cannot_resurrect_an_older_unlock() {
        let current_locked_generation_8 = 16;
        assert_eq!(
            next_app_session_state(current_locked_generation_8, 7, true),
            None
        );
        assert_eq!(
            next_app_session_state(current_locked_generation_8, 8, true),
            None
        );
        assert_eq!(
            next_app_session_state(current_locked_generation_8, 9, true),
            Some(19)
        );
    }

    fn pending(purpose: &str, matcher: Value) -> Value {
        json!({
            "handoffId": "a".repeat(43),
            "appId": "mail-thunder",
            "displayName": "Mail-Thunder",
            "requestId": "request-1",
            "purpose": purpose,
            "match": matcher,
            "appIdentity": {},
            "expiresAt": now_ms() + 60_000,
        })
    }

    fn test_destination(host: &str, path: &str) -> String {
        format!("{}{}{host}:{path}", "fixture-user", char::from(0x40))
    }

    #[test]
    fn any_paired_app_may_ask_for_mail_provision_with_an_address() {
        let now = now_ms();
        let mut request = pending(
            "mail_account_provision",
            json!({ "email": format!("box{}example.test", char::from(0x40)), "hosts": ["api.xserver.ne.jp", "example.test"] }),
        );
        assert!(accepts_pending(&request, now));
        request["appId"] = json!("another-app");
        assert!(accepts_pending(&request, now));
        request["match"]["email"] = json!("");
        assert!(!accepts_pending(&request, now));
    }

    #[test]
    fn cli_handoffs_reach_the_desktop_renderer() {
        let now = now_ms();
        for purpose in [VAULT_CLI_LIST, VAULT_CLI_GET] {
            let mut request = pending(purpose, json!({ "email": "", "hosts": [], "profileHint": "Example" }));
            request["appId"] = json!("key-vault-cli");
            if purpose == VAULT_CLI_GET { request["match"]["fieldHints"] = json!(["password"]); }
            assert!(accepts_pending(&request, now));
        }
    }

    #[test]
    fn an_app_that_cannot_receive_an_encrypted_delivery_gets_nothing() {
        check_mail_delivery("legacy", Some("APP_HANDOFF_DELIVERY_PROTOCOL_INVALID"));
    }

    #[test]
    fn protected_mail_delivery_requires_a_valid_receipt_from_the_node_receiver() {
        check_mail_delivery("protected", None);
        check_mail_delivery("invalid-receipt", Some("APP_HANDOFF_DELIVER_REJECTED"));
    }

    #[test]
    fn protected_registration_refuses_approval_without_a_delivery_version() {
        check_mail_delivery(
            "omitted-version",
            Some("APP_HANDOFF_DELIVERY_PROTOCOL_INVALID"),
        );
    }

    fn check_mail_delivery(mode: &str, expected_error: Option<&str>) {
        use std::io::{BufRead, BufReader};

        // The child runs the shipping UI selection functions, the HTTP broker and a receiver that returns a receipt MAC.
        // Its pipe transfers the same command arguments as IPC, without opening a WebView or a real vault.
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut child = Command::new("node")
            .current_dir(root)
            .args(["--import", "tsx", "test/mail-provision-desktop-fixture.ts", mode])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start isolated desktop handoff fixture");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let fixture: Value =
            serde_json::from_str(&line).expect("fixture prepared a current selection");
        let command = &fixture["command"];
        let (_guard, generation) = unlock_test_session();
        let session = APP_SESSION_STATE.load(Ordering::SeqCst);
        let payload = delivery_payload(
            Some(command["username"].as_str().unwrap().to_owned()),
            Some(command["password"].as_str().unwrap().to_owned()),
            None,
            None,
        )
        .unwrap();
        let port = u16::try_from(fixture["port"].as_u64().unwrap()).unwrap();
        let token = fixture["token"].as_str().unwrap();
        let app_id = command["appId"].as_str().unwrap();
        let handoff_id = command["handoffId"].as_str().unwrap();
        let delivered = if mode == "omitted-version" {
            let path = handoff_path(app_id, handoff_id).unwrap();
            // Send the approval used when a pending response does not advertise a version.
            broker_client::authenticated_post(port, token, &path, r#"{"status":"approve"}"#)
                .map(|_| Value::Null)
                .map_err(|error| error.0)
        } else {
            deliver_app_handoff_inner(
                port,
                token,
                app_id.to_owned(),
                handoff_id.to_owned(),
                command["requestId"].as_str().unwrap().to_owned(),
                payload,
                Some(serde_json::from_value(command["provision"].clone()).unwrap()),
                session,
                None,
            )
        };
        app_handoff_set_vault_unlocked(false, generation + 1).unwrap();
        drop(child.stdin.take());
        let checked = child.wait().expect("wait for receiver assertions");
        assert_eq!(delivered.err().as_deref(), expected_error);
        assert!(
            checked.success(),
            "receiver did not accept exactly the contracted fields"
        );
    }

    #[test]
    fn signature_requests_are_accepted_only_with_their_text() {
        let now = now_ms();
        let mut request = pending(APP_SIGNATURE, json!({ "email": "", "hosts": [] }));
        assert!(!accepts_pending(&request, now));
        request["message"] = json!("a".repeat(APP_SIGNATURE_MESSAGE_MAX_BYTES + 1));
        assert!(!accepts_pending(&request, now));
        request["message"] = json!("text");
        assert!(accepts_pending(&request, now));
        request["purpose"] = json!(MAIL_ACCOUNT);
        request["match"]["hosts"] = json!(["example.test"]);
        assert!(!accepts_pending(&request, now));
    }

    #[test]
    fn a_signed_text_reaches_the_app_that_asked() {
        check_app_signature("signature", None);
    }

    #[test]
    fn a_signature_of_another_text_is_not_delivered() {
        check_app_signature("other-text", Some("APP_HANDOFF_PURPOSE_MISMATCH"));
    }

    #[test]
    fn a_credential_is_not_delivered_to_a_signature_request() {
        check_app_signature("credential", Some("APP_HANDOFF_PURPOSE_MISMATCH"));
    }

    #[test]
    fn a_signature_is_not_delivered_to_a_credential_request() {
        check_app_signature("credential-request", Some("APP_HANDOFF_PURPOSE_MISMATCH"));
    }

    #[test]
    fn a_declined_signature_is_reported_to_the_app() {
        check_app_signature("declined", None);
    }

    fn check_app_signature(mode: &str, expected_error: Option<&str>) {
        use std::io::{BufRead, BufReader};

        // Real broker, real receiver and the shipping signer in Node. Only the WebView and a stored vault are absent.
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut child = Command::new("node")
            .current_dir(root)
            .args(["--import", "tsx", "test/app-signature-desktop-fixture.ts", mode])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start isolated signature fixture");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let fixture: Value = serde_json::from_str(&line).expect("fixture prepared a signature");
        let command = &fixture["command"];
        let port = u16::try_from(fixture["port"].as_u64().unwrap()).unwrap();
        if mode == "declined" {
            deny_handoff(
                port,
                fixture["token"].as_str().unwrap(),
                command["appId"].as_str().unwrap(),
                command["handoffId"].as_str().unwrap(),
            )
            .unwrap();
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success(), "the app was not told");
            return;
        }
        let payload = if command["signature"].is_object() {
            serde_json::from_value::<AppSignature>(command["signature"].clone())
                .unwrap()
                .into_payload()
                .unwrap()
        } else {
            delivery_payload(Some("fixture-user".into()), Some("fixture-password".into()), None, None).unwrap()
        };
        let (_guard, generation) = unlock_test_session();
        let delivered = deliver_app_handoff_inner(
            port,
            fixture["token"].as_str().unwrap(),
            command["appId"].as_str().unwrap().to_owned(),
            command["handoffId"].as_str().unwrap().to_owned(),
            command["requestId"].as_str().unwrap().to_owned(),
            payload,
            None,
            APP_SESSION_STATE.load(Ordering::SeqCst),
            None,
        );
        app_handoff_set_vault_unlocked(false, generation + 1).unwrap();
        drop(child.stdin.take());
        let checked = child.wait().expect("wait for receiver assertions");
        assert_eq!(delivered.err().as_deref(), expected_error);
        assert!(checked.success(), "the receiver saw something else");
    }

    #[test]
    fn provision_wire_binds_both_items_to_one_pending_creation() {
        let mailbox = format!("box{}example.test", char::from(0x40));
        let request = pending(
            MAIL_PROVISION,
            json!({ "email": mailbox, "hosts": ["example.test"] }),
        );
        let handoff_id = request["handoffId"].as_str().unwrap();
        for server_name in [None, Some("fixture.xsrv.jp".to_string())] {
            let provision = || MailProvision {
                api_key: "fixture-key".into(),
                server_name: server_name.clone(),
                site_origin: "https://mail.example.test".into(),
            };
            let mut payload = delivery_payload(
                Some(mailbox.clone()),
                Some("fixture-mail".into()),
                None,
                None,
            )
            .unwrap();
            let requests = json!({ "handoffs": [request] });
            assert!(provision()
                .attach_to(&mut payload, &requests, "mail-thunder", handoff_id, "different-request")
                .is_err());
            let mut reconnect = requests.clone();
            reconnect["handoffs"][0]["purpose"] = json!(MAIL_ACCOUNT);
            assert!(provision()
                .attach_to(&mut payload, &reconnect, "mail-thunder", handoff_id, "request-1")
                .is_err());
            assert!(provision()
                .attach_to(&mut payload, &requests, "another-app", handoff_id, "request-1")
                .is_err());
            assert!(payload.get("api").is_none());
            provision()
                .attach_to(&mut payload, &requests, "mail-thunder", handoff_id, "request-1")
                .unwrap();
            let wire: Value =
                serde_json::from_str(&delivery_body("request-1", handoff_id, payload).unwrap())
                    .unwrap();
            let mut expected_api = json!({ "apiKey": "fixture-key" });
            if server_name.is_some() {
                expected_api["serverName"] = json!("fixture.xsrv.jp");
            }
            assert_eq!(
                wire,
                json!({ "requestId": "request-1", "handoffId": handoff_id,
                "credential": { "username": mailbox, "password": "fixture-mail", "totpSeed": null },
                "siteOrigin": "https://mail.example.test", "api": expected_api })
            );
        }
    }

    #[test]
    fn a_fourth_pending_request_does_not_hide_the_others() {
        let request = pending("app_unlock", json!({ "profileHint": "fixture" }));
        assert_eq!(accepted_handoffs(&vec![request.clone(); 4], now_ms()).unwrap().len(), 4);
        assert_eq!(accepted_handoffs(&vec![request; 16], now_ms()).unwrap().len(), 15);
        assert!(accepted_handoffs(&[json!("not a request")], now_ms()).is_err());
    }

    #[test]
    fn mail_account_registration_reaches_the_desktop_vault() {
        let now = now_ms();
        let by_address = pending(
            "mail_account",
            json!({ "email": "info@example.test", "hosts": ["sv1.mail.example"] }),
        );
        assert!(accepts_pending(&by_address, now));
        let by_host = pending(
            "mail_account",
            json!({ "email": "", "hosts": ["sv1.mail.example"] }),
        );
        assert!(accepts_pending(&by_host, now));
        let empty = pending("mail_account", json!({ "email": "", "hosts": [] }));
        assert!(!accepts_pending(&empty, now));
        let rotation = pending(
            "mail_password_rotation",
            json!({ "email": "info@example.test", "hosts": [] }),
        );
        assert!(!accepts_pending(&rotation, now));
    }

    #[test]
    fn app_unlock_without_observed_identity_reaches_human_approval() {
        let mut handoff = pending("app_unlock", json!({ "profileHint": "合同会社青空" }));
        handoff["appIdentity"] = Value::Null;
        assert!(accepts_pending(&handoff, now_ms()));

        handoff["appIdentity"] = json!("untrusted-identity-shape");
        assert!(!accepts_pending(&handoff, now_ms()));
    }

    #[test]
    fn server_install_pending_requires_a_valid_target_only_for_its_purpose() {
        let mut handoff = pending(SERVER_SECRET_INSTALL, json!({ "profileHint": "" }));
        handoff["target"] =
            json!({ "dest": test_destination("fixture-host", "/home/fixture-user/key") });
        assert!(accepts_pending(&handoff, now_ms()));

        handoff["target"]["dest"] = json!(test_destination("host", "/home/../key"));
        assert!(!accepts_pending(&handoff, now_ms()));
        handoff["target"] = Value::Null;
        assert!(!accepts_pending(&handoff, now_ms()));

        let mut site = pending(
            SITE_LOGIN,
            json!({ "email": "", "hosts": ["example.test"] }),
        );
        site["target"] = json!({ "dest": "user@host:/tmp/key" });
        assert!(!accepts_pending(&site, now_ms()));
    }

    #[test]
    fn existing_delivery_payload_carries_server_install_target_and_value() {
        let payload = delivery_payload(
            None,
            None,
            Some(json!({ "dest": test_destination("fixture-host", "/tmp/key") })),
            Some(json!({ "value": "fixture-only-secret" })),
        )
        .unwrap();

        assert_eq!(payload["purpose"], SERVER_SECRET_INSTALL);
        assert_eq!(
            payload["target"]["dest"],
            test_destination("fixture-host", "/tmp/key")
        );
        assert_eq!(payload["secret"]["value"], "fixture-only-secret");
        assert!(delivery_payload(
            None,
            None,
            Some(json!({ "dest": test_destination("fixture-host", "/tmp/key"), "extra": true })),
            Some(json!({ "value": "fixture-only-secret" })),
        )
        .is_err());
    }

    #[test]
    fn existing_delivery_payload_preserves_credential_handoff_shape() {
        let payload = delivery_payload(
            Some("fixture-user".into()),
            Some("fixture-password".into()),
            None,
            None,
        )
        .unwrap();

        assert_eq!(payload["credential"]["username"], "fixture-user");
        assert_eq!(payload["credential"]["password"], "fixture-password");
        assert_eq!(payload["credential"]["totpSeed"], Value::Null);
        assert_eq!(payload["siteOrigin"], "");
    }

    #[cfg(windows)]
    struct LiveTrialCleanup {
        broker: Option<Child>,
        identity: PathBuf,
        remote: String,
        remote_dir: String,
        remote_dir_prefix: String,
        trial_root: PathBuf,
        old_local_app_data: Option<std::ffi::OsString>,
    }

    #[cfg(windows)]
    impl LiveTrialCleanup {
        fn finish(mut self) -> Result<(), String> {
            if let Some(mut broker) = self.broker.take() {
                let _ = broker.kill();
                let _ = broker.wait();
            }

            if !self.remote_dir.starts_with(&self.remote_dir_prefix) {
                return Err("試験サーバーの試験用フォルダが許可範囲外にある".into());
            }
            let file = format!("{}/fixture", self.remote_dir);
            let command = format!("rm -f -- '{file}' && rmdir -- '{}'", self.remote_dir);
            let status = live_ssh_command(&self.identity)
                .arg(&self.remote)
                .arg("--")
                .arg(command)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|_| "試験サーバーの試験用フォルダ削除を実行できない".to_string())?;
            checked_remote_cleanup(status)?;

            let absent = live_ssh(
                &self.identity,
                &self.remote,
                &format!("test ! -e '{}'", self.remote_dir),
            );
            checked_remote_cleanup(absent.status)
                .map_err(|_| "試験サーバーの試験用フォルダが残っている".to_string())?;
            self.remote_dir.clear();

            std::fs::remove_dir_all(&self.trial_root)
                .map_err(|_| "隔離した試験状態を削除できない".to_string())?;
            if let Some(value) = self.old_local_app_data.take() {
                std::env::set_var("LOCALAPPDATA", value);
            } else {
                std::env::remove_var("LOCALAPPDATA");
            }
            Ok(())
        }
    }

    #[cfg(windows)]
    impl Drop for LiveTrialCleanup {
        fn drop(&mut self) {
            if let Some(mut broker) = self.broker.take() {
                let _ = broker.kill();
                let _ = broker.wait();
            }
            if self.remote_dir.starts_with(&self.remote_dir_prefix) {
                let file = format!("{}/fixture", self.remote_dir);
                let command = format!("rm -f -- '{file}' && rmdir -- '{}'", self.remote_dir);
                let _ = live_ssh_command(&self.identity)
                    .arg(&self.remote)
                    .arg("--")
                    .arg(command)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let _ = std::fs::remove_dir_all(&self.trial_root);
            if let Some(value) = self.old_local_app_data.take() {
                std::env::set_var("LOCALAPPDATA", value);
            } else {
                std::env::remove_var("LOCALAPPDATA");
            }
        }
    }

    #[cfg(windows)]
    fn live_ssh_command(identity: &PathBuf) -> Command {
        let mut command = Command::new(r"C:\Windows\System32\OpenSSH\ssh.exe");
        command.args([
            "-F",
            "none",
            "-i",
            identity.to_string_lossy().as_ref(),
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=8",
            "-o",
            "StrictHostKeyChecking=yes",
        ]);
        if let Ok(path) = std::env::var("KV_INSTALL_LIVE_SSH_KNOWN_HOSTS") {
            let path = path.replace('\\', "/");
            command.args([
                "-o",
                &format!("UserKnownHostsFile=\"{path}\""),
                "-o",
                "GlobalKnownHostsFile=none",
            ]);
        }
        command
    }

    #[cfg(windows)]
    fn live_ssh(identity: &PathBuf, remote: &str, command: &str) -> std::process::Output {
        live_ssh_command(identity)
            .arg(remote)
            .arg("--")
            .arg(command)
            .output()
            .expect("SSH を起動できる")
    }

    #[cfg(windows)]
    fn test_uuid() -> String {
        let value = rand::random::<u128>();
        format!(
            "{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}",
            (value >> 96) as u32,
            ((value >> 80) & 0xffff) as u16,
            ((value >> 68) & 0xfff) as u16,
            ((value >> 56) & 0xfff) as u16,
            value & 0xffff_ffff_ffff,
        )
    }

    #[cfg(windows)]
    #[test]
    fn nonzero_remote_cleanup_exit_is_reported() {
        let failed = Command::new("cmd.exe")
            .args(["/c", "exit", "23"])
            .status()
            .expect("終了値を返す試験プロセスを起動する");

        assert!(checked_remote_cleanup(failed).is_err());
    }

    #[cfg(windows)]
    fn checked_remote_cleanup(status: std::process::ExitStatus) -> Result<(), &'static str> {
        if status.success() {
            Ok(())
        } else {
            Err("remote cleanup failed")
        }
    }

    /// Runs the real desktop handoff -> broker -> SSH install, using only an explicitly supplied temporary
/// connection setting and fixture.
    #[cfg(windows)]
    #[test]
    #[ignore = "requires an explicitly configured isolated SSH destination"]
    fn server_secret_install_runs_through_desktop_delivery_and_cleans_up() {
        const FIXTURE: &str = "key-vault-task4-fixture-only-value";
        let remote = std::env::var("KV_INSTALL_LIVE_SSH_REMOTE").expect("SSH 接続先が必要");
        let base = std::env::var("KV_INSTALL_LIVE_SSH_BASE").expect("試験置き場が必要");
        let identity = PathBuf::from(
            std::env::var("KV_INSTALL_LIVE_SSH_IDENTITY").expect("SSH 鍵のパスが必要"),
        );
        let (remote_user, remote_host) = remote.split_once('@').expect("SSH 接続先の形式");
        assert!(!remote_user.is_empty() && !remote_host.is_empty());
        let dedicated = std::env::var_os("KV_INSTALL_E2E_DEDICATED").is_some();
        if dedicated {
            assert_eq!(remote, "root@127.0.0.1");
            assert!(base.starts_with("/tmp/kv-g07-"));
        }
        assert!(
            base.starts_with('/')
                && !base.contains("..")
                && base.chars().all(|character| {
                    character.is_ascii_alphanumeric() || matches!(character, '/' | '_' | '-')
                }),
            "試験用の配置先が安全な形式ではない"
        );
        assert!(identity.is_file(), "指定された SSH 鍵が見つからない");

        let state_base = PathBuf::from(
            std::env::var("KV_INSTALL_E2E_STATE_DIR").expect("一時状態の置き場が必要"),
        );
        let required_prefix = PathBuf::from(
            std::env::var("KV_INSTALL_E2E_STATE_ROOT").expect("隔離状態の許可された作業場が必要"),
        );
        assert!(
            state_base.starts_with(&required_prefix),
            "試験状態が指定の作業場の外にある"
        );
        let nonce = format!("{}-{:016x}", std::process::id(), rand::random::<u64>());
        let trial_root = state_base.join(format!("rust-live-{nonce}"));
        let local_app_data = trial_root.join("localappdata");
        std::fs::create_dir_all(&local_app_data).expect("隔離状態を作成する");
        let remote_dir = format!("{base}/kv-install-rust-{nonce}");
        let remote_dir_prefix = format!("{base}/kv-install-rust-");
        assert!(remote_dir.starts_with(&remote_dir_prefix));
        let mut cleanup = LiveTrialCleanup {
            broker: None,
            identity: identity.clone(),
            remote: remote.clone(),
            remote_dir: remote_dir.clone(),
            remote_dir_prefix,
            trial_root,
            old_local_app_data: std::env::var_os("LOCALAPPDATA"),
        };
        std::env::set_var("LOCALAPPDATA", &local_app_data);

        let directory = live_ssh(&identity, &remote, &format!("mkdir -m 700 '{remote_dir}'"));
        assert!(
            directory.status.success(),
            "試験サーバーの試験用フォルダを作れない"
        );

        let listener = TcpListener::bind("127.0.0.1:0").expect("試験ポートを確保する");
        let port = listener.local_addr().expect("試験ポートを読む").port();
        drop(listener);
        let broker_token = broker::load_or_create_token().expect("隔離 broker トークンを作成する");
        let script = PathBuf::from(
            std::env::var("KV_INSTALL_E2E_BROKER_SCRIPT").expect("試験用 broker のパスが必要"),
        );
        assert!(script.is_file(), "試験用 broker のスクリプトが見つからない");
        let pairings = local_app_data.join("pairings.json");
        let signing = local_app_data.join("signing-queue");
        let identities = json!({ (remote_host): identity.to_string_lossy() });
        let destination = format!("{remote}:{remote_dir}/fixture");
        cleanup.broker = Some(
            Command::new("node")
                .arg(script)
                .env("KV_BROKER_TOKEN", &broker_token)
                .env("KV_BROKER_PORT", port.to_string())
                .env(
                    "KV_BROKER_EXTENSION_ORIGIN",
                    format!("chrome-extension://{}", "e".repeat(32)),
                )
                .env("KV_BROKER_PAIRING_PATH", pairings)
                .env("KV_BROKER_SIGNING_STATE_PATH", signing)
                .env("KV_SERVER_INSTALL_IDENTITIES", identities.to_string())
                .env("KV_SERVER_INSTALL_DEDICATED_DESTINATIONS", if dedicated { json!([&destination]) } else { json!([]) }.to_string())
                .env("KV_SERVER_INSTALL_REQUEST_TTL_MS", "30000")
                .env("KV_SERVER_INSTALL_SSH_TIMEOUT_MS", "25000")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("隔離 broker を起動する"),
        );
        let mut ready = false;
        for _ in 0..150 {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(ready, "隔離 broker が起動しない");

        let operation_key = test_uuid();
        let started: Value = serde_json::from_str(
            &broker_client::authenticated_post(
                port,
                &broker_token,
                "/v1/local-mcp/request-install",
                &json!({ "dest": destination, "operationKey": operation_key }).to_string(),
            )
            .expect("配置依頼を作成する"),
        )
        .expect("配置依頼を読む");
        let handoff_id = started["requestHandle"]
            .as_str()
            .expect("handoff ID")
            .to_string();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let handoff = loop {
            let pending =
                broker_client::pending_handoffs(port, &broker_token).expect("承認待ちを読む");
            if let Some(item) = pending["handoffs"].as_array().and_then(|items| {
                items.iter().find(|item| {
                    item["appId"] == "code-rei-server-install"
                        && item["handoffId"] == handoff_id
                        && item["target"]["dest"] == destination
                })
            }) {
                break item.clone();
            }
            assert!(
                std::time::Instant::now() < deadline,
                "server-install handoff が届かない"
            );
            thread::sleep(Duration::from_millis(100));
        };
        let expected_host_key =
            std::env::var("KV_INSTALL_LIVE_SSH_HOST_KEY").expect("固定する試験用公開鍵が必要");
        let observed: Value = serde_json::from_str(
            &broker_client::authenticated_install_host_keys(
                port,
                &broker_token,
                &handoff_id,
                false,
            )
            .expect("試験用 SSH ホスト鍵を読む"),
        )
        .expect("試験用 SSH ホスト鍵の形");
        assert!(observed["observed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key["publicKey"] == expected_host_key));
        let (_session_guard, _) = unlock_test_session();
        let delivered = app_handoff_deliver_sync(
            port,
            "code-rei-server-install".into(),
            handoff_id.clone(),
            handoff["requestId"]
                .as_str()
                .expect("request ID")
                .to_string(),
            None,
            None,
            Some(json!({ "dest": destination, "hostKeyVersion": 1, "hostPublicKey": expected_host_key })),
            Some(json!({ "value": FIXTURE })),
            None,
            None,
            dedicated.then(crate::install_ssh_agent::test_signing),
        )
        .expect("Rust desktop delivery が成功する");
        assert_eq!(delivered["ok"], true);

        let status: Value = serde_json::from_str(
            &broker_client::authenticated_post(
                port,
                &broker_token,
                "/v1/local-mcp/request-status",
                &json!({ "requestHandle": handoff_id }).to_string(),
            )
            .expect("配置状態を読む"),
        )
        .expect("配置状態の JSON を読む");
        assert_eq!(status["status"], "FILLED");
        assert_eq!(status["resultCode"], "INSTALLED");

        let file = format!("{remote_dir}/fixture");
        let metadata = live_ssh(&identity, &remote, &format!("stat -c '%a %U' '{file}'"));
        assert!(metadata.status.success(), "試験サーバーの配置結果を確認できない");
        let expected_owner = remote.split_once('@').expect("remote user").0;
        assert_eq!(
            String::from_utf8_lossy(&metadata.stdout).trim(),
            format!("600 {expected_owner}")
        );
        let mut compare = live_ssh_command(&identity)
            .arg(&remote)
            .arg("--")
            .arg(format!("cmp -s /dev/stdin '{file}'"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("内容確認用 SSH を起動する");
        compare
            .stdin
            .take()
            .expect("SSH の標準入力")
            .write_all(FIXTURE.as_bytes())
            .expect("fixture を SSH に渡す");
        assert!(
            compare.wait().expect("内容を照合する").success(),
            "試験サーバーの fixture 内容が一致しない"
        );
        cleanup
            .finish()
            .expect("試験サーバーとローカルの試験状態を片付ける");
    }
}
