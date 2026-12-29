// ---- Talking to the broker: Rust is a courier, not the keeper of the vault ----
//
// Previously only the Chrome extension could approve credential delivery, so "deliver automatically once
// unlocked" did not work while Chrome was not running. This is the broker client that lets the desktop
// version approve on its own.
//
// **No vault contents here.**
//   The vault lives in the webview's IndexedDB, and only an unlocked webview can decrypt it.
//   Rust only sees who asked and for what purpose. Choosing candidates, deciding grants and building the
//   delivery body are all the webview's job; this module **only carries**.
//   "No unlock, no key" is enforced by **keeping the parts separate**, not by a branch in the code.
//
// Why the webview does not call the broker directly
//   A fetch to 127.0.0.1 runs into CORS and mixed content rules. Sending from Rust removes the origin problem.
//
// The broker needs no change (see `broker/src/http-bridge.ts`)
//   - Identifying as `/v1/auth/challenge?client=local` passes through `localProcessRoute`
//   - `local-process` requires that there be **no Origin header at all**.
//     Rust HTTP clients do not send one anyway
//   - **Do not send `X-KV-App-Id`.** Sending it makes this a paired app, restricted to its own handoff route.
//     That restriction exists so that one app cannot approve requests addressed to another, and **the
//     delivery role is not an app**
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::RngCore;
use serde::Deserialize;
use sha2::Digest;

const LOOPBACK: &str = "127.0.0.1";
const TIMEOUT: Duration = Duration::from_millis(2500);
/// Response size limit. Matches the broker's implementation (`RESPONSE_LIMIT`).
const RESPONSE_LIMIT: usize = 128 * 1024;

#[derive(Debug)]
pub struct BrokerError(pub String);

impl std::fmt::Display for BrokerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl serde::Serialize for BrokerError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

fn err(message: impl Into<String>) -> BrokerError {
    BrokerError(message.into())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChallengeWire {
    version: u8,
    client_kind: String,
    boot_id: String,
    challenge_nonce: String,
    client_nonce: String,
    expires_at: i64,
    server_proof: String,
}

/// `canonicalAuth`: each item is written as `<utf8 byte length>:<value>` and concatenated.
///
/// **The length prefix is the point.** So that `"ab" + "c"` and `"a" + "bc"` do not give the same string,
/// items are delimited by length, not by a separator character.
pub fn canonical_auth(fields: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        out.extend_from_slice(field.len().to_string().as_bytes());
        out.push(b':');
        out.extend_from_slice(field.as_bytes());
    }
    out
}

pub fn body_sha256(body: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(body))
}

/// HMAC-SHA256, built from `sha2` alone (same approach as Mail-Thunder's `headless_transport`).
pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        key_block[..32].copy_from_slice(&sha2::Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for index in 0..BLOCK {
        inner_pad[index] ^= key_block[index];
        outer_pad[index] ^= key_block[index];
    }
    let inner_hash = sha2::Sha256::new()
        .chain_update(inner_pad)
        .chain_update(message)
        .finalize();
    let outer = sha2::Sha256::new()
        .chain_update(outer_pad)
        .chain_update(inner_hash)
        .finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer);
    out
}

fn proof(token: &[u8], fields: &[&str]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(&hmac_sha256(token, &canonical_auth(fields)))
}

fn challenge_fields<'a>(kind: &'a str, c: &'a ChallengeWire, expires_at: &'a str) -> Vec<&'a str> {
    vec![
        "1",
        kind,
        &c.client_kind,
        &c.boot_id,
        &c.challenge_nonce,
        &c.client_nonce,
        expires_at,
    ]
}

/// Proof that the server also knows the token. **Never send the real request without checking it.**
/// Otherwise a different process squatting on loopback would be given the request proof.
fn server_proof_of(token: &[u8], c: &ChallengeWire) -> String {
    let expires_at = c.expires_at.to_string();
    proof(token, &challenge_fields("server-challenge", c, &expires_at))
}

fn request_proof_of(
    token: &[u8],
    c: &ChallengeWire,
    method: &str,
    path: &str,
    body_hash: &str,
) -> String {
    let expires_at = c.expires_at.to_string();
    let method = method.to_ascii_uppercase();
    let mut fields = challenge_fields("request", c, &expires_at);
    fields.extend([method.as_str(), path, body_hash]);
    proof(token, &fields)
}

fn response_proof_of(token: &[u8], c: &ChallengeWire, status: u16, body_hash: &str) -> String {
    let expires_at = c.expires_at.to_string();
    let status = status.to_string();
    let mut fields = challenge_fields("response", c, &expires_at);
    fields.extend([status.as_str(), body_hash]);
    proof(token, &fields)
}

/// Constant-time comparison. Returning early when checking a proof would let it be guessed digit by digit.
fn proof_equals(expected: &str, actual: &str) -> bool {
    let (a, b) = (expected.as_bytes(), actual.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for index in 0..a.len() {
        diff |= a[index] ^ b[index];
    }
    diff == 0
}

fn agent() -> ureq::Agent {
    agent_with_timeout(TIMEOUT)
}

fn agent_with_timeout(timeout: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(timeout)
        .redirects(0)
        .try_proxy_from_env(false)
        .build()
}

fn read_limited(response: ureq::Response) -> Result<(u16, String, Option<String>), BrokerError> {
    let status = response.status();
    let response_proof = response.header("X-KV-Response-Proof").map(str::to_owned);
    let mut body = String::new();
    use std::io::Read;
    response
        .into_reader()
        .take((RESPONSE_LIMIT + 1) as u64)
        .read_to_string(&mut body)
        .map_err(|e| err(format!("ブローカーの応答を読めません: {e}")))?;
    if body.len() > RESPONSE_LIMIT {
        return Err(err("ブローカーの応答が大きすぎます"));
    }
    Ok((status, body, response_proof))
}

fn plain_call(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), BrokerError> {
    if !path.starts_with("/v1/apps/pair-request") || path.contains('?') || path.contains('#') {
        return Err(err("認証なしで呼べるのは exact pairing route だけです"));
    }
    let mut request = agent().request(method, &format!("http://{LOOPBACK}:{port}{path}"));
    if body.is_some() {
        request = request.set("Content-Type", "application/json");
    }
    let result = match body {
        Some(value) => request.send_string(value),
        None => request.call(),
    };
    let raw = match result {
        Ok(response) => response,
        Err(ureq::Error::Status(_, response)) => response,
        Err(error) => return Err(err(format!("ブローカーの pairing 要求に失敗: {error}"))),
    };
    let (status, response_body, _) = read_limited(raw)?;
    Ok((status, response_body))
}

pub(crate) fn request_app_pairing(port: u16, body: &str) -> Result<(u16, String), BrokerError> {
    plain_call(port, "POST", "/v1/apps/pair-request", Some(body))
}

pub(crate) fn read_app_pairing(port: u16, pairing_id: &str) -> Result<(u16, String), BrokerError> {
    if pairing_id.len() != 43
        || !pairing_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(err("pairing ID の形式が正しくありません"));
    }
    plain_call(
        port,
        "GET",
        &format!("/v1/apps/pair-request/{pairing_id}"),
        None,
    )
}

fn token_bytes(token: &str) -> Result<Vec<u8>, BrokerError> {
    let decoded = data_encoding::BASE64URL_NOPAD
        .decode(token.as_bytes())
        .map_err(|_| err("ブローカーのトークン形式が正しくありません"))?;
    if decoded.len() != 32 || data_encoding::BASE64URL_NOPAD.encode(&decoded) != token {
        return Err(err("ブローカーのトークン形式が正しくありません"));
    }
    Ok(decoded)
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Fetch one challenge and prove the peer on this port knows the same token.
///
/// **It matters that there is only one of these.** "Does it know the same token?" is needed both before
/// sending the real request (`authenticated_get`) and before claiming ownership of the broker
/// (`spawn` in `broker.rs`); with two copies, one of them would drift looser.
fn verified_challenge(
    port: u16,
    token: &str,
    app_id: Option<&str>,
) -> Result<(ChallengeWire, Vec<u8>), BrokerError> {
    verified_challenge_at(port, token, app_id).map_err(ChallengeFailure::into_error)
}

/// Why no verified challenge was obtained. `Refused` keeps the HTTP status the port answered with,
/// so the Code:Rei connector can tell "this token is no longer known" (401) from other refusals.
#[derive(Debug)]
enum ChallengeFailure {
    Refused(u16),
    Other(BrokerError),
}

impl From<BrokerError> for ChallengeFailure {
    fn from(error: BrokerError) -> Self {
        Self::Other(error)
    }
}

impl ChallengeFailure {
    fn into_error(self) -> BrokerError {
        match self {
            Self::Refused(status) => err(format!("challenge が {status} で返りました")),
            Self::Other(error) => error,
        }
    }
}

fn verified_challenge_at(
    port: u16,
    token: &str,
    app_id: Option<&str>,
) -> Result<(ChallengeWire, Vec<u8>), ChallengeFailure> {
    if token.trim().is_empty() {
        return Err(err("ブローカーのトークンが設定されていません").into());
    }
    let token_bytes = token_bytes(token)?;
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let client_nonce = data_encoding::BASE64URL_NOPAD.encode(&nonce_bytes);
    let app_query = app_id
        .map(|value| format!("&app={value}"))
        .unwrap_or_default();
    let context = app_id
        .map(|id| format!("local-app:{id}"))
        .unwrap_or_else(|| "local-process".into());
    let issue_expires_at = (now_unix_ms() + 8000).to_string();
    let issue_proof = proof(
        &token_bytes,
        &["1", "issue-challenge", "local", &context, &client_nonce, &issue_expires_at],
    );
    let raw = agent()
        .get(&format!(
            "http://{LOOPBACK}:{port}/v1/auth/challenge?client=local&clientNonce={client_nonce}{app_query}"
        ))
        .set("x-kv-issue-expires-at", &issue_expires_at)
        .set("x-kv-issue-proof", &issue_proof)
        .call();
    let raw = match raw {
        Ok(response) => response,
        Err(ureq::Error::Status(status, _)) => return Err(ChallengeFailure::Refused(status)),
        Err(error) => return Err(err(format!("ブローカーへ繋げません: {error}")).into()),
    };
    let (status, body, _) = read_limited(raw)?;
    if status != 200 {
        return Err(ChallengeFailure::Refused(status));
    }
    let challenge: ChallengeWire =
        serde_json::from_str(&body).map_err(|e| err(format!("challenge の形が違います: {e}")))?;
    if challenge.version != 1
        || challenge.client_kind != "local"
        || challenge.client_nonce != client_nonce
        || challenge.expires_at <= now_unix_ms()
    {
        return Err(err("challenge の相関が一致しません").into());
    }
    if !proof_equals(
        &server_proof_of(&token_bytes, &challenge),
        &challenge.server_proof,
    ) {
        return Err(err(
            "ブローカーの証明が一致しません。同じポートに別のものが居る可能性があります",
        )
        .into());
    }
    Ok((challenge, token_bytes))
}

/// Whether the broker answering on this port is the one that knows `token`.
///
/// **Returning 200 and being our own broker are different things.** Only one process can hold the port, so the
/// responder may be another app that got there first (Mail-Thunder, for example).
/// This creates no new privilege or authorization; it only checks the existing challenge server proof.
pub fn broker_knows_token(port: u16, token: &str) -> bool {
    verified_challenge(port, token, None).is_ok()
}

/// Whether the broker's current paired-app record derives the same token.
///
/// This is intentionally only a challenge proof. It does not open another
/// route or read any vault data, and it does not re-hash the executable.
pub fn broker_knows_app_token(port: u16, app_id: &str, token: &str) -> bool {
    verified_challenge(port, token, Some(app_id)).is_ok()
}

/// One authenticated GET against the loopback broker, as `client=local`.
///
/// Steps: fetch a challenge, **verify the server proof**, then send the real request with the request proof.
pub fn authenticated_get(port: u16, token: &str, path: &str) -> Result<String, BrokerError> {
    authenticated_call(port, None, token, "GET", path, None)
}

pub fn authenticated_install_host_keys(
    port: u16,
    token: &str,
    handoff_id: &str,
    migrate: bool,
) -> Result<String, BrokerError> {
    let query = if migrate { "?migration=1" } else { "" };
    let path = format!("/v1/server-install/{handoff_id}/host-keys{query}");
    authenticated_call_with_timeout(
        port,
        None,
        token,
        "GET",
        &path,
        None,
        Duration::from_secs(7),
        &|| true,
    )
}

pub fn authenticated_post(
    port: u16,
    token: &str,
    path: &str,
    body: &str,
) -> Result<String, BrokerError> {
    authenticated_call(port, None, token, "POST", path, Some(body))
}

pub fn authenticated_put(
    port: u16,
    token: &str,
    path: &str,
    body: &str,
) -> Result<String, BrokerError> {
    authenticated_call(port, None, token, "PUT", path, Some(body))
}

pub fn authenticated_app_get(
    port: u16,
    app_id: &str,
    token: &str,
    path: &str,
) -> Result<String, BrokerError> {
    authenticated_call(port, Some(app_id), token, "GET", path, None)
}

pub fn authenticated_app_post(
    port: u16,
    app_id: &str,
    token: &str,
    path: &str,
    body: &str,
) -> Result<String, BrokerError> {
    authenticated_call(port, Some(app_id), token, "POST", path, Some(body))
}

/// Why the broker did not answer a Code:Rei connector call with 2xx.
#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AdapterRefusal {
    /// The broker answered this proven status, with its `error` code when that is code-shaped.
    Answered { status: u16, code: Option<String> },
    /// The port refused to issue a challenge for this token with this status (401: token unknown).
    Challenge(u16),
    /// The broker could not be reached, or the answer was not proven to come from it.
    Unverified,
}

/// A connector call that keeps the broker's refusal (2026-12-12: every refusal used to become one
/// `SIGNING_REFUSED`, so the resident could not say why, and a passing 409 dropped the pairing).
#[cfg(windows)]
pub(crate) fn adapter_call(
    port: u16,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<String, AdapterRefusal> {
    let answer = authenticated_response_at(
        port, Some("code-rei-adapter-host"), token, method, path, body,
        Duration::from_secs(10), &|| true,
    );
    match answer {
        Ok((status, body)) if (200..300).contains(&status) => Ok(body),
        Ok((status, body)) => Err(AdapterRefusal::Answered { status, code: broker_error_code(&body) }),
        Err(ChallengeFailure::Refused(status)) => Err(AdapterRefusal::Challenge(status)),
        Err(ChallengeFailure::Other(_)) => Err(AdapterRefusal::Unverified),
    }
}

/// The broker's `{"error": CODE}` when CODE is code-shaped; anything else is never passed on.
fn broker_error_code(body: &str) -> Option<String> {
    let value = serde_json::from_str::<serde_json::Value>(body).ok()?;
    let code = value["error"].as_str()?;
    code_shaped(code).then(|| code.to_owned())
}

/// `^[A-Z][A-Z0-9_]{0,63}$`, the shape the desktop's signing-failures.log keeps.
fn code_shaped(text: &str) -> bool {
    let mut bytes = text.bytes();
    text.len() <= 64
        && bytes.next().is_some_and(|first| first.is_ascii_uppercase())
        && bytes.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

/// The 2xx body, or the code a signing command hands the desktop when the call failed: the
/// broker's own error code, else `BROKER_HTTP_<status>`; a refused challenge is
/// `BROKER_CHALLENGE_HTTP_<status>`, and a failure without a code is `BROKER_CALL_FAILED`.
/// Free text is never handed on: the desktop logs only code-shaped strings, so text became
/// UNKNOWN_ERROR_STRING and the cause of each refused signing request was lost.
fn signing_call_code(outcome: Result<(u16, String), ChallengeFailure>) -> Result<String, String> {
    match outcome {
        Ok((status, body)) if (200..300).contains(&status) => Ok(body),
        Ok((status, body)) => Err(broker_error_code(&body).unwrap_or_else(|| format!("BROKER_HTTP_{status}"))),
        Err(ChallengeFailure::Refused(status)) => Err(format!("BROKER_CHALLENGE_HTTP_{status}")),
        Err(ChallengeFailure::Other(error)) if code_shaped(&error.0) => Err(error.0),
        Err(ChallengeFailure::Other(_)) => Err("BROKER_CALL_FAILED".into()),
    }
}

/// A paired app's signed call to the broker whose failure is a code (see `signing_call_code`).
pub(crate) fn authenticated_app_call_coded(
    port: u16,
    app_id: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<String, String> {
    signing_call_code(authenticated_response_at(port, Some(app_id), token, method, path, body, TIMEOUT, &|| true))
}

pub(crate) const APP_REQUEST_CANCELLED: &str = "APP_REQUEST_CANCELLED";

#[cfg(windows)]
pub(crate) fn authenticated_app_post_while(
    port: u16,
    app_id: &str,
    token: &str,
    path: &str,
    body: &str,
    should_send: &dyn Fn() -> bool,
) -> Result<String, BrokerError> {
    authenticated_call_with_timeout(
        port, Some(app_id), token, "POST", path, Some(body), TIMEOUT, should_send,
    )
}

fn authenticated_call(
    port: u16,
    app_id: Option<&str>,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<String, BrokerError> {
    authenticated_call_with_timeout(port, app_id, token, method, path, body, TIMEOUT, &|| true)
}

fn authenticated_call_with_timeout(
    port: u16,
    app_id: Option<&str>,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
    should_send: &dyn Fn() -> bool,
) -> Result<String, BrokerError> {
    let (status, response_body) =
        authenticated_response(port, app_id, token, method, path, body, timeout, should_send)?;
    if !(200..300).contains(&status) {
        if status == 409
            && serde_json::from_str::<serde_json::Value>(&response_body)
                .is_ok_and(|body| body["error"] == "DELIVERY_PROTOCOL_MISMATCH")
        {
            return Err(err("APP_HANDOFF_DELIVERY_PROTOCOL_INVALID"));
        }
        return Err(err(format!("{path} が {status} で返りました")));
    }
    Ok(response_body)
}

pub(crate) fn desktop_pairing(
    port: u16,
    token: &str,
    pairing_id: Option<&str>,
) -> Result<(u16, String), BrokerError> {
    let (path, body) = match pairing_id {
        Some(id) => (
            "/v1/local-mcp/desktop-pairing/claim",
            serde_json::json!({ "pairingId": id }).to_string(),
        ),
        None => ("/v1/local-mcp/desktop-pairing", "{}".into()),
    };
    authenticated_response(port, None, token, "POST", path, Some(&body), TIMEOUT, &|| true)
}

fn authenticated_response(
    port: u16,
    app_id: Option<&str>,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
    should_send: &dyn Fn() -> bool,
) -> Result<(u16, String), BrokerError> {
    authenticated_response_at(port, app_id, token, method, path, body, timeout, should_send)
        .map_err(ChallengeFailure::into_error)
}

fn authenticated_response_at(
    port: u16,
    app_id: Option<&str>,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
    should_send: &dyn Fn() -> bool,
) -> Result<(u16, String), ChallengeFailure> {
    let base = format!("http://{LOOPBACK}:{port}");
    let (challenge, token_bytes) = verified_challenge_at(port, token, app_id)?;
    let body_bytes = body.unwrap_or("").as_bytes();
    let body_hash = body_sha256(body_bytes);
    let request_proof = request_proof_of(&token_bytes, &challenge, method, path, &body_hash);
    // Header names must match, one by one, those read by `broker/src/challenge-auth.ts::consume`.
    // **If even one is missing it returns `null`, giving a 401 with no visible reason.** Omitting
    // `X-KV-Auth-Version` / `X-KV-Boot-Id` / `X-KV-Expires-At` fails even with a correct proof. Also, the
    // signature header is `X-KV-Signature`, not `X-KV-Proof`.
    let mut request = agent_with_timeout(timeout)
        .request(method, &format!("{base}{path}"))
        .set("X-KV-Auth-Version", "1")
        .set("X-KV-Boot-Id", &challenge.boot_id)
        .set("X-KV-Challenge", &challenge.challenge_nonce)
        .set("X-KV-Client-Nonce", &challenge.client_nonce)
        .set("X-KV-Expires-At", &challenge.expires_at.to_string())
        .set("X-KV-Body-SHA256", &body_hash)
        .set("X-KV-Signature", &request_proof);
    if let Some(app_id) = app_id {
        request = request.set("X-KV-App-Id", app_id);
    }
    if body.is_some() {
        request = request.set("Content-Type", "application/json");
    }
    // The challenge exchange can outlast the vault session.
    if !should_send() {
        return Err(err(APP_REQUEST_CANCELLED).into());
    }
    let result = match body {
        Some(value) => request.send_string(value),
        None => request.call(),
    };
    let raw = match result {
        Ok(response) => response,
        Err(ureq::Error::Status(_, response)) => response,
        Err(error) => return Err(err(format!("ブローカーの要求に失敗: {error}")).into()),
    };
    let (status, response_body, response_proof) = read_limited(raw)?;
    let actual_proof = response_proof.ok_or_else(|| err("ブローカー応答の証明がありません"))?;
    let expected_proof = response_proof_of(
        &token_bytes,
        &challenge,
        status,
        &body_sha256(response_body.as_bytes()),
    );
    if !proof_equals(&expected_proof, &actual_proof) {
        return Err(err("ブローカー応答の証明が一致しません").into());
    }
    Ok((status, response_body))
}

/// Read requests awaiting approval. **They only say who is asking and why; no credentials are included.**
pub fn pending_handoffs(port: u16, token: &str) -> Result<serde_json::Value, BrokerError> {
    let body = authenticated_get(port, token, "/v1/apps/pending")?;
    serde_json::from_str(&body).map_err(|e| err(format!("pending の形が違います: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without length prefixes, inputs that differ only in where they are split would give the same material.
    #[test]
    fn canonical_auth_cannot_be_confused_by_moving_a_boundary() {
        assert_ne!(canonical_auth(&["ab", "c"]), canonical_auth(&["a", "bc"]));
        assert_eq!(canonical_auth(&["a"]), b"1:a".to_vec());
        // Japanese text is counted in bytes (not characters)
        assert_eq!(canonical_auth(&["あ"]), "3:あ".as_bytes().to_vec());
    }

    #[test]
    fn body_sha256_of_nothing_is_the_known_empty_digest() {
        assert_eq!(
            body_sha256(&[]),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// RFC 4231 test vector 1. Checks against an external value that our own HMAC matches the real one.
    #[test]
    fn hmac_matches_the_published_test_vector() {
        let key = [0x0bu8; 20];
        let mac = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            data_encoding::HEXLOWER.encode(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn proofs_differ_by_kind_so_a_challenge_proof_cannot_be_replayed_as_a_request() {
        let c = ChallengeWire {
            version: 1,
            client_kind: "local".into(),
            boot_id: "boot".into(),
            challenge_nonce: "nonce".into(),
            client_nonce: "client".into(),
            expires_at: 42,
            server_proof: String::new(),
        };
        let token = b"token";
        let server = server_proof_of(token, &c);
        let request = request_proof_of(token, &c, "GET", "/v1/apps/pending", &body_sha256(&[]));
        assert_ne!(server, request);
    }

    #[test]
    fn proof_equality_rejects_a_different_length_or_value() {
        assert!(proof_equals("abc", "abc"));
        assert!(!proof_equals("abc", "abd"));
        assert!(!proof_equals("abc", "ab"));
    }

    /// Dropping even one header read by `broker/src/challenge-auth.ts::consume` makes it return `null`
    /// despite a correct proof, giving a 401 with no visible reason.
    /// **Three have been missed before.** Pin the names here.
    #[test]
    fn the_request_carries_every_header_the_broker_reads() {
        let source = include_str!("broker_client.rs");
        for header in [
            "X-KV-Auth-Version",
            "X-KV-Boot-Id",
            "X-KV-Challenge",
            "X-KV-Client-Nonce",
            "X-KV-Expires-At",
            "X-KV-Body-SHA256",
            "X-KV-Signature",
        ] {
            assert!(
                source.contains(&format!("set(\"{header}\"")),
                "{header} を送っていない"
            );
        }
        // The signature header is not X-KV-Proof. Do not let the wrong name come back.
        assert!(!source.contains("set(\"X-KV-Proof\""));
    }

    /// With an empty token, refuse before attempting to connect.
    #[test]
    fn an_empty_token_never_reaches_the_network() {
        let error = authenticated_get(7341, "   ", "/v1/apps/pending").unwrap_err();
        assert!(error.0.contains("トークン"));
    }
}

#[cfg(all(test, windows))]
mod adapter_refusal_tests {
    use super::broker_error_code;

    /// Only a code-shaped `error` is passed to the resident; any other text of the body is not.
    #[test]
    fn only_a_code_shaped_error_leaves_the_broker_body() {
        assert_eq!(broker_error_code(r#"{"error":"SIGNING_QUEUE_FULL"}"#).as_deref(), Some("SIGNING_QUEUE_FULL"));
        assert_eq!(broker_error_code(r#"{"error":"token abc is unknown"}"#), None);
        assert_eq!(broker_error_code(r#"{"error":"signing-refused"}"#), None);
        assert_eq!(broker_error_code(&format!(r#"{{"error":"{}"}}"#, "A".repeat(65))), None);
        assert_eq!(broker_error_code("not json"), None);
    }

    /// A signing command hands the desktop a code, never the free text of a refusal: the desktop's
    /// signing-failures.log keeps only code-shaped strings, and logged UNKNOWN_ERROR_STRING for every
    /// refused submit, so the cause was lost (2026-12-12, 102 lines).
    #[test]
    fn a_refused_signing_call_becomes_a_code() {
        use super::{err, signing_call_code, ChallengeFailure};
        assert_eq!(signing_call_code(Ok((201, r#"{"created":true}"#.into()))), Ok(r#"{"created":true}"#.into()));
        assert_eq!(
            signing_call_code(Ok((409, r#"{"error":"SIGNING_REQUEST_EXPIRED"}"#.into()))),
            Err("SIGNING_REQUEST_EXPIRED".into())
        );
        assert_eq!(signing_call_code(Ok((500, "internal".into()))), Err("BROKER_HTTP_500".into()));
        assert_eq!(
            signing_call_code(Ok((400, r#"{"error":"token abc is unknown"}"#.into()))),
            Err("BROKER_HTTP_400".into())
        );
        assert_eq!(signing_call_code(Err(ChallengeFailure::Refused(401))), Err("BROKER_CHALLENGE_HTTP_401".into()));
        assert_eq!(
            signing_call_code(Err(ChallengeFailure::Other(err("127.0.0.1:7341 に接続できません")))),
            Err("BROKER_CALL_FAILED".into())
        );
        assert_eq!(
            signing_call_code(Err(ChallengeFailure::Other(err("APP_REQUEST_CANCELLED")))),
            Err("APP_REQUEST_CANCELLED".into())
        );
    }
}
