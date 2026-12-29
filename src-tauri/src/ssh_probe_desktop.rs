use crate::{
    app_handoff::unlocked_session_generation,
    broker, broker_client,
    env_probe::{parse_env_profile, run_approved_env_probe, EnvProbeOutcome, EnvProfile},
    https_probe::{self, HttpsProfile},
    ssh_probe::{
        probe_arguments,
        windows_run::{run_approved_probe, ProbeOutcome},
        SshProbeProfile,
    },
};
use data_encoding::BASE64_NOPAD;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tauri::Manager;
use zeroize::Zeroizing;

const APP_ID: &str = "key-vault-desktop";
const PATH: &str = "/v1/ssh/probe";
const HTTPS_PATH: &str = "/v1/https/probe";
const ENV_PATH: &str = "/v1/env/probe";
const MAX_LOCAL_FILE_BYTES: u64 = 16_384;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LocalProfile {
    host: String,
    user: String,
    port: u16,
    identity: PathBuf,
    known_hosts: PathBuf,
    key_fingerprint: String,
    entry_id: String,
}

impl LocalProfile {
    fn ssh(&self) -> SshProbeProfile<'_> {
        SshProbeProfile {
            host: &self.host,
            user: &self.user,
            port: self.port,
            identity: &self.identity,
            known_hosts: &self.known_hosts,
        }
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum RequestStatus {
    PendingLocalApproval,
    Executing,
    Denied,
    Expired,
    Connected,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    request_handle: String,
    status: RequestStatus,
    expires_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    requests: Vec<PendingRequest>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Requester {
    CodeReiAdapterHost,
    KeyVaultCli,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingRequest {
    request_handle: String,
    status: RequestStatus,
    expires_at: u64,
    requester: Requester,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Approval {
    host: String,
    user: String,
    port: u16,
    key_fingerprint: String,
    host_key_fingerprint: String,
    entry_id: String,
    profile_version: String,
    requests: Vec<PendingRequest>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpsApproval {
    url: String,
    entry_id: String,
    profile_version: String,
    requests: Vec<PendingRequest>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvApproval {
    program: String,
    args: Vec<String>,
    purpose: String,
    environment_name: String,
    entry_id: String,
    program_sha256: String,
    profile_version: String,
    requests: Vec<PendingRequest>,
}

fn read_local_file(path: &Path) -> Result<Vec<u8>, String> {
    read_local_file_with_limit(path, MAX_LOCAL_FILE_BYTES)
}

fn read_local_file_with_limit(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    let file = File::open(path).map_err(|_| "SSH_PROFILE_UNAVAILABLE")?;
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Err("SSH_PROFILE_INVALID".into());
    }
    file.take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|_| "SSH_PROFILE_UNAVAILABLE")?;
    if data.len() as u64 > limit {
        return Err("SSH_PROFILE_INVALID".into());
    }
    Ok(data)
}

fn public_key_fingerprint(public_key: &[u8]) -> Option<String> {
    let mut fields = std::str::from_utf8(public_key)
        .ok()?
        .split_ascii_whitespace();
    let algorithm = fields.next()?;
    if !supported_key_kind(algorithm) {
        return None;
    }
    fingerprint(algorithm, fields.next()?)
}

fn supported_key_kind(algorithm: &str) -> bool {
    matches!(
        algorithm,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
    )
}

fn fingerprint(algorithm: &str, encoded: &str) -> Option<String> {
    let encoded = encoded.trim_end_matches('=');
    let blob = BASE64_NOPAD.decode(encoded.as_bytes()).ok()?;
    let size = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
    let name_end = 4usize.checked_add(size)?;
    if blob.get(4..name_end)? != algorithm.as_bytes() || blob.len() <= name_end {
        return None;
    }
    Some(format!(
        "SHA256:{}",
        BASE64_NOPAD.encode(&Sha256::digest(blob))
    ))
}

fn host_key_fingerprint(known_hosts: &[u8], host: &str, port: u16) -> Option<String> {
    let expected_host = if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    };
    let mut lines = std::str::from_utf8(known_hosts)
        .ok()?
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let mut fields = lines.next()?.split_ascii_whitespace();
    if lines.next().is_some() || fields.next()? != expected_host {
        return None;
    }
    let algorithm = fields.next()?;
    if !supported_key_kind(algorithm) {
        return None;
    }
    fingerprint(algorithm, fields.next()?)
}

fn profile_at(path: &Path) -> Result<(LocalProfile, String, String), String> {
    let data = read_local_file(path)?;
    let profile: LocalProfile = serde_json::from_slice(&data).map_err(|_| "SSH_PROFILE_INVALID")?;
    probe_arguments(&profile.ssh())?;
    if profile.entry_id.is_empty() || profile.entry_id.len() > 128 || !profile.identity.is_file() {
        return Err("SSH_PROFILE_INVALID".into());
    }
    let mut public_key_path = profile.identity.as_os_str().to_owned();
    public_key_path.push(".pub");
    let public_key = read_local_file(Path::new(&public_key_path))?;
    let fingerprint = public_key_fingerprint(&public_key).ok_or("SSH_KEY_TYPE_UNSUPPORTED")?;
    if fingerprint != profile.key_fingerprint {
        return Err("SSH_KEY_FINGERPRINT_MISMATCH".into());
    }
    let hosts = read_local_file(&profile.known_hosts)?;
    let host_fingerprint =
        host_key_fingerprint(&hosts, &profile.host, profile.port).ok_or("SSH_HOST_KEY_INVALID")?;
    let mut version = Sha256::new();
    for content in [&data, &public_key, &hosts] {
        version.update((content.len() as u64).to_be_bytes());
        version.update(content);
    }
    Ok((
        profile,
        data_encoding::HEXLOWER.encode(&version.finalize()),
        host_fingerprint,
    ))
}

fn profile_path(window: &tauri::WebviewWindow) -> Result<PathBuf, String> {
    if window.label() != "main" {
        return Err("SSH_APPROVAL_WINDOW_REQUIRED".into());
    }
    window
        .app_handle()
        .path()
        .app_local_data_dir()
        .map(|path| path.join("ssh-probe.json"))
        .map_err(|_| "SSH_PROFILE_UNAVAILABLE".into())
}

fn valid_handle(handle: &str) -> bool {
    handle.len() == 43
        && handle
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn paired_token() -> Result<Zeroizing<String>, String> {
    crate::broker_startup::wait_until_ready();
    broker::load_paired_app_token(APP_ID)?
        .map(Zeroizing::new)
        .ok_or_else(|| "SSH_DESKTOP_NOT_PAIRED".into())
}

#[tauri::command(async)]
pub fn ssh_probe_pending(window: tauri::WebviewWindow) -> Result<Option<Approval>, String> {
    let path = profile_path(&window)?;
    if !path.is_file() || unlocked_session_generation().is_none() {
        return Ok(None);
    }
    let requests = pending_requests(PATH, "SSH_REPLY_INVALID")?;
    if requests.is_empty() {
        return Ok(None);
    }
    let (profile, profile_version, host_key_fingerprint) = profile_at(&path)?;
    Ok(Some(Approval {
        host: profile.host,
        user: profile.user,
        port: profile.port,
        key_fingerprint: profile.key_fingerprint,
        host_key_fingerprint,
        entry_id: profile.entry_id,
        profile_version,
        requests,
    }))
}

fn pending_requests(base: &str, invalid_reply: &str) -> Result<Vec<PendingRequest>, String> {
    let token = paired_token()?;
    let body = broker_client::authenticated_app_get(
        broker::broker_port(),
        APP_ID,
        &token,
        &format!("{base}/pending"),
    )
    .map_err(|error| error.0)?;
    let pending: Pending = serde_json::from_str(&body).map_err(|_| invalid_reply)?;
    if pending.requests.len() > 128
        || pending.requests.iter().any(|request| {
            !valid_handle(&request.request_handle)
                || request.status != RequestStatus::PendingLocalApproval
        })
    {
        return Err(invalid_reply.into());
    }
    Ok(pending.requests)
}

fn request_post(
    base: &str,
    invalid_reply: &str,
    token: &str,
    handle: &str,
    action: &str,
    body: serde_json::Value,
) -> Result<Request, String> {
    let reply = broker_client::authenticated_app_post(
        broker::broker_port(),
        APP_ID,
        token,
        &format!("{base}/{handle}/{action}"),
        &body.to_string(),
    )
    .map_err(|error| error.0)?;
    parse_request_reply(&reply, handle, invalid_reply)
}

fn parse_request_reply(reply: &str, handle: &str, invalid_reply: &str) -> Result<Request, String> {
    let request: Request = serde_json::from_str(reply).map_err(|_| invalid_reply)?;
    if request.request_handle != handle {
        return Err(invalid_reply.into());
    }
    Ok(request)
}

fn post_probe_result(
    base: &str,
    invalid_reply: &str,
    token: &str,
    handle: &str,
    generation: u64,
    status: &str,
) -> Result<(), String> {
    let should_send = || unlocked_session_generation() == Some(generation);
    if !should_send() {
        return Ok(());
    }
    match broker_client::authenticated_app_post_while(
        broker::broker_port(),
        APP_ID,
        token,
        &format!("{base}/{handle}/result"),
        &json!({ "status": status }).to_string(),
        &should_send,
    ) {
        Ok(reply) => parse_request_reply(&reply, handle, invalid_reply).map(|_| ()),
        Err(error) if error.0 == broker_client::APP_REQUEST_CANCELLED => Ok(()),
        Err(error) => Err(error.0),
    }
}

fn https_profile_path(window: &tauri::WebviewWindow) -> Result<PathBuf, String> {
    if window.label() != "main" {
        return Err("HTTPS_APPROVAL_WINDOW_REQUIRED".into());
    }
    window
        .app_handle()
        .path()
        .app_local_data_dir()
        .map(|path| path.join("https-probe.json"))
        .map_err(|_| "HTTPS_PROFILE_UNAVAILABLE".into())
}

fn https_profile_at(path: &Path) -> Result<(HttpsProfile, String), String> {
    let data = read_local_file(path).map_err(|_| "HTTPS_PROFILE_UNAVAILABLE")?;
    https_probe::parse_https_profile(&data).map_err(String::from)
}

fn env_profile_path(window: &tauri::WebviewWindow) -> Result<PathBuf, String> {
    if window.label() != "main" {
        return Err("ENV_APPROVAL_WINDOW_REQUIRED".into());
    }
    window
        .app_handle()
        .path()
        .app_local_data_dir()
        .map(|path| path.join("env-probe.json"))
        .map_err(|_| "ENV_PROFILE_UNAVAILABLE".into())
}

fn env_profile_at(path: &Path) -> Result<(EnvProfile, String), String> {
    let data = read_local_file_with_limit(path, 32 * 1024).map_err(|_| "ENV_PROFILE_UNAVAILABLE")?;
    parse_env_profile(&data).map_err(String::from)
}

#[tauri::command(async)]
pub fn env_probe_pending(window: tauri::WebviewWindow) -> Result<Option<EnvApproval>, String> {
    let path = env_profile_path(&window)?;
    if !path.is_file() || unlocked_session_generation().is_none() {
        return Ok(None);
    }
    let requests = pending_requests(ENV_PATH, "ENV_REPLY_INVALID")?;
    if requests.is_empty() {
        return Ok(None);
    }
    let (profile, profile_version) = env_profile_at(&path)?;
    Ok(Some(EnvApproval {
        program: profile.program,
        args: profile.args,
        purpose: profile.purpose,
        environment_name: profile.environment_name,
        entry_id: profile.entry_id,
        program_sha256: data_encoding::HEXLOWER.encode(&profile.program_sha256),
        profile_version,
        requests,
    }))
}

#[tauri::command(async)]
pub fn env_probe_decide(
    window: tauri::WebviewWindow,
    request_handle: String,
    profile_version: String,
    environment_value: Option<String>,
    generation: u64,
) -> Result<(), String> {
    let secret = environment_value.map(|value| Zeroizing::new(value.into_bytes()));
    let path = env_profile_path(&window)?;
    if !valid_handle(&request_handle) {
        return Err("ENV_REQUEST_INVALID".into());
    }
    let token = paired_token()?;
    let post = |action, body| {
        request_post(ENV_PATH, "ENV_REPLY_INVALID", &token, &request_handle, action, body)
    };
    let Some(secret) = secret else {
        return post("decision", json!({ "decision": "deny" })).map(|_| ());
    };
    let cancelled = || unlocked_session_generation() != Some(generation);
    if cancelled() {
        return Err("ENV_VAULT_LOCKED".into());
    }
    if env_profile_at(&path)?.1 != profile_version {
        return Err("ENV_PROFILE_CHANGED".into());
    }
    let approved = post("decision", json!({ "decision": "approve" }))?;
    if approved.status != RequestStatus::Executing {
        return Err("ENV_APPROVAL_EXPIRED".into());
    }
    if cancelled() {
        return Ok(());
    }
    let profile = match env_profile_at(&path) {
        Ok((profile, version)) if version == profile_version => profile,
        _ => {
            post_probe_result(
                ENV_PATH,
                "ENV_REPLY_INVALID",
                &token,
                &request_handle,
                generation,
                "CANCELLED",
            )?;
            return Err("ENV_PROFILE_CHANGED".into());
        }
    };
    let epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "ENV_CLOCK_INVALID")?
        .as_millis() as u64;
    let remaining = approved.expires_at.saturating_sub(epoch_ms).min(120_000);
    let deadline = Instant::now() + Duration::from_millis(remaining);
    let status = match run_approved_env_probe(&profile, secret, deadline, &cancelled) {
        EnvProbeOutcome::Succeeded => "SUCCEEDED",
        EnvProbeOutcome::Failed => "FAILED",
        EnvProbeOutcome::Cancelled | EnvProbeOutcome::Expired => return Ok(()),
    };
    post_probe_result(
        ENV_PATH,
        "ENV_REPLY_INVALID",
        &token,
        &request_handle,
        generation,
        status,
    )
}

#[tauri::command(async)]
pub fn https_probe_pending(window: tauri::WebviewWindow) -> Result<Option<HttpsApproval>, String> {
    let path = https_profile_path(&window)?;
    if !path.is_file() || unlocked_session_generation().is_none() {
        return Ok(None);
    }
    let requests = pending_requests(HTTPS_PATH, "HTTPS_REPLY_INVALID")?;
    if requests.is_empty() {
        return Ok(None);
    }
    let (profile, profile_version) = https_profile_at(&path)?;
    Ok(Some(HttpsApproval {
        url: profile.url,
        entry_id: profile.entry_id,
        profile_version,
        requests,
    }))
}

#[tauri::command]
pub async fn https_probe_decide(
    window: tauri::WebviewWindow,
    request_handle: String,
    profile_version: String,
    bearer_token: Option<String>,
    generation: u64,
) -> Result<(), String> {
    let secret = bearer_token.map(Zeroizing::new);
    let path = https_profile_path(&window)?;
    if !valid_handle(&request_handle) {
        return Err("HTTPS_REQUEST_INVALID".into());
    }
    let token = paired_token()?;
    let post = |action, body| {
        request_post(
            HTTPS_PATH,
            "HTTPS_REPLY_INVALID",
            &token,
            &request_handle,
            action,
            body,
        )
    };
    let Some(secret) = secret else {
        return post("decision", json!({ "decision": "deny" })).map(|_| ());
    };
    let cancelled = || unlocked_session_generation() != Some(generation);
    if cancelled() {
        return Err("HTTPS_VAULT_LOCKED".into());
    }
    let (_, version) = https_profile_at(&path)?;
    if version != profile_version {
        return Err("HTTPS_PROFILE_CHANGED".into());
    }
    let approved = post("decision", json!({ "decision": "approve" }))?;
    if approved.status != RequestStatus::Executing {
        return Err("HTTPS_APPROVAL_EXPIRED".into());
    }
    if cancelled() {
        return Ok(());
    }
    let profile = match https_profile_at(&path) {
        Ok((profile, version)) if version == profile_version => profile,
        _ => {
            post_probe_result(
                HTTPS_PATH,
                "HTTPS_REPLY_INVALID",
                &token,
                &request_handle,
                generation,
                "CANCELLED",
            )?;
            return Err("HTTPS_PROFILE_CHANGED".into());
        }
    };
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "HTTPS_CLOCK_INVALID")?;
    let remaining = approved
        .expires_at
        .saturating_sub(epoch.as_millis() as u64)
        .min(120_000);
    if remaining == 0 {
        return Ok(());
    }
    let deadline = Instant::now() + Duration::from_millis(remaining);
    let connected = https_probe::run_approved_probe(&profile.url, secret, deadline, generation).await;
    if cancelled() || Instant::now() >= deadline {
        return Ok(());
    }
    let status = if connected { "CONNECTED" } else { "FAILED" };
    post_probe_result(
        HTTPS_PATH,
        "HTTPS_REPLY_INVALID",
        &token,
        &request_handle,
        generation,
        status,
    )
}

#[tauri::command(async)]
pub fn ssh_probe_decide(
    window: tauri::WebviewWindow,
    request_handle: String,
    profile_version: String,
    passphrase: Option<String>,
    generation: u64,
) -> Result<(), String> {
    let secret = passphrase.map(|value| Zeroizing::new(value.into_bytes()));
    let path = profile_path(&window)?;
    if !valid_handle(&request_handle) {
        return Err("SSH_REQUEST_INVALID".into());
    }
    let token = paired_token()?;
    let Some(secret) = secret else {
        return request_post(
            PATH,
            "SSH_REPLY_INVALID",
            &token,
            &request_handle,
            "decision",
            json!({ "decision": "deny" }),
        )
        .map(|_| ());
    };
    let cancelled = || unlocked_session_generation() != Some(generation);
    if cancelled() {
        return Err("SSH_VAULT_LOCKED".into());
    }
    let (_, version, _) = profile_at(&path)?;
    if version != profile_version {
        return Err("SSH_PROFILE_CHANGED".into());
    }
    let approved = request_post(
        PATH,
        "SSH_REPLY_INVALID",
        &token,
        &request_handle,
        "decision",
        json!({ "decision": "approve" }),
    )?;
    if approved.status != RequestStatus::Executing {
        return Err("SSH_APPROVAL_EXPIRED".into());
    }
    let profile = match profile_at(&path) {
        Ok((profile, version, _)) if version == profile_version => profile,
        _ => {
            request_post(
                PATH,
                "SSH_REPLY_INVALID",
                &token,
                &request_handle,
                "result",
                json!({ "status": "CANCELLED" }),
            )?;
            return Err("SSH_PROFILE_CHANGED".into());
        }
    };
    let epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "SSH_CLOCK_INVALID")?
        .as_millis() as u64;
    let remaining = approved.expires_at.saturating_sub(epoch_ms).min(120_000);
    let deadline = Instant::now() + Duration::from_millis(remaining);
    let result = match run_approved_probe(&profile.ssh(), secret, deadline, &cancelled) {
        ProbeOutcome::Connected => "CONNECTED",
        ProbeOutcome::Cancelled => "CANCELLED",
        ProbeOutcome::Failed => "FAILED",
        ProbeOutcome::Expired => return Ok(()),
    };
    request_post(
        PATH,
        "SSH_REPLY_INVALID",
        &token,
        &request_handle,
        "result",
        json!({ "status": result }),
    )
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_fingerprint_requires_a_key_of_the_named_kind() {
        let blob = b"\0\0\0\x07ssh-rsa\0\0\0\x03\x01\0\x01";
        let encoded = BASE64_NOPAD.encode(blob);
        let fixture = format!("ssh-rsa {encoded} fixture");
        let expected = format!("SHA256:{}", BASE64_NOPAD.encode(&Sha256::digest(blob)));
        assert_eq!(public_key_fingerprint(fixture.as_bytes()), Some(expected));
        let wrong_kind = format!("ssh-ed25519 {encoded} fixture");
        assert!(public_key_fingerprint(wrong_kind.as_bytes()).is_none());
        assert!(public_key_fingerprint(b"ssh-rsa not!base64").is_none());
    }

    #[test]
    fn ssh_fingerprint_accepts_the_key_kinds_ssh_keygen_makes() {
        for kind in ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"] {
            let mut blob = (kind.len() as u32).to_be_bytes().to_vec();
            blob.extend_from_slice(kind.as_bytes());
            blob.extend_from_slice(&[0, 0, 0, 1, 7]);
            let line = format!("{kind} {} comment", BASE64_NOPAD.encode(&blob));
            let expected = format!("SHA256:{}", BASE64_NOPAD.encode(&Sha256::digest(&blob)));
            assert_eq!(public_key_fingerprint(line.as_bytes()), Some(expected), "{kind}");
        }
    }

    #[test]
    fn ssh_host_fingerprint_requires_one_direct_pin_for_the_exact_host_and_port() {
        let blob = b"\0\0\0\x0bssh-ed25519fixture";
        let encoded = BASE64_NOPAD.encode(blob);
        let pin = format!("# fixture\n[vault.example.test]:39273 ssh-ed25519 {encoded}\n");
        assert!(host_key_fingerprint(pin.as_bytes(), "vault.example.test", 39273).is_some());
        assert!(host_key_fingerprint(pin.as_bytes(), "vault.example.test", 22).is_none());
        assert!(host_key_fingerprint(pin.as_bytes(), "other.example.test", 39273).is_none());
        assert!(
            host_key_fingerprint(pin.repeat(2).as_bytes(), "vault.example.test", 39273).is_none()
        );
    }
}
