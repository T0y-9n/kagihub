//! Switches KagiHub on and off as a Windows 11 passkey provider from the app.
//!
//! The provider is key-vault-passkey-provider.exe next to the app, with its identity package in
//! passkey-package\AppxManifest.xml (both put there by the setup). Turning it on:
//!   1. registers the package for this user (Add-AppxPackage -Register ... -ExternalLocation <install>)
//!   2. runs `key-vault-passkey-provider.exe register`
//! after which the user switches KagiHub on in Settings > Accounts > Passkeys > Advanced options.
//! The package is unsigned, and Windows only registers an unsigned package that starts an exe in
//! Developer Mode (0x80073D2B).
//! The private keys never leave the vault: sync sends Windows only ids and names for its list.

use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const PROVIDER_EXE: &str = "key-vault-passkey-provider.exe";
const PACKAGE_NAME: &str = "Ryuko.KeyVault.PasskeyProvider";

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PasskeyProviderStatus {
    /// "missing" (no provider next to the app), "not_registered", "disabled" (registered, off in
    /// Windows Settings), "enabled", or "error".
    pub state: String,
    pub developer_mode: bool,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProviderCredential {
    pub credential_id: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: String,
    pub user_name: String,
    pub user_display_name: String,
}

fn install_root() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|_| "PASSKEY_PROVIDER_INSTALL_ROOT".to_string())?;
    exe.parent().map(PathBuf::from).ok_or_else(|| "PASSKEY_PROVIDER_INSTALL_ROOT".to_string())
}

fn provider_exe() -> Result<PathBuf, String> {
    let path = install_root()?.join(PROVIDER_EXE);
    if path.is_file() { Ok(path) } else { Err("PASSKEY_PROVIDER_MISSING".into()) }
}

/// HKLM\...\AppModelUnlock AllowDevelopmentWithoutDevLicense = 1 is what Settings > For developers
/// > Developer Mode writes.
pub fn developer_mode_on() -> bool {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};
    let key: Vec<u16> = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppModelUnlock\0".encode_utf16().collect();
    let name: Vec<u16> = "AllowDevelopmentWithoutDevLicense\0".encode_utf16().collect();
    let mut value = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), (&mut value as *mut u32).cast(), &mut size)
    };
    status == 0 && value == 1
}

/// Runs the provider with one command and returns its one JSON line.
fn run_provider(command: &str, stdin: Option<&str>) -> Result<serde_json::Value, String> {
    let mut child = Command::new(provider_exe()?)
        .arg(command)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|_| "PASSKEY_PROVIDER_START".to_string())?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(text.as_bytes()).map_err(|_| "PASSKEY_PROVIDER_STDIN".to_string())?;
    }
    let output = child.wait_with_output().map_err(|_| "PASSKEY_PROVIDER_START".to_string())?;
    let line = String::from_utf8_lossy(&output.stdout);
    let value: serde_json::Value = serde_json::from_str(line.trim()).map_err(|_| "PASSKEY_PROVIDER_OUTPUT".to_string())?;
    match value.get("error").and_then(serde_json::Value::as_str) {
        Some(code) => Err(code.to_string()),
        None => Ok(value),
    }
}

fn powershell(script: &str) -> Result<(), String> {
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-Command", script])
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|_| "PASSKEY_PROVIDER_POWERSHELL".to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&output.stderr);
        Err(format!("PASSKEY_PROVIDER_PACKAGE {}", detail.lines().find(|line| !line.trim().is_empty()).unwrap_or("").trim()))
    }
}

/// Single quotes are the only character PowerShell treats specially inside '...'.
fn quoted(path: &std::path::Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "''"))
}

pub fn message_for(state: &str, developer_mode: bool) -> String {
    match state {
        "missing" => "この版には Windows のパスキー提供元が入っていません。".into(),
        "enabled" => "Windows のパスキーの画面で KagiHub を選べます。".into(),
        "disabled" => "登録しました。Windows の 設定 > アカウント > パスキー > 詳細オプション で KagiHub を オン にしてください。".into(),
        "not_registered" if !developer_mode => {
            "まだ署名の無い版なので、Windows の 設定 > システム > 開発者向け の「開発者モード」が オン の時だけ登録できます。".into()
        }
        "not_registered" => "オンにすると、Windows のパスキーの画面に KagiHub が出ます。".into(),
        _ => "Windows のパスキー提供元の状態を読めませんでした。".into(),
    }
}

fn status_now() -> PasskeyProviderStatus {
    let developer_mode = developer_mode_on();
    let state = match run_provider("state", None) {
        Ok(value) => value.get("state").and_then(serde_json::Value::as_str).unwrap_or("error").to_string(),
        Err(code) if code == "PASSKEY_PROVIDER_MISSING" => "missing".into(),
        Err(_) => "error".into(),
    };
    PasskeyProviderStatus { message: message_for(&state, developer_mode), state, developer_mode }
}

#[tauri::command]
pub async fn passkey_provider_status() -> PasskeyProviderStatus {
    tauri::async_runtime::spawn_blocking(status_now).await.unwrap_or_else(|_| PasskeyProviderStatus {
        state: "error".into(),
        developer_mode: false,
        message: message_for("error", false),
    })
}

/// Copies the setup's AppxManifest.xml to <local>\Key-Vault\passkey-package and returns the copy.
/// Windows writes microsoft.system.package.metadata next to the manifest it registers, and the
/// install folder (Program Files) is not writable for a normal user (0x80070005, measured
/// 2026-12-04). The package files themselves stay in the install folder (-ExternalLocation).
fn stage_package_manifest(root: &std::path::Path, local: &std::path::Path) -> Result<PathBuf, String> {
    let source = root.join("passkey-package").join("AppxManifest.xml");
    if !source.is_file() {
        return Err("PASSKEY_PROVIDER_MISSING".into());
    }
    let dir = local.join("Key-Vault").join("passkey-package");
    std::fs::create_dir_all(&dir).map_err(|_| "PASSKEY_PROVIDER_STAGE".to_string())?;
    let staged = dir.join("AppxManifest.xml");
    std::fs::copy(&source, &staged).map_err(|_| "PASSKEY_PROVIDER_STAGE".to_string())?;
    Ok(staged)
}

fn enable() -> Result<PasskeyProviderStatus, String> {
    let root = install_root()?;
    provider_exe()?;
    if !developer_mode_on() {
        return Err("PASSKEY_PROVIDER_NEEDS_DEVELOPER_MODE".into());
    }
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).ok_or_else(|| "PASSKEY_PROVIDER_LOCALAPPDATA".to_string())?;
    let manifest = stage_package_manifest(&root, &local)?;
    powershell(&format!("Add-AppxPackage -Register {} -ExternalLocation {} -ErrorAction Stop", quoted(&manifest), quoted(&root)))?;
    run_provider("register", None)?;
    Ok(status_now())
}

fn disable() -> Result<PasskeyProviderStatus, String> {
    // Unregister first: it needs the package identity to talk to Windows.
    let _ = run_provider("unregister", None);
    powershell(&format!("Get-AppxPackage -Name {PACKAGE_NAME} | Remove-AppxPackage -ErrorAction Stop"))?;
    Ok(status_now())
}

#[tauri::command]
pub async fn passkey_provider_set(enabled: bool) -> Result<PasskeyProviderStatus, String> {
    tauri::async_runtime::spawn_blocking(move || if enabled { enable() } else { disable() })
        .await
        .map_err(|_| "PASSKEY_PROVIDER_TASK".to_string())?
}

/// Replaces Windows' list of Key-Vault passkeys with these (ids and names only).
#[tauri::command]
pub async fn passkey_provider_sync(credentials: Vec<ProviderCredential>) -> Result<usize, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let body = serde_json::to_string(&credentials).map_err(|_| "PASSKEY_PROVIDER_STDIN".to_string())?;
        let value = run_provider("sync-credentials", Some(&body))?;
        Ok(value.get("synced").and_then(serde_json::Value::as_u64).unwrap_or(0) as usize)
    })
    .await
    .map_err(|_| "PASSKEY_PROVIDER_TASK".to_string())?
}

#[cfg(test)]
#[path = "passkey_provider_setup_tests.rs"]
mod tests;
