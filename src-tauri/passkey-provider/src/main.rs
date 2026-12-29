//! key-vault-passkey-provider.exe: KagiHub as a Windows 11 passkey provider.
//!
//! The exe carries package identity: its embedded manifest names the package registered from
//! passkey-package/AppxManifest.xml, and Windows refuses every plugin call without it.
//!
//!   -PluginActivated   started by COM when Windows needs the plugin; serves until idle
//!   register           registers KagiHub as a passkey provider (the user then switches it on
//!                      in Settings > Accounts > Passkeys > Advanced options)
//!   unregister         removes the provider and the passkey list Windows keeps for it
//!   state              prints {"state":"not_registered"|"disabled"|"enabled"}
//!   sync-credentials   reads [{credential_id, rp_id, rp_name, user_id, user_name,
//!                      user_display_name}] (base64url ids) from stdin and replaces Windows'
//!                      list of KagiHub passkeys. Metadata only; private keys stay in the vault.
//!
//! Output is one JSON line; failures exit 1 with {"error": CODE}.

#![cfg_attr(not(test), windows_subsystem = "windows")]

#[cfg(windows)]
#[path = "../../src/passkey_plugin_ctap.rs"]
mod passkey_plugin_ctap;
#[cfg(windows)]
#[path = "../../src/passkey_plugin_bridge.rs"]
mod passkey_plugin_bridge;

#[cfg(windows)]
#[path = "../../src/passkey_pipe_frame.rs"]
mod passkey_pipe_frame;

#[cfg(windows)]
#[path = "../../src/passkey_pipe_peer.rs"]
mod passkey_pipe_peer;

#[cfg(windows)]
#[path = "../../src/passkey_pipe.rs"]
mod passkey_pipe;
#[cfg(windows)]
#[path = "../../src/passkey_plugin_windows.rs"]
mod passkey_plugin_windows;
#[cfg(windows)]
#[path = "../../src/passkey_plugin_com.rs"]
mod passkey_plugin_com;

#[cfg(windows)]
fn main() {
    use std::io::Write;
    let command = std::env::args().nth(1).unwrap_or_default();
    let result = match command.as_str() {
        "-PluginActivated" => serve(),
        "register" => passkey_plugin_windows::register().map(|_| state_line()),
        "unregister" => passkey_plugin_windows::unregister().map(|_| state_line()),
        "state" => Ok(state_line()),
        "sync-credentials" => sync_credentials(),
        _ => Err("PASSKEY_PROVIDER_UNKNOWN_COMMAND".to_string()),
    };
    let mut stdout = std::io::stdout();
    match result {
        Ok(line) => {
            let _ = writeln!(stdout, "{line}");
        }
        Err(code) => {
            let _ = writeln!(stdout, "{}", serde_json::json!({ "error": code }));
            std::process::exit(1);
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("key-vault-passkey-provider runs only on Windows");
    std::process::exit(1);
}

#[cfg(windows)]
fn state_line() -> String {
    use passkey_plugin_windows::ProviderState;
    let state = match passkey_plugin_windows::state() {
        Ok(ProviderState::NotRegistered) => "not_registered",
        Ok(ProviderState::Disabled) => "disabled",
        Ok(ProviderState::Enabled) => "enabled",
        Err(code) => return serde_json::json!({ "error": code }).to_string(),
    };
    serde_json::json!({ "state": state }).to_string()
}

#[cfg(windows)]
fn sync_credentials() -> Result<String, String> {
    use data_encoding::BASE64URL_NOPAD;
    use serde_json::Value;
    let mut input = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).map_err(|_| "PASSKEY_PROVIDER_STDIN".to_string())?;
    let rows: Vec<Value> = serde_json::from_str(&input).map_err(|_| "PASSKEY_PROVIDER_STDIN".to_string())?;
    let text = |row: &Value, name: &str| row.get(name).and_then(Value::as_str).unwrap_or_default().to_string();
    let bytes = |row: &Value, name: &str| -> Result<Vec<u8>, String> {
        BASE64URL_NOPAD.decode(text(row, name).as_bytes()).map_err(|_| "PASSKEY_PROVIDER_STDIN".to_string())
    };
    let mut credentials = Vec::with_capacity(rows.len());
    for row in &rows {
        let credential_id = bytes(row, "credential_id")?;
        let user_id = bytes(row, "user_id")?;
        let rp_id = text(row, "rp_id");
        if credential_id.is_empty() || user_id.is_empty() || rp_id.is_empty() {
            return Err("PASSKEY_PROVIDER_STDIN".into());
        }
        credentials.push(passkey_plugin_windows::CredentialMetadata {
            credential_id,
            rp_name: { let name = text(row, "rp_name"); if name.is_empty() { rp_id.clone() } else { name } },
            rp_id,
            user_id,
            user_name: text(row, "user_name"),
            user_display_name: text(row, "user_display_name"),
        });
    }
    passkey_plugin_windows::replace_credentials(&credentials)?;
    Ok(serde_json::json!({ "synced": credentials.len() }).to_string())
}

/// COM local server: register the class object, then stay until five idle minutes pass.
#[cfg(windows)]
fn serve() -> Result<String, String> {
    use std::time::Duration;
    use windows_sys::Win32::System::Com::{
        CoInitializeEx, CoRegisterClassObject, CoRevokeClassObject, CoUninitialize, CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED,
        REGCLS_MULTIPLEUSE,
    };
    unsafe {
        if CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as u32) < 0 {
            return Err("PASSKEY_PROVIDER_COM_INIT".into());
        }
        passkey_plugin_com::touch();
        let mut cookie = 0u32;
        let registered = CoRegisterClassObject(
            &passkey_plugin_com::CLSID,
            passkey_plugin_com::class_factory(),
            CLSCTX_LOCAL_SERVER,
            REGCLS_MULTIPLEUSE as u32,
            &mut cookie,
        );
        if registered < 0 {
            CoUninitialize();
            return Err(format!("PASSKEY_PROVIDER_COM_REGISTER 0x{:08x}", registered as u32));
        }
        while !passkey_plugin_com::is_idle(Duration::from_secs(300)) {
            std::thread::sleep(Duration::from_secs(1));
        }
        CoRevokeClassObject(cookie);
        passkey_plugin_com::finish_operation();
        CoUninitialize();
    }
    Ok(serde_json::json!({ "served": true }).to_string())
}
