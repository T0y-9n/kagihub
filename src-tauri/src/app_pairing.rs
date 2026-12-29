use serde_json::{json, Value};
use crate::ui_text::ui;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{broker, broker_client};

const MAX_PENDING: usize = 5;
static APPROVAL_DIALOG: Mutex<()> = Mutex::new(());

fn valid_pairing_id(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

#[tauri::command(async)]
pub fn app_pairing_pending() -> Result<Vec<Value>, String> {
    crate::broker_startup::wait_until_ready();
    let token = broker::load_or_create_token()?;
    let body = broker_client::authenticated_get(broker::broker_port(), &token, "/v1/apps/pairings")
        .map_err(|error| error.0)?;
    let value: Value =
        serde_json::from_str(&body).map_err(|_| "APP_PAIRING_PENDING_INVALID".to_string())?;
    let pairings = value
        .get("pairings")
        .and_then(Value::as_array)
        .ok_or_else(|| "APP_PAIRING_PENDING_INVALID".to_string())?;
    if pairings.len() > MAX_PENDING {
        return Err("APP_PAIRING_PENDING_TOO_LARGE".into());
    }
    Ok(pairings.clone())
}

#[tauri::command(async)]
pub fn app_pairing_decide(
    window: tauri::WebviewWindow,
    pairing_id: String,
    approve: bool,
) -> Result<bool, String> {
    if !valid_pairing_id(&pairing_id) {
        return Err("APP_PAIRING_ID_INVALID".into());
    }
    crate::broker_startup::wait_until_ready();
    let _dialog = approve
        .then(|| APPROVAL_DIALOG.try_lock())
        .transpose()
        .map_err(|_| "APP_PAIRING_CONFIRMATION_BUSY".to_string())?;
    let confirmed = if approve {
        let pending = app_pairing_pending()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "APP_PAIRING_CLOCK_INVALID".to_string())?
            .as_millis();
        let message = approval_prompt(&pairing_id, &pending, now)?;
        confirm_pairing(&window, &message)?
    } else {
        false
    };
    let reply = app_pairing_decide_inner(&pairing_id, confirmed)?;
    match reply.get("state").and_then(Value::as_str) {
        Some("APPROVED") if confirmed => Ok(true),
        Some("DENIED") if !confirmed => Ok(false),
        _ => Err("APP_PAIRING_RESULT_INVALID".into()),
    }
}

fn approval_prompt(pairing_id: &str, pending: &[Value], now: u128) -> Result<String, String> {
    let pairing = pending
        .iter()
        .find(|item| item["pairingId"].as_str() == Some(pairing_id))
        .filter(|item| {
            item["expiresAt"]
                .as_u64()
                .is_some_and(|expires| u128::from(expires) > now)
        })
        .ok_or_else(|| "APP_PAIRING_PENDING_UNAVAILABLE".to_string())?;
    let display_name = pairing["displayName"]
        .as_str()
        .filter(|value| !value.trim().is_empty() && value.encode_utf16().count() <= 80)
        .ok_or_else(|| "APP_PAIRING_PENDING_INVALID".to_string())?;
    let binary_path = pairing["binaryPath"]
        .as_str()
        .filter(|value| !value.trim().is_empty() && value.encode_utf16().count() <= 1024)
        .ok_or_else(|| "APP_PAIRING_PENDING_INVALID".to_string())?;
    let (binary_path, display_name) = (dialog_text(binary_path), dialog_text(display_name));
    // Our own tools register under their original names (the broker compares them); show the product name.
    let display_name = match display_name.as_str() {
        "Key-Vault CLI" | "Key Vault CLI" => "KagiHub CLI".to_string(),
        "Key-Vault Desktop" | "Key Vault Desktop" => "KagiHub Desktop".to_string(),
        _ => display_name,
    };
    let number = match pairing["code"]
        .as_str()
        .filter(|code| code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()))
    {
        Some(code) => {
            let (head, tail) = code.split_at(3);
            ui(
                format!("番号 {head} {tail}\nアプリに出ている番号と同じ時だけ、つないでください。"),
                format!("Number {head} {tail}\nConnect only if the app shows the same number."),
            )
        }
        None => ui(
            "このアプリは番号を出せません。いま自分でつなぎ始めた時だけ、つないでください。".to_string(),
            "This app cannot show a number. Connect only if you started the connection yourself just now.".to_string(),
        ),
    };
    Ok(ui(
        format!("次のアプリを金庫に接続しますか？\n\n実行ファイル\n{binary_path}\n\nアプリが名乗っている名前\n{display_name}\n\n{number}"),
        format!("Connect this app to your vault?\n\nProgram file\n{binary_path}\n\nName given by the app\n{display_name}\n\n{number}"),
    ))
}

fn dialog_text(value: &str) -> String {
    let mut text = String::new();
    for ch in value.chars() {
        if ch.is_control()
            || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            text.extend(ch.escape_debug());
        } else {
            text.push(ch);
        }
    }
    text
}

#[cfg(windows)]
fn confirm_pairing(window: &tauri::WebviewWindow, message: &str) -> Result<bool, String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO,
    };
    let owner = window
        .hwnd()
        .map_err(|_| "WINDOW_HANDLE_UNAVAILABLE".to_string())?;
    let caption: Vec<u16> = ui("鍵ハブ — アプリの接続確認", "KagiHub — Connect an app")
        .encode_utf16()
        .chain([0])
        .collect();
    let text: Vec<u16> = message.encode_utf16().chain([0]).collect();
    // SAFETY: Tauri supplies the owner handle, and both strings remain null-terminated until the dialog exits.
    let result = unsafe {
        MessageBoxW(
            owner.0 as _,
            text.as_ptr(),
            caption.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    };
    if result == 0 {
        return Err("APP_PAIRING_CONFIRMATION_UNAVAILABLE".into());
    }
    Ok(result == IDYES)
}

#[cfg(not(windows))]
fn confirm_pairing(window: &tauri::WebviewWindow, message: &str) -> Result<bool, String> {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
    Ok(window
        .dialog()
        .message(message)
        .title(ui("鍵ハブ — アプリの接続確認", "KagiHub — Connect an app"))
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::YesNo)
        .blocking_show())
}

pub(crate) fn app_pairing_decide_inner(pairing_id: &str, approve: bool) -> Result<Value, String> {
    if !valid_pairing_id(pairing_id) {
        return Err("APP_PAIRING_ID_INVALID".into());
    }
    let token = broker::load_or_create_token()?;
    let path = format!("/v1/apps/pairings/{pairing_id}/result");
    let body = json!({ "status": if approve { "approve" } else { "denied" } }).to_string();
    let response = broker_client::authenticated_post(broker::broker_port(), &token, &path, &body)
        .map_err(|error| error.0)?;
    serde_json::from_str(&response).map_err(|_| "APP_PAIRING_RESULT_INVALID".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_prompt_uses_the_pending_identity_and_escapes_untrusted_text() {
        let id = "a".repeat(43);
        let pending = [json!({
            "pairingId": id,
            "appId": "fax-desktop",
            "displayName": "FAX\n名前\u{202e}",
            "binaryPath": "C:\\Apps\\fax.exe",
            "expiresAt": 2_000
        })];
        let text = approval_prompt(&id, &pending, 1_999).unwrap();
        assert!(text.contains("C:\\Apps\\fax.exe"));
        assert!(text.contains("FAX\\n名前\\u{202e}"));
        assert!(!text.contains('\u{202e}'));
        assert!(!text.contains("012 345"));
        assert!(text.contains(ui("番号を出せません", "cannot show a number")));
        let mut numbered = pending.clone();
        numbered[0]["code"] = json!("012345");
        assert!(approval_prompt(&id, &numbered, 1_999).unwrap().contains("012 345"));
        numbered[0]["code"] = json!("01234\n");
        assert!(approval_prompt(&id, &numbered, 1_999)
            .unwrap()
            .contains(ui("番号を出せません", "cannot show a number")));
    }

    #[test]
    fn approval_prompt_rejects_expired_or_unavailable_requests() {
        let id = "a".repeat(43);
        let pending = [json!({
            "pairingId": id,
            "displayName": "FAX",
            "binaryPath": "C:\\Apps\\fax.exe",
            "expiresAt": 2_000
        })];
        assert!(approval_prompt(&id, &pending, 2_000).is_err());
        assert!(approval_prompt(&"b".repeat(43), &pending, 1_999).is_err());
    }

    #[test]
    fn pairing_id_is_exactly_one_opaque_token() {
        assert!(valid_pairing_id(&"a".repeat(43)));
        assert!(!valid_pairing_id(&"a".repeat(42)));
        assert!(!valid_pairing_id("../pairing"));
    }
}
