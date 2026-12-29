use serde::Serialize;
use std::{
    sync::{mpsc, Arc, Mutex},
    thread,
    time::Duration,
};
use tauri::{AppHandle, Emitter, State};
use windows_sys::Win32::{
    System::Threading::GetCurrentThreadId,
    UI::{
        Input::KeyboardAndMouse::{
            RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT,
            MOD_WIN, VK_F1, VK_F10, VK_F11, VK_F12, VK_F2, VK_F3, VK_F4, VK_F5, VK_F6, VK_F7,
            VK_F8, VK_F9, VK_SPACE,
        },
        WindowsAndMessaging::{
            GetMessageW, PeekMessageW, PostThreadMessageW, MSG, PM_NOREMOVE, WM_APP, WM_HOTKEY,
            WM_QUIT,
        },
    },
};

const HOTKEY_ID: i32 = 0x4b56;
const AUTO_TYPE_HOTKEY_ID: i32 = 0x4b41;
/// Ctrl+Shift+K has brought the main window forward since before quick access; it stays.
const SUMMON_HOTKEY_ID: i32 = 0x4b4b;
const RECONFIGURE_MESSAGE: u32 = WM_APP + 0x51;
pub const STATUS_EVENT: &str = "key-vault://global-shortcut-status";
pub const AUTO_TYPE_STATUS_EVENT: &str = "key-vault://desktop-auto-type-shortcut-status";
pub const SUMMON_STATUS_EVENT: &str = "key-vault://summon-shortcut-status";

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HotkeyStatus {
    enabled: bool,
    registered: bool,
    shortcut: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedShortcut {
    modifiers: u32,
    virtual_key: u32,
}

struct ReconfigureRequest {
    kind: ShortcutKind,
    enabled: bool,
    shortcut: String,
    reply: mpsc::SyncSender<Result<HotkeyStatus, String>>,
}

pub struct GlobalShortcutController {
    thread_id: u32,
    requests: mpsc::Sender<ReconfigureRequest>,
    status: Arc<Mutex<HotkeyStatuses>>,
}

#[derive(Clone, Copy)]
enum ShortcutKind {
    QuickAccess,
    DesktopAutoType,
    Summon,
}

struct HotkeyStatuses {
    quick_access: HotkeyStatus,
    desktop_auto_type: HotkeyStatus,
    summon: HotkeyStatus,
}

fn initial_status() -> HotkeyStatus {
    HotkeyStatus {
        enabled: false,
        registered: false,
        shortcut: "Ctrl+Shift+Space".into(),
        error: None,
    }
}

fn initial_auto_type_status() -> HotkeyStatus {
    HotkeyStatus {
        enabled: false,
        registered: false,
        shortcut: "Ctrl+Alt+A".into(),
        error: None,
    }
}

/// On from the start: this key worked before it could be changed.
fn initial_summon_status() -> HotkeyStatus {
    HotkeyStatus {
        enabled: true,
        registered: false,
        shortcut: "Ctrl+Shift+K".into(),
        error: None,
    }
}

fn initial_statuses() -> HotkeyStatuses {
    HotkeyStatuses {
        quick_access: initial_status(),
        desktop_auto_type: initial_auto_type_status(),
        summon: initial_summon_status(),
    }
}

fn status_for(statuses: &HotkeyStatuses, kind: ShortcutKind) -> &HotkeyStatus {
    match kind {
        ShortcutKind::QuickAccess => &statuses.quick_access,
        ShortcutKind::DesktopAutoType => &statuses.desktop_auto_type,
        ShortcutKind::Summon => &statuses.summon,
    }
}

fn hotkey_id(kind: ShortcutKind) -> i32 {
    match kind {
        ShortcutKind::QuickAccess => HOTKEY_ID,
        ShortcutKind::DesktopAutoType => AUTO_TYPE_HOTKEY_ID,
        ShortcutKind::Summon => SUMMON_HOTKEY_ID,
    }
}

fn status_event(kind: ShortcutKind) -> &'static str {
    match kind {
        ShortcutKind::QuickAccess => STATUS_EVENT,
        ShortcutKind::DesktopAutoType => AUTO_TYPE_STATUS_EVENT,
        ShortcutKind::Summon => SUMMON_STATUS_EVENT,
    }
}

fn configuration_is_unchanged(status: &HotkeyStatus, enabled: bool, shortcut: &str) -> bool {
    status.enabled == enabled && status.shortcut == shortcut
}

impl GlobalShortcutController {
    pub fn start(app: AppHandle) -> Result<Self, String> {
        let (request_tx, request_rx) = mpsc::channel::<ReconfigureRequest>();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let status = Arc::new(Mutex::new(initial_statuses()));
        let thread_status = Arc::clone(&status);
        thread::Builder::new()
            .name("key-vault-global-shortcut".into())
            .spawn(move || unsafe {
                let thread_id = GetCurrentThreadId();
                let mut message: MSG = std::mem::zeroed();
                // A thread does not own a message queue until it calls a user32 message function.
                PeekMessageW(&mut message, std::ptr::null_mut(), 0, 0, PM_NOREMOVE);
                // Another app may already hold the key; the vault must still start, so the status says it.
                let summon = initial_summon_status();
                let summon = register(ShortcutKind::Summon, summon.enabled, &summon.shortcut);
                set_status(&thread_status, ShortcutKind::Summon, &summon);
                // After the registration, so the tray menu is built with the key that really works.
                let _ = ready_tx.send(thread_id);

                loop {
                    let result = GetMessageW(&mut message, std::ptr::null_mut(), 0, 0);
                    if result <= 0 || message.message == WM_QUIT {
                        UnregisterHotKey(std::ptr::null_mut(), HOTKEY_ID);
                        UnregisterHotKey(std::ptr::null_mut(), AUTO_TYPE_HOTKEY_ID);
                        UnregisterHotKey(std::ptr::null_mut(), SUMMON_HOTKEY_ID);
                        break;
                    }
                    if message.message == WM_HOTKEY
                        && message.wParam == SUMMON_HOTKEY_ID as usize
                    {
                        crate::reveal(&app);
                    } else if message.message == WM_HOTKEY && message.wParam == HOTKEY_ID as usize {
                        crate::quick_access_window::show(&app);
                    } else if message.message == WM_HOTKEY
                        && message.wParam == AUTO_TYPE_HOTKEY_ID as usize
                    {
                        crate::desktop_auto_type::emit_foreground_target(&app);
                    } else if message.message == RECONFIGURE_MESSAGE {
                        while let Ok(request) = request_rx.try_recv() {
                            let current = status_for(
                                &thread_status
                                    .lock()
                                    .unwrap_or_else(|error| error.into_inner()),
                                request.kind,
                            )
                            .clone();
                            let next = if configuration_is_unchanged(
                                &current,
                                request.enabled,
                                &request.shortcut,
                            ) {
                                Ok(current)
                            } else {
                                match parse_shortcut(&request.shortcut) {
                                    Ok(_) => Ok(register(
                                        request.kind,
                                        request.enabled,
                                        &request.shortcut,
                                    )),
                                    Err(error) => Err(error),
                                }
                            };
                            if let Ok(value) = &next {
                                set_status(&thread_status, request.kind, value);
                                let _ = app.emit(status_event(request.kind), value);
                            }
                            let _ = request.reply.send(next);
                            // The menu changes on the main thread, which may be waiting here for its next reply.
                            if matches!(request.kind, ShortcutKind::Summon) {
                                let app = app.clone();
                                std::thread::spawn(move || crate::refresh_tray_text(&app));
                            }
                        }
                    }
                }
            })
            .map_err(|error| format!("全体の近道キーの待受を始められませんでした: {error}"))?;
        let thread_id = ready_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "全体の近道キーの待受を始められませんでした。".to_string())?;
        Ok(Self {
            thread_id,
            requests: request_tx,
            status,
        })
    }

    fn configure(
        &self,
        kind: ShortcutKind,
        enabled: bool,
        shortcut: String,
    ) -> Result<HotkeyStatus, String> {
        parse_shortcut(&shortcut)?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.requests
            .send(ReconfigureRequest {
                kind,
                enabled,
                shortcut,
                reply: reply_tx,
            })
            .map_err(|_| "全体の近道キーの待受が終了しています。".to_string())?;
        let posted = unsafe { PostThreadMessageW(self.thread_id, RECONFIGURE_MESSAGE, 0, 0) };
        if posted == 0 {
            return Err("全体の近道キーの設定を Windows へ渡せませんでした。".into());
        }
        reply_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "全体の近道キーの設定に応答がありませんでした。".to_string())?
    }

    pub fn stop(&self) {
        unsafe { PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0) };
    }

    /// The key that brings the main window forward, while it is registered.
    pub(crate) fn summon_key(&self) -> Option<String> {
        let status = self.status(ShortcutKind::Summon);
        status.registered.then_some(status.shortcut)
    }

    fn status(&self, kind: ShortcutKind) -> HotkeyStatus {
        status_for(
            &self
                .status
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
            kind,
        )
        .clone()
    }
}

fn set_status(target: &Mutex<HotkeyStatuses>, kind: ShortcutKind, status: &HotkeyStatus) {
    let mut statuses = target.lock().unwrap_or_else(|error| error.into_inner());
    match kind {
        ShortcutKind::QuickAccess => statuses.quick_access = status.clone(),
        ShortcutKind::DesktopAutoType => statuses.desktop_auto_type = status.clone(),
        ShortcutKind::Summon => statuses.summon = status.clone(),
    }
}

fn register(kind: ShortcutKind, enabled: bool, shortcut: &str) -> HotkeyStatus {
    let id = hotkey_id(kind);
    unsafe { UnregisterHotKey(std::ptr::null_mut(), id) };
    if !enabled {
        return HotkeyStatus {
            enabled,
            registered: false,
            shortcut: shortcut.into(),
            error: None,
        };
    }
    let parsed = match parse_shortcut(shortcut) {
        Ok(value) => value,
        Err(error) => {
            return HotkeyStatus {
                enabled,
                registered: false,
                shortcut: shortcut.into(),
                error: Some(error),
            }
        }
    };
    let registered = unsafe {
        RegisterHotKey(
            std::ptr::null_mut(),
            id,
            parsed.modifiers | MOD_NOREPEAT,
            parsed.virtual_key,
        )
    } != 0;
    HotkeyStatus {
        enabled,
        registered,
        shortcut: shortcut.into(),
        error: (!registered).then(|| {
            format!(
                "{shortcut} は他のアプリが使っているため登録できません。別のキーを選んでください。"
            )
        }),
    }
}

fn parse_shortcut(value: &str) -> Result<ParsedShortcut, String> {
    let parts: Vec<_> = value
        .split('+')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if parts.len() < 2 {
        return Err("修飾キーとキーを + でつないでください。".into());
    }
    let mut modifiers = 0;
    for modifier in &parts[..parts.len() - 1] {
        let flag = match modifier.to_ascii_lowercase().as_str() {
            "ctrl" => MOD_CONTROL,
            "alt" => MOD_ALT,
            "shift" => MOD_SHIFT,
            "win" => MOD_WIN,
            _ => return Err("Ctrl・Alt・Shift・Win のいずれかを使ってください。".into()),
        };
        if modifiers & flag != 0 {
            return Err("同じ修飾キーを二度指定できません。".into());
        }
        modifiers |= flag;
    }
    let key = parts[parts.len() - 1].to_ascii_uppercase();
    let virtual_key = match key.as_str() {
        "SPACE" => VK_SPACE as u32,
        "F1" => VK_F1 as u32,
        "F2" => VK_F2 as u32,
        "F3" => VK_F3 as u32,
        "F4" => VK_F4 as u32,
        "F5" => VK_F5 as u32,
        "F6" => VK_F6 as u32,
        "F7" => VK_F7 as u32,
        "F8" => VK_F8 as u32,
        "F9" => VK_F9 as u32,
        "F10" => VK_F10 as u32,
        "F11" => VK_F11 as u32,
        "F12" => VK_F12 as u32,
        single if single.len() == 1 && single.as_bytes()[0].is_ascii_alphanumeric() => {
            single.as_bytes()[0] as u32
        }
        _ => return Err("英数字・Space・F1〜F12 のいずれかを指定してください。".into()),
    };
    Ok(ParsedShortcut {
        modifiers,
        virtual_key,
    })
}

#[tauri::command]
pub fn global_shortcut_configure(
    state: State<'_, GlobalShortcutController>,
    enabled: bool,
    shortcut: String,
) -> Result<HotkeyStatus, String> {
    state.configure(ShortcutKind::QuickAccess, enabled, shortcut)
}

#[tauri::command]
pub fn global_shortcut_status(state: State<'_, GlobalShortcutController>) -> HotkeyStatus {
    state.status(ShortcutKind::QuickAccess)
}

#[tauri::command]
pub fn desktop_auto_type_shortcut_configure(
    state: State<'_, GlobalShortcutController>,
    enabled: bool,
    shortcut: String,
) -> Result<HotkeyStatus, String> {
    state.configure(ShortcutKind::DesktopAutoType, enabled, shortcut)
}

#[tauri::command]
pub fn desktop_auto_type_shortcut_status(
    state: State<'_, GlobalShortcutController>,
) -> HotkeyStatus {
    state.status(ShortcutKind::DesktopAutoType)
}

#[tauri::command]
pub fn summon_shortcut_configure(
    state: State<'_, GlobalShortcutController>,
    enabled: bool,
    shortcut: String,
) -> Result<HotkeyStatus, String> {
    state.configure(ShortcutKind::Summon, enabled, shortcut)
}

#[tauri::command]
pub fn summon_shortcut_status(state: State<'_, GlobalShortcutController>) -> HotkeyStatus {
    state.status(ShortcutKind::Summon)
}

#[cfg(test)]
mod tests {
    use super::{
        configuration_is_unchanged, initial_auto_type_status, initial_status, parse_shortcut,
        initial_statuses, initial_summon_status, set_status, status_for, ShortcutKind,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        MOD_ALT, MOD_CONTROL, MOD_SHIFT, MOD_WIN, VK_F9, VK_SPACE,
    };

    #[test]
    fn parses_shortcuts_into_windows_modifier_and_virtual_key_numbers() {
        let default = parse_shortcut("Ctrl+Shift+Space").expect("default shortcut");
        assert_eq!(default.modifiers, MOD_CONTROL | MOD_SHIFT);
        assert_eq!(default.virtual_key, VK_SPACE as u32);

        let function = parse_shortcut("Ctrl+Alt+Win+F9").expect("function shortcut");
        assert_eq!(function.modifiers, MOD_CONTROL | MOD_ALT | MOD_WIN);
        assert_eq!(function.virtual_key, VK_F9 as u32);
    }

    #[test]
    fn rejects_missing_modifiers_duplicate_modifiers_and_unknown_keys() {
        for value in ["Space", "Ctrl+Ctrl+K", "Ctrl+Enter", "Ctrl+Shift+"] {
            assert!(parse_shortcut(value).is_err(), "{value}");
        }
    }

    #[test]
    fn starts_unregistered_until_the_page_listeners_are_ready() {
        let status = initial_status();
        assert!(!status.enabled);
        assert!(!status.registered);
        assert_eq!(status.shortcut, "Ctrl+Shift+Space");
        assert!(status.error.is_none());
    }

    #[test]
    fn starts_desktop_auto_type_with_its_own_disabled_default() {
        let status = initial_auto_type_status();
        assert!(!status.enabled);
        assert!(!status.registered);
        assert_eq!(status.shortcut, "Ctrl+Alt+A");
        assert!(status.error.is_none());
    }

    #[test]
    fn does_not_release_an_unchanged_registered_shortcut() {
        let mut status = initial_status();
        status.enabled = true;
        status.registered = true;
        assert!(configuration_is_unchanged(
            &status,
            true,
            "Ctrl+Shift+Space"
        ));
        assert!(!configuration_is_unchanged(
            &status,
            false,
            "Ctrl+Shift+Space"
        ));
        assert!(!configuration_is_unchanged(&status, true, "Ctrl+Alt+Q"));
    }

    #[test]
    fn changing_the_window_key_leaves_the_other_keys_alone() {
        let statuses = std::sync::Mutex::new(initial_statuses());
        let mut changed = initial_summon_status();
        changed.enabled = false;
        changed.shortcut = "Ctrl+Alt+K".into();
        set_status(&statuses, ShortcutKind::Summon, &changed);
        let statuses = statuses.into_inner().unwrap();
        assert!(!status_for(&statuses, ShortcutKind::Summon).enabled);
        assert_eq!(status_for(&statuses, ShortcutKind::Summon).shortcut, "Ctrl+Alt+K");
        assert_eq!(status_for(&statuses, ShortcutKind::QuickAccess).shortcut, "Ctrl+Shift+Space");
        assert_eq!(status_for(&statuses, ShortcutKind::DesktopAutoType).shortcut, "Ctrl+Alt+A");
    }

    // Ctrl+Shift+K brought the main window forward before quick access existed;
    // the user's hands know it, so it stays alongside the quick access key.
    #[test]
    fn keeps_ctrl_shift_k_for_the_main_window_beside_the_quick_access_key() {
        assert!(initial_summon_status().enabled);
        let summon = parse_shortcut(&initial_summon_status().shortcut).expect("default window key parses");
        let expected = parse_shortcut("Ctrl+Shift+K").expect("Ctrl+Shift+K parses");
        assert_eq!(summon.modifiers, expected.modifiers);
        assert_eq!(summon.virtual_key, expected.virtual_key);
        let quick = parse_shortcut(&initial_status().shortcut).expect("default quick access key parses");
        assert_ne!((summon.modifiers, summon.virtual_key), (quick.modifiers, quick.virtual_key));
    }
}
