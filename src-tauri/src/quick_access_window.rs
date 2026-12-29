use std::sync::Mutex;
use tauri::{AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, State};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, SetForegroundWindow};

pub const OPEN_EVENT: &str = "key-vault://quick-access";
pub const CLOSED_EVENT: &str = "key-vault://quick-access-closed";

struct WindowSnapshot {
    position: PhysicalPosition<i32>,
    size: PhysicalSize<u32>,
    visible: bool,
    minimized: bool,
    maximized: bool,
    previous_foreground: usize,
}

#[derive(Default)]
pub struct QuickAccessWindowState(Mutex<Option<WindowSnapshot>>);

pub fn show(app: &AppHandle) {
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let state = app.state::<QuickAccessWindowState>();
    let mut snapshot = state.0.lock().unwrap_or_else(|error| error.into_inner());
    if snapshot.is_none() {
        let Ok(position) = window.outer_position() else {
            return;
        };
        let Ok(size) = window.outer_size() else {
            return;
        };
        *snapshot = Some(WindowSnapshot {
            position,
            size,
            visible: window.is_visible().unwrap_or(true),
            minimized: window.is_minimized().unwrap_or(false),
            maximized: window.is_maximized().unwrap_or(false),
            previous_foreground: unsafe { GetForegroundWindow() } as usize,
        });
    }
    let _ = window.unmaximize();
    let _ = window.set_size(tauri::LogicalSize::new(720.0, 660.0));
    let _ = window.center();
    let _ = window.show();
    let _ = window.unminimize();
    let _ = window.set_focus();
    let _ = app.emit(OPEN_EVENT, ());
}

fn restore(app: &AppHandle, reveal_unlock: bool) -> bool {
    let Some(window) = app.get_webview_window("main") else {
        return false;
    };
    let state = app.state::<QuickAccessWindowState>();
    let mut state_guard = state.0.lock().unwrap_or_else(|error| error.into_inner());
    let snapshot = state_guard.take();
    let Some(snapshot) = snapshot else {
        return false;
    };
    let _ = window.unmaximize();
    let _ = window.set_size(snapshot.size);
    let _ = window.set_position(snapshot.position);
    if snapshot.maximized {
        let _ = window.maximize();
    }
    if reveal_unlock {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    } else if snapshot.minimized {
        let _ = window.minimize();
    } else if snapshot.visible {
        let _ = window.show();
    } else {
        let _ = window.hide();
    }
    if !reveal_unlock && snapshot.previous_foreground != 0 {
        unsafe { SetForegroundWindow(snapshot.previous_foreground as HWND) };
    }
    let _ = app.emit(CLOSED_EVENT, ());
    true
}

pub fn close(app: &AppHandle) -> bool {
    restore(app, false)
}

#[tauri::command]
pub fn quick_access_is_open(state: State<'_, QuickAccessWindowState>) -> bool {
    state
        .0
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .is_some()
}

#[tauri::command]
pub fn quick_access_close(app: AppHandle) {
    close(&app);
}

#[tauri::command]
pub fn quick_access_show(app: AppHandle) {
    show(&app);
}

#[tauri::command]
pub fn quick_access_show_unlock(app: AppHandle) {
    restore(&app, true);
}
