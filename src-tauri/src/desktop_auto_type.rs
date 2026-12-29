use serde::{Deserialize, Serialize};
use std::{
    mem::size_of,
    path::Path,
    ptr,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HWND},
    System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    },
    UI::{
        Input::KeyboardAndMouse::{
            GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT,
            KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, VK_ESCAPE, VK_RETURN, VK_TAB,
        },
        WindowsAndMessaging::{
            GetForegroundWindow, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
            SetForegroundWindow,
        },
    },
};

/// As long as the page keeps the chosen target (PENDING_TARGET_MILLISECONDS).
const TARGET_LIFETIME: Duration = Duration::from_secs(120);
static SELECTED_TARGET: Mutex<Option<SelectedTarget>> = Mutex::new(None);
static TYPING: Mutex<()> = Mutex::new(());

const MAX_STEPS: usize = 24;
const MIN_WAIT_MILLISECONDS: u32 = 50;
const MAX_WAIT_MILLISECONDS: u32 = 2_000;
const MAX_TOTAL_WAIT_MILLISECONDS: u32 = 5_000;
pub const REQUEST_EVENT: &str = "key-vault://desktop-auto-type-request";

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DesktopAutoTypeTarget {
    target_hwnd: String,
    title: String,
    executable_name: String,
}

fn window_title(hwnd: HWND) -> String {
    let length = unsafe { GetWindowTextLengthW(hwnd) }.clamp(0, 32_768) as usize;
    let mut buffer = vec![0_u16; length + 2];
    let copied = unsafe { GetWindowTextW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32) };
    String::from_utf16_lossy(&buffer[..copied.max(0) as usize])
}

fn executable_path(process_id: u32) -> Option<String> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
    if process.is_null() {
        return None;
    }
    let mut buffer = vec![0_u16; 32_768];
    let mut length = buffer.len() as u32;
    let read = unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            buffer.as_mut_ptr(),
            &mut length,
        )
    } != 0;
    unsafe { CloseHandle(process) };
    if !read {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..length as usize]))
}

fn window_owner(hwnd: HWND) -> (u32, u32) {
    let mut process_id = 0;
    let thread_id = unsafe { GetWindowThreadProcessId(hwnd, &mut process_id) };
    (thread_id, process_id)
}

struct SelectedTarget {
    hwnd: usize,
    owner: (u32, u32),
    title: String,
    executable_path: String,
    selected_at: Instant,
}

impl SelectedTarget {
    fn capture(hwnd: HWND) -> Option<Self> {
        let owner = window_owner(hwnd);
        if owner.0 == 0 {
            return None;
        }
        let executable_path = executable_path(owner.1)?;
        let title = window_title(hwnd);
        (window_owner(hwnd) == owner).then_some(Self {
            hwnd: hwnd as usize,
            owner,
            title,
            executable_path,
            selected_at: Instant::now(),
        })
    }

    fn matches_window(&self) -> bool {
        let hwnd = self.hwnd as HWND;
        window_owner(hwnd) == self.owner && window_title(hwnd) == self.title
    }
}

fn take_selected_target(
    selection: &Mutex<Option<SelectedTarget>>,
    hwnd: usize,
) -> Option<SelectedTarget> {
    let mut selected = selection.lock().ok()?;
    if !selected
        .as_ref()
        .is_some_and(|target| target.hwnd == hwnd && target.selected_at.elapsed() < TARGET_LIFETIME)
    {
        return None;
    }
    selected.take()
}

pub fn emit_foreground_target(app: &AppHandle) {
    let Ok(mut selected) = SELECTED_TARGET.lock() else {
        return;
    };
    *selected = None;
    let target = unsafe { GetForegroundWindow() };
    if target.is_null() {
        return;
    }
    if app
        .get_webview_window("main")
        .and_then(|window| window.hwnd().ok())
        .is_some_and(|own| own.0 == target)
    {
        return;
    }
    let Some(target) = SelectedTarget::capture(target) else {
        return;
    };
    if unsafe { GetForegroundWindow() } as usize != target.hwnd {
        return;
    }
    let payload = DesktopAutoTypeTarget {
        target_hwnd: target.hwnd.to_string(),
        title: target.title.clone(),
        executable_name: Path::new(&target.executable_path)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("不明なアプリ")
            .to_owned(),
    };
    *selected = Some(target);
    drop(selected);
    let _ = app.emit(REQUEST_EVENT, payload);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum DesktopAutoTypeStatus {
    Typed,
    TargetChanged,
    Cancelled,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopAutoTypeResult {
    pub status: DesktopAutoTypeStatus,
}

#[derive(Deserialize)]
pub(crate) struct EphemeralText(String);

impl Drop for EphemeralText {
    fn drop(&mut self) {
        // Volatile writes keep the explicit wipe from being optimized away.
        unsafe {
            for byte in self.0.as_mut_vec() {
                ptr::write_volatile(byte, 0);
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub(crate) enum DesktopAutoTypeStep {
    Text { value: EphemeralText },
    Key { key: DesktopAutoTypeKey },
    Wait { milliseconds: u32 },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum DesktopAutoTypeKey {
    Tab,
    Enter,
}

impl DesktopAutoTypeStep {
    #[cfg(test)]
    fn text(value: &str) -> Self {
        Self::Text {
            value: EphemeralText(value.to_owned()),
        }
    }

    #[cfg(test)]
    fn wait(milliseconds: u32) -> Self {
        Self::Wait { milliseconds }
    }
}

enum ContinueState {
    Continue,
    TargetChanged,
    Cancelled,
}

fn continue_state(target: &SelectedTarget) -> ContinueState {
    if !target.matches_window() || unsafe { GetForegroundWindow() } as usize != target.hwnd {
        ContinueState::TargetChanged
    } else if unsafe { GetAsyncKeyState(VK_ESCAPE as i32) } < 0 {
        ContinueState::Cancelled
    } else {
        ContinueState::Continue
    }
}

fn stopped_result(state: ContinueState) -> Option<DesktopAutoTypeResult> {
    match state {
        ContinueState::Continue => None,
        ContinueState::TargetChanged => Some(DesktopAutoTypeResult {
            status: DesktopAutoTypeStatus::TargetChanged,
        }),
        ContinueState::Cancelled => Some(DesktopAutoTypeResult {
            status: DesktopAutoTypeStatus::Cancelled,
        }),
    }
}

fn keyboard_input(virtual_key: u16, scan_code: u16, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: virtual_key,
                wScan: scan_code,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn send_key_pair(virtual_key: u16, scan_code: u16, flags: u32) -> Result<(), String> {
    let inputs = [
        keyboard_input(virtual_key, scan_code, flags),
        keyboard_input(virtual_key, scan_code, flags | KEYEVENTF_KEYUP),
    ];
    let sent = unsafe {
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            size_of::<INPUT>() as i32,
        )
    };
    if sent == inputs.len() as u32 {
        Ok(())
    } else {
        // A partial virtual-key send must not leave Tab or Enter held down.
        if sent == 1 && virtual_key != 0 {
            let release = keyboard_input(virtual_key, scan_code, flags | KEYEVENTF_KEYUP);
            unsafe { SendInput(1, &release, size_of::<INPUT>() as i32) };
        }
        Err("この窓には打ち込めません (管理者の窓)".into())
    }
}

fn desktop_auto_type_impl(
    target: SelectedTarget,
    steps: Vec<DesktopAutoTypeStep>,
) -> Result<DesktopAutoTypeResult, String> {
    if steps.is_empty() || steps.len() > MAX_STEPS {
        return Err("Auto-Type の手順が多すぎます。".into());
    }
    let mut total_wait = 0_u32;
    for step in &steps {
        if let DesktopAutoTypeStep::Wait { milliseconds } = step {
            if *milliseconds < MIN_WAIT_MILLISECONDS || *milliseconds > MAX_WAIT_MILLISECONDS {
                return Err("Auto-Type の待ち時間が範囲外です。".into());
            }
            total_wait = total_wait.saturating_add(*milliseconds);
        }
    }
    if total_wait > MAX_TOTAL_WAIT_MILLISECONDS {
        return Err("Auto-Type の待ち時間の合計が長すぎます。".into());
    }

    if executable_path(target.owner.1).as_deref() != Some(target.executable_path.as_str())
        || !target.matches_window()
    {
        return Ok(DesktopAutoTypeResult {
            status: DesktopAutoTypeStatus::TargetChanged,
        });
    }
    unsafe { SetForegroundWindow(target.hwnd as HWND) };
    for step in steps {
        if let Some(result) = stopped_result(continue_state(&target)) {
            return Ok(result);
        }
        match step {
            DesktopAutoTypeStep::Text { value } => {
                for unit in value.0.encode_utf16() {
                    if let Some(result) = stopped_result(continue_state(&target)) {
                        return Ok(result);
                    }
                    send_key_pair(0, unit, KEYEVENTF_UNICODE)?;
                }
            }
            DesktopAutoTypeStep::Key { key } => {
                let virtual_key = match key {
                    DesktopAutoTypeKey::Tab => VK_TAB,
                    DesktopAutoTypeKey::Enter => VK_RETURN,
                };
                send_key_pair(virtual_key, 0, 0)?;
            }
            DesktopAutoTypeStep::Wait { milliseconds } => {
                let mut remaining = milliseconds;
                while remaining > 0 {
                    let slice = remaining.min(10);
                    thread::sleep(Duration::from_millis(slice.into()));
                    remaining -= slice;
                    if let Some(result) = stopped_result(continue_state(&target)) {
                        return Ok(result);
                    }
                }
            }
        }
    }
    Ok(DesktopAutoTypeResult {
        status: DesktopAutoTypeStatus::Typed,
    })
}

#[tauri::command(async)]
pub fn desktop_auto_type(
    target_hwnd: String,
    steps: Vec<DesktopAutoTypeStep>,
) -> Result<DesktopAutoTypeResult, String> {
    let raw = target_hwnd
        .parse::<usize>()
        .map_err(|_| "打ち込む先の窓が正しくありません。".to_string())?;
    let _typing = TYPING.try_lock().map_err(|_| "自動入力を実行中です。")?;
    let target = take_selected_target(&SELECTED_TARGET, raw)
        .ok_or("自動入力の近道キーで、もう一度入力先を選んでください。")?;
    desktop_auto_type_impl(target, steps)
}

#[cfg(all(test, windows))]
mod tests {
    use super::{
        desktop_auto_type, desktop_auto_type_impl, take_selected_target, DesktopAutoTypeStatus,
        DesktopAutoTypeStep, SelectedTarget, TARGET_LIFETIME,
    };
    use std::{
        ptr,
        sync::{mpsc, Mutex},
        thread,
        time::Duration,
    };
    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        System::Threading::AttachThreadInput,
        UI::{
            Input::KeyboardAndMouse::{SetActiveWindow, SetFocus},
            WindowsAndMessaging::{
                BringWindowToTop, CreateWindowExW, DestroyWindow, DispatchMessageW,
                GetForegroundWindow, GetMessageW, GetWindowTextLengthW, GetWindowTextW,
                GetWindowThreadProcessId, PeekMessageW, PostThreadMessageW, SetForegroundWindow,
                SetWindowTextW, TranslateMessage, MSG, PM_NOREMOVE, WM_APP, WM_QUIT, WS_CHILD,
                WS_EX_TOOLWINDOW, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
            },
        },
    };

    const FOCUS_MESSAGE: u32 = WM_APP + 0x72;
    static FOREGROUND_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain([0]).collect()
    }

    struct TestEditWindow {
        hwnd: HWND,
        input: HWND,
        thread_id: u32,
        worker: Option<thread::JoinHandle<()>>,
    }

    unsafe impl Send for TestEditWindow {}

    impl TestEditWindow {
        fn create() -> Self {
            let (ready_tx, ready_rx) = mpsc::sync_channel(1);
            let worker = thread::spawn(move || unsafe {
                let mut message: MSG = std::mem::zeroed();
                PeekMessageW(&mut message, ptr::null_mut(), 0, 0, PM_NOREMOVE);
                let thread_id = windows_sys::Win32::System::Threading::GetCurrentThreadId();
                let class_name = wide("STATIC");
                let title = wide("Auto-Type test window");
                let hwnd = CreateWindowExW(
                    WS_EX_TOOLWINDOW,
                    class_name.as_ptr(),
                    title.as_ptr(),
                    WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                    -32_000,
                    -32_000,
                    320,
                    120,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null(),
                );
                let input = CreateWindowExW(
                    0,
                    wide("EDIT").as_ptr(),
                    wide("").as_ptr(),
                    WS_CHILD | WS_VISIBLE,
                    0,
                    0,
                    240,
                    60,
                    hwnd,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null(),
                );
                ready_tx
                    .send((hwnd as usize, input as usize, thread_id))
                    .expect("send test window");
                while GetMessageW(&mut message, ptr::null_mut(), 0, 0) > 0 {
                    if message.message == FOCUS_MESSAGE {
                        let foreground_thread =
                            GetWindowThreadProcessId(GetForegroundWindow(), ptr::null_mut());
                        if foreground_thread != 0 && foreground_thread != thread_id {
                            AttachThreadInput(thread_id, foreground_thread, 1);
                        }
                        BringWindowToTop(hwnd);
                        SetActiveWindow(hwnd);
                        SetForegroundWindow(hwnd);
                        SetFocus(input);
                        if foreground_thread != 0 && foreground_thread != thread_id {
                            AttachThreadInput(thread_id, foreground_thread, 0);
                        }
                    } else {
                        TranslateMessage(&message);
                        DispatchMessageW(&message);
                    }
                }
                DestroyWindow(hwnd);
            });
            let (raw_hwnd, raw_input, thread_id) =
                ready_rx.recv().expect("create real EDIT window");
            let hwnd = raw_hwnd as HWND;
            assert!(
                !hwnd.is_null(),
                "CreateWindowExW must create the EDIT window"
            );
            let input = raw_input as HWND;
            assert!(
                !input.is_null(),
                "CreateWindowExW must create the EDIT control"
            );
            Self {
                hwnd,
                input,
                thread_id,
                worker: Some(worker),
            }
        }

        fn focus(&self) -> bool {
            unsafe {
                PostThreadMessageW(
                    self.thread_id,
                    FOCUS_MESSAGE,
                    WPARAM::default(),
                    LPARAM::default(),
                )
            };
            for _ in 0..50 {
                if unsafe { GetForegroundWindow() } == self.hwnd {
                    return true;
                }
                thread::sleep(Duration::from_millis(10));
            }
            false
        }

        fn text(&self) -> String {
            let length = unsafe { GetWindowTextLengthW(self.input) };
            let mut buffer = vec![0_u16; length.max(0) as usize + 1];
            let copied =
                unsafe { GetWindowTextW(self.input, buffer.as_mut_ptr(), buffer.len() as i32) };
            String::from_utf16_lossy(&buffer[..copied.max(0) as usize])
        }

        fn wait_for_contains(&self, expected: &str) -> String {
            for _ in 0..200 {
                let actual = self.text();
                if actual.contains(expected) {
                    return actual;
                }
                thread::sleep(Duration::from_millis(10));
            }
            self.text()
        }
    }

    impl Drop for TestEditWindow {
        fn drop(&mut self) {
            unsafe {
                PostThreadMessageW(
                    self.thread_id,
                    WM_QUIT,
                    WPARAM::default(),
                    LPARAM::default(),
                )
            };
            if let Some(worker) = self.worker.take() {
                worker.join().expect("join EDIT window thread");
            }
        }
    }

    #[test]
    fn sends_unicode_text_to_a_real_edit_window() {
        let _foreground = FOREGROUND_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let target = TestEditWindow::create();
        assert!(
            target.focus(),
            "the real EDIT window must become foreground"
        );

        let result = desktop_auto_type_impl(
            SelectedTarget::capture(target.hwnd).unwrap(),
            vec![DesktopAutoTypeStep::text("狐の鍵")],
        )
        .expect("SendInput to the real EDIT window");

        assert_eq!(result.status, DesktopAutoTypeStatus::Typed);
        assert!(target.wait_for_contains("狐の鍵").contains("狐の鍵"));
    }

    #[test]
    fn stops_before_the_next_step_when_the_foreground_window_changes() {
        let _foreground = FOREGROUND_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let target = TestEditWindow::create();
        let other = TestEditWindow::create();
        assert!(
            target.focus(),
            "the target EDIT window must become foreground"
        );
        let other_hwnd = other.hwnd as usize;
        let other_thread_id = other.thread_id;
        let changer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            unsafe {
                PostThreadMessageW(
                    other_thread_id,
                    FOCUS_MESSAGE,
                    WPARAM::default(),
                    LPARAM::default(),
                );
            }
            for _ in 0..50 {
                if unsafe { GetForegroundWindow() } as usize == other_hwnd {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
        });

        let result = desktop_auto_type_impl(
            SelectedTarget::capture(target.hwnd).unwrap(),
            vec![
                DesktopAutoTypeStep::text("始"),
                DesktopAutoTypeStep::wait(300),
                DesktopAutoTypeStep::text("終"),
            ],
        )
        .expect("foreground change is a safe stop");
        changer.join().expect("foreground changer");

        assert_eq!(result.status, DesktopAutoTypeStatus::TargetChanged);
        let received = target.wait_for_contains("始");
        assert!(received.contains("始"));
        assert!(!received.contains("終"));
    }
    #[test]
    fn stops_when_the_selected_window_title_changes_during_a_wait() {
        let _foreground = FOREGROUND_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let target = TestEditWindow::create();
        assert!(target.focus());
        let hwnd = target.hwnd as usize;
        let rename = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            assert_ne!(
                unsafe { SetWindowTextW(hwnd as HWND, wide("Other document").as_ptr()) },
                0
            );
        });
        let result = desktop_auto_type_impl(
            SelectedTarget::capture(target.hwnd).unwrap(),
            vec![
                DesktopAutoTypeStep::wait(500),
                DesktopAutoTypeStep::text("試験"),
            ],
        )
        .expect("a changed title is a safe stop");
        rename.join().expect("window title change");
        assert_eq!(result.status, DesktopAutoTypeStatus::TargetChanged);
        assert!(target.text().is_empty());
    }
    #[test]
    fn rejects_a_real_window_that_was_not_selected() {
        let target = TestEditWindow::create();
        let result = desktop_auto_type(
            (target.hwnd as usize).to_string(),
            vec![DesktopAutoTypeStep::text("試験")],
        );
        assert!(result.is_err());
        assert!(target.text().is_empty());
    }

    #[test]
    fn selected_window_can_be_taken_once_and_expires() {
        let target = TestEditWindow::create();
        let other = TestEditWindow::create();
        let hwnd = target.hwnd as usize;
        let selected = Mutex::new(SelectedTarget::capture(target.hwnd));
        assert!(take_selected_target(&selected, other.hwnd as usize).is_none());
        assert!(take_selected_target(&selected, hwnd).is_some());
        assert!(take_selected_target(&selected, hwnd).is_none());

        let mut expired = SelectedTarget::capture(target.hwnd).unwrap();
        expired.selected_at -= TARGET_LIFETIME;
        *selected.lock().unwrap() = Some(expired);
        assert!(take_selected_target(&selected, hwnd).is_none());
    }
}
