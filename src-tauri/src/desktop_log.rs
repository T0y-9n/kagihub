//! Errors of the desktop process itself. It is a GUI program without a console, so what it prints
//! is lost; it keeps a short file instead, and says so on screen when it can't start at all.

use crate::ui_text::ui;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

const KEEP_LINES: usize = 300;

static WRITING: Mutex<()> = Mutex::new(());
static STARTED: AtomicBool = AtomicBool::new(false);

fn path() -> Option<PathBuf> {
    crate::broker::native_state_directory().ok().map(|directory| directory.join("desktop.log"))
}

/// Keeps one line. Never pass a secret or anything read from the vault.
pub(crate) fn note(text: &str) {
    eprintln!("KagiHub: {text}");
    // A test run must not write into the state of the installed app.
    if cfg!(test) {
        return;
    }
    if let Some(path) = path() {
        let _writing = WRITING.lock().unwrap_or_else(|error| error.into_inner());
        let _ = crate::startup_timing::append_kept(&path, &line(text), KEEP_LINES);
    }
}

fn line(text: &str) -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_secs());
    format!("unix={seconds} {}", text.replace(['\r', '\n'], " "))
}

/// Until `started`, a panic is a failed start. Tauri panics when setup returns an error, and the
/// process would otherwise end without a trace on screen.
pub(crate) fn report_failed_start() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        previous(panic);
        note(&panic.to_string());
        if !STARTED.swap(true, Ordering::SeqCst) {
            show(&failed_start_text(path().map(|path| path.display().to_string())));
        }
    }));
}

pub(crate) fn started() {
    STARTED.store(true, Ordering::SeqCst);
}

fn failed_start_text(log: Option<String>) -> String {
    let text = ui(
        "鍵ハブを起動できませんでした。パソコンを再起動してから、もう一度開いてください。",
        "KagiHub couldn't start. Restart your PC, then open KagiHub again.",
    );
    match log {
        Some(log) => format!("{text}\n\n{}\n{log}", ui("直らない時の記録", "If that doesn't help, see this log")),
        None => text.into(),
    }
}

#[cfg(windows)]
pub(crate) fn show(text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK, MB_SETFOREGROUND};
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (text, title) = (wide(text), wide(ui("鍵ハブ", "KagiHub")));
    // SAFETY: both strings are null-terminated and live until the box is closed.
    unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR | MB_SETFOREGROUND)
    };
}

#[cfg(not(windows))]
pub(crate) fn show(_text: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_start_names_the_log_and_a_note_stays_on_one_line() {
        assert!(failed_start_text(Some(r"C:\state\desktop.log".into())).ends_with("\nC:\\state\\desktop.log"));
        assert!(!failed_start_text(None).contains('\n'));
        assert!(line("first\r\nsecond").ends_with(" first  second"));
    }
}
