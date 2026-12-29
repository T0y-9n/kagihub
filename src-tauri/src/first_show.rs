//! Shows the main window once per launch, when the page has something to show.
//!
//! The window is created hidden (`visible: false` in tauri.conf.json). It used to be created visible
//! and hidden afterwards for `--hidden`, so every autostart showed a blank white window until the
//! webview existed; on a PC still busy after a restart that lasted long enough to look broken.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// The page reports itself once it has drawn. A page that never does must not leave a start with no
/// window at all, so the window is shown anyway after this long.
const PAGE_WAIT: Duration = Duration::from_secs(5);

struct FirstShow(AtomicBool);

impl FirstShow {
    const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// A start that wants its window. A hidden start never calls this.
    fn want(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// True once per launch, for whoever comes first: the page or the end of the wait. A window the
    /// user has closed since then stays closed.
    fn take(&self) -> bool {
        self.0.swap(false, Ordering::SeqCst)
    }
}

static FIRST_SHOW: FirstShow = FirstShow::new();

/// True for the autostart, which stays in the notification area.
pub(crate) fn is_hidden_start() -> bool {
    std::env::args().any(|argument| argument == "--hidden")
}

/// Called at the end of setup.
pub(crate) fn begin(app: &tauri::AppHandle) {
    if is_hidden_start() {
        return;
    }
    FIRST_SHOW.want();
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(PAGE_WAIT);
        page_ready(&app);
    });
}

/// Called when the page has drawn, and when the wait for it is over.
pub(crate) fn page_ready(app: &tauri::AppHandle) {
    if FIRST_SHOW.take() {
        crate::reveal(app);
        crate::startup_timing::mark("window_shown");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hidden_start_never_shows_the_window_by_itself() {
        assert!(!FirstShow::new().take());
    }

    #[test]
    fn a_normal_start_shows_the_window_once() {
        let first = FirstShow::new();
        first.want();
        assert!(first.take());
        assert!(!first.take(), "the end of the wait must not reopen a window the user closed");
    }
}
