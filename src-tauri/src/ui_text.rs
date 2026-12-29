//! The language of the text this process draws itself: the tray menu, Windows dialogs and notifications.
//!
//! Everything inside the window is translated by the page (src/i18n). The page tells this module which
//! language it shows, at start and on every change, so both sides speak the same language.
//! Until the page has reported, the Windows display language decides, by the same rule as the page:
//! Japanese Windows gets Japanese, any other gets English.

use std::sync::atomic::{AtomicU8, Ordering};

const UNSET: u8 = 0;
const JAPANESE: u8 = 1;
const ENGLISH: u8 = 2;

static LANGUAGE: AtomicU8 = AtomicU8::new(UNSET);

#[cfg(all(windows, not(test)))]
fn system_is_japanese() -> bool {
    const LANG_JAPANESE: u16 = 0x11;
    // SAFETY: no arguments; the call only reads the display language of the current user.
    let language = unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() };
    language & 0x3ff == LANG_JAPANESE
}

/// Tests compare the Japanese text, so they do not depend on the language of the PC.
#[cfg(any(not(windows), test))]
fn system_is_japanese() -> bool {
    true
}

fn is_japanese(language: u8) -> bool {
    match language {
        JAPANESE => true,
        ENGLISH => false,
        _ => system_is_japanese(),
    }
}

/// Picks the text to draw. Both are written side by side where they are used.
pub(crate) fn ui<T>(japanese: T, english: T) -> T {
    if is_japanese(LANGUAGE.load(Ordering::SeqCst)) { japanese } else { english }
}

fn language_code(locale: &str) -> Option<u8> {
    match locale {
        "ja" => Some(JAPANESE),
        "en" => Some(ENGLISH),
        _ => None,
    }
}

/// Remembers the language the page shows. The command that calls this lives in lib.rs with the tray, because
/// app_pairing.rs and this file are also compiled into bin/key-vault-pairing-probe.rs, which has neither.
pub(crate) fn set_language(locale: &str) -> Result<(), String> {
    let code = language_code(locale).ok_or("UI_LANGUAGE_INVALID")?;
    LANGUAGE.store(code, Ordering::SeqCst);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reported_language_wins_and_unknown_ones_are_refused() {
        assert_eq!(language_code("ja"), Some(JAPANESE));
        assert_eq!(language_code("en"), Some(ENGLISH));
        assert_eq!(language_code("fr"), None);
        assert!(is_japanese(JAPANESE));
        assert!(!is_japanese(ENGLISH));
        assert!(is_japanese(UNSET));
    }
}
