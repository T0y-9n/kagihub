// Do not open a console window in Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

const HELP_TEXT: &str = "Usage: key-vault-desktop.exe [--hidden]\n\nOptions:\n  --hidden    Start with the main window hidden\n  -h, --help  Print help";

fn help_requested(arguments: impl IntoIterator<Item = std::ffi::OsString>) -> bool {
    arguments
        .into_iter()
        .any(|argument| argument == "--help" || argument == "-h")
}

fn main() {
    #[cfg(windows)]
    if let Some(code) = key_vault_desktop_lib::run_ssh_askpass_if_requested() {
        std::process::exit(code);
    }
    if help_requested(std::env::args_os().skip(1)) {
        println!("{HELP_TEXT}");
        return;
    }
    if let Some(code) = key_vault_desktop_lib::run_native_fill_host_if_requested() {
        std::process::exit(code);
    }
    key_vault_desktop_lib::run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_flags_are_recognized_without_tauri_startup() {
        assert!(help_requested(["--help".into()]));
        assert!(help_requested(["-h".into()]));
    }

    #[test]
    fn existing_hidden_flag_does_not_request_help() {
        assert!(!help_requested(["--hidden".into()]));
    }

    #[test]
    fn help_describes_existing_hidden_flag() {
        assert!(HELP_TEXT.contains("--hidden"));
    }
}
