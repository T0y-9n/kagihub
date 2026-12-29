//! The KagiHub desktop window.
//!
//! It hosts the same React app in `src/` as the PWA. Not rewriting it is deliberate: crypto, merging and
//! pairing live in `src/core`, independent of the UI, so changing the window changes nothing about the
//! vault's properties.
//!
//! **Why it exists.** Having to open a browser to open the vault is a burden on a PC, and it kept people from
//! finishing their migration (new passwords kept going into KeePass). The problem was the path to the vault,
//! not missing features, so what had to be added was a window.
//!
//! **Two things to watch when changing it.**
//!
//! First, never change `identifier` in `tauri.conf.json`. It determines where WebView2 keeps its data, and
//! the vault itself (IndexedDB) is there. Change it and, from the user's point of view, the vault is gone.
//!
//! Second, this layer does not touch vault contents. By design neither decryption keys nor plaintext are
//! passed to Rust; it only handles the tray and single instance. If Rust held secrets, the guarantee that
//! nothing can be read unless unlocked would rest on a code branch instead of on the key not existing.

mod app_handoff;
mod app_pairing;
mod attestation;
mod auto_backup;
mod broker;
mod broker_client;
mod broker_startup;
mod broker_watch;
mod managed_apps;
#[cfg(windows)]
mod client_certificate;
#[cfg(windows)]
mod company_signing;
#[cfg(windows)]
mod company_authenticode;
mod kv_sender_config;
mod kv_sender;
mod first_show;
mod startup_timing;
mod ui_text;
mod fill_session;
mod global_shortcut;
mod hibp_account;
mod desktop_auto_type;
mod my_number_card;
mod native_fill_host;
mod native_updater;
mod release_notice;
mod os_env;
mod os_session_lock;
// The Windows passkey plugin: CTAP2 through webauthn.dll. Compiled here for the tests; the exe is
// the separate crate passkey-provider/ (it needs its own manifest, which tauri-build would duplicate).
#[cfg(windows)]
#[allow(dead_code)]
mod passkey_plugin_ctap;
#[cfg(windows)]
#[allow(dead_code)]
mod passkey_plugin_bridge;

#[cfg(windows)]
mod passkey_pipe;
#[cfg(windows)]
mod passkey_pipe_app;
#[cfg(windows)]
pub mod broker_cli_launcher;
#[cfg(windows)]
pub mod adapter_connector;
#[cfg(windows)]
mod broker_native_peer;
#[cfg(windows)]
mod passkey_pipe_frame;
#[cfg(windows)]
mod passkey_pipe_peer;
#[cfg(windows)]
#[allow(dead_code)]
mod passkey_plugin_windows;
// Switches the provider on and off and gives Windows the list of passkeys (ids and names only).
#[cfg(windows)]
mod passkey_provider_setup;
mod remembered_key_file;
mod secure_clipboard;
mod quick_access_window;
mod signing_bridge;
#[cfg(windows)]
mod single_instance;
mod https_probe;
#[cfg(windows)]
mod env_probe;
mod ssh_agent;
#[cfg(any(windows, test))]
mod install_ssh_binding;
#[cfg(windows)]
mod install_ssh_agent;
#[cfg(windows)]
mod ssh_askpass;
#[cfg(windows)]
mod ssh_probe;
#[cfg(windows)]
mod ssh_probe_desktop;
mod site_page;
mod desktop_log;
mod windows_hello;
#[cfg(windows)]
mod vault_recipient_key;
#[cfg(test)]
mod auto_backup_tests;
#[cfg(test)]
mod tray_tests;
#[cfg(test)]
mod first_show_tests;

use ui_text::ui;
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Emitter, Manager,
};

pub fn run_native_fill_host_if_requested() -> Option<i32> {
    my_number_card::run_cli_if_requested().or_else(|| {
        #[cfg(windows)]
        {
            native_fill_host::run_mode_if_requested_with(Some(broker_cli_launcher::request_extension_token))
        }
        #[cfg(not(windows))]
        {
            native_fill_host::run_mode_if_requested_with(None)
        }
    })
}

#[cfg(windows)]
pub fn run_ssh_askpass_if_requested() -> Option<i32> {
    ssh_askpass::run_if_requested()
}

/// Sent to the window whenever the broker's status changes (who holds the port, whether ours runs).
const BROKER_STATUS_EVENT: &str = "key-vault://broker-status";

/// This process's claim to be the one desktop of the logon (single_instance.rs).
#[cfg(windows)]
static DESKTOP_INSTANCE: std::sync::OnceLock<single_instance::First> = std::sync::OnceLock::new();

/// How long a second desktop waits for the running one to answer or to finish ending.
#[cfg(windows)]
const HAND_OVER_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

/// Takes the one-desktop claim. False when a desktop already runs: it has been asked to show its
/// window (unless this start is the hidden autostart), and this process must end without starting
/// a broker or touching port 7341. When the running one was just ending, this one takes its place.
#[cfg(windows)]
fn claim_the_desktop() -> bool {
    let scope = single_instance::scope_for_port(broker::broker_port());
    match single_instance::acquire(&scope) {
        Ok(single_instance::Instance::First(first)) => {
            let _ = DESKTOP_INSTANCE.set(first);
            true
        }
        Ok(single_instance::Instance::Second(second)) => {
            let ask = !first_show::is_hidden_start();
            match second.hand_over(ask, HAND_OVER_WAIT) {
                single_instance::HandOver::TookOver(first) => {
                    let _ = DESKTOP_INSTANCE.set(first);
                    true
                }
                single_instance::HandOver::Shown => false,
                single_instance::HandOver::NoAnswer => {
                    desktop_log::note("the running desktop did not answer; this start ends");
                    if ask {
                        desktop_log::show(ui(
                            "鍵ハブはもう動いていますが、返事がありません。画面右下の鍵ハブのアイコンから終了するか、パソコンを再起動してから、もう一度開いてください。",
                            "KagiHub is already running but isn't responding. Quit it from its icon in the notification area, or restart your PC, then open KagiHub again.",
                        ));
                    }
                    false
                }
            }
        }
        Err(error) => {
            // Without the claim the desktop still works; it just cannot keep a second one out.
            desktop_log::note(&format!("single instance claim failed: {error}"));
            true
        }
    }
}

pub fn run() {
    desktop_log::report_failed_start();
    #[cfg(windows)]
    if !claim_the_desktop() {
        return;
    }
    #[cfg(windows)]
    os_env::clear_webview2_overrides();
    startup_timing::mark("run");
    startup_timing::record_launcher();
    tauri::Builder::default()
        .plugin(
            tauri::plugin::Builder::<tauri::Wry>::new("desktop-service-worker-cleanup")
                .js_init_script(include_str!("desktop_service_worker_init.js"))
                .build(),
        )
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            // Hide to the tray right after startup. A window jumping to the front at every login is only
            // a nuisance; the point of staying resident is to be there when needed.
            Some(vec!["--hidden"]),
        ))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_notification::init())
        .invoke_handler(tauri::generate_handler![
            native_updater::native_update_check,
            native_updater::native_update_install,
            release_notice::release_notice_page,
            release_notice::release_notice_check,
            #[cfg(windows)]
            company_signing::company_signing_cards,
            #[cfg(windows)]
            company_signing::company_signing_read_card,
            #[cfg(windows)]
            company_signing::company_signing_enroll,
            #[cfg(windows)]
            company_signing::company_signing_sign_setup,
            #[cfg(windows)]
            vault_recipient_key::vault_recipient_public_key,
            #[cfg(windows)]
            vault_recipient_key::vault_recipient_open_rotation,
            #[cfg(windows)]
            os_session_lock::acknowledge_suspend,
            kv_sender_config::codeworks_settings_save,
            kv_sender_config::codeworks_settings_read,
            kv_sender_config::codeworks_settings_clear,
            kv_sender::observe_status,
            kv_sender::sender_error,
            kv_sender::pending_requests,
            broker_status,
            set_ui_language,
            #[cfg(windows)]
            client_certificate::client_certificate_read,
            #[cfg(windows)]
            client_certificate::client_certificate_install,
            #[cfg(windows)]
            client_certificate::client_certificate_remove,
            #[cfg(windows)]
            client_certificate::client_certificate_is_installed,
            #[cfg(windows)]
            client_certificate::client_certificate_remove_on_lock,
            #[cfg(windows)]
            client_certificate::client_certificate_set_remove_on_lock,
            #[cfg(windows)]
            client_certificate::client_certificate_remove_session_installed,
            app_handoff::app_handoff_pending,
            app_handoff::app_handoff_install_host_keys,
            app_handoff::app_handoff_report_candidates,
            app_handoff::app_handoff_deny,
            app_handoff::app_handoff_deliver,
            #[cfg(windows)]
            app_handoff::app_handoff_deliver_dedicated,
            #[cfg(windows)]
            install_ssh_agent::app_handoff_install_signature,
            app_handoff::app_handoff_set_vault_unlocked,
            app_handoff::app_handoff_report_vault_holder,
            app_pairing::app_pairing_pending,
            app_pairing::app_pairing_decide,
            remembered_key_file::pick_and_remember_key_file,
            remembered_key_file::load_remembered_key_file,
            signing_bridge::signing_pairing_step,
            signing_bridge::signing_pending,
            #[cfg(windows)]
            ssh_probe_desktop::ssh_probe_pending,
            #[cfg(windows)]
            ssh_probe_desktop::ssh_probe_decide,
            #[cfg(windows)]
            ssh_probe_desktop::https_probe_pending,
            #[cfg(windows)]
            ssh_probe_desktop::https_probe_decide,
            #[cfg(windows)]
            ssh_probe_desktop::env_probe_pending,
            #[cfg(windows)]
            ssh_probe_desktop::env_probe_decide,
            signing_bridge::signing_submit_result,
            signing_bridge::signing_publish_session,
            signing_bridge::signing_note_failure,
            signing_bridge::notify_signing_approval_waiting,
            signing_bridge::signing_audit_recent,
            fill_session::write_fill_session,
            fill_session::clear_fill_session,
            fill_session::passkey_set_unlocked,
            fill_session::passkey_pending,
            fill_session::passkey_respond,
            fill_session::vault_session_pending,
            fill_session::vault_session_respond,
            fill_session::password_capture_pending,
            fill_session::password_capture_respond,
            native_fill_host::fill_key_public,
            native_fill_host::open_use_only_catalog,
            my_number_card::my_number_card_certificate,
            my_number_card::my_number_card_sign,
            my_number_card::my_number_card_device,
            site_page::open_site_page,
            site_page::open_mail_link,
            // Window-only: the broker and MCP have no route to these (os_env.rs).
            os_env::env_var_computer,
            os_env::env_var_status,
            os_env::env_var_register,
            os_env::env_var_unregister,
            startup_timing::startup_report,
            global_shortcut::global_shortcut_configure,
            global_shortcut::global_shortcut_status,
            global_shortcut::desktop_auto_type_shortcut_configure,
            global_shortcut::desktop_auto_type_shortcut_status,
            global_shortcut::summon_shortcut_configure,
            global_shortcut::summon_shortcut_status,
            desktop_auto_type::desktop_auto_type,
            quick_access_window::quick_access_close,
            quick_access_window::quick_access_show,
            quick_access_window::quick_access_show_unlock,
            quick_access_window::quick_access_is_open,
            #[cfg(windows)]
            passkey_provider_setup::passkey_provider_status,
            #[cfg(windows)]
            passkey_provider_setup::passkey_provider_set,
            #[cfg(windows)]
            passkey_provider_setup::passkey_provider_sync,
            ssh_agent::ssh_agent_configure,
            ssh_agent::ssh_agent_status,
            ssh_agent::ssh_agent_next_request,
            ssh_agent::ssh_agent_respond,
            windows_hello::windows_hello_available,
            windows_hello::windows_hello_enroll,
            windows_hello::windows_hello_sign,
            windows_hello::windows_hello_remove,
            secure_clipboard::secure_clipboard_write,
            secure_clipboard::secure_clipboard_clear_if,
            hibp_account::hibp_breached_account,
            // Window-only: writes the ciphertext backup into the user's folder (auto_backup.rs).
            auto_backup::auto_backup_pick_folder,
            auto_backup::auto_backup_write,
            auto_backup::auto_backup_write_saved,
        ])
        .on_page_load(|_webview, payload| {
            startup_timing::mark(match payload.event() {
                tauri::webview::PageLoadEvent::Started => "page_load_started",
                tauri::webview::PageLoadEvent::Finished => "page_load_finished",
            });
        })
        .setup(|app| {
            startup_timing::mark("setup_start");
            #[cfg(windows)]
            client_certificate::cleanup_at_lifecycle_boundary(app.handle());
            app.manage(quick_access_window::QuickAccessWindowState::default());
            app.manage(ssh_agent::SshAgentState::default());
            let shortcut = global_shortcut::GlobalShortcutController::start(app.handle().clone())
                .map_err(std::io::Error::other)?;
            app.manage(shortcut);
            kv_sender::start(app.handle().clone());
            #[cfg(windows)]
            {
                passkey_pipe_app::start(app.handle().clone());
                broker_cli_launcher::start();
            }
            build_tray(app.handle())?;
            startup_timing::mark("tray_built");
            // Keep polling for session lock and as a fallback on resume.
            let lock_handle = app.handle().clone();
            os_session_lock::start(move |signal| {
                let _ = lock_handle.emit(os_session_lock::EVENT, signal.reason());
            });
            #[cfg(windows)]
            {
                app.manage(os_session_lock::SuspendAcknowledgement::default());
                match os_session_lock::start_suspend_notifications(app.handle().clone()) {
                    Ok(registration) => {
                        app.manage(registration);
                    }
                    Err(error) => {
                        desktop_log::note(&format!("suspend notifications not registered: {error}"));
                    }
                }
            }
            #[cfg(not(debug_assertions))]
            if let Err(error) = native_fill_host::register_current_user() {
                desktop_log::note(&format!("native messaging host not registered: {error}"));
            }
            // Secure the broker before showing the window. If someone else already owns it, do not take it
            // over; connect to it instead (see broker.rs).
            startup_timing::mark("native_host_registered");
            // The broker takes about a second to come up and the page waits for setup to return,
            // so the start runs on its own thread; commands that need the broker wait for it
            // (broker_startup.rs). The states are registered empty now and filled there.
            app.manage(signing_bridge::SigningBridgeState::starting());
            // The watch starts the broker, then keeps the port: it starts the broker again when it
            // ends, and takes the port when whoever held it lets go (broker_watch.rs).
            let handle = app.handle().clone();
            let was_running = std::sync::atomic::AtomicBool::new(false);
            let recovery_shown = std::sync::atomic::AtomicBool::new(false);
            app.manage(broker_watch::Watch::start(broker_watch::WatchConfig {
                script: broker::locate_script(),
                port: broker::broker_port(),
                token: Box::new(broker::load_or_create_token),
                extra_env: Vec::new(),
                on_status: Box::new(move |status, first| {
                    use std::sync::atomic::Ordering;
                    if first {
                        startup_timing::mark("broker_ready");
                    }
                    if let Some(failure) = status.failure.as_deref() {
                        desktop_log::note(&format!("broker: {failure}"));
                        #[cfg(windows)]
                        if failure == broker::BROKER_TOKEN_RECOVERY
                            && !recovery_shown.swap(true, Ordering::SeqCst)
                        {
                            use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
                            handle.dialog()
                                .message(ui(
                                    "接続用の保護ファイルを開けないため、ブラウザーの拡張と連携アプリにつながっていません。\n\nつなぎ直しますか？\n\nつなぎ直すと、連携アプリごとに接続の許可がもう一度必要です。金庫の中身は変わりません。別の Windows アカウントで使っていた時は、つなぎ直さずに、元のアカウントで開いてください。",
                                    "KagiHub can't open its protected connection file, so the browser extension and connected apps are offline.\n\nReconnect now?\n\nIf you reconnect, you'll need to approve each connected app again. Your vault doesn't change. If you used KagiHub with another Windows account, don't reconnect; open it with that account instead.",
                                ))
                                .title(ui("鍵ハブ — 接続の復旧", "KagiHub — Restore the connection"))
                                .kind(MessageDialogKind::Error)
                                .buttons(MessageDialogButtons::YesNo)
                                .show(|reconnect| {
                                    // The watch reads the token again on its next try.
                                    if reconnect && broker::replace_unreadable_token().is_err() {
                                        desktop_log::note("the unreadable broker token could not be replaced");
                                        desktop_log::show(ui(
                                            "つなぎ直せませんでした。パソコンを再起動してから、もう一度開いてください。",
                                            "Couldn't reconnect. Restart your PC, then open KagiHub again.",
                                        ));
                                    }
                                });
                        }
                    }
                    broker_startup::set_status(status.clone());
                    let _ = handle.emit(BROKER_STATUS_EVENT, status.clone());
                    // The signing pairing is prepared on the first status and again whenever a
                    // broker comes back, because a new broker does not know the old pairing.
                    let before = was_running.swap(status.running, Ordering::SeqCst);
                    if first || (status.running && !before) {
                        handle.state::<signing_bridge::SigningBridgeState>().prepare();
                    }
                    if first {
                        startup_timing::mark("signing_ready");
                        broker_startup::open_ready();
                    }
                }),
                on_end: Box::new(broker_startup::open_ready),
            }));
            #[cfg(windows)]
            if let Some(desktop) = DESKTOP_INSTANCE.get() {
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    // A second desktop only asks this one to show its window.
                    while !desktop.released() {
                        if desktop.wait_for_second(std::time::Duration::from_secs(3600)) {
                            reveal(&handle);
                            // Answered from the event loop: a desktop that is ending never gets
                            // there, and the second one then takes its place.
                            let _ = handle.run_on_main_thread(move || desktop.acknowledge());
                        }
                    }
                });
            }
            // The window is created hidden; only a start without --hidden shows it (first_show.rs).
            first_show::begin(app.handle());
            startup_timing::mark("setup_end");
            desktop_log::started();
            Ok(())
        })
        .on_window_event(|window, event| {
            // The close button does not quit. The vault is used all day, and if "close" meant "quit" the next
            // use would start from launching again, which is the effort this app removes. Quit from the tray.
            match event {
                tauri::WindowEvent::CloseRequested { api, .. } => {
                    api.prevent_close();
                    if !quick_access_window::close(window.app_handle()) {
                        let _ = window.emit("key-vault://window-to-tray", ());
                        let _ = window.hide();
                    }
                }
                tauri::WindowEvent::Resized(_) if window.is_minimized().unwrap_or(false) => {
                    let _ = window.emit("key-vault://window-minimized", ());
                }
                _ => {}
            }
        })
        .build(tauri::generate_context!())
        .expect("鍵ハブの窓を起動できませんでした")
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                // The broker goes first, without waiting for a start in progress: whatever is slow
                // below must not keep it running, or keep the next desktop from starting.
                if let Some(watch) = app.try_state::<std::sync::Arc<broker_watch::Watch>>() {
                    watch.shutdown();
                }
                #[cfg(windows)]
                if let Some(desktop) = DESKTOP_INSTANCE.get() {
                    desktop.release();
                }
                #[cfg(windows)]
                secure_clipboard::clear_on_exit();
                #[cfg(windows)]
                client_certificate::cleanup_at_lifecycle_boundary(app);
                #[cfg(windows)]
                if let Some(registration) = app.try_state::<os_session_lock::SuspendRegistration>() {
                    registration.stop();
                }
                if let Some(shortcut) = app.try_state::<global_shortcut::GlobalShortcutController>() {
                    shortcut.stop();
                }
            }
        });
}

/// Kept so the menu can be rewritten when the page reports another language.
struct TrayItems {
    show: MenuItem<tauri::Wry>,
    autostart: MenuItem<tauri::Wry>,
    quit: MenuItem<tauri::Wry>,
}

/// Names the key that opens the window only while Windows really gives it to this app.
fn show_label(app: &tauri::AppHandle) -> String {
    #[cfg(windows)]
    if let Some(key) = app
        .try_state::<global_shortcut::GlobalShortcutController>()
        .and_then(|shortcut| shortcut.summon_key())
    {
        return ui(format!("金庫を開く ({key})"), format!("Open the vault ({key})"));
    }
    ui("金庫を開く", "Open the vault").into()
}

fn quit_label() -> &'static str {
    ui("終了", "Quit")
}

/// The page calls this when it starts and when the person changes the language.
#[tauri::command]
fn set_ui_language(window: tauri::WebviewWindow, locale: String) -> Result<(), String> {
    if window.label() != "main" {
        return Err("UI_LANGUAGE_WINDOW_INVALID".into());
    }
    ui_text::set_language(&locale)?;
    refresh_tray_text(window.app_handle());
    Ok(())
}

pub(crate) fn refresh_tray_text(app: &tauri::AppHandle) {
    let Some(items) = app.try_state::<TrayItems>() else { return };
    let _ = items.show.set_text(show_label(app));
    let _ = items.autostart.set_text(autostart_label(app));
    let _ = items.quit.set_text(quit_label());
}

fn build_tray(app: &tauri::AppHandle) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", show_label(app), true, None::<&str>)?;
    let autostart = MenuItem::with_id(app, "autostart", autostart_label(app), true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", quit_label(), true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &autostart, &quit])?;
    app.manage(TrayItems { show, autostart: autostart.clone(), quit });
    let autostart_item = autostart;
    TrayIconBuilder::new()
        .icon(app.default_window_icon().unwrap().clone())
        .tooltip(ui("鍵ハブ", "KagiHub"))
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app, event| match event.id.as_ref() {
            "show" => reveal(app),
            // The label still shows the state at creation, so read it again and rewrite it after toggling.
            "autostart" => {
                toggle_autostart(app);
                let _ = autostart_item.set_text(autostart_label(app));
            }
            // Locking is the vault side's (React) job. Just exiting here is enough: the unlocked
            // session disappears with the process.
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let tauri::tray::TrayIconEvent::Click {
                button: tauri::tray::MouseButton::Left,
                button_state: tauri::tray::MouseButtonState::Up,
                ..
            } = event
            {
                reveal(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

/// Show the window and bring it to the front. So that a merely hidden window is not mistaken for
/// "not running", always call show and set_focus together.
pub(crate) fn reveal(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Turn the current autostart state directly into the tray label.
///
/// It shows the state, not "enable / disable", so you know which it is before clicking. If the state cannot
/// be read, the item is not clickable.
fn autostart_label(app: &tauri::AppHandle) -> String {
    use tauri_plugin_autostart::ManagerExt;
    match app.autolaunch().is_enabled() {
        Ok(true) => ui("自動起動: 入 (クリックで切)", "Start with Windows: on (click to turn off)").into(),
        Ok(false) => ui("自動起動: 切 (クリックで入)", "Start with Windows: off (click to turn on)").into(),
        Err(_) => ui("自動起動: 状態を確認できません", "Start with Windows: status unavailable").into(),
    }
}

fn toggle_autostart(app: &tauri::AppHandle) {
    use tauri_plugin_autostart::ManagerExt;
    let launcher = app.autolaunch();
    let result = match launcher.is_enabled() {
        Ok(true) => launcher.disable(),
        Ok(false) => launcher.enable(),
        // Toggling without knowing the current state could turn it off when the person meant to turn it on.
        Err(error) => Err(error),
    };
    if let Err(error) = result {
        desktop_log::note(&format!("autostart not switched: {error}"));
    }
}

/// Public broker liveness only. Root and paired-app credentials stay host-only.
#[tauri::command(async)]
fn broker_status() -> Result<broker::BrokerStatus, String> {
    broker_startup::wait_until_ready();
    broker_startup::status().ok_or_else(|| "BROKER_NOT_STARTED".to_string())
}
