#[path = "../native_fill_host.rs"]
#[allow(dead_code)]
mod native_fill_host;
#[path = "../app_pairing.rs"]
mod app_pairing;
#[path = "../broker.rs"]
mod broker;
// The app keeps these lines in a file; a probe runs in a console and prints them.
mod desktop_log {
    pub(crate) fn note(text: &str) {
        eprintln!("{text}");
    }
}
#[cfg(windows)]
#[path = "../passkey_pipe_peer.rs"]
#[allow(dead_code)]
mod passkey_pipe_peer;
#[path = "../os_env.rs"]
#[allow(dead_code)]
mod os_env;
#[path = "../managed_apps.rs"]
#[allow(dead_code)]
mod managed_apps;
// app_pairing waits on the broker start gate; the probe has no start, so the wait just times out
// unless opened. The probe opens it itself before calling in (main below).
#[path = "../broker_startup.rs"]
#[allow(dead_code)]
mod broker_startup;
#[path = "../broker_client.rs"]
mod broker_client;
#[path = "../ui_text.rs"]
#[allow(dead_code)]
mod ui_text;

fn main() {
    // Nothing to start here: the broker is already running, so open the gate at once.
    broker_startup::open_ready();
    match app_pairing::app_pairing_pending() {
        Ok(items) => println!("pending_count={}", items.len()),
        Err(error) => println!("error={error}"),
    }
}
