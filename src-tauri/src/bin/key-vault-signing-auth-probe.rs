#[path = "../native_fill_host.rs"]
#[allow(dead_code)]
mod native_fill_host;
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
#[path = "../broker_client.rs"]
mod broker_client;

const APP_ID: &str = "key-vault-desktop";

fn main() {
    match broker::load_or_create_token() {
        Ok(root_token) => {
            println!(
                "broker_root_auth={}",
                if broker_client::broker_knows_token(broker::BROKER_PORT, &root_token) {
                    "ok"
                } else {
                    "mismatch"
                }
            );
            println!(
                "paired_list_auth={}",
                if broker_client::authenticated_get(
                    broker::BROKER_PORT,
                    &root_token,
                    "/v1/apps/paired",
                )
                .is_ok()
                {
                    "ok"
                } else {
                    "error"
                }
            );
        }
        Err(error) => println!("broker_root_auth=error:{error}"),
    }
    let token = match broker::load_paired_app_token(APP_ID) {
        Ok(Some(token)) => token,
        Ok(None) => {
            println!("paired_token=missing");
            return;
        }
        Err(error) => {
            println!("paired_token=error:{error}");
            return;
        }
    };
    println!("paired_token=loaded");
    match broker_client::authenticated_app_get(
        broker::BROKER_PORT,
        APP_ID,
        &token,
        "/v1/signing/requests/pending",
    ) {
        Ok(body) if body.contains("\"requests\"") => println!("signing_pending_auth=ok"),
        Ok(_) => println!("signing_pending_auth=invalid_response"),
        Err(error) => println!("signing_pending_auth=error:{}", error.0),
    }
}
