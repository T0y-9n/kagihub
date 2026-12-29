//! Sends one Have I Been Pwned "breachedaccount" request for the e-mail breach watch.
//!
//! HIBP does not allow CORS for keyed APIs, so the webview cannot send this request itself. This
//! command is a thin pipe: the address is fixed to haveibeenpwned.com, the key and the address come
//! from the person's own press of the button, and the status, body and retry-after go back to the
//! TypeScript side (src/features/security/emailBreaches.ts), which decides what they mean. Nothing is
//! logged and nothing is kept here.

use serde::Serialize;
use std::io::Read;
use std::time::Duration;

const ENDPOINT: &str = "https://haveibeenpwned.com/api/v3/breachedaccount/";
const USER_AGENT: &str = "Key-Vault";
const LONGEST_BODY: u64 = 1024 * 1024;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HibpReply {
    status: u16,
    body: String,
    retry_after: Option<String>,
}

/// Percent-encodes everything except the RFC 3986 unreserved characters, so the address stays one path segment.
fn encode_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len() * 3);
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{:02X}", byte));
        }
    }
    encoded
}

fn request_url(account: &str) -> String {
    format!("{}{}?truncateResponse=false", ENDPOINT, encode_segment(account))
}

fn read_reply(response: ureq::Response) -> HibpReply {
    let status = response.status();
    let retry_after = response.header("retry-after").map(str::to_owned);
    let mut body = String::new();
    // A body that is not text, or is cut by the size limit, is passed on as far as it was read.
    let _ = response.into_reader().take(LONGEST_BODY).read_to_string(&mut body);
    HibpReply { status, body, retry_after }
}

fn send(account: &str, api_key: &str) -> Result<HibpReply, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .redirects(0)
        .build();
    let mut request = agent.get(&request_url(account)).set("User-Agent", USER_AGENT);
    if !api_key.is_empty() {
        request = request.set("hibp-api-key", api_key);
    }
    match request.call() {
        Ok(response) => Ok(read_reply(response)),
        Err(ureq::Error::Status(_, response)) => Ok(read_reply(response)),
        // No answer at all: the TypeScript side shows it as "could not connect".
        Err(ureq::Error::Transport(_)) => Err("network".to_owned()),
    }
}

#[tauri::command]
pub async fn hibp_breached_account(account: String, api_key: String) -> Result<HibpReply, String> {
    tauri::async_runtime::spawn_blocking(move || send(&account, &api_key))
        .await
        .map_err(|_| "network".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;

    // These call the real HIBP API with its documented test domain and test key (32 zeros).
    fn test_account(local: &str) -> String {
        [local, "hibp-integration-tests.com"].join("@")
    }

    #[test]
    fn keeps_the_address_in_one_path_segment() {
        assert_eq!(
            request_url(&test_account("account-exists")),
            "https://haveibeenpwned.com/api/v3/breachedaccount/account-exists%40hibp-integration-tests.com?truncateResponse=false"
        );
        assert_eq!(encode_segment("a/b?c#d"), "a%2Fb%3Fc%23d");
    }

    #[test]
    fn real_hibp_answers_breached_clean_and_wrong_key() {
        let key = "0".repeat(32);
        let breached = send(&test_account("account-exists"), &key).expect("reply");
        assert_eq!(breached.status, 200);
        assert!(breached.body.contains("\"Name\":\"Adobe\""));
        assert!(breached.body.contains("DataClasses"));
        let clean = send(&test_account("not-active-breach"), &key).expect("reply");
        assert_eq!(clean.status, 404);
        let wrong = send(&test_account("account-exists"), &"z".repeat(8)).expect("reply");
        assert_eq!(wrong.status, 401);
        let missing = send(&test_account("account-exists"), "").expect("reply");
        assert_eq!(missing.status, 401);
    }
}
