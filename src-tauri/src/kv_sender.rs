use std::sync::{mpsc, Mutex, OnceLock};
use crate::ui_text::ui;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tauri::{Emitter, Manager};
use tauri_plugin_notification::NotificationExt;
use std::collections::VecDeque;
use std::io::Read;

const SEEN_LIMIT: usize = 256;
const MAX_RESPONSE_BYTES: usize = 65536;
const MAX_REQUEST_ITEMS: usize = 50;
const MAX_NOTIFICATIONS: usize = 3;

#[derive(Clone, serde::Serialize)]
pub(crate) struct PendingRequest {
    request_id: String,
    seat_name: String,
    reason: String,
    created_at: String,
    expires_at: String,
}

fn days_in_month(year: u32, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => Some(29),
        2 => Some(28),
        _ => None,
    }
}

fn iso_time(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20 || bytes.last() != Some(&b'Z') { return false; }
    for (index, byte) in bytes.iter().enumerate() {
        let valid = match index {
            4 | 7 => *byte == b'-', 10 => *byte == b'T', 13 | 16 => *byte == b':',
            19 if bytes.len() > 20 => *byte == b'.',
            index if index == bytes.len() - 1 => *byte == b'Z',
            _ => byte.is_ascii_digit(),
        };
        if !valid { return false; }
    }
    if bytes.len() == 21 { return false; }
    let number = |start, end| value.get(start..end).and_then(|part| part.parse::<u32>().ok());
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (number(0, 4), number(5, 7), number(8, 10), number(11, 13), number(14, 16), number(17, 19)) else { return false; };
    let Some(days) = days_in_month(year, month) else { return false; };
    year > 0 && day > 0 && day <= days && hour < 24 && minute < 60 && second < 60
}

fn request_unexpired(expires_at: &str, now: Duration) -> bool {
    if !iso_time(expires_at) { return false; }
    let number = |start, end| expires_at[start..end].parse::<i64>().unwrap_or(0);
    let year = number(0, 4);
    let month = number(5, 7);
    let previous_year = year - 1;
    let days_before_year = |value: i64| 365 * value + value / 4 - value / 100 + value / 400;
    let mut days = days_before_year(previous_year) - days_before_year(1969);
    for current_month in 1..month {
        days += i64::from(days_in_month(year as u32, current_month as u32).unwrap_or(0));
    }
    days += number(8, 10) - 1;
    let seconds = days * 86400 + number(11, 13) * 3600 + number(14, 16) * 60 + number(17, 19);
    match i128::from(seconds).cmp(&i128::from(now.as_secs())) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => {
            let fraction = if expires_at.len() > 20 { &expires_at[20..expires_at.len() - 1] } else { "" };
            let now_fraction = format!("{:09}", now.subsec_nanos());
            let length = fraction.len().max(now_fraction.len());
            (0..length).map(|index| fraction.as_bytes().get(index).copied().unwrap_or(b'0'))
                .cmp((0..length).map(|index| now_fraction.as_bytes().get(index).copied().unwrap_or(b'0'))) == std::cmp::Ordering::Greater
        }
    }
}

fn retain_unexpired(requests: &mut Vec<PendingRequest>) {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(now) => requests.retain(|request| request_unexpired(&request.expires_at, now)),
        Err(_) => requests.clear(),
    }
}

fn parse_request(item: &serde_json::Value) -> Option<PendingRequest> {
    let request_id = item.get("request_id")?.as_str()?;
    if request_id.len() != 36 || !request_id.bytes().enumerate().all(|(index, byte)| if [8,13,18,23].contains(&index) { byte == b'-' } else { byte.is_ascii_hexdigit() }) { return None; }
    let seat_name = item.get("seat_name")?.as_str()?;
    let reason = item.get("reason")?.as_str()?;
    let created_at = item.get("created_at")?.as_str()?;
    let expires_at = item.get("expires_at")?.as_str()?;
    if !(1..=64).contains(&seat_name.chars().count()) || reason.chars().count() > 120 || !iso_time(created_at) || !iso_time(expires_at) { return None; }
    Some(PendingRequest { request_id: request_id.into(), seat_name: seat_name.into(), reason: reason.into(), created_at: created_at.into(), expires_at: expires_at.into() })
}

fn notification_body(request: &PendingRequest) -> String { ui(format!("{} から、開ける頼みが在ります", request.seat_name), format!("{} is asking you to unlock", request.seat_name)) }

fn new_requests(requests: &[PendingRequest], seen: &mut VecDeque<String>) -> Vec<PendingRequest> {
    requests.iter().filter(|request| {
        if seen.contains(&request.request_id) { return false; }
        if seen.len() == SEEN_LIMIT { seen.pop_front(); }
        seen.push_back(request.request_id.clone());
        true
    }).cloned().collect()
}

#[derive(Default)]
struct SenderState {
    current: Option<(String, String, u64)>,
}

impl SenderState {
    fn observe(&mut self, status: &str, observed_at: &str, sequence: u64) -> bool {
        if !matches!(status, "locked" | "unlocked") || self.current.as_ref().is_some_and(|current| sequence < current.2) {
            return false;
        }
        self.current = Some((status.to_owned(), observed_at.to_owned(), sequence));
        true
    }

    #[cfg(test)]
    fn status(&self) -> Option<&str> { self.current.as_ref().map(|current| current.0.as_str()) }
}

fn next_observation_delay(sent: bool) -> Duration { Duration::from_secs(if sent { 300 } else { 30 }) }
fn heartbeat_missing(elapsed: Duration) -> bool { elapsed >= Duration::from_secs(30) }
fn next_poll_error(result: Result<(), &'static str>) -> Option<&'static str> { result.err() }
fn next_awaiting(current: Option<Instant>, now: Instant) -> Option<Instant> { current.or(Some(now)) }
fn clear_requests_after_send(status: &str, sent: bool) -> (bool, bool) {
    (sent && status == "unlocked", !sent || status == "unlocked")
}
fn poll_due(last_poll: Option<Instant>, now: Instant) -> bool { last_poll.map_or(true, |last| now.duration_since(last) >= Duration::from_secs(30)) }

fn newest_observation(first: (String, String, u64), rest: impl Iterator<Item = (String, String, u64)>) -> (String, String, u64) {
    rest.fold(first, |current, next| if next.2 > current.2 { next } else { current })
}

fn status_body(status: &str, observed_at: &str) -> serde_json::Value {
    serde_json::json!({"status": status, "observed_at": observed_at})
}

fn classify_transport(kind: ureq::ErrorKind, mut source: Option<&(dyn std::error::Error + 'static)>) -> &'static str {
    if kind == ureq::ErrorKind::Dns { return "dns"; }
    if kind == ureq::ErrorKind::InvalidUrl { return "invalid_url"; }
    while let Some(error) = source {
        if matches!(error.downcast_ref::<ureq::rustls::Error>(), Some(ureq::rustls::Error::InvalidCertificate(_))) {
            return "certificate";
        }
        source = error.downcast_ref::<std::io::Error>()
            .and_then(|io_error| io_error.get_ref().map(|inner| inner as &(dyn std::error::Error + 'static)))
            .or_else(|| error.source());
    }
    "network"
}

fn send_status(base: &str, token: &str, body: &serde_json::Value) -> Result<(), &'static str> {
    crate::kv_sender_config::validate_url(base).map_err(|_| "invalid_url")?;
    let mut endpoint = url::Url::parse(base).map_err(|_| "invalid_url")?;
    endpoint.set_path("/v1/kv/status");
    let agent = http_agent();
    match agent.post(endpoint.as_str()).set("Authorization", &format!("Bearer {token}")).send_json(body) {
        Ok(response) if (200..300).contains(&response.status()) => Ok(()),
        Ok(_) => Err("redirect"),
        Err(ureq::Error::Status(code, _)) => Err(match code {
            401 => "unauthorized", 409 => "clock", 429 => "rate_limit", _ => "server",
        }),
        Err(ureq::Error::Transport(error)) => {
            Err(classify_transport(error.kind(), std::error::Error::source(&error)))
        }
    }
}

fn http_agent() -> ureq::Agent { ureq::AgentBuilder::new().redirects(0).timeout(Duration::from_secs(10)).build() }

fn parse_requests_response(value: &serde_json::Value) -> Result<Vec<PendingRequest>, &'static str> {
    if value.get("ok").and_then(|value| value.as_bool()) != Some(true) { return Err("server"); }
    let items = value.get("data").and_then(|data| data.get("items")).and_then(|items| items.as_array()).ok_or("server")?;
    if items.len() > MAX_REQUEST_ITEMS { return Err("response_too_large"); }
    Ok(items.iter().filter_map(parse_request).collect())
}

fn read_response_limited(reader: impl Read) -> Result<Vec<u8>, &'static str> {
    let mut body = Vec::new();
    reader.take((MAX_RESPONSE_BYTES + 1) as u64).read_to_end(&mut body).map_err(|_| "server")?;
    if body.len() > MAX_RESPONSE_BYTES { return Err("response_too_large"); }
    Ok(body)
}

fn notification_counts(count: usize) -> (usize, usize) { (count.min(MAX_NOTIFICATIONS), count.saturating_sub(MAX_NOTIFICATIONS)) }

fn requests_reason(reason: &'static str) -> &'static str {
    if reason == "response_too_large" { "requests_too_large" } else { "requests_unavailable" }
}

fn fetch_requests(base: &str, token: &str) -> Result<Vec<PendingRequest>, &'static str> {
    crate::kv_sender_config::validate_url(base).map_err(|_| "requests_unavailable")?;
    let mut endpoint = url::Url::parse(base).map_err(|_| "requests_unavailable")?;
    endpoint.set_path("/v1/kv/requests");
    let response = http_agent().get(endpoint.as_str()).set("Authorization", &format!("Bearer {token}")).call().map_err(|error| match error {
        ureq::Error::Status(401, _) => "requests_unauthorized",
        ureq::Error::Transport(error) if classify_transport(error.kind(), std::error::Error::source(&error)) == "certificate" => "requests_certificate",
        _ => "requests_unavailable",
    })?;
    let body = read_response_limited(response.into_reader()).map_err(requests_reason)?;
    let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| "requests_unavailable")?;
    parse_requests_response(&value).map_err(requests_reason)
}

fn notify(app: &tauri::AppHandle, body: String) -> bool {
    if let Some(window) = app.get_webview_window("main") { let _ = window.request_user_attention(Some(tauri::UserAttentionType::Informational)); }
    app.notification().builder().title(crate::ui_text::ui("鍵ハブ", "KagiHub")).body(body).show().is_ok()
}

fn poll_requests(app: &tauri::AppHandle, state: &SenderState, seen: &mut VecDeque<String>, pending: &Mutex<Vec<PendingRequest>>, error: &Mutex<Option<&'static str>>) {
    match crate::kv_sender_config::sender_credentials().map_err(|_| "requests_unavailable").and_then(|(url, token)| fetch_requests(&url, token.as_str())) {
        Ok(mut requests) => {
            if state.current.as_ref().is_some_and(|current| SEQUENCE.load(Ordering::Relaxed) != current.2 + 1) { return; }
            retain_unexpired(&mut requests);
            let fresh = new_requests(&requests, seen);
            let (individual, remaining) = notification_counts(fresh.len());
            for request in fresh.iter().take(individual) {
                if !notify(app, notification_body(&request)) { seen.retain(|id| id != &request.request_id); }
            }
            if remaining > 0 {
                if !notify(app, ui(format!("ほかに {remaining} 件の開ける頼みが在ります"), format!("More unlock requests: {remaining}"))) {
                    for request in fresh.iter().skip(individual) { seen.retain(|id| id != &request.request_id); }
                }
            }
            if let Ok(mut current) = error.lock() { *current = next_poll_error(Ok(())); }
            if let Ok(mut pending) = pending.lock() { *pending = requests; }
        }
        Err(reason) => { if let Ok(mut pending) = pending.lock() { pending.clear(); } if let Ok(mut current) = error.lock() { *current = next_poll_error(Err(reason)); } }
    }
}

struct Sender {
    queue: mpsc::Sender<(String, String, u64)>,
    error: std::sync::Arc<Mutex<Option<&'static str>>>,
    poll_error: std::sync::Arc<Mutex<Option<&'static str>>>,
    pending: std::sync::Arc<Mutex<Vec<PendingRequest>>>,
}

static SENDER: OnceLock<Sender> = OnceLock::new();
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub(crate) fn start(app: tauri::AppHandle) {
    let (queue, receiver) = mpsc::channel::<(String, String, u64)>();
    let error = std::sync::Arc::new(Mutex::new(None));
    let worker_error = error.clone();
    let poll_error = std::sync::Arc::new(Mutex::new(None));
    let worker_poll_error = poll_error.clone();
    let pending = std::sync::Arc::new(Mutex::new(Vec::new()));
    let worker_pending = pending.clone();
    if SENDER.set(Sender { queue, error, poll_error, pending }).is_err() { return; }
    std::thread::spawn(move || {
        let mut state = SenderState::default();
        let mut last_heartbeat = Instant::now();
        let mut observation_delay = next_observation_delay(true);
        let mut awaiting_observation: Option<Instant> = None;
        let mut last_poll = None;
        let mut last_sent_locked = false;
        let mut seen = VecDeque::new();
        loop {
            match receiver.recv_timeout(Duration::from_secs(1)) {
                Ok(first) => {
                    let (status, observed_at, sequence) = newest_observation(first, receiver.try_iter());
                    if !state.observe(&status, &observed_at, sequence) { continue; }
                    awaiting_observation = None;
                    let result = crate::kv_sender_config::sender_credentials().and_then(|(url, token)| send_status(&url, token.as_str(), &status_body(&status, &observed_at)));
                    observation_delay = next_observation_delay(result.is_ok());
                    last_sent_locked = result.is_ok() && status == "locked";
                    let (clear_seen, clear_pending) = clear_requests_after_send(&status, result.is_ok());
                    if clear_pending {
                        if let Ok(mut pending) = worker_pending.lock() { pending.clear(); }
                        if let Ok(mut current) = worker_poll_error.lock() { *current = None; }
                    }
                    if clear_seen { seen.clear(); }
                    if let Ok(mut current) = worker_error.lock() { *current = result.err(); }
                    last_heartbeat = Instant::now();
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if last_heartbeat.elapsed() >= observation_delay {
                        if app.emit("codeworks-observe-status", ()).is_err() {
                            if let Ok(mut current) = worker_error.lock() { *current = Some("heartbeat_missing"); }
                        } else {
                            awaiting_observation = next_awaiting(awaiting_observation, Instant::now());
                        }
                        last_heartbeat = Instant::now();
                    }
                    if awaiting_observation.is_some_and(|start| heartbeat_missing(start.elapsed())) {
                        if let Ok(mut current) = worker_error.lock() { *current = Some("heartbeat_missing"); }
                        awaiting_observation = None;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            if last_sent_locked && poll_due(last_poll, Instant::now()) {
                last_poll = Some(Instant::now());
                poll_requests(&app, &state, &mut seen, &worker_pending, &worker_poll_error);
            }
        }
    });
}

#[tauri::command]
pub(crate) fn observe_status(status: String, observed_at: String) -> Result<(), &'static str> {
    if !matches!(status.as_str(), "locked" | "unlocked") || observed_at.len() != 24 || !observed_at.ends_with('Z') {
        return Err("invalid_status");
    }
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    SENDER.get().ok_or("unavailable")?.queue.send((status, observed_at, sequence)).map_err(|_| "unavailable")
}

#[tauri::command]
pub(crate) fn sender_error() -> Option<&'static str> {
    SENDER.get().and_then(|sender| sender.error.lock().ok().and_then(|error| *error).or_else(|| sender.poll_error.lock().ok().and_then(|error| *error)))
}

#[tauri::command]
pub(crate) fn pending_requests() -> Vec<PendingRequest> {
    SENDER.get().and_then(|sender| sender.pending.lock().ok().map(|mut pending| { retain_unexpired(&mut pending); pending.clone() })).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #[test]
    fn kv_poll_error_transitions() {
        assert_eq!(super::next_poll_error(Err("requests_unauthorized")), Some("requests_unauthorized"));
        assert_eq!(super::next_poll_error(Ok(())), None);
    }
    #[test]
    fn kv_retry_keeps_first_observation_deadline() {
        let first = std::time::Instant::now();
        let awaiting = super::next_awaiting(None, first);
        let awaiting = super::next_awaiting(awaiting, first + std::time::Duration::from_secs(30)).unwrap();
        assert!(super::heartbeat_missing((first + std::time::Duration::from_secs(31)).duration_since(awaiting)));
    }
    use super::*;

    #[test]
    fn kv_response_envelope_validation() {
        assert!(parse_requests_response(&serde_json::json!({"ok":false,"data":{"items":[]}})).is_err());
        assert!(parse_requests_response(&serde_json::json!({"ok":true,"data":{}})).is_err());
        assert!(parse_requests_response(&serde_json::json!({"ok":true,"data":{"items":{}}})).is_err());
        assert_eq!(parse_requests_response(&serde_json::json!({"ok":true,"data":{"items":[]}})).unwrap().len(), 0);
        let value = serde_json::json!({"ok":true,"data":{"items":[{"request_id":"123e4567-e89b-12d3-a456-426614174000","seat_name":"seat","reason":"reason","created_at":"2026-11-20T00:00:00Z","expires_at":"2026-11-20T00:10:00Z"}]}});
        assert_eq!(parse_requests_response(&value).unwrap().len(), 1);
    }
    #[test]
    fn kv_first_poll_and_poll_interval() {
        let now = std::time::Instant::now();
        assert!(poll_due(None, now));
        assert!(!poll_due(Some(now), now));
        assert!(poll_due(Some(now), now + std::time::Duration::from_secs(30)));
    }
    #[test]
    fn kv_request_expiry_boundary() {
        assert!(request_unexpired("1970-01-01T00:00:02Z", std::time::Duration::from_secs(1)));
        assert!(!request_unexpired("1970-01-01T00:00:02Z", std::time::Duration::from_secs(2)));
        assert!(!request_unexpired("1970-01-01T00:00:02Z", std::time::Duration::from_secs(3)));
        assert!(request_unexpired("1970-01-01T00:00:02.0000000001Z", std::time::Duration::from_secs(2)));
        for (expiry, seconds) in [("2024-02-29T12:00:00Z", 1709208000), ("2000-03-01T00:00:00Z", 951868800), ("2026-11-20T00:10:00Z", 1795133400)] {
            assert!(request_unexpired(expiry, std::time::Duration::from_secs(seconds - 1)));
            assert!(!request_unexpired(expiry, std::time::Duration::from_secs(seconds)));
        }
    }
    #[test]
    fn kv_clear_requests_after_send() {
        assert_eq!(clear_requests_after_send("locked", false), (false, true));
        assert_eq!(clear_requests_after_send("unlocked", true), (true, true));
        assert_eq!(clear_requests_after_send("locked", true), (false, false));
        assert_eq!(clear_requests_after_send("unlocked", false), (false, true));
    }

    #[test]
    fn retry_and_success_observation_intervals() {
        assert_eq!(next_observation_delay(false), Duration::from_secs(30));
        assert_eq!(next_observation_delay(true), Duration::from_secs(300));
    }

    #[test]
    fn heartbeat_response_deadline() {
        assert!(!heartbeat_missing(Duration::from_secs(29)));
        assert!(heartbeat_missing(Duration::from_secs(30)));
    }

    #[test]
    fn request_validation_and_notification() {
        let item = serde_json::json!({"request_id":"123e4567-e89b-12d3-a456-426614174000", "seat_name":"席", "reason":"秘密", "created_at":"2026-11-20T00:00:00Z", "expires_at":"2026-11-20T00:10:00Z"});
        let request = parse_request(&item).unwrap();
        assert_eq!(notification_body(&request), "席 から、開ける頼みが在ります");
        assert!(!notification_body(&request).contains("秘密"));
        let mut invalid = item.clone();
        invalid["request_id"] = "invalid".into();
        assert!(parse_request(&invalid).is_none());
        invalid = item.clone();
        invalid["seat_name"] = "".into();
        assert!(parse_request(&invalid).is_none());
        invalid = item.clone();
        invalid["reason"] = "あ".repeat(121).into();
        assert!(parse_request(&invalid).is_none());
        invalid = item.clone();
        invalid["created_at"] = "not a date".into();
        assert!(parse_request(&invalid).is_none());
        let mut seen = std::collections::VecDeque::new();
        assert_eq!(new_requests(&[request.clone()], &mut seen).len(), 1);
        assert!(new_requests(&[request], &mut seen).is_empty());
    }

    #[test]
    fn kv_seen_survives_empty_list_and_evicts_oldest() {
        let mut seen = std::collections::VecDeque::new();
        let make = |number: usize| PendingRequest { request_id: number.to_string(), seat_name: "席".into(), reason: String::new(), created_at: String::new(), expires_at: String::new() };
        let first = make(0);
        assert_eq!(new_requests(&[first.clone()], &mut seen).len(), 1);
        assert!(new_requests(&[], &mut seen).is_empty());
        assert!(new_requests(&[first.clone()], &mut seen).is_empty());
        for number in 1..=SEEN_LIMIT { new_requests(&[make(number)], &mut seen); }
        assert_eq!(seen.len(), SEEN_LIMIT);
        assert_eq!(new_requests(&[first], &mut seen).len(), 1);
        assert!(new_requests(&[make(SEEN_LIMIT)], &mut seen).is_empty());
    }

    #[test]
    fn kv_response_limits_and_notification_count() {
        let within = vec![b' '; MAX_RESPONSE_BYTES];
        assert_eq!(read_response_limited(within.as_slice()).unwrap().len(), MAX_RESPONSE_BYTES);
        let over = vec![b' '; MAX_RESPONSE_BYTES + 1];
        assert!(read_response_limited(over.as_slice()).is_err());
        let fifty = serde_json::json!({"ok":true,"data":{"items":vec![serde_json::Value::Null; MAX_REQUEST_ITEMS]}});
        let fifty_one = serde_json::json!({"ok":true,"data":{"items":vec![serde_json::Value::Null; MAX_REQUEST_ITEMS + 1]}});
        assert!(parse_requests_response(&fifty).is_ok());
        assert!(parse_requests_response(&fifty_one).is_err());
        assert_eq!(notification_counts(MAX_NOTIFICATIONS), (MAX_NOTIFICATIONS, 0));
        assert_eq!(notification_counts(MAX_NOTIFICATIONS + 1), (MAX_NOTIFICATIONS, 1));
    }

    #[test]
    fn clock_rollback_keeps_later_observation() {
        let mut state = SenderState::default();
        let mut observations = vec![
            ("locked".to_owned(), "2026-11-20T00:10:00.000Z".to_owned(), 1),
            ("unlocked".to_owned(), "2026-11-20T00:09:30.000Z".to_owned(), 2),
        ].into_iter();
        let latest = newest_observation(observations.next().unwrap(), observations);
        assert!(state.observe(&latest.0, &latest.1, latest.2));
        assert_eq!(status_body(&latest.0, &latest.1), serde_json::json!({"status":"unlocked", "observed_at":"2026-11-20T00:09:30.000Z"}));
        assert!(!state.observe("locked", "2026-11-20T00:10:00.000Z", 1));
    }

    #[test]
    fn status_order_and_interval() {
        let mut state = SenderState::default();
        assert!(state.observe("locked", "2026-11-20T00:00:00.000Z", 2));
        assert!(!state.observe("unlocked", "2026-11-19T23:59:59.000Z", 1));
        assert_eq!(state.status(), Some("locked"));
        assert!(!state.observe("booting", "2026-11-20T00:00:01.000Z", 3));
        assert!(!state.observe("setup", "2026-11-20T00:00:01.000Z", 3));
    }

    #[test]
    fn body_contains_only_status_and_observation() {
        let body = status_body("locked", "2026-11-20T00:00:00.000Z");
        assert_eq!(body, serde_json::json!({"status":"locked", "observed_at":"2026-11-20T00:00:00.000Z"}));
    }

    #[test]
    fn actual_network_errors_do_not_expose_token() {
        let token = "a".repeat(43);
        let failure = send_status("https://127.0.0.1:1", &token, &status_body("locked", "2026-11-20T00:00:00.000Z"));
        assert_eq!(failure, Err("network"));
        assert!(!format!("{failure:?}").contains(&token));
        let failure = send_status("https://key-vault-test.invalid", &token, &status_body("locked", "2026-11-20T00:00:00.000Z"));
        assert_eq!(failure, Err("dns"));
        assert!(!format!("{failure:?}").contains(&token));
    }

    #[test]
    fn actual_transport_url_does_not_affect_classification() {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(2)).build();
        let failure = agent.get("https://127.0.0.1:1/tls-cert").call().unwrap_err();
        let ureq::Error::Transport(error) = failure else { panic!("expected a transport error") };
        assert_eq!(classify_transport(error.kind(), std::error::Error::source(&error)), "network");
        let failure = agent.get("https://tls-cert.key-vault-test.invalid").call().unwrap_err();
        let ureq::Error::Transport(error) = failure else { panic!("expected a transport error") };
        assert_eq!(classify_transport(error.kind(), std::error::Error::source(&error)), "dns");
    }
}
