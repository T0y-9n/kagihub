use crate::{
    passkey_pipe::{available_bytes, write_message, PipeReader, PipeServer},
    passkey_pipe_frame::read_frame,
    passkey_plugin_bridge::{now_ms, verified_pipe_request, ANSWER_TIMEOUT},
};
use serde_json::Value;
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Mutex,
    },
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager};

struct Pending {
    request: Value,
    response: mpsc::Sender<Value>,
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);
static UNLOCKED: AtomicBool = AtomicBool::new(false);

pub fn set_unlocked(unlocked: bool) {
    if UNLOCKED.swap(unlocked, Ordering::AcqRel) && !unlocked {
        if let Ok(mut pending) = PENDING.lock() {
            pending.take();
        }
    }
}

pub fn pending() -> Option<Value> {
    PENDING
        .lock()
        .ok()?
        .as_ref()
        .map(|entry| entry.request.clone())
}

pub fn respond(request_id: &str, response: &Value) -> bool {
    if let Ok(mut pending) = PENDING.lock() {
        let matches = pending
            .as_ref()
            .and_then(|entry| entry.request["request_id"].as_str())
            == Some(request_id);
        if matches {
            return pending.take().is_some_and(|entry| {
                entry.request["expires_at_ms"]
                    .as_u64()
                    .is_some_and(|expires| expires > now_ms())
                    && entry.response.send(response.clone()).is_ok()
            });
        }
    }
    false
}

pub fn start(app: AppHandle) {
    std::thread::spawn(move || {
        let Ok(server) = PipeServer::listen() else {
            return;
        };
        loop {
            if let Err(error) = serve_once(&server, &app) {
                if error.kind() == io::ErrorKind::PermissionDenied {
                    let _ = app.emit("passkey-pipe-unsafe", ());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    });
}

fn serve_once(server: &PipeServer, app: &AppHandle) -> io::Result<()> {
    // Keep the peer process handle open until this request finishes.
    let (connection, _peer) = server.accept()?;
    let file = connection.file();
    let packet = read_frame(PipeReader {
        file,
        deadline: Instant::now() + ANSWER_TIMEOUT,
        cancelled: &|| false,
    })?;
    let request = verified_pipe_request(&packet)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid passkey pipe request"))?;
    let request_id = request["request_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    if !crate::fill_session::valid_request_id(&request_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid passkey request id",
        ));
    }
    let expires = request["expires_at_ms"].as_u64().unwrap_or_default();
    let (tx, rx) = mpsc::channel();
    *PENDING
        .lock()
        .map_err(|_| io::Error::other("passkey state unavailable"))? = Some(Pending {
        request,
        response: tx,
    });
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
    }
    let response = loop {
        let remaining = {
            let mut pending = PENDING
                .lock()
                .map_err(|_| io::Error::other("passkey state unavailable"))?;
            let remaining = expires.saturating_sub(now_ms());
            if remaining == 0 {
                pending.take();
            }
            remaining
        };
        if remaining == 0 {
            break rx
                .try_recv()
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "passkey request expired"));
        }
        if let Err(error) = available_bytes(file) {
            break Err(error);
        }
        match rx.recv_timeout(Duration::from_millis(remaining.min(50))) {
            Ok(response) => break Ok(response),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "passkey request cancelled",
                ));
            }
        }
    };
    PENDING
        .lock()
        .map_err(|_| io::Error::other("passkey state unavailable"))?
        .take();
    let response = response?;
    write_message(file, &response)?;
    let receipt = read_frame(PipeReader {
        file,
        deadline: Instant::now() + Duration::from_secs(2),
        cancelled: &|| false,
    })?;
    if receipt["received"].as_str() != Some(&request_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid passkey pipe receipt",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn refuses_an_expired_response_even_before_the_listener_clears_it() {
        let request_id = "00000000-0000-4000-8000-000000000001";
        let (tx, rx) = mpsc::channel();
        *PENDING.lock().unwrap() = Some(Pending {
            request: json!({ "request_id": request_id, "expires_at_ms": now_ms().saturating_sub(1) }),
            response: tx,
        });
        assert!(!respond(request_id, &json!({ "status": "ok" })));
        assert!(pending().is_none());
        assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected));
    }
}
