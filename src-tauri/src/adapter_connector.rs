use crate::{
    broker_cli_launcher::{exchange, port},
    broker_client::{adapter_call, AdapterRefusal},
    passkey_pipe_frame::{read_frame_with_limit, write_frame_with_limit},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    io::{self, Write},
};
use windows_sys::Win32::System::LibraryLoader::{
    SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use zeroize::Zeroizing;

const SESSION: &str = "/v1/signing/session";
const REQUESTS: &str = "/v1/signing/requests";
const MAX_FRAME_BYTES: usize = 128 * 1024;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Session,
    Submit { body: Value },
    Result { request_id: String },
    Acknowledge { request_id: String, body: Value },
}

struct Connection {
    pending: Option<String>,
    paired: Option<(u16, Zeroizing<String>)>,
}

impl Connection {
    fn session(&mut self) -> Result<Value, Cow<'static, str>> {
        if self.paired.is_none() {
            if self.pending.is_none() {
                let started = exchange(json!({ "operation": "start" }))
                    .map_err(|_| "KEY_VAULT_UNREACHABLE")?;
                self.pending = Some(
                    started["pairingId"]
                        .as_str()
                        .ok_or("SECURE_SESSION_UNAVAILABLE")?
                        .to_owned(),
                );
            }
            let mut claim = exchange(json!({ "operation": "claim", "pairingId": self.pending }))
                .map_err(|_| "SECURE_SESSION_UNAVAILABLE")?;
            match claim["state"].as_str() {
                Some("PENDING_LOCAL_APPROVAL") => return Err("PAIRING_APPROVAL_PENDING".into()),
                Some("LOCKED") => return Err("VAULT_LOCKED".into()),
                Some("APPROVED") if claim["appId"] == "code-rei-adapter-host" => {}
                _ => {
                    self.pending = None;
                    return Err("SECURE_SESSION_UNAVAILABLE".into());
                }
            }
            let broker_port = port(&claim).map_err(|_| "SECURE_SESSION_UNAVAILABLE")?;
            let Value::String(token) = claim["token"].take() else {
                return Err("SECURE_SESSION_UNAVAILABLE".into());
            };
            self.paired = Some((broker_port, Zeroizing::new(token)));
            self.pending = None;
        }
        self.call("GET", SESSION, None)
    }

    fn call(
        &mut self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, Cow<'static, str>> {
        let (port, token) = self.paired.as_ref().ok_or("SECURE_SESSION_UNAVAILABLE")?;
        let body = body.map(|value| value.to_string());
        match adapter_call(*port, token, method, path, body.as_deref()) {
            Ok(text) => Ok(serde_json::from_str(&text).map_err(|_| "INVALID_BROKER_RESPONSE")?),
            Err(refusal) => {
                let (code, keep_pairing) = refused(&refusal);
                if !keep_pairing {
                    self.paired = None;
                }
                Err(code.into())
            }
        }
    }

    fn handle(&mut self, request: Request) -> Result<Value, Cow<'static, str>> {
        match request {
            Request::Session => self.session(),
            Request::Submit { body } => self.call("POST", REQUESTS, Some(body)),
            Request::Result { request_id } if canonical_uuid(&request_id) => {
                self.call("GET", &format!("{REQUESTS}/{request_id}/result"), None)
            }
            Request::Acknowledge { request_id, body }
                if canonical_uuid(&request_id) && body["request_id"] == request_id =>
            {
                self.call("POST", &format!("{REQUESTS}/{request_id}/ack"), Some(body))
            }
            _ => Err("INVALID_REQUEST".into()),
        }
    }
}

/// What the resident is told about one refused call, and whether the pairing is kept.
///
/// Until 2026-12-12 every refusal was one `SIGNING_REFUSED` and dropped the pairing, so the
/// resident could not say why signing stopped, and a passing refusal (409, 429, 503) cost a new
/// pairing, which the broker allows 3 times a minute. Only a broker that no longer knows the token
/// (401) or that could not be verified ends the pairing now.
fn refused(refusal: &AdapterRefusal) -> (String, bool) {
    match refusal {
        AdapterRefusal::Answered { status, code } => {
            let named = match code {
                Some(code) => format!("SIGNING_REFUSED_HTTP_{status}_{code}"),
                None => format!("SIGNING_REFUSED_HTTP_{status}"),
            };
            (named, *status != 401)
        }
        AdapterRefusal::Challenge(status) => (format!("SIGNING_REFUSED_CHALLENGE_{status}"), false),
        AdapterRefusal::Unverified => ("SIGNING_REFUSED_UNVERIFIED".into(), false),
    }
}

fn canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

fn serve() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut connection = Connection {
        pending: None,
        paired: None,
    };
    loop {
        let message = match read_frame_with_limit(&mut input, MAX_FRAME_BYTES) {
            Ok(message) => message,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        };
        let reply = match serde_json::from_value::<Request>(message) {
            Ok(request) => connection.handle(request),
            Err(_) => Err("INVALID_REQUEST".into()),
        };
        let value = match reply {
            Ok(value) => json!({ "result": value }),
            Err(error) => json!({ "error": error }),
        };
        write_frame_with_limit(&mut output, &value, MAX_FRAME_BYTES)?;
        output.flush()?;
    }
}

pub fn main() -> i32 {
    // Resolve subsequent DLL loads only under the protected program directory and System32.
    if unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
    } == 0
    {
        return 1;
    }
    i32::from(serve().is_err())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::tests::RealBrokerTrial;

    const REQUEST_ID: &str = "c02a59b8-94e7-45c4-9edc-3c348444a742";

    fn paired_with(port: u16, token: &str) -> Connection {
        Connection {
            pending: None,
            paired: Some((port, Zeroizing::new(token.to_owned()))),
        }
    }

    fn ask_result(connection: &mut Connection) -> String {
        let reply = connection.handle(Request::Result { request_id: REQUEST_ID.into() });
        reply.expect_err("the trial broker must refuse").to_string()
    }

    /// 2026-12-12 01:15: every refusal reached the resident as one SIGNING_REFUSED. A broker that
    /// no longer knows the token says so at the challenge, and only that ends the pairing.
    #[test]
    #[ignore = "build the broker with npm ci and npm run build in ../broker first"]
    fn a_broker_that_does_not_know_the_token_is_named_and_ends_the_pairing() {
        let trial = RealBrokerTrial::new();
        let (_broker, port, _) = trial.start_as_desktop();
        let mut connection = paired_with(port, &"A".repeat(43));
        assert_eq!(ask_result(&mut connection), "SIGNING_REFUSED_CHALLENGE_401");
        assert!(connection.paired.is_none());
    }

    /// A proven refusal reaches the resident with its status and code, and one that is not 401 keeps
    /// the pairing (a new one is allowed only 3 times a minute). A real broker answers a connector
    /// that is not really paired at the challenge, so this mapping is checked on its values.
    #[test]
    fn a_refusal_is_named_and_only_an_unknown_token_ends_the_pairing() {
        let answered = |status, code: Option<&str>| AdapterRefusal::Answered { status, code: code.map(str::to_owned) };
        let cases = [
            (answered(409, Some("SIGNING_CORRELATION_CONFLICT")), "SIGNING_REFUSED_HTTP_409_SIGNING_CORRELATION_CONFLICT", true),
            (answered(503, None), "SIGNING_REFUSED_HTTP_503", true),
            (answered(401, Some("UNAUTHORIZED")), "SIGNING_REFUSED_HTTP_401_UNAUTHORIZED", false),
            (AdapterRefusal::Challenge(401), "SIGNING_REFUSED_CHALLENGE_401", false),
            (AdapterRefusal::Unverified, "SIGNING_REFUSED_UNVERIFIED", false),
        ];
        for (refusal, code, keep) in cases {
            assert_eq!(refused(&refusal), (code.to_owned(), keep), "{refusal:?}");
        }
    }
}
