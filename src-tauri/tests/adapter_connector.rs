#![cfg(windows)]

use serde_json::{json, Value};
use std::{
    io::{Cursor, Read, Write},
    process::{Command, Stdio},
};

#[test]
fn installed_connector_protocol_requires_pairing_and_rejects_unknown_operations() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_code-rei-adapter-host"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let cases = [
        (json!({ "operation": "get_token" }), "INVALID_REQUEST"),
        (
            json!({ "operation": "result", "request_id": "../pending" }),
            "INVALID_REQUEST",
        ),
        (
            json!({ "operation": "submit", "body": { "kind": "key_vault.signing.request.compact" } }),
            "SECURE_SESSION_UNAVAILABLE",
        ),
    ];
    for (request, _) in &cases {
        let bytes = serde_json::to_vec(request).unwrap();
        input
            .write_all(&(bytes.len() as u32).to_le_bytes())
            .unwrap();
        input.write_all(&bytes).unwrap();
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let mut replies = Cursor::new(output.stdout);
    for (_, error) in cases {
        let mut header = [0; 4];
        replies.read_exact(&mut header).unwrap();
        let mut message = vec![0; u32::from_le_bytes(header) as usize];
        replies.read_exact(&mut message).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&message).unwrap(),
            json!({ "error": error })
        );
    }
    assert_eq!(replies.position(), replies.get_ref().len() as u64);
}
