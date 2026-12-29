use super::*;

#[test]
fn expired_pipe_request_is_rejected_before_verifying_its_signature() {
    let request = json!({
        "request_id": new_request_id(),
        "expires_at_ms": now_ms().saturating_sub(1),
    });
    let packet = signed_pipe_request(&request, &[], &[], false);
    assert_eq!(verified_pipe_request(&packet), Err("PASSKEY_BRIDGE_INVALID".into()));
}

fn b64(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

#[test]
fn request_ids_have_the_form_the_app_bridge_accepts() {
    for _ in 0..50 {
        let id = new_request_id();
        assert_eq!(id.len(), 36);
        assert!(id.bytes().enumerate().all(|(index, byte)| if [8, 13, 18, 23].contains(&index) { byte == b'-' } else { byte.is_ascii_hexdigit() }));
    }
    assert_ne!(new_request_id(), new_request_id());
}

#[test]
fn create_request_carries_the_hash_and_user_but_no_origin_or_challenge() {
    let input = MakeCredentialInput {
        rp_id: "bank.example.test".into(),
        rp_name: "Example Bank".into(),
        client_data_hash: vec![7; 32],
        user_id: vec![1, 2, 3],
        user_name: String::new(),
        user_display_name: "Alice".into(),
        exclude_credentials: vec![vec![9; 32]],
        user_verification: true,
    };
    let request = create_request(&input, "00000000-0000-4000-8000-000000000000", 42);
    assert_eq!(request["source"], "windows");
    assert_eq!(request["type"], "passkey.create");
    assert_eq!(request["client_data_hash"], b64(&[7; 32]));
    assert_eq!(request["username"], "Alice", "an empty user name falls back to the display name");
    assert_eq!(request["user_handle"], b64(&[1, 2, 3]));
    assert_eq!(request["exclude_credentials"][0], b64(&[9; 32]));
    assert!(request.get("origin").is_none() && request.get("challenge").is_none());
}

#[test]
fn parses_created_signed_excluded_and_declined_answers() {
    let id = "00000000-0000-4000-8000-000000000001";
    let rp_id = "bank.example.test";
    let mut auth = Sha256::digest(rp_id.as_bytes()).to_vec();
    auth.extend_from_slice(&[5; 5]);
    let created = json!({ "schema_version": 1, "request_id": id, "status": "ok", "response": {
        "kind": "ctap", "credential_id": b64(&[1; 32]), "authenticator_data": b64(&auth), "attestation_object": b64(&[2; 90]) } });
    assert_eq!(parse_answer(created.to_string().as_bytes(), id, rp_id, true),
        Ok(Answer::Created { credential_id: vec![1; 32], authenticator_data: auth.clone() }));

    assert!(parse_answer(created.to_string().as_bytes(), id, "other.example.test", true).is_err());

    let signed = json!({ "schema_version": 1, "request_id": id, "status": "ok", "response": {
        "kind": "ctap", "credential_id": b64(&[1; 32]), "authenticator_data": b64(&auth), "signature": b64(&[3; 70]), "user_handle": b64(&[4; 16]) } });
    assert_eq!(parse_answer(signed.to_string().as_bytes(), id, rp_id, false), Ok(Answer::Signed {
        credential_id: vec![1; 32], authenticator_data: auth.clone(), signature: vec![3; 70], user_handle: vec![4; 16] }));
    assert!(parse_answer(signed.to_string().as_bytes(), id, rp_id, true).is_err(), "a signature is never a registration");

    let excluded = json!({ "schema_version": 1, "request_id": id, "status": "fallback", "reason": "excluded" });
    assert_eq!(parse_answer(excluded.to_string().as_bytes(), id, rp_id, true), Ok(Answer::Excluded));
    assert_eq!(parse_answer(excluded.to_string().as_bytes(), id, rp_id, false), Ok(Answer::Declined));
    let declined = json!({ "schema_version": 1, "request_id": id, "status": "fallback" });
    assert_eq!(parse_answer(declined.to_string().as_bytes(), id, rp_id, true), Ok(Answer::Declined));
}

#[test]
fn refuses_answers_for_another_request_or_in_browser_shape() {
    let id = "00000000-0000-4000-8000-000000000002";
    let rp_id = "bank.example.test";
    let other = json!({ "schema_version": 1, "request_id": "00000000-0000-4000-8000-000000000003", "status": "fallback" });
    assert!(parse_answer(other.to_string().as_bytes(), id, rp_id, true).is_err());
    let browser = json!({ "schema_version": 1, "request_id": id, "status": "ok", "response": { "type": "public-key", "id": "abc" } });
    assert!(parse_answer(browser.to_string().as_bytes(), id, rp_id, true).is_err());
    let short = json!({ "schema_version": 1, "request_id": id, "status": "ok", "response": {
        "kind": "ctap", "credential_id": b64(&[1; 32]), "authenticator_data": b64(&[5; 10]) } });
    assert!(parse_answer(short.to_string().as_bytes(), id, rp_id, true).is_err(), "authenticatorData is at least 37 bytes");
}
