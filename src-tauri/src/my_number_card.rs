//! My Number card (JPKI) adapter for Key-Vault's Tauri and native-host entry points.

use data_encoding::BASE64URL_NOPAD;
use jpki_card::{
    query_pin_status, read_certificate, sign_challenge, verify_pin_apdu, CardError, CardScope, PinStatus,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[path = "my_number_card_wrap.rs"]
mod wrap;

fn valid_vault_card_scope(vault_id: &[u8], user_id: &[u8]) -> bool {
    vault_id.len() == 36
        && vault_id.iter().all(|c| c.is_ascii_hexdigit() || *c == b'-')
        && !user_id.is_empty()
        && user_id.len() <= 256
        && !user_id.contains(&0)
        && std::str::from_utf8(user_id).is_ok()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RegistrationProof {
    vault_id: String,
    user_id: String,
    created_at: String,
    challenge: String,
    rsa_public_key: String,
    signature: Zeroizing<String>,
}

impl RegistrationProof {
    fn verify(&self) -> Result<([u8; 32], Zeroizing<Vec<u8>>, String), CardError> {
        if !valid_vault_card_scope(self.vault_id.as_bytes(), self.user_id.as_bytes())
            || self.created_at.len() > 32
            || !self.created_at.bytes().all(|c| c.is_ascii_digit() || b"-+:TZ.".contains(&c))
            || self.challenge.len() != 43 || self.rsa_public_key.len() > 1600
            || self.signature.len() > 684
        {
            return Err(CardError::BadRequest("RECORD"));
        }
        let decode = |value: &str| BASE64URL_NOPAD.decode(value.as_bytes())
            .map_err(|_| CardError::BadRequest("RECORD"));
        let challenge: [u8; 32] = decode(&self.challenge)?.try_into()
            .map_err(|_| CardError::BadRequest("RECORD"))?;
        let key = decode(&self.rsa_public_key)?;
        let signature = Zeroizing::new(decode(&self.signature)?);
        let mut message = jpki_card::CHALLENGE_PREFIX.to_vec();
        message.extend_from_slice(format!("{}\0{}\0", self.vault_id, self.user_id).as_bytes());
        message.extend_from_slice(&challenge);
        jpki_card::digest_info_for(&message)?;
        ring::signature::UnparsedPublicKey::new(&ring::signature::RSA_PKCS1_2048_8192_SHA256, &key)
            .verify(&message, &signature)
            .map_err(|_| CardError::BadRequest("SIGNATURE"))?;
        let card = ring::digest::digest(&ring::digest::SHA256, &key);
        let aad = format!("key-vault-my-number-card-record-v2\0{}\0{}\0{}\0{}",
            self.vault_id, self.user_id, BASE64URL_NOPAD.encode(card.as_ref()), self.created_at);
        Ok((challenge, signature, aad))
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", rename_all_fields = "camelCase", deny_unknown_fields)]
pub(crate) enum DeviceRequest {
    Status,
    Wrap { proof: RegistrationProof, user_key: Zeroizing<String> },
    Unwrap { proof: RegistrationProof, wrapped: wrap::WrappedKey },
}

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum DeviceAnswer {
    Status { available: bool },
    Wrap { wrapped: wrap::WrappedKey },
    Unwrap { #[serde(rename = "userKey")] user_key: Zeroizing<String> },
}

fn device_operation(request: DeviceRequest) -> Result<DeviceAnswer, CardError> {
    let protection_error = |_| CardError::Card("DPAPI".to_string());
    match request {
        DeviceRequest::Status => Ok(DeviceAnswer::Status {
            available: crate::broker::seal("key-vault-card-protection-check").is_ok(),
        }),
        DeviceRequest::Wrap { proof, user_key } => {
            if user_key.len() != 43 { return Err(CardError::BadRequest("KEY")); }
            let mut key = Zeroizing::new([0; 32]);
            let size = BASE64URL_NOPAD.decode_mut(user_key.as_bytes(), &mut *key)
                .map_err(|_| CardError::BadRequest("KEY"))?;
            if size != key.len() { return Err(CardError::BadRequest("KEY")); }
            let (challenge, signature, aad) = proof.verify()?;
            let wrapped = wrap::wrap_key(&challenge, &signature, aad.as_bytes(), &key)
                .map_err(protection_error)?;
            Ok(DeviceAnswer::Wrap { wrapped })
        }
        DeviceRequest::Unwrap { proof, wrapped } => {
            let (challenge, signature, aad) = proof.verify()?;
            let key = wrap::unwrap_key(&challenge, &signature, aad.as_bytes(), &wrapped)
                .map_err(protection_error)?;
            Ok(DeviceAnswer::Unwrap { user_key: Zeroizing::new(BASE64URL_NOPAD.encode(&*key)) })
        }
    }
}

#[tauri::command]
pub(crate) async fn my_number_card_device(request: DeviceRequest) -> Result<DeviceAnswer, String> {
    tauri::async_runtime::spawn_blocking(move || device_operation(request).map_err(|error| error.code()))
        .await
        .map_err(|_| CardError::Card("TASK".into()).code())?
}

#[derive(Serialize)]
pub struct SignedChallenge {
    signature: Zeroizing<String>,
    certificate: String,
}

fn certificate_base64url() -> Result<String, CardError> {
    Ok(BASE64URL_NOPAD.encode(&jpki_card::with_jpki_card(CardScope::User, read_certificate)?))
}

fn sign_base64url(message: &str, pin: &str) -> Result<SignedChallenge, CardError> {
    let message = BASE64URL_NOPAD.decode(message.trim_end_matches('=').as_bytes()).map_err(|_| CardError::BadRequest("MESSAGE"))?;
    let payload = message.strip_prefix(jpki_card::CHALLENGE_PREFIX).ok_or(CardError::BadRequest("MESSAGE"))?;
    let mut fields = payload.splitn(3, |byte| *byte == 0);
    match (fields.next(), fields.next(), fields.next()) {
        (Some(vault), Some(user), Some(challenge))
            if challenge.len() == 32 && valid_vault_card_scope(vault, user) => {}
        _ => return Err(CardError::BadRequest("MESSAGE")),
    }
    verify_pin_apdu(pin)?;
    let (signature, certificate) = jpki_card::with_jpki_card(CardScope::User, |channel| {
        match query_pin_status(channel)? {
            PinStatus::Retries(0 | 1) => return Err(CardError::PinLastAttempt),
            PinStatus::Locked => return Err(CardError::PinLocked),
            _ => {}
        }
        sign_challenge(channel, &message, pin)
    })?;
    let signature = Zeroizing::new(signature);
    Ok(SignedChallenge {
        signature: Zeroizing::new(BASE64URL_NOPAD.encode(&signature)),
        certificate: BASE64URL_NOPAD.encode(&certificate),
    })
}

#[tauri::command]
pub async fn my_number_card_certificate() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| certificate_base64url().map_err(|error| error.code()))
        .await
        .map_err(|_| CardError::Card("TASK".into()).code())?
}

#[tauri::command]
pub async fn my_number_card_sign(message: String, pin: Zeroizing<String>) -> Result<SignedChallenge, String> {
    tauri::async_runtime::spawn_blocking(move || sign_base64url(&message, &pin).map_err(|error| error.code()))
        .await
        .map_err(|_| CardError::Card("TASK".into()).code())?
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum CliRequest {
    Certificate,
    Sign { message: String, pin: Zeroizing<String> },
    Device { request: DeviceRequest },
}

#[derive(Serialize)]
#[serde(untagged)]
enum CliResponse {
    Certificate { ok: bool, certificate: String },
    Sign {
        ok: bool,
        #[serde(flatten)]
        signed: SignedChallenge,
    },
    Device { ok: bool, #[serde(flatten)] result: DeviceAnswer },
    Error { ok: bool, error: String },
}

fn cli_response(line: &str) -> CliResponse {
    let outcome = match serde_json::from_str::<CliRequest>(line.trim()) {
        Err(_) => Err(CardError::BadRequest("REQUEST")),
        Ok(CliRequest::Certificate) => certificate_base64url()
            .map(|certificate| CliResponse::Certificate { ok: true, certificate }),
        Ok(CliRequest::Sign { message, pin }) => sign_base64url(&message, &pin)
            .map(|signed| CliResponse::Sign { ok: true, signed }),
        Ok(CliRequest::Device { request }) => device_operation(request)
            .map(|result| CliResponse::Device { ok: true, result }),
    };
    outcome.unwrap_or_else(|error| CliResponse::Error { ok: false, error: error.code() })
}

pub fn run_cli_if_requested() -> Option<i32> {
    if std::env::args().nth(1).as_deref() != Some("--my-number-card") { return None; }
    use std::io::{Read, Write};
    let mut input = Zeroizing::new(String::new());
    const MAX_REQUEST_BYTES: u64 = 8192;
    if std::io::stdin().take(MAX_REQUEST_BYTES + 1).read_to_string(&mut input).is_err()
        || input.len() as u64 > MAX_REQUEST_BYTES { return Some(1); }
    let answer = match serde_json::to_string(&cli_response(&input)) {
        Ok(answer) => Zeroizing::new(answer),
        Err(_) => return Some(1),
    };
    let mut stdout = std::io::stdout();
    Some(if stdout.write_all(answer.as_bytes()).and_then(|_| stdout.flush()).is_ok() { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use jpki_card::{
        der_total_length, digest_info_for, pin_result, read_binary_apdu, select_ap_apdu, select_ef_apdu, sign_apdu,
        CHALLENGE_PREFIX, MAX_MESSAGE_BYTES,
    };

    fn hex(bytes: &[u8]) -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() }

    #[test]
    fn vault_signing_rejects_windows_logon_before_examining_the_pin() {
        let mut message = CHALLENGE_PREFIX.to_vec();
        message.extend_from_slice(b"windows-logon-v1\0S-1-5-21-42\0");
        message.extend_from_slice(&[7; 32]);
        let error = sign_base64url(&BASE64URL_NOPAD.encode(&message), "invalid").err();
        assert_eq!(error, Some(CardError::BadRequest("MESSAGE")));

        let mut message = CHALLENGE_PREFIX.to_vec();
        message.extend_from_slice(b"f043fc29-3818-40bf-bdc1-db1887ef857d\0local-owner\0");
        message.extend_from_slice(&[0; 32]);
        let error = sign_base64url(&BASE64URL_NOPAD.encode(&message), "invalid").err();
        assert_eq!(error, Some(CardError::BadRequest("PIN")));
    }

    #[test]
    fn selects_the_jpki_application_and_its_user_authentication_files() {
        assert_eq!(hex(&select_ap_apdu()), "00a4040c0ad392f000260100000001");
        assert_eq!(hex(&select_ef_apdu(0x000a)), "00a4020c02000a");
        assert_eq!(hex(&select_ef_apdu(0x0018)), "00a4020c020018");
        assert_eq!(hex(&select_ef_apdu(0x0017)), "00a4020c020017");
    }

    #[test]
    fn verify_sends_the_four_ascii_digits_and_refuses_anything_else() {
        assert_eq!(hex(&verify_pin_apdu("1234").unwrap()), "002000800431323334");
        for bad in ["123", "12345", "12a4", "", "１２３４"] {
            assert_eq!(verify_pin_apdu(bad), Err(CardError::BadRequest("PIN")), "{bad}");
        }
    }

    #[test]
    fn reads_the_certificate_in_short_chunks() {
        assert_eq!(hex(&read_binary_apdu(0, 4)), "00b0000004");
        assert_eq!(hex(&read_binary_apdu(0x01f0, 0xf0)), "00b001f0f0");
    }

    #[test]
    fn signs_a_sha256_digest_info_of_a_key_vault_challenge_only() {
        let mut message = CHALLENGE_PREFIX.to_vec();
        message.extend_from_slice(b"vault\0user\0");
        message.extend_from_slice(&[7u8; 32]);
        let digest_info = digest_info_for(&message).unwrap();
        assert_eq!(digest_info.len(), 51);
        assert_eq!(hex(&digest_info[..19]), "3031300d060960864801650304020105000420");
        use sha2::{Digest, Sha256};
        assert_eq!(digest_info[19..], Sha256::digest(&message)[..]);
        let apdu = sign_apdu(&digest_info);
        assert_eq!(hex(&apdu[..5]), "802a008033");
        assert_eq!(apdu[5..56], digest_info[..]);
        assert_eq!(apdu[56], 0x00);
        assert_eq!(apdu.len(), 57);
    }

    #[test]
    fn refuses_to_sign_for_anything_but_key_vault() {
        assert_eq!(digest_info_for(b"some other service challenge"), Err(CardError::BadRequest("MESSAGE")));
        assert_eq!(digest_info_for(&CHALLENGE_PREFIX[..10]), Err(CardError::BadRequest("MESSAGE")));
        let mut long = CHALLENGE_PREFIX.to_vec();
        long.resize(MAX_MESSAGE_BYTES + 1, 0);
        assert_eq!(digest_info_for(&long), Err(CardError::BadRequest("MESSAGE")));
    }

    #[test]
    fn tells_a_wrong_pin_with_the_tries_left_and_a_locked_card() {
        assert_eq!(pin_result(0x90, 0x00), Ok(()));
        assert_eq!(pin_result(0x63, 0xc2), Err(CardError::PinWrong(2)));
        assert_eq!(pin_result(0x63, 0xc0), Err(CardError::PinLocked));
        assert_eq!(pin_result(0x69, 0x83), Err(CardError::PinLocked));
        assert_eq!(pin_result(0x69, 0x84), Err(CardError::PinLocked));
        assert!(matches!(pin_result(0x6a, 0x82), Err(CardError::Card(_))));
    }

    #[test]
    fn reads_the_certificate_length_from_its_der_header() {
        assert_eq!(der_total_length(&[0x30, 0x82, 0x05, 0x10]), Some(4 + 0x0510));
        assert_eq!(der_total_length(&[0x30, 0x81, 0xf0, 0x00]), Some(3 + 0xf0));
        assert_eq!(der_total_length(&[0x30, 0x20, 0x00, 0x00]), Some(2 + 0x20));
        assert_eq!(der_total_length(&[0x04, 0x82, 0x05, 0x10]), None);
        assert_eq!(der_total_length(&[0x30, 0x84, 0, 0]), None);
    }

    #[test]
    fn error_codes_match_what_the_web_side_reads() {
        assert_eq!(CardError::NoReader.code(), "NO_READER");
        assert_eq!(CardError::NoCard.code(), "NO_CARD");
        assert_eq!(CardError::NotJpki.code(), "NOT_JPKI");
        assert_eq!(CardError::PinWrong(1).code(), "PIN_WRONG:1");
        assert_eq!(CardError::PinLocked.code(), "PIN_LOCKED");
        assert_eq!(CardError::PinLastAttempt.code(), "PIN_LAST_ATTEMPT");
        assert_eq!(CardError::Unsupported.code(), "UNSUPPORTED");
        assert_eq!(CardError::BadRequest("PIN").code(), "BAD_REQUEST:PIN");
        assert_eq!(CardError::Card("6A82".into()).code(), "CARD_ERROR:6A82");
    }

    #[test]
    fn the_extension_request_is_refused_before_the_card_when_it_is_not_a_key_vault_request() {
        let other = BASE64URL_NOPAD.encode(b"some other service challenge");
        let mut ours = CHALLENGE_PREFIX.to_vec();
        ours.extend_from_slice(b"f043fc29-3818-40bf-bdc1-db1887ef857d\0local-owner\0");
        ours.extend_from_slice(&[1u8; 32]);
        let ours = BASE64URL_NOPAD.encode(&ours);
        let cases = [
            ("not json".to_string(), "BAD_REQUEST:REQUEST"),
            (r#"{"type":"sign_any_hash","hash":"AA"}"#.to_string(), "BAD_REQUEST:REQUEST"),
            (format!(r#"{{"type":"sign","message":"{other}","pin":"1234"}}"#), "BAD_REQUEST:MESSAGE"),
            (format!(r#"{{"type":"sign","message":"{ours}","pin":"12"}}"#), "BAD_REQUEST:PIN"),
            (format!(r#"{{"type":"sign","message":"{ours}","pin":"1234","extra":1}}"#), "BAD_REQUEST:REQUEST"),
        ];
        for (line, code) in cases {
            let response = serde_json::to_value(cli_response(&line)).unwrap();
            assert_eq!(response, serde_json::json!({ "ok": false, "error": code }), "{line}");
        }
    }
}
