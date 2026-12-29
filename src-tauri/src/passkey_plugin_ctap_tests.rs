//! Real round trips through this PC's webauthn.dll: requests are built as CTAP2 CBOR bytes by the
//! spec (authenticatorMakeCredential 0x01 / authenticatorGetAssertion 0x02 parameter maps), and
//! responses are read back from the bytes Windows encodes.

use super::*;

#[test]
fn loads_webauthn_from_the_windows_system_directory() {
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    let module = load_system_webauthn();
    assert!(!module.is_null());
    let mut module_path = vec![0u16; 32_768];
    let length = unsafe {
        let length = GetModuleFileNameW(module, module_path.as_mut_ptr(), module_path.len() as u32);
        FreeLibrary(module);
        length as usize
    };
    assert!(length > 0 && length < module_path.len());
    let loaded = PathBuf::from(std::ffi::OsString::from_wide(&module_path[..length]));

    let mut system_dir = vec![0u16; 32_768];
    let length = unsafe { GetSystemDirectoryW(system_dir.as_mut_ptr(), system_dir.len() as u32) } as usize;
    assert!(length > 0 && length < system_dir.len());
    let expected = PathBuf::from(std::ffi::OsString::from_wide(&system_dir[..length]))
        .join("webauthn.dll");
    assert_eq!(loaded.canonicalize().unwrap(), expected.canonicalize().unwrap());
}

#[test]
fn rejects_an_unsupported_authenticator_options_version() {
    let options = AuthenticatorOptions {
        dw_version: 0,
        l_up: 0,
        l_uv: 1,
        l_require_resident_key: 0,
    };
    let result = unsafe { wants_user_verification(&options) };
    assert_eq!(result, Err("PASSKEY_PLUGIN_DECODE_VERSION_UNSUPPORTED".into()));
}

#[derive(Debug, Clone, PartialEq)]
enum Cbor {
    Unsigned(u64),
    Negative(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
}

fn head(major: u8, value: u64, out: &mut Vec<u8>) {
    let major = major << 5;
    match value {
        0..=23 => out.push(major | value as u8),
        24..=0xff => out.extend_from_slice(&[major | 24, value as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend_from_slice(&(value as u16).to_be_bytes());
        }
        _ => {
            out.push(major | 26);
            out.extend_from_slice(&(value as u32).to_be_bytes());
        }
    }
}

fn encode(value: &Cbor, out: &mut Vec<u8>) {
    match value {
        Cbor::Unsigned(number) => head(0, *number, out),
        Cbor::Negative(number) => head(1, (-1 - number) as u64, out),
        Cbor::Bytes(data) => {
            head(2, data.len() as u64, out);
            out.extend_from_slice(data);
        }
        Cbor::Text(data) => {
            head(3, data.len() as u64, out);
            out.extend_from_slice(data.as_bytes());
        }
        Cbor::Array(items) => {
            head(4, items.len() as u64, out);
            items.iter().for_each(|item| encode(item, out));
        }
        Cbor::Map(entries) => {
            head(5, entries.len() as u64, out);
            for (key, item) in entries {
                encode(key, out);
                encode(item, out);
            }
        }
        Cbor::Bool(flag) => out.push(if *flag { 0xf5 } else { 0xf4 }),
    }
}

fn decode(data: &[u8], at: &mut usize) -> Cbor {
    let first = data[*at];
    *at += 1;
    let info = first & 31;
    let length = |at: &mut usize| -> u64 {
        match info {
            0..=23 => info as u64,
            24 => { *at += 1; data[*at - 1] as u64 }
            25 => { *at += 2; u16::from_be_bytes([data[*at - 2], data[*at - 1]]) as u64 }
            26 => { *at += 4; u32::from_be_bytes(data[*at - 4..*at].try_into().unwrap()) as u64 }
            _ => panic!("unsupported CBOR length {info}"),
        }
    };
    match first >> 5 {
        0 => Cbor::Unsigned(length(at)),
        1 => Cbor::Negative(-1 - length(at) as i64),
        2 => { let n = length(at) as usize; *at += n; Cbor::Bytes(data[*at - n..*at].to_vec()) }
        3 => { let n = length(at) as usize; *at += n; Cbor::Text(String::from_utf8(data[*at - n..*at].to_vec()).unwrap()) }
        4 => { let n = length(at); Cbor::Array((0..n).map(|_| decode(data, at)).collect()) }
        5 => { let n = length(at); Cbor::Map((0..n).map(|_| (decode(data, at), decode(data, at))).collect()) }
        7 if info == 20 || info == 21 => Cbor::Bool(info == 21),
        other => panic!("unsupported CBOR major {other}"),
    }
}

fn get<'a>(map: &'a Cbor, key: &Cbor) -> Option<&'a Cbor> {
    let Cbor::Map(entries) = map else { return None };
    entries.iter().find(|(name, _)| name == key).map(|(_, value)| value)
}

fn text(value: &str) -> Cbor {
    Cbor::Text(value.into())
}

fn credential(id: &[u8]) -> Cbor {
    Cbor::Map(vec![(text("id"), Cbor::Bytes(id.to_vec())), (text("type"), text("public-key"))])
}

fn bytes_of(value: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    encode(value, &mut out);
    out
}

fn random(length: usize) -> Vec<u8> {
    (0..length).map(|_| rand::random::<u8>()).collect()
}

#[test]
fn decodes_a_make_credential_request_with_webauthn_dll() {
    let hash = random(32);
    let user_id = random(16);
    let excluded = random(32);
    let request = bytes_of(&Cbor::Map(vec![
        (Cbor::Unsigned(1), Cbor::Bytes(hash.clone())),
        (Cbor::Unsigned(2), Cbor::Map(vec![(text("id"), text("bank.example.test")), (text("name"), text("Example Bank"))])),
        (Cbor::Unsigned(3), Cbor::Map(vec![
            (text("id"), Cbor::Bytes(user_id.clone())),
            (text("name"), text("alice@example.test")),
            (text("displayName"), text("Alice")),
        ])),
        (Cbor::Unsigned(4), Cbor::Array(vec![Cbor::Map(vec![(text("alg"), Cbor::Negative(-7)), (text("type"), text("public-key"))])])),
        (Cbor::Unsigned(5), Cbor::Array(vec![credential(&excluded)])),
        (Cbor::Unsigned(7), Cbor::Map(vec![(text("rk"), Cbor::Bool(true)), (text("uv"), Cbor::Bool(true))])),
    ]));
    let decoded = decode_make_credential(&request).expect("webauthn.dll decodes the CTAP2 makeCredential map");
    assert_eq!(decoded, MakeCredentialInput {
        rp_id: "bank.example.test".into(),
        rp_name: "Example Bank".into(),
        client_data_hash: hash,
        user_id,
        user_name: "alice@example.test".into(),
        user_display_name: "Alice".into(),
        exclude_credentials: vec![excluded],
        user_verification: true,
    });
}

#[test]
fn decodes_a_get_assertion_request_with_webauthn_dll() {
    let hash = random(32);
    let allowed = random(32);
    let request = bytes_of(&Cbor::Map(vec![
        (Cbor::Unsigned(1), text("bank.example.test")),
        (Cbor::Unsigned(2), Cbor::Bytes(hash.clone())),
        (Cbor::Unsigned(3), Cbor::Array(vec![credential(&allowed)])),
        (Cbor::Unsigned(5), Cbor::Map(vec![(text("uv"), Cbor::Bool(false))])),
    ]));
    let decoded = decode_get_assertion(&request).expect("webauthn.dll decodes the CTAP2 getAssertion map");
    assert_eq!(decoded, GetAssertionInput {
        rp_id: "bank.example.test".into(),
        client_data_hash: hash,
        allow_credentials: vec![allowed],
        user_verification: false,
    });
}

#[test]
fn rejects_bytes_that_are_not_a_ctap_request() {
    assert!(decode_make_credential(&[0xff, 0x00, 0x01]).is_err());
    assert!(decode_get_assertion(&[]).is_err());
}

#[test]
fn encodes_a_none_attestation_that_carries_the_app_authenticator_data() {
    let authenticator_data = random(37 + 16 + 2 + 32 + 77);
    let credential_id = random(32);
    let encoded = encode_make_credential(&authenticator_data, &credential_id).expect("webauthn.dll encodes the response");
    let mut at = 0;
    let response = decode(encoded.as_slice(), &mut at);
    assert_eq!(at, encoded.as_slice().len(), "the whole response is one CBOR map");
    assert_eq!(get(&response, &Cbor::Unsigned(1)), Some(&text("none")));
    assert_eq!(get(&response, &Cbor::Unsigned(2)), Some(&Cbor::Bytes(authenticator_data)));
    assert_eq!(get(&response, &Cbor::Unsigned(3)), Some(&Cbor::Map(vec![])));
}

#[test]
fn encodes_an_assertion_with_credential_signature_and_user() {
    let credential_id = random(32);
    let authenticator_data = random(37);
    let signature = random(71);
    let user_id = random(16);
    let encoded = encode_get_assertion(&credential_id, &authenticator_data, &signature, &user_id).expect("webauthn.dll encodes the response");
    let mut at = 0;
    let response = decode(encoded.as_slice(), &mut at);
    assert_eq!(at, encoded.as_slice().len());
    let credential = get(&response, &Cbor::Unsigned(1)).expect("credential");
    assert_eq!(get(credential, &text("id")), Some(&Cbor::Bytes(credential_id)));
    assert_eq!(get(&response, &Cbor::Unsigned(2)), Some(&Cbor::Bytes(authenticator_data)));
    assert_eq!(get(&response, &Cbor::Unsigned(3)), Some(&Cbor::Bytes(signature)));
    let user = get(&response, &Cbor::Unsigned(4)).expect("user");
    assert_eq!(get(user, &text("id")), Some(&Cbor::Bytes(user_id)));
}

// Key-Vault's own unlock (YubiKey / FIDO2 on the lock screen) asks Windows for an assertion on
// rp "tauri.localhost". Windows also offers that request to this provider, which then waits for
// the vault to open — while the vault waits for the key. The provider must refuse its own app's
// requests at once so Windows goes on to the USB/NFC key (12-07 WebAuthN log: 70 s stall).
#[test]
fn key_vault_own_requests_are_refused_by_the_provider() {
    assert!(is_key_vault_own_rp("tauri.localhost"));
    assert!(is_key_vault_own_rp("Tauri.LocalHost"));
    assert!(!is_key_vault_own_rp("amazon.co.jp"));
    assert!(!is_key_vault_own_rp("localhost"));
    assert!(!is_key_vault_own_rp("tauri.localhost.example.com"));
}

#[test]
fn provider_refuses_own_requests_before_waiting_for_the_vault() {
    let com = include_str!("passkey_plugin_com.rs");
    for inner in ["fn make_credential_inner", "fn get_assertion_inner"] {
        let body = &com[com.find(inner).expect(inner)..];
        let refuse = body.find("is_key_vault_own_rp(").expect("own-rp refusal");
        let wait = body.find("connect_to_app(").expect("app connection");
        assert!(refuse < wait, "{inner}: refuse own rp before waiting for the vault");
    }
}
