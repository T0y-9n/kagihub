//! Signature checks use a real CNG key made for the test (ephemeral, never persisted), signed by
//! NCryptSignHash, exactly as Windows signs plugin requests with its operation-signing key.

use super::*;
use windows_sys::Win32::Security::Cryptography::{
    NCryptCreatePersistedKey, NCryptExportKey, NCryptFinalizeKey, NCryptSignHash, BCRYPT_ECDSA_P256_ALGORITHM,
};

struct TestKey {
    provider: NCRYPT_PROV_HANDLE,
    key: NCRYPT_KEY_HANDLE,
}

impl Drop for TestKey {
    fn drop(&mut self) {
        unsafe {
            NCryptFreeObject(self.key);
            NCryptFreeObject(self.provider);
        }
    }
}

fn ephemeral_p256() -> TestKey {
    unsafe {
        let mut provider: NCRYPT_PROV_HANDLE = 0;
        assert!(NCryptOpenStorageProvider(&mut provider, std::ptr::null(), 0) >= 0);
        let mut key: NCRYPT_KEY_HANDLE = 0;
        assert!(NCryptCreatePersistedKey(provider, &mut key, BCRYPT_ECDSA_P256_ALGORITHM, std::ptr::null(), 0, 0) >= 0);
        assert!(NCryptFinalizeKey(key, 0) >= 0);
        TestKey { provider, key }
    }
}

fn public_blob(key: &TestKey) -> Vec<u8> {
    unsafe {
        let mut length = 0u32;
        assert!(NCryptExportKey(key.key, 0, BCRYPT_PUBLIC_KEY_BLOB, std::ptr::null(), std::ptr::null_mut(), 0, &mut length, 0) >= 0);
        let mut blob = vec![0u8; length as usize];
        assert!(NCryptExportKey(key.key, 0, BCRYPT_PUBLIC_KEY_BLOB, std::ptr::null(), blob.as_mut_ptr(), length, &mut length, 0) >= 0);
        blob.truncate(length as usize);
        blob
    }
}

fn sign(key: &TestKey, data: &[u8]) -> Vec<u8> {
    let digest = Sha256::digest(data);
    unsafe {
        let mut length = 0u32;
        assert!(NCryptSignHash(key.key, std::ptr::null(), digest.as_ptr(), 32, std::ptr::null_mut(), 0, &mut length, 0) >= 0);
        let mut signature = vec![0u8; length as usize];
        assert!(NCryptSignHash(key.key, std::ptr::null(), digest.as_ptr(), 32, signature.as_mut_ptr(), length, &mut length, 0) >= 0);
        signature.truncate(length as usize);
        signature
    }
}

#[test]
fn accepts_a_request_signed_by_the_key_and_refuses_any_change() {
    let key = ephemeral_p256();
    let blob = public_blob(&key);
    let request = b"\xa4\x01\x58\x20encoded CTAP request bytes".to_vec();
    let signature = sign(&key, &request);
    assert_eq!(verify_signature(&blob, &request, &signature), Ok(true));

    let mut changed = request.clone();
    changed[3] ^= 1;
    assert_eq!(verify_signature(&blob, &changed, &signature), Ok(false), "a changed request must not pass");

    let other = ephemeral_p256();
    assert_eq!(verify_signature(&public_blob(&other), &request, &signature), Ok(false), "another key must not pass");
    assert_eq!(verify_signature(&blob, &request, &[]), Ok(false));
    assert_eq!(verify_signature(&[1, 2, 3], &request, &signature), Ok(false));
}

#[test]
fn authenticator_info_names_fido2_and_the_clsid_as_aaguid() {
    let info = authenticator_info();
    assert_eq!(&info[0..4], &[0xa3, 0x01, 0x81, 0x68]);
    assert_eq!(&info[4..12], b"FIDO_2_0");
    assert_eq!(&info[12..14], &[0x03, 0x50]);
    assert_eq!(&info[14..30], &aaguid());
    assert_eq!(&aaguid()[0..4], &PLUGIN_CLSID.data1.to_be_bytes());
}

#[test]
fn state_without_package_identity_answers_instead_of_crashing() {
    // Windows answers this from the machine's plugin list, not from the caller's package identity: on a PC
    // where Key-Vault is registered and switched on in Settings, the test runner gets Ok(Enabled) (seen on
    // the user's PC, 2026-12-05). What must hold everywhere is that the call returns, and that the
    // answer does not flip between two calls with nothing changed in between.
    let first = state();
    let second = state();
    match (&first, &second) {
        (Ok(a), Ok(b)) => assert_eq!(a, b, "state changed between two calls"),
        (Err(a), Err(b)) => assert_eq!(a, b, "error changed between two calls"),
        _ => panic!("state flipped between Ok and Err: {first:?} then {second:?}"),
    }
}

#[test]
fn a_credential_list_read_from_windows_memory_can_be_given_back_unchanged() {
    let item = |name: &str| CredentialMetadata {
        credential_id: name.as_bytes().to_vec(),
        rp_id: "example.test".into(),
        rp_name: "例の店".into(),
        user_id: vec![1, 2, 3],
        user_name: name.into(),
        user_display_name: String::new(),
    };
    let credentials = [item("first"), item("second")];
    let strings = credential_strings(&credentials);
    let details = credential_details(&credentials, &strings);
    let read = unsafe { read_credentials(details.as_ptr(), details.len() as u32) };
    assert_eq!(read.len(), 2);
    for (read, given) in read.iter().zip(&credentials) {
        assert_eq!(read.credential_id, given.credential_id);
        assert_eq!(read.rp_id, given.rp_id);
        assert_eq!(read.rp_name, given.rp_name);
        assert_eq!(read.user_id, given.user_id);
        assert_eq!(read.user_name, given.user_name);
        assert_eq!(read.user_display_name, given.user_display_name);
    }
    assert!(unsafe { read_credentials(std::ptr::null(), 0) }.is_empty());
}
