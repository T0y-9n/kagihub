use data_encoding::BASE64URL_NOPAD;
use ring::{aead, hkdf};
use serde::Deserialize;
use std::{iter::once, ptr::null, sync::Mutex};
use windows_sys::Win32::{
    Foundation::{NTE_BAD_KEYSET, NTE_EXISTS, NTE_NOT_FOUND},
    Security::Cryptography::{
        NCryptCreatePersistedKey, NCryptDeriveKey, NCryptExportKey, NCryptFinalizeKey,
        NCryptFreeObject, NCryptGetProperty, NCryptImportKey, NCryptOpenKey,
        NCryptOpenStorageProvider, NCryptSecretAgreement, BCRYPT_ECCPUBLIC_BLOB,
        BCRYPT_ECDH_PUBLIC_P256_MAGIC, BCRYPT_KDF_RAW_SECRET, MS_KEY_STORAGE_PROVIDER,
        NCRYPT_ECDH_P256_ALGORITHM, NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_SILENT_FLAG,
    },
};
use zeroize::Zeroizing;

static KEY_CREATION: Mutex<()> = Mutex::new(());

struct CngObject(usize);

impl Drop for CngObject {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { NCryptFreeObject(self.0) };
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(once(0)).collect()
}

fn recipient_key_name(organization_id: &str, device_id: &str) -> Vec<u16> {
    wide(&format!(
        "Ryuko.KeyVault.Recipient.v1.{organization_id}.{device_id}"
    ))
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

fn storage_provider() -> Result<CngObject, i32> {
    let mut handle = 0;
    let status = unsafe { NCryptOpenStorageProvider(&mut handle, MS_KEY_STORAGE_PROVIDER, 0) };
    if status == 0 {
        Ok(CngObject(handle))
    } else {
        Err(status)
    }
}

fn open_key(provider: &CngObject, name: &[u16]) -> Result<CngObject, i32> {
    let mut key = 0;
    let status =
        unsafe { NCryptOpenKey(provider.0, &mut key, name.as_ptr(), 0, NCRYPT_SILENT_FLAG) };
    if status == 0 {
        Ok(CngObject(key))
    } else {
        Err(status)
    }
}

fn open_or_create(provider: &CngObject, name: &[u16]) -> Result<CngObject, i32> {
    match open_key(provider, name) {
        Err(NTE_BAD_KEYSET | NTE_NOT_FOUND) => {}
        result => return result,
    }
    // The provider's default export policy forbids private export. Omit both machine
    // scope and overwrite so the current Windows user's previous key remains valid.
    let mut handle = 0;
    let status = unsafe {
        NCryptCreatePersistedKey(
            provider.0,
            &mut handle,
            NCRYPT_ECDH_P256_ALGORITHM,
            name.as_ptr(),
            0,
            NCRYPT_SILENT_FLAG,
        )
    };
    if status == NTE_EXISTS {
        return open_key(provider, name);
    }
    if status != 0 {
        return Err(status);
    }
    let key = CngObject(handle);
    match unsafe { NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG) } {
        0 => Ok(key),
        NTE_EXISTS => open_key(provider, name),
        status => Err(status),
    }
}

fn read_public_key(key: &CngObject) -> Result<String, &'static str> {
    let mut policy = [0u8; 4];
    let mut written = 0;
    let status = unsafe {
        NCryptGetProperty(
            key.0,
            NCRYPT_EXPORT_POLICY_PROPERTY,
            policy.as_mut_ptr(),
            4,
            &mut written,
            0,
        )
    };
    if status != 0 || written != 4 || u32::from_le_bytes(policy) != 0 {
        return Err("VAULT_RECIPIENT_NATIVE_EXPORT_POLICY");
    }
    let mut blob = [0u8; 72];
    let status = unsafe {
        NCryptExportKey(
            key.0,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            null(),
            blob.as_mut_ptr(),
            72,
            &mut written,
            NCRYPT_SILENT_FLAG,
        )
    };
    if status != 0
        || written != 72
        || blob[..4] != BCRYPT_ECDH_PUBLIC_P256_MAGIC.to_le_bytes()
        || blob[4..8] != 32u32.to_le_bytes()
    {
        return Err("VAULT_RECIPIENT_NATIVE_PUBLIC_KEY");
    }
    let mut point = [0u8; 65];
    point[0] = 4;
    point[1..].copy_from_slice(&blob[8..]);
    Ok(BASE64URL_NOPAD.encode(&point))
}

#[tauri::command]
pub fn vault_recipient_public_key(
    organization_id: String,
    device_id: String,
) -> Result<String, &'static str> {
    if !is_uuid(&organization_id) || !is_uuid(&device_id) {
        return Err("VAULT_RECIPIENT_NATIVE_SCOPE_INVALID");
    }
    let _lock = KEY_CREATION
        .lock()
        .map_err(|_| "VAULT_RECIPIENT_NATIVE_STORAGE_UNAVAILABLE")?;
    let provider = storage_provider().map_err(|_| "VAULT_RECIPIENT_NATIVE_STORAGE_UNAVAILABLE")?;
    let name = recipient_key_name(&organization_id, &device_id);
    let key =
        open_or_create(&provider, &name).map_err(|_| "VAULT_RECIPIENT_NATIVE_KEY_UNAVAILABLE")?;
    read_public_key(&key)
}

const ROTATION_ERROR: &str = "VAULT_RECIPIENT_NATIVE_ENVELOPE_INVALID";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RotationDestination {
    organization_id: String,
    space_id: String,
    revision: u64,
    user_id: String,
    device_id: String,
    recipient_generation: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RotationEnvelope {
    sender_public_key: String,
    salt: String,
    iv: String,
    ciphertext: String,
}

fn rotation_field<const N: usize>(field: &str) -> Result<[u8; N], &'static str> {
    if field.len() != (N * 4 + 2) / 3 {
        return Err(ROTATION_ERROR);
    }
    let mut decoded = [0; N];
    BASE64URL_NOPAD
        .decode_mut(field.as_bytes(), &mut decoded)
        .map_err(|_| ROTATION_ERROR)?;
    Ok(decoded)
}

fn ecdh_secret(
    provider: &CngObject,
    recipient: &CngObject,
    sender: &[u8; 65],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if sender[0] != 4 {
        return Err(ROTATION_ERROR);
    }
    let mut blob = [0u8; 72];
    blob[..4].copy_from_slice(&BCRYPT_ECDH_PUBLIC_P256_MAGIC.to_le_bytes());
    blob[4..8].copy_from_slice(&32u32.to_le_bytes());
    blob[8..].copy_from_slice(&sender[1..]);
    let mut peer = 0;
    if unsafe {
        NCryptImportKey(
            provider.0,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            null(),
            &mut peer,
            blob.as_ptr(),
            blob.len() as u32,
            NCRYPT_SILENT_FLAG,
        )
    } != 0
    {
        return Err(ROTATION_ERROR);
    }
    let peer = CngObject(peer);
    let mut agreement = 0;
    if unsafe { NCryptSecretAgreement(recipient.0, peer.0, &mut agreement, 0) } != 0 {
        return Err(ROTATION_ERROR);
    }
    let agreement = CngObject(agreement);
    let mut secret = Zeroizing::new([0u8; 32]);
    let mut written = 0;
    if unsafe {
        NCryptDeriveKey(
            agreement.0,
            BCRYPT_KDF_RAW_SECRET,
            null(),
            secret.as_mut_ptr(),
            secret.len() as u32,
            &mut written,
            0,
        )
    } != 0
        || written != 32
    {
        return Err(ROTATION_ERROR);
    }
    // The raw CNG secret is little-endian. The WebCrypto envelope uses the ECDH field encoding.
    secret.reverse();
    Ok(secret)
}

fn rotation_aad(
    destination: &RotationDestination,
    sender: &str,
    recipient: &str,
) -> Result<Vec<u8>, &'static str> {
    let revisions = 1..=(1u64 << 53) - 1;
    if ![
        &destination.organization_id,
        &destination.user_id,
        &destination.device_id,
    ]
    .into_iter()
    .all(|id| is_uuid(id))
        || destination.space_id.is_empty()
        || !revisions.contains(&destination.revision)
        || !revisions.contains(&destination.recipient_generation)
    {
        return Err(ROTATION_ERROR);
    }
    serde_json::to_vec(&(
        "key-vault/vault-rotation-envelope/v1",
        &destination.organization_id,
        &destination.space_id,
        destination.revision,
        &destination.user_id,
        &destination.device_id,
        destination.recipient_generation,
        sender,
        recipient,
    ))
    .map_err(|_| ROTATION_ERROR)
}

fn rotation_aes_key(
    secret: &[u8],
    salt: &[u8],
    aad: &[u8],
) -> Result<aead::LessSafeKey, &'static str> {
    let info = [aad];
    let material = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(secret);
    let mut key = Zeroizing::new([0u8; 32]);
    material
        .expand(&info, &aead::AES_256_GCM)
        .and_then(|okm| okm.fill(&mut *key))
        .map_err(|_| ROTATION_ERROR)?;
    aead::UnboundKey::new(&aead::AES_256_GCM, &*key)
        .map(aead::LessSafeKey::new)
        .map_err(|_| ROTATION_ERROR)
}

fn open_rotation_for_key(
    provider: &CngObject,
    recipient: &CngObject,
    destination: &RotationDestination,
    envelope: &RotationEnvelope,
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let sender = rotation_field::<65>(&envelope.sender_public_key)?;
    let salt = rotation_field::<32>(&envelope.salt)?;
    let iv = rotation_field::<12>(&envelope.iv)?;
    let mut ciphertext = Zeroizing::new(rotation_field::<48>(&envelope.ciphertext)?);
    let aad = rotation_aad(
        destination,
        &envelope.sender_public_key,
        &read_public_key(recipient)?,
    )?;
    let secret = ecdh_secret(provider, recipient, &sender)?;
    let key = rotation_aes_key(&*secret, &salt, &aad)?;
    let plaintext = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(iv),
            aead::Aad::from(&aad),
            &mut *ciphertext,
        )
        .map_err(|_| ROTATION_ERROR)?;
    let mut dek = Zeroizing::new([0; 32]);
    dek.copy_from_slice(plaintext);
    Ok(dek)
}

fn open_stored_rotation(
    destination: &RotationDestination,
    envelope: &RotationEnvelope,
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if !is_uuid(&destination.organization_id) || !is_uuid(&destination.device_id) {
        return Err(ROTATION_ERROR);
    }
    let provider = storage_provider().map_err(|_| ROTATION_ERROR)?;
    let name = recipient_key_name(&destination.organization_id, &destination.device_id);
    let recipient = open_key(&provider, &name).map_err(|_| ROTATION_ERROR)?;
    open_rotation_for_key(&provider, &recipient, destination, envelope)
}

#[tauri::command]
pub(crate) fn vault_recipient_open_rotation(
    window: tauri::WebviewWindow,
    destination: RotationDestination,
    envelope: RotationEnvelope,
) -> Result<String, &'static str> {
    if window.label() != "main" {
        return Err(ROTATION_ERROR);
    }
    let dek = open_stored_rotation(&destination, &envelope)?;
    Ok(BASE64URL_NOPAD.encode(&*dek))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::Cryptography::{NCryptDeleteKey, BCRYPT_ECCPRIVATE_BLOB};

    struct TestKey(CngObject);

    impl Drop for TestKey {
        fn drop(&mut self) {
            // This handle comes from a fresh, randomly named key made by this test.
            if unsafe { NCryptDeleteKey(self.0 .0, 0) } == 0 {
                self.0 .0 = 0;
            }
        }
    }

    #[test]
    fn vault_recipient_windows_opens_the_webcrypto_rotation_format() {
        use ring::{agreement, rand::SystemRandom};

        let provider = storage_provider().unwrap();
        let mut destination = RotationDestination {
            organization_id: "b3828c86-6abd-4dcb-9a72-4c4f00189901".into(),
            space_id: "b3828c86-6abd-4dcb-9a72-4c4f00189902".into(),
            user_id: "b3828c86-6abd-4dcb-9a72-4c4f00189903".into(),
            device_id: format!(
                "b3828c86-6abd-4dcb-9a72-{:012x}",
                rand::random::<u64>() >> 16
            ),
            revision: 8,
            recipient_generation: 2,
        };
        let name = recipient_key_name(&destination.organization_id, &destination.device_id);
        let recipient = TestKey(open_or_create(&provider, &name).unwrap());
        let public = read_public_key(&recipient.0).unwrap();
        let peer = rotation_field::<65>(&public).unwrap();
        let sender =
            agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &SystemRandom::new())
                .unwrap();
        let sender_public_key =
            BASE64URL_NOPAD.encode(sender.compute_public_key().unwrap().as_ref());
        let device_id = destination.device_id.clone();
        let aad = format!(
            r#"["key-vault/vault-rotation-envelope/v1","b3828c86-6abd-4dcb-9a72-4c4f00189901","b3828c86-6abd-4dcb-9a72-4c4f00189902",8,"b3828c86-6abd-4dcb-9a72-4c4f00189903","{device_id}",2,"{sender_public_key}","{public}"]"#
        );
        let salt = rand::random::<[u8; 32]>();
        let iv = rand::random::<[u8; 12]>();
        let dek = rand::random::<[u8; 32]>();
        let mut encrypted = dek.to_vec();
        agreement::agree_ephemeral(
            sender,
            &agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, peer),
            |secret| {
                rotation_aes_key(secret, &salt, aad.as_bytes())
                    .unwrap()
                    .seal_in_place_append_tag(
                        aead::Nonce::assume_unique_for_key(iv),
                        aead::Aad::from(aad.as_bytes()),
                        &mut encrypted,
                    )
                    .unwrap();
            },
        )
        .unwrap();
        let mut envelope = RotationEnvelope {
            sender_public_key,
            salt: BASE64URL_NOPAD.encode(&salt),
            iv: BASE64URL_NOPAD.encode(&iv),
            ciphertext: BASE64URL_NOPAD.encode(&encrypted),
        };
        assert_eq!(*open_stored_rotation(&destination, &envelope).unwrap(), dek);
        destination.device_id = format!(
            "b3828c86-6abd-4dcb-9a72-{:012x}",
            rand::random::<u64>() >> 16
        );
        assert!(open_stored_rotation(&destination, &envelope).is_err());
        assert!(open_key(
            &provider,
            &recipient_key_name(&destination.organization_id, &destination.device_id)
        )
        .is_err());
        destination.device_id = device_id;
        destination.recipient_generation = 1;
        assert!(open_stored_rotation(&destination, &envelope).is_err());
        destination.recipient_generation = 2;
        encrypted[0] ^= 1;
        envelope.ciphertext = BASE64URL_NOPAD.encode(&encrypted);
        assert!(open_stored_rotation(&destination, &envelope).is_err());
    }

    #[test]
    fn vault_recipient_windows_key_is_persisted_separated_and_nonexportable() {
        let provider = storage_provider().unwrap();
        let name = format!(
            "Ryuko.KeyVault.Tests.Recipient.{:032x}",
            rand::random::<u128>()
        );
        let first_name = wide(&format!("{name}.first"));
        let second_name = wide(&format!("{name}.second"));
        let first = TestKey(open_or_create(&provider, &first_name).unwrap());
        let second = TestKey(open_or_create(&provider, &second_name).unwrap());
        let reopened = open_key(&provider, &first_name).unwrap();
        let public = read_public_key(&first.0).unwrap();
        assert_eq!(public, read_public_key(&reopened).unwrap());
        assert_ne!(public, read_public_key(&second.0).unwrap());
        let mut exported_bytes = 0;
        assert_ne!(
            unsafe {
                NCryptExportKey(
                    first.0 .0,
                    0,
                    BCRYPT_ECCPRIVATE_BLOB,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    0,
                    &mut exported_bytes,
                    NCRYPT_SILENT_FLAG,
                )
            },
            0
        );
    }
}
