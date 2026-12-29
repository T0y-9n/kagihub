//! Device-bound wrapping for version 2 card registrations.

use data_encoding::BASE64URL_NOPAD;
use ring::{
    aead, hkdf,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const WRAP_ERROR: &str = "CARD_ERROR:DEVICE_PROTECTION";
const WRAP_USAGE: &[u8] = b"key-vault-my-number-card-wrap-key-v2";

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct WrappedKey {
    device_secret: String,
    iv: String,
    wrapped_key: String,
}

fn wrapping_key(
    challenge: &[u8; 32],
    signature: &[u8],
    device_secret: &[u8; 32],
) -> Result<aead::LessSafeKey, &'static str> {
    if !(128..=512).contains(&signature.len()) {
        return Err(WRAP_ERROR);
    }
    let mut input = Zeroizing::new(Vec::with_capacity(signature.len() + device_secret.len()));
    input.extend_from_slice(signature);
    input.extend_from_slice(device_secret);
    let secret = hkdf::Salt::new(hkdf::HKDF_SHA256, challenge).extract(&input);
    let mut key = Zeroizing::new([0; 32]);
    secret
        .expand(&[WRAP_USAGE], &aead::AES_256_GCM)
        .and_then(|expanded| expanded.fill(&mut *key))
        .map_err(|_| WRAP_ERROR)?;
    aead::UnboundKey::new(&aead::AES_256_GCM, &*key)
        .map(aead::LessSafeKey::new)
        .map_err(|_| WRAP_ERROR)
}

pub(super) fn wrap_key(
    challenge: &[u8; 32],
    signature: &[u8],
    registration: &[u8],
    user_key: &[u8; 32],
) -> Result<WrappedKey, &'static str> {
    let rng = SystemRandom::new();
    let mut secret = Zeroizing::new([0; 32]);
    rng.fill(&mut *secret).map_err(|_| WRAP_ERROR)?;
    let mut iv = [0; 12];
    rng.fill(&mut iv).map_err(|_| WRAP_ERROR)?;
    let key = wrapping_key(challenge, signature, &secret)?;
    let mut ciphertext = Zeroizing::new(Vec::with_capacity(48));
    ciphertext.extend_from_slice(user_key);
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(iv),
        aead::Aad::from(registration),
        &mut *ciphertext,
    )
    .map_err(|_| WRAP_ERROR)?;

    let encoded = Zeroizing::new(BASE64URL_NOPAD.encode(&*secret));
    let device_secret = crate::broker::seal(&encoded).map_err(|_| WRAP_ERROR)?;
    Ok(WrappedKey {
        device_secret,
        iv: BASE64URL_NOPAD.encode(&iv),
        wrapped_key: BASE64URL_NOPAD.encode(&ciphertext),
    })
}

pub(super) fn unwrap_key(
    challenge: &[u8; 32],
    signature: &[u8],
    registration: &[u8],
    wrapped: &WrappedKey,
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if wrapped.device_secret.len() > 4096
        || wrapped.iv.len() != 16
        || wrapped.wrapped_key.len() != 64
    {
        return Err(WRAP_ERROR);
    }
    let mut iv = [0; 12];
    decode_field(&wrapped.iv, &mut iv)?;
    let mut ciphertext = Zeroizing::new([0; 48]);
    decode_field(&wrapped.wrapped_key, &mut *ciphertext)?;
    let encoded =
        Zeroizing::new(crate::broker::open_sealed(&wrapped.device_secret).map_err(|_| WRAP_ERROR)?);
    let mut device_secret = Zeroizing::new([0; 32]);
    decode_field(&encoded, &mut *device_secret)?;
    let key = wrapping_key(challenge, signature, &device_secret)?;
    let plaintext = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(iv),
            aead::Aad::from(registration),
            &mut *ciphertext,
        )
        .map_err(|_| WRAP_ERROR)?;
    let mut user_key = Zeroizing::new([0; 32]);
    user_key.copy_from_slice(plaintext);
    Ok(user_key)
}

fn decode_field(encoded: &str, output: &mut [u8]) -> Result<(), &'static str> {
    let length = BASE64URL_NOPAD
        .decode_mut(encoded.as_bytes(), output)
        .map_err(|_| WRAP_ERROR)?;
    if length != output.len() {
        return Err(WRAP_ERROR);
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_wrap_requires_the_same_card_material_and_registration() {
        let challenge = [7; 32];
        let signature = [9; 256];
        let user_key = [11; 32];
        let registration = b"vault\0user\0card\0registered";
        let wrapped = wrap_key(&challenge, &signature, registration, &user_key).unwrap();
        let recovered = unwrap_key(&challenge, &signature, registration, &wrapped).unwrap();
        assert_eq!(*recovered, user_key);
        assert!(unwrap_key(&challenge, &[10; 256], registration, &wrapped).is_err());
        assert!(unwrap_key(&[8; 32], &signature, registration, &wrapped).is_err());
        assert!(unwrap_key(&challenge, &signature, b"other registration", &wrapped).is_err());

        let another = wrap_key(&challenge, &signature, registration, &user_key).unwrap();
        let swapped = WrappedKey {
            device_secret: another.device_secret,
            ..wrapped
        };
        assert!(unwrap_key(&challenge, &signature, registration, &swapped).is_err());
    }
}
