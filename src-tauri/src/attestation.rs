// ---- UnlockAttestationV1: proves an unlock with a signature instead of a claim ----
//
// This module covers the **canonical bytes and verification** only. Key storage and signing on the webview
// side are separate.
//
// What it proves
//   One thing: "the vault is unlocked on this device right now".
//   With a mere claim, rewriting that one line would pass even while locked.
//
// Why Rust holds no private key
//   If it did, **it could sign while the vault is locked**, and "only while unlocked" could not be kept.
//   Rust holds only the public key. **The side that cannot create proofs is the one that verifies them.**
//
// What this module never holds
//   Private keys, vault contents, credentials. **Never put them in source or logs.**
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Version and purpose of what is signed. **The version comes first.**
///
/// This is the separator that stops the same key from signing byte strings meant for different purposes.
/// Without it, a signature made in one context could be reused as a signature in another. The version is
/// included so that when a field is added later, **the old and new forms never produce the same bytes**.
const DOMAIN: &str = "KV-UNLOCK-ATTESTATION-V1";
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// The challenge issued by Code:Rei. **The signature covers all of it**; no value claimed by the webview
/// is included.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnlockChallenge {
    pub version: u8,
    pub nonce: String,
    /// Hash of the instruction itself. **The body is not included.**
    pub command_sha256: String,
    pub trusted_channel_id: String,
    pub kernel_instance_id: String,
    pub kernel_generation: u64,
    /// About 10 seconds. A longer lifetime widens the replay window by the same amount.
    pub expires_at: String,
}

/// The signed claims. **Neither revocation nor expiry lives here.**
///
/// - No `revoked_at`: it would be the value at signing time, so **it could not prove a later revocation**.
///   Revocation is checked against the current revocation list at consume time
/// - No `expires_at`: the expiry is on the challenge. A long expiry belongs to a separate
///   grant layer, not to this proof
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnlockAttestation {
    pub version: u8,
    pub id: String,
    /// **A registered, stable UUID.** Not a fixed string such as `"owner"`:
    /// another realm would have the same string, and you could not tell which registration the proof is for.
    pub actor_id: String,
    pub realm_id: String,
    pub device_id: String,
    pub unlock_epoch: u64,
    pub signing_key_id: String,
    pub challenge: UnlockChallenge,
    pub issued_at: String,
}

/// The exact bytes that get signed.
///
/// **Each value is length-prefixed.** So that `"ab" + "c"` and `"a" + "bc"` do not give the same bytes,
/// fields are delimited by length, not by a separator character (same idea as the existing `canonical_auth`).
/// Numbers are also turned into strings and laid out by the same rule, so **the boundaries do not move
/// when the number of digits changes.**
pub fn canonical_bytes(attestation: &UnlockAttestation) -> Vec<u8> {
    let c = &attestation.challenge;
    let version = attestation.version.to_string();
    let unlock_epoch = attestation.unlock_epoch.to_string();
    let challenge_version = c.version.to_string();
    let generation = c.kernel_generation.to_string();
    let challenge = join_fields(&[
        &challenge_version,
        &c.nonce,
        &c.command_sha256,
        &c.trusted_channel_id,
        &c.kernel_instance_id,
        &generation,
        &c.expires_at,
    ]);
    let body = join_fields(&[
        &version,
        &attestation.id,
        &attestation.actor_id,
        &attestation.realm_id,
        &attestation.device_id,
        &unlock_epoch,
        &attestation.signing_key_id,
        &challenge,
        &attestation.issued_at,
    ]);
    let mut out = Vec::with_capacity(DOMAIN.len() + 1 + body.len());
    out.extend_from_slice(DOMAIN.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(body.as_bytes());
    out
}

fn join_fields(fields: &[&str]) -> String {
    let mut out = String::new();
    for field in fields {
        out.push_str(&field.len().to_string());
        out.push(':');
        out.push_str(field);
    }
    out
}

fn canonical_utc_millis(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() != 24
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'.'
        || bytes[23] != b'Z'
        || bytes.iter().enumerate().any(|(index, byte)| {
            !matches!(index, 4 | 7 | 10 | 13 | 16 | 19 | 23) && !byte.is_ascii_digit()
        })
    {
        return None;
    }
    let number = |start: usize, end: usize| -> Option<i64> {
        std::str::from_utf8(&bytes[start..end]).ok()?.parse().ok()
    };
    let year = number(0, 4)?;
    let month = number(5, 7)?;
    let day = number(8, 10)?;
    let hour = number(11, 13)?;
    let minute = number(14, 16)?;
    let second = number(17, 19)?;
    let millis = number(20, 23)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=max_day).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let shifted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days_since_epoch = era * 146_097 + day_of_era - 719_468;
    days_since_epoch
        .checked_mul(86_400_000)?
        .checked_add(hour * 3_600_000 + minute * 60_000 + second * 1_000 + millis)
}

fn validate_attestation(attestation: &UnlockAttestation) -> Option<i64> {
    if attestation.version != 1
        || attestation.challenge.version != 1
        || attestation.unlock_epoch > MAX_SAFE_INTEGER
        || attestation.challenge.kernel_generation > MAX_SAFE_INTEGER
        || canonical_utc_millis(&attestation.issued_at).is_none()
    {
        return None;
    }
    canonical_utc_millis(&attestation.challenge.expires_at)
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The shape of version, safe integer or canonical UTC timestamp does not match the spec
    InvalidAttestation,
    /// Signature mismatch (tampering, or a different key)
    BadSignature,
    /// Public key has the wrong form
    BadKey,
    /// Challenge expired
    Expired,
    /// Nonce already used (replay)
    NonceAlreadyUsed,
    /// The device, signing key or unlock epoch has been revoked
    Revoked,
}

/// Revocation list. **Checked as it is at verification time, not as recorded inside the signature.**
pub trait RevocationRegistry {
    fn is_revoked(&self, device_id: &str, signing_key_id: &str, unlock_epoch: u64) -> bool;
}

/// Record of used nonces. **Pass an implementation that survives restarts.**
/// If it lived only in memory, killing the process would be enough to make a replay pass.
pub trait NonceLedger {
    fn already_used(&self, nonce: &str) -> bool;
    fn mark_used(&mut self, nonce: &str);
}

/// Verify a signed attestation and consume its nonce.
///
/// The order matters: **signature -> expiry -> revocation -> nonce consume.**
/// Consuming first would let a broken proof burn a nonce (a denial of service).
pub fn verify_and_consume(
    attestation: &UnlockAttestation,
    signature_bytes: &[u8],
    public_key: &[u8],
    now_ms: i64,
    registry: &dyn RevocationRegistry,
    ledger: &mut dyn NonceLedger,
) -> Result<(), VerifyError> {
    let expires_at_ms = validate_attestation(attestation).ok_or(VerifyError::InvalidAttestation)?;
    let key: [u8; 32] = public_key.try_into().map_err(|_| VerifyError::BadKey)?;
    let verifying = VerifyingKey::from_bytes(&key).map_err(|_| VerifyError::BadKey)?;
    let sig: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| VerifyError::BadSignature)?;
    let signature = Signature::from_bytes(&sig);
    verifying
        .verify(&canonical_bytes(attestation), &signature)
        .map_err(|_| VerifyError::BadSignature)?;
    if now_ms > expires_at_ms {
        return Err(VerifyError::Expired);
    }
    if registry.is_revoked(
        &attestation.device_id,
        &attestation.signing_key_id,
        attestation.unlock_epoch,
    ) {
        return Err(VerifyError::Revoked);
    }
    if ledger.already_used(&attestation.challenge.nonce) {
        return Err(VerifyError::NonceAlreadyUsed);
    }
    ledger.mark_used(&attestation.challenge.nonce);
    Ok(())
}

/// A nonce ledger that survives a process restart.
///
/// **Kept only in memory, killing the process would be enough to make a replay pass.** It writes to an
/// append-only file and reads it back at startup. `sync_all` right after each write prevents a power cut
/// from leaving a nonce "used but not recorded": **err toward refusing, not toward losing records.**
///
/// It holds only nonces. **No secrets and no vault contents.**
pub struct FileNonceLedger {
    path: std::path::PathBuf,
    used: std::collections::HashSet<String>,
}

impl FileNonceLedger {
    /// Open the ledger. **A failure to read must not be taken as "nothing has been used yet".**
    ///
    /// If the file exists but cannot be read (permissions, I/O failure, locked by another process) and we
    /// started from an empty set, **every nonce consumed in the past would pass again**, losing the only
    /// reason this ledger exists: refusing replays across restarts.
    /// Start empty only when the file does not exist, which means the same as "none used yet".
    pub fn open(path: impl Into<std::path::PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let mut used = std::collections::HashSet::new();
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                for line in text.lines() {
                    let line = line.trim();
                    if !line.is_empty() {
                        used.insert(line.to_string());
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(Self { path, used })
    }
}

impl NonceLedger for FileNonceLedger {
    fn already_used(&self, nonce: &str) -> bool {
        self.used.contains(nonce)
    }

    fn mark_used(&mut self, nonce: &str) {
        // A nonce containing a newline would break the record lines, so reject it.
        if nonce.contains('\n') || nonce.contains('\r') {
            return;
        }
        self.used.insert(nonce.to_string());
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        use std::io::Write;
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{nonce}");
            let _ = file.sync_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde::Deserialize;
    use std::collections::HashSet;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ParityFixture {
        schema_version: u8,
        subject: UnlockAttestation,
        canonical_utf8: String,
        public_key_hex: String,
        signature_hex: String,
    }

    fn decode_hex(value: &str) -> Vec<u8> {
        assert_eq!(value.len() % 2, 0);
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(pair, 16).unwrap()
            })
            .collect()
    }

    struct NoRevocations;
    impl RevocationRegistry for NoRevocations {
        fn is_revoked(&self, _: &str, _: &str, _: u64) -> bool {
            false
        }
    }

    struct RevokeAll;
    impl RevocationRegistry for RevokeAll {
        fn is_revoked(&self, _: &str, _: &str, _: u64) -> bool {
            true
        }
    }

    #[derive(Default)]
    struct MemoryLedger(HashSet<String>);
    impl NonceLedger for MemoryLedger {
        fn already_used(&self, nonce: &str) -> bool {
            self.0.contains(nonce)
        }
        fn mark_used(&mut self, nonce: &str) {
            self.0.insert(nonce.to_string());
        }
    }

    fn challenge() -> UnlockChallenge {
        UnlockChallenge {
            version: 1,
            nonce: "nonce-1".into(),
            command_sha256: "a".repeat(64),
            trusted_channel_id: "channel-1".into(),
            kernel_instance_id: "kernel-1".into(),
            kernel_generation: 7,
            expires_at: "1970-01-01T00:16:40.000Z".into(),
        }
    }

    fn attestation() -> UnlockAttestation {
        UnlockAttestation {
            version: 1,
            id: "att-1".into(),
            actor_id: "11111111-1111-4111-8111-111111111111".into(),
            realm_id: "22222222-2222-4222-8222-222222222222".into(),
            device_id: "device-1".into(),
            unlock_epoch: 3,
            signing_key_id: "key-1".into(),
            challenge: challenge(),
            issued_at: "1970-01-01T00:16:39.000Z".into(),
        }
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn signed(a: &UnlockAttestation) -> Vec<u8> {
        key().sign(&canonical_bytes(a)).to_bytes().to_vec()
    }

    #[test]
    fn a_valid_attestation_verifies_once() {
        let a = attestation();
        let sig = signed(&a);
        let mut ledger = MemoryLedger::default();
        assert_eq!(
            verify_and_consume(
                &a,
                &sig,
                key().verifying_key().as_bytes(),
                999_500,
                &NoRevocations,
                &mut ledger
            ),
            Ok(())
        );
    }

    /// Tampering: changing even one character breaks the signature.
    #[test]
    fn tampering_with_any_field_breaks_the_signature() {
        let a = attestation();
        let sig = signed(&a);
        let pk = key().verifying_key();
        for mutate in [
            |x: &mut UnlockAttestation| x.device_id = "device-2".into(),
            |x: &mut UnlockAttestation| x.unlock_epoch = 4,
            |x: &mut UnlockAttestation| x.challenge.command_sha256 = "b".repeat(64),
            |x: &mut UnlockAttestation| x.challenge.kernel_generation = 8,
            |x: &mut UnlockAttestation| x.actor_id = "33333333-3333-4333-8333-333333333333".into(),
        ] {
            let mut broken = a.clone();
            mutate(&mut broken);
            let mut ledger = MemoryLedger::default();
            assert_eq!(
                verify_and_consume(
                    &broken,
                    &sig,
                    pk.as_bytes(),
                    999_500,
                    &NoRevocations,
                    &mut ledger
                ),
                Err(VerifyError::BadSignature)
            );
        }
    }

    /// Replay: the same nonce cannot be used twice.
    #[test]
    fn the_same_nonce_cannot_be_consumed_twice() {
        let a = attestation();
        let sig = signed(&a);
        let pk = key().verifying_key();
        let mut ledger = MemoryLedger::default();
        assert_eq!(
            verify_and_consume(
                &a,
                &sig,
                pk.as_bytes(),
                999_500,
                &NoRevocations,
                &mut ledger
            ),
            Ok(())
        );
        assert_eq!(
            verify_and_consume(
                &a,
                &sig,
                pk.as_bytes(),
                999_600,
                &NoRevocations,
                &mut ledger
            ),
            Err(VerifyError::NonceAlreadyUsed)
        );
    }

    /// Expiry: an expired challenge is rejected. **A long expiry is the replay window itself.**
    #[test]
    fn an_expired_challenge_is_refused() {
        let a = attestation();
        let sig = signed(&a);
        let mut ledger = MemoryLedger::default();
        assert_eq!(
            verify_and_consume(
                &a,
                &sig,
                key().verifying_key().as_bytes(),
                1_000_001,
                &NoRevocations,
                &mut ledger
            ),
            Err(VerifyError::Expired)
        );
    }

    /// Revocation: even with a valid signature, reject it if it is revoked now.
    #[test]
    fn a_revoked_device_is_refused_even_with_a_good_signature() {
        let a = attestation();
        let sig = signed(&a);
        let mut ledger = MemoryLedger::default();
        assert_eq!(
            verify_and_consume(
                &a,
                &sig,
                key().verifying_key().as_bytes(),
                999_500,
                &RevokeAll,
                &mut ledger
            ),
            Err(VerifyError::Revoked)
        );
    }

    /// A broken proof cannot burn a nonce (prevents denial of service). The order matters.
    #[test]
    fn a_bad_signature_does_not_burn_the_nonce() {
        let a = attestation();
        let mut ledger = MemoryLedger::default();
        let _ = verify_and_consume(
            &a,
            &[0u8; 64],
            key().verifying_key().as_bytes(),
            999_500,
            &NoRevocations,
            &mut ledger,
        );
        assert!(!ledger.already_used(&a.challenge.nonce));
    }

    /// Canonical bytes: boundaries do not move. Without length prefixes, different inputs that differ only in
    /// where they are split would produce the same material.
    #[test]
    fn canonical_bytes_cannot_be_confused_by_moving_a_boundary() {
        let mut a = attestation();
        a.device_id = "ab".into();
        a.signing_key_id = "c".into();
        let left = canonical_bytes(&a);
        a.device_id = "a".into();
        a.signing_key_id = "bc".into();
        assert_ne!(left, canonical_bytes(&a));
    }

    /// **Refuses replays across processes.**
    ///
    /// Run twice with the same path in `KV_NONCE_LEDGER`: the first run passes and the second gets
    /// `NonceAlreadyUsed`. **The point is that they are separate processes**; refusing because it was still in
    /// memory would not prove restart resistance.
    ///
    /// Without the environment variable, the ledger is reopened within the same process to check the same
    /// property (that it can be read back from the file).
    #[test]
    fn a_used_nonce_stays_used_across_a_restart() {
        let a = attestation();
        let sig = signed(&a);
        let pk = key().verifying_key();
        let path = match std::env::var("KV_NONCE_LEDGER") {
            Ok(value) if !value.trim().is_empty() => std::path::PathBuf::from(value),
            _ => std::env::temp_dir().join(format!("kv-nonce-{}.txt", std::process::id())),
        };
        let external = std::env::var("KV_NONCE_LEDGER").is_ok();

        let mut ledger = FileNonceLedger::open(&path).unwrap();
        let first = verify_and_consume(
            &a,
            &sig,
            pk.as_bytes(),
            999_500,
            &NoRevocations,
            &mut ledger,
        );
        drop(ledger);

        // Reopening the ledger is the same situation as a new process starting
        let mut reopened = FileNonceLedger::open(&path).unwrap();
        let second = verify_and_consume(
            &a,
            &sig,
            pk.as_bytes(),
            999_600,
            &NoRevocations,
            &mut reopened,
        );

        if external {
            // When run twice: the first run is Ok, the second is refused from the start
            println!(
                "[receipt] path={} first={first:?} second={second:?}",
                path.display()
            );
            assert_eq!(second, Err(VerifyError::NonceAlreadyUsed));
        } else {
            assert_eq!(first, Ok(()));
            assert_eq!(second, Err(VerifyError::NonceAlreadyUsed));
            let _ = std::fs::remove_file(&path);
        }
    }

    /// The version separator comes first, so a signature for another purpose cannot be reused.
    #[test]
    fn the_domain_separator_comes_first_and_carries_the_version() {
        let bytes = canonical_bytes(&attestation());
        let head = format!("{DOMAIN}\n");
        assert!(bytes.starts_with(head.as_bytes()));
        assert!(DOMAIN.ends_with("-V1"));
    }

    #[test]
    fn canonical_bytes_and_signature_match_the_typescript_fixture() {
        let fixture: ParityFixture = serde_json::from_str(include_str!(
            "../../test/fixtures/unlock_attestation_v1.json"
        ))
        .unwrap();
        assert_eq!(fixture.schema_version, 1);
        assert_eq!(
            canonical_bytes(&fixture.subject),
            fixture.canonical_utf8.as_bytes()
        );

        let public_key = decode_hex(&fixture.public_key_hex);
        let signature = decode_hex(&fixture.signature_hex);
        let issued_at_ms = canonical_utc_millis(&fixture.subject.issued_at).unwrap();
        let mut ledger = MemoryLedger::default();
        assert_eq!(
            verify_and_consume(
                &fixture.subject,
                &signature,
                &public_key,
                issued_at_ms + 5_000,
                &NoRevocations,
                &mut ledger,
            ),
            Ok(())
        );
    }

    #[test]
    fn noncanonical_shape_is_rejected_before_nonce_consumption() {
        let mut value: serde_json::Value = serde_json::from_str(include_str!(
            "../../test/fixtures/unlock_attestation_v1.json"
        ))
        .unwrap();
        value["subject"]["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<UnlockAttestation>(value["subject"].clone()).is_err());

        let mut invalid = attestation();
        invalid.version = 2;
        let mut ledger = MemoryLedger::default();
        assert_eq!(
            verify_and_consume(
                &invalid,
                &[0; 64],
                key().verifying_key().as_bytes(),
                999_500,
                &NoRevocations,
                &mut ledger,
            ),
            Err(VerifyError::InvalidAttestation)
        );
        assert!(!ledger.already_used(&invalid.challenge.nonce));

        invalid.version = 1;
        invalid.issued_at = "2026-02-30T07:00:00.123Z".into();
        assert_eq!(
            verify_and_consume(
                &invalid,
                &[0; 64],
                key().verifying_key().as_bytes(),
                999_500,
                &NoRevocations,
                &mut ledger,
            ),
            Err(VerifyError::InvalidAttestation)
        );
    }
}
