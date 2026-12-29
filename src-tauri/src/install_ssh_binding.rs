use crate::app_handoff::unlocked_session_generation;
use crate::ssh_agent::{parse_sign_request, read_string};
use ring::signature;
use std::time::Instant;

const SESSION_BIND: &[u8] = b"session-bind@openssh.com";
const HOST_BOUND_AUTH: &[u8] = b"publickey-hostbound-v00@openssh.com";
const ED25519: &[u8] = b"ssh-ed25519";

pub(crate) struct InstallSshBinding {
    generation: u64,
    deadline: Instant,
    host: Vec<u8>,
    identity: Vec<u8>,
    user: String,
    session_id: Option<Vec<u8>>,
    signature_requested: bool,
}

impl InstallSshBinding {
    pub(crate) fn new(
        generation: u64,
        deadline: Instant,
        host: Vec<u8>,
        identity: Vec<u8>,
        user: String,
    ) -> Self {
        Self {
            generation,
            deadline,
            host,
            identity,
            user,
            session_id: None,
            signature_requested: false,
        }
    }

    pub(crate) fn active(&self) -> bool {
        unlocked_session_generation() == Some(self.generation) && Instant::now() < self.deadline
    }

    #[cfg(windows)]
    pub(crate) fn identity(&self) -> &[u8] {
        &self.identity
    }

    pub(crate) fn bind(&mut self, message: &[u8]) -> bool {
        if !self.active() || self.session_id.is_some() {
            return false;
        }
        let Some(session) = read_binding(message, &self.host) else {
            return false;
        };
        self.session_id = Some(session);
        true
    }

    pub(crate) fn authorize_sign(&mut self, message: &[u8]) -> Option<Vec<u8>> {
        if !self.active() || self.signature_requested {
            return None;
        }
        let bound_session = self.session_id.as_deref()?;
        let request = parse_sign_request(message).ok()?;
        if request.public_blob != self.identity
            || !self.matches_user_auth(&request.data, bound_session)
        {
            return None;
        }
        self.signature_requested = true;
        Some(request.data)
    }

    pub(crate) fn may_release_signature(&self) -> bool {
        self.signature_requested && self.active()
    }

    fn matches_user_auth(&self, data: &[u8], bound_session: &[u8]) -> bool {
        let mut offset = 0;
        if !matches_string(data, &mut offset, bound_session) || data.get(offset) != Some(&50) {
            return false;
        }
        offset += 1;
        if !matches_string(data, &mut offset, self.user.as_bytes())
            || !matches_string(data, &mut offset, b"ssh-connection")
            || !matches_string(data, &mut offset, HOST_BOUND_AUTH)
            || data.get(offset) != Some(&1)
        {
            return false;
        }
        offset += 1;
        matches_string(data, &mut offset, ED25519)
            && matches_string(data, &mut offset, &self.identity)
            && matches_string(data, &mut offset, &self.host)
            && offset == data.len()
    }
}

fn matches_string(data: &[u8], offset: &mut usize, expected: &[u8]) -> bool {
    read_string(data, offset).is_ok_and(|value| value == expected)
}

fn read_binding(message: &[u8], pinned_host: &[u8]) -> Option<Vec<u8>> {
    if message.first() != Some(&27) {
        return None;
    }
    let mut offset = 1;
    if !matches_string(message, &mut offset, SESSION_BIND)
        || !matches_string(message, &mut offset, pinned_host)
    {
        return None;
    }
    let session = read_string(message, &mut offset).ok()?;
    let proof = read_string(message, &mut offset).ok()?;
    if message.get(offset..) != Some(&[0]) || !(20..=64).contains(&session.len()) {
        return None;
    }
    verify_host_signature(pinned_host, &session, &proof).then_some(session)
}

fn verify_host_signature(host: &[u8], session: &[u8], proof: &[u8]) -> bool {
    let mut host_offset = 0;
    let mut proof_offset = 0;
    let result = (|| {
        let algorithm = read_string(host, &mut host_offset).ok()?;
        let signature_type = read_string(proof, &mut proof_offset).ok()?;
        let raw_signature = read_string(proof, &mut proof_offset).ok()?;
        if proof_offset != proof.len() {
            return None;
        }
        match algorithm.as_slice() {
            ED25519 if signature_type == ED25519 => {
                let key = read_string(host, &mut host_offset).ok()?;
                if host_offset != host.len() {
                    return None;
                }
                signature::UnparsedPublicKey::new(&signature::ED25519, key)
                    .verify(session, &raw_signature)
                    .ok()
            }
            b"ssh-rsa" => {
                let parameters = match signature_type.as_slice() {
                    b"rsa-sha2-256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                    b"rsa-sha2-512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                    _ => return None,
                };
                let e = read_string(host, &mut host_offset).ok()?;
                let n = read_string(host, &mut host_offset).ok()?;
                if host_offset != host.len() {
                    return None;
                }
                signature::RsaPublicKeyComponents {
                    n: positive_mpint(&n)?,
                    e: positive_mpint(&e)?,
                }
                .verify(parameters, session, &raw_signature)
                .ok()
            }
            b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" if signature_type == algorithm => {
                let curve = read_string(host, &mut host_offset).ok()?;
                let point = read_string(host, &mut host_offset).ok()?;
                if host_offset != host.len() {
                    return None;
                }
                let (parameters, size) = match (algorithm.as_slice(), curve.as_slice()) {
                    (b"ecdsa-sha2-nistp256", b"nistp256") => {
                        (&signature::ECDSA_P256_SHA256_FIXED, 32)
                    }
                    (b"ecdsa-sha2-nistp384", b"nistp384") => {
                        (&signature::ECDSA_P384_SHA384_FIXED, 48)
                    }
                    _ => return None,
                };
                let fixed_signature = decode_ecdsa_signature(&raw_signature, size)?;
                signature::UnparsedPublicKey::new(parameters, point)
                    .verify(session, &fixed_signature)
                    .ok()
            }
            _ => None,
        }
    })();
    result.is_some()
}

fn decode_ecdsa_signature(signature: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut offset = 0;
    let mut fixed = vec![0; size * 2];
    for output in fixed.chunks_exact_mut(size) {
        let encoded = read_string(signature, &mut offset).ok()?;
        let scalar = positive_mpint(&encoded)?;
        let start = size.checked_sub(scalar.len())?;
        output[start..].copy_from_slice(scalar);
    }
    (offset == signature.len()).then_some(fixed)
}

fn positive_mpint(value: &[u8]) -> Option<&[u8]> {
    match value {
        [0, next, ..] if next & 0x80 != 0 => Some(&value[1..]),
        [first, ..] if *first != 0 && first & 0x80 == 0 => Some(value),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_handoff::{app_handoff_set_vault_unlocked, unlock_test_session};
    use crate::ssh_agent::push_string;
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use std::time::Duration;

    #[test]
    fn signing_permission_ends_when_the_vault_locks() {
        let (_session_guard, generation) = unlock_test_session();
        let generator = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&generator).unwrap();
        let host_key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut host = Vec::new();
        push_string(&mut host, b"ssh-ed25519");
        push_string(&mut host, host_key.public_key().as_ref());
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&generator).unwrap();
        let client_key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut identity = Vec::new();
        push_string(&mut identity, b"ssh-ed25519");
        push_string(&mut identity, client_key.public_key().as_ref());
        let session_id = [42; 32];
        let mut signature = Vec::new();
        push_string(&mut signature, b"ssh-ed25519");
        push_string(&mut signature, host_key.sign(&session_id).as_ref());
        let mut binding = vec![27];
        push_string(&mut binding, SESSION_BIND);
        push_string(&mut binding, &host);
        push_string(&mut binding, &session_id);
        push_string(&mut binding, &signature);
        binding.push(0);

        let mut sign_data = Vec::new();
        push_string(&mut sign_data, &session_id);
        sign_data.push(50);
        push_string(&mut sign_data, b"deploy");
        push_string(&mut sign_data, b"ssh-connection");
        push_string(&mut sign_data, HOST_BOUND_AUTH);
        sign_data.push(1);
        push_string(&mut sign_data, b"ssh-ed25519");
        push_string(&mut sign_data, &identity);
        push_string(&mut sign_data, &host);
        let mut request = vec![13];
        push_string(&mut request, &identity);
        push_string(&mut request, &sign_data);
        request.extend_from_slice(&0_u32.to_be_bytes());

        let mut scope = InstallSshBinding::new(
            generation,
            Instant::now() + Duration::from_secs(10),
            host,
            identity,
            "deploy".into(),
        );
        assert!(scope.bind(&binding));
        assert_eq!(scope.authorize_sign(&request).unwrap(), sign_data);
        assert!(scope.may_release_signature());
        app_handoff_set_vault_unlocked(false, generation + 1).unwrap();
        assert!(!scope.may_release_signature());
        assert!(scope.authorize_sign(&request).is_none());
    }
}
