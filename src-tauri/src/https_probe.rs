#[cfg(any(windows, test))]
use crate::app_handoff::{unlocked_session_generation, wait_for_session_end};
use serde::Deserialize;
use sha2::{Digest, Sha256};
#[cfg(any(windows, test))]
use std::time::{Duration, Instant};
use url::Url;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct HttpsProfile {
    pub(crate) url: String,
    pub(crate) entry_id: String,
}

pub(crate) fn parse_https_profile(data: &[u8]) -> Result<(HttpsProfile, String), &'static str> {
    let mut profile: HttpsProfile =
        serde_json::from_slice(data).map_err(|_| "HTTPS_PROFILE_INVALID")?;
    if profile.entry_id.trim().is_empty() || profile.entry_id.len() > 128 {
        return Err("HTTPS_PROFILE_INVALID");
    }
    profile.url = validated_endpoint(&profile.url)
        .ok_or("HTTPS_PROFILE_INVALID")?
        .to_string();
    let version = data_encoding::HEXLOWER.encode(&Sha256::digest(data));
    Ok((profile, version))
}

pub(crate) fn validated_endpoint(raw: &str) -> Option<Url> {
    let authority = raw.strip_prefix("https://")?.split('/').next()?;
    if authority.is_empty()
        || authority.contains('@')
        || raw.contains('\\')
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }

    let endpoint = Url::parse(raw).ok()?;
    if endpoint.host_str().is_none() || endpoint.query().is_some() || endpoint.fragment().is_some()
    {
        return None;
    }
    Some(endpoint)
}

fn bearer_authorization(secret: &str) -> Option<Zeroizing<String>> {
    let (token, padding) = secret.split_once('=').unwrap_or((secret, ""));
    if secret.len() > 4096
        || token.is_empty()
        || !token.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
        || !padding.bytes().all(|byte| byte == b'=')
    {
        return None;
    }
    Some(Zeroizing::new(format!("Bearer {secret}")))
}

#[cfg(windows)]
fn native_roots() -> Option<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    let certificates = rustls_native_certs::load_native_certs().ok()?;
    let (trusted, _) = roots.add_parsable_certificates(certificates);
    (trusted > 0).then_some(roots)
}

#[cfg(any(windows, test))]
fn https_client(roots: rustls::RootCertStore) -> Option<reqwest::Client> {
    let tls = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .ok()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .http1_only()
        .pool_max_idle_per_host(0)
        .build()
        .ok()
}

#[cfg(windows)]
pub(crate) async fn run_approved_probe(
    endpoint: &str,
    secret: Zeroizing<String>,
    deadline: Instant,
    generation: u64,
) -> bool {
    if unlocked_session_generation() != Some(generation) || Instant::now() >= deadline {
        return false;
    }
    let Some(client) = native_roots().and_then(https_client) else {
        return false;
    };
    run_probe(endpoint, secret, deadline, generation, client).await
}

#[cfg(any(windows, test))]
async fn run_probe(
    endpoint: &str,
    secret: Zeroizing<String>,
    deadline: Instant,
    generation: u64,
    client: reqwest::Client,
) -> bool {
    let Some(endpoint) = validated_endpoint(endpoint) else {
        return false;
    };
    let Some(authorization) = bearer_authorization(&secret) else {
        return false;
    };
    drop(secret);

    let Ok(mut header) = reqwest::header::HeaderValue::from_str(&authorization) else {
        return false;
    };
    header.set_sensitive(true);
    drop(authorization);
    let timeout = deadline.saturating_duration_since(Instant::now());
    if timeout.is_zero() || unlocked_session_generation() != Some(generation) {
        return false;
    }
    let response = client
        .get(endpoint)
        .timeout(timeout.min(Duration::from_secs(5)))
        .header(reqwest::header::AUTHORIZATION, header)
        .send();
    // Drop the pending HTTP/1 request on lock so the connection closes before a reply.
    tokio::select! {
        biased;
        _ = wait_for_session_end(generation) => false,
        result = response => result.is_ok_and(|response| response.status().is_success()),
    }
}

#[cfg(test)]
mod tests {
    use super::{bearer_authorization, parse_https_profile, validated_endpoint};

    #[test]
    fn locking_the_vault_closes_an_in_flight_tls_request() {
        use super::{https_client, run_probe, Duration, Instant, Zeroizing};
        use crate::app_handoff::{app_handoff_set_vault_unlocked, unlock_test_session};
        use rcgen::{generate_simple_self_signed, CertifiedKey};
        use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
        use std::{
            io::{ErrorKind, Read},
            net::TcpListener,
            sync::Arc,
            thread,
        };

        let (_guard, generation) = unlock_test_session();
        let CertifiedKey { cert, key_pair } =
            generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let tls = ServerConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
            .with_safe_default_protocol_versions().unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
            ).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("https://localhost:{}/health", listener.local_addr().unwrap().port());
        let (received, request_arrived) = tokio::sync::oneshot::channel();
        let peer = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            socket.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut stream = StreamOwned::new(ServerConnection::new(Arc::new(tls)).unwrap(), socket);
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
                assert!(head.len() < 4096);
            }
            let text = String::from_utf8(head).unwrap().to_ascii_lowercase();
            assert!(text.starts_with("get /health http/1.1\r\n"));
            assert!(text.contains("\r\nauthorization: bearer fixture-token\r\n"));
            received.send(()).unwrap();

            // The destination withholds its response. A timeout here means the socket stayed open.
            match stream.read(&mut byte) {
                Ok(0) => {}
                Err(error) if matches!(
                    error.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                ) => {}
                result => panic!("HTTPS connection remained open after locking: {result:?}"),
            }
        });

        tauri::async_runtime::block_on(async {
            let client = https_client(roots).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let request = run_probe(&endpoint, Zeroizing::new("fixture-token".into()), deadline, generation, client);
            let lock = async {
                tokio::time::timeout(Duration::from_secs(2), request_arrived).await.unwrap().unwrap();
                app_handoff_set_vault_unlocked(false, generation + 1).unwrap();
            };
            let (result, ()) = tokio::join!(request, lock);
            assert!(!result);
            assert!(deadline.saturating_duration_since(Instant::now()) > Duration::from_secs(2));
        });
        peer.join().unwrap();
    }

    #[test]
    fn https_profile_binds_destination_and_personal_entry() {
        let first = br#"{"url":"https://service.example.test/health","entryId":"personal-1"}"#;
        let changed = br#"{"url":"https://service.example.test/health","entryId":"personal-2"}"#;
        let (profile, version) = parse_https_profile(first).unwrap();
        assert_eq!(profile.url, "https://service.example.test/health");
        assert_eq!(profile.entry_id, "personal-1");
        assert_ne!(version, parse_https_profile(changed).unwrap().1);
        for invalid in [
            br#"{"url":"http://service.example.test/health","entryId":"personal-1"}"#.as_slice(),
            br#"{"url":"https://service.example.test/health","entryId":" "}"#.as_slice(),
            br#"{"url":"https://service.example.test/health","entryId":"personal-1","token":"fixture"}"#.as_slice(),
        ] {
            assert!(parse_https_profile(invalid).is_err());
        }
    }

    #[test]
    fn bearer_token_is_one_safe_header_value() {
        let header = bearer_authorization("ABC-_.~+/123=").expect("valid bearer token");
        assert_eq!(header.as_str(), "Bearer ABC-_.~+/123=");
        for secret in ["", "=", "a=b", "a b", "a\r\nX-Other: injected", "日本語"] {
            assert!(bearer_authorization(secret).is_none());
        }
        assert!(bearer_authorization(&"a".repeat(4097)).is_none());
    }

    #[test]
    fn accepts_fixed_https_path() {
        let endpoint = validated_endpoint("https://service.example.test:8443/api/health");
        assert_eq!(
            endpoint.as_ref().map(url::Url::as_str),
            Some("https://service.example.test:8443/api/health")
        );
    }

    #[test]
    fn rejects_cleartext_and_ambiguous_endpoint_input() {
        for endpoint in [
            "http://service.example.test/health",
            "https:service.example.test/health",
            " https://service.example.test/health",
            "https://user:secret@service.example.test/health",
            "https://@service.example.test/health",
            "https://service.example.test/health#fragment",
            "https://service.example.test/health?parameter=value",
            "https://service.example.test\\other.example.test/health",
        ] {
            assert!(validated_endpoint(endpoint).is_none(), "{endpoint}");
        }
    }
}
