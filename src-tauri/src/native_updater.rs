use data_encoding::BASE64;
use minisign_verify::{PublicKey, Signature};
use semver::Version;
use serde_json::Value;
use std::{cmp::Ordering, io::Read, time::Duration};
use tauri::AppHandle;
use tauri_plugin_updater::{Update, UpdaterExt};
use url::Url;

const MANIFEST_LIMIT: usize = 256 * 1024;
const SIGNATURE_LIMIT: usize = 4096;
const CHECK_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) fn verify_manifest_document(
    manifest: &[u8],
    signature: &str,
    pubkey: &str,
) -> Result<Value, String> {
    fn decode(value: &str) -> Result<String, String> {
        let bytes = BASE64
            .decode(value.trim().as_bytes())
            .map_err(|_| "更新目録の署名の形式が正しくありません")?;
        String::from_utf8(bytes).map_err(|_| "更新目録の署名の形式が正しくありません".into())
    }

    let key = PublicKey::decode(&decode(pubkey)?).map_err(|_| "更新用の公開鍵を読み取れません")?;
    let signature = Signature::decode(&decode(signature)?)
        .map_err(|_| "更新目録の署名の形式が正しくありません")?;
    key.verify(manifest, &signature, true)
        .map_err(|_| "更新目録の署名が一致しません")?;
    serde_json::from_slice(manifest).map_err(|_| "更新目録の形式が正しくありません".into())
}

fn newer_manifest(manifest: Value, current: &Version) -> Result<Option<Value>, String> {
    let version = manifest
        .get("version")
        .and_then(Value::as_str)
        .and_then(|value| Version::parse(value).ok())
        .ok_or("更新目録の版を読み取れません")?;
    if version.cmp_precedence(current) != Ordering::Greater {
        return Ok(None);
    }
    Ok(Some(manifest))
}

fn read_feed(agent: &ureq::Agent, url: &Url, limit: usize) -> Result<Vec<u8>, String> {
    let response = agent
        .get(url.as_str())
        .call()
        .map_err(|_| "署名付きの更新目録を取得できません")?;
    if response.status() != 200 {
        return Err("署名付きの更新目録を取得できません".into());
    }
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "更新目録を読み取れません")?;
    if bytes.len() > limit {
        return Err("更新目録が大きすぎます".into());
    }
    Ok(bytes)
}

/// Reads the one feed this build was packaged for. The address and the key are a pair: a build with
/// only one of them is refused, and a build with neither never contacts a server.
fn configured_feed(config: &Value) -> Result<(Url, String), String> {
    let no_key = config
        .get("pubkey")
        .and_then(Value::as_str)
        .is_some_and(str::is_empty);
    let no_endpoint = config
        .get("endpoints")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty);
    if no_key && no_endpoint {
        return Err("この版には更新の配布先が設定されていません".into());
    }
    let pubkey = config
        .get("pubkey")
        .and_then(Value::as_str)
        .filter(|key| !key.is_empty())
        .ok_or("更新用の公開鍵がありません")?
        .to_owned();
    let endpoint = config
        .get("endpoints")
        .and_then(Value::as_array)
        .filter(|endpoints| endpoints.len() == 1)
        .and_then(|endpoints| endpoints[0].as_str())
        .and_then(|value| Url::parse(value).ok())
        .filter(|url| url.scheme() == "https" && url.path().ends_with("/latest.json"))
        .ok_or("更新目録の配布先が正しくありません")?;
    Ok((endpoint, pubkey))
}

pub(crate) async fn fetch_signed_manifest(app: &AppHandle) -> Result<(Url, Value), String> {
    let config = app
        .config()
        .plugins
        .0
        .get("updater")
        .ok_or("更新の設定がありません")?;
    let (endpoint, pubkey) = configured_feed(config)?;
    let signature_url = endpoint
        .join("latest.json.sig")
        .map_err(|_| "更新目録の署名の配布先が正しくありません")?;
    let manifest_endpoint = endpoint.clone();
    let manifest = tauri::async_runtime::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(CHECK_TIMEOUT)
            .build();
        let manifest = read_feed(&agent, &manifest_endpoint, MANIFEST_LIMIT)?;
        let signature = read_feed(&agent, &signature_url, SIGNATURE_LIMIT)?;
        let signature = std::str::from_utf8(&signature)
            .map_err(|_| "更新目録の署名の形式が正しくありません")?;
        verify_manifest_document(&manifest, signature, &pubkey)
    })
    .await
    .map_err(|_| "更新目録を確認できません")??;
    Ok((endpoint, manifest))
}

async fn authenticated_update(app: &AppHandle) -> Result<Option<Update>, String> {
    let (endpoint, manifest) = fetch_signed_manifest(app).await?;
    let Some(manifest) = newer_manifest(manifest, &app.package_info().version)? else {
        return Ok(None);
    };

    let update = app
        .updater_builder()
        .endpoints(vec![endpoint])
        .map_err(|_| "更新目録の配布先が正しくありません")?
        .timeout(CHECK_TIMEOUT)
        .build()
        .map_err(|_| "更新の設定を読み取れません")?
        .check()
        .await
        .map_err(|_| "更新を確認できません")?
        .ok_or("更新目録が照合中に変わりました")?;
    if update.raw_json != manifest {
        return Err("更新目録が照合中に変わりました".into());
    }
    Ok(Some(update))
}

#[tauri::command]
pub async fn native_update_check(app: AppHandle) -> Result<Option<String>, String> {
    Ok(authenticated_update(&app)
        .await?
        .map(|update| update.version))
}

#[tauri::command]
pub async fn native_update_install(app: AppHandle, expected_version: String) -> Result<(), String> {
    let _installation = UpdateInstallation::begin()?;
    let update = authenticated_update(&app)
        .await?
        .filter(|update| update.version == expected_version)
        .ok_or("確認した版と配布されている版が一致しません")?;
    // download verifies the artifact signature before returning the bytes.
    let bytes = update
        .download(|_, _| {}, || {})
        .await
        .map_err(|_| "更新パッケージの署名を確認できませんでした")?;
    #[cfg(windows)]
    let reservation = reserve_desktop_pairing_update(&update).await?;
    let installed = update.install(bytes);
    #[cfg(windows)]
    if installed.is_err() {
        if let Some(digests) = reservation {
            let _ = send_desktop_pairing_update(&digests, true).await;
        }
    }
    installed.map_err(|_| "署名付きの更新を入れられませんでした".into())
}

/// Matches an NSIS installer against a digest from the verified release manifest.
/// Return the checked handle so the caller can read the bytes that were verified.
#[cfg(windows)]
pub(crate) fn verify_company_update(
    path: &std::path::Path,
    expected: &str,
) -> Result<std::fs::File, String> {
    use std::io::Seek;
    let mut file = crate::company_signing::open_setup_for_verification(path)?;
    let (digest, signed) = crate::company_signing::setup_pe_hash(&mut file)?;
    if digest != expected {
        return Err("セットアップの中身が更新目録と一致しません".into());
    }
    if signed {
        file.rewind().map_err(|_| "セットアップを読み取れません")?;
        crate::company_authenticode::verify_trusted_company_signature(path, &file)?;
    }
    file.rewind().map_err(|_| "セットアップを読み取れません")?;
    Ok(file)
}

static INSTALLING_UPDATE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

struct UpdateInstallation;

impl UpdateInstallation {
    fn begin() -> Result<Self, String> {
        use std::sync::atomic::Ordering;
        INSTALLING_UPDATE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| "更新を適用中です".into())
    }
}

impl Drop for UpdateInstallation {
    fn drop(&mut self) {
        INSTALLING_UPDATE.store(false, std::sync::atomic::Ordering::Release);
    }
}

#[cfg(windows)]
struct PairingUpdateDigests {
    desktop: String,
    cli: Option<String>,
    adapter: Option<String>,
}

#[cfg(windows)]
fn executable_digest(value: &Value) -> Result<String, String> {
    value
        .as_str()
        .filter(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .map(str::to_owned)
        .ok_or_else(|| "更新目録の実行ファイルのハッシュが正しくありません".into())
}

#[cfg(windows)]
async fn reserve_desktop_pairing_update(
    update: &Update,
) -> Result<Option<PairingUpdateDigests>, String> {
    let platform = format!("windows-{}", std::env::consts::ARCH);
    let manifest = &update.raw_json["platforms"][platform];
    let Some(desktop) = manifest.get("desktop_sha256") else {
        // A signed manifest issued before pairing handoff remains installable.
        return Ok(None);
    };
    let digests = PairingUpdateDigests {
        desktop: executable_digest(desktop)?,
        cli: manifest
            .get("cli_sha256")
            .map(executable_digest)
            .transpose()?,
        adapter: manifest
            .get("adapter_sha256")
            .map(executable_digest)
            .transpose()?,
    };
    if send_desktop_pairing_update(&digests, false).await? {
        Ok(Some(digests))
    } else {
        Ok(None)
    }
}

#[cfg(windows)]
async fn send_desktop_pairing_update(
    digests: &PairingUpdateDigests,
    cancel: bool,
) -> Result<bool, String> {
    let desktop = digests.desktop.clone();
    let cli = digests.cli.clone();
    let adapter = digests.adapter.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let Some(token) = crate::broker::load_paired_app_token("key-vault-desktop")? else {
            return Ok(false);
        };
        let current =
            std::env::current_exe().map_err(|_| "実行ファイルの配置先を確認できませんでした")?;
        let path = current
            .to_str()
            .ok_or("実行ファイルの配置先を読み取れませんでした")?;
        let mut body = serde_json::json!({ "path": path, "sha256": desktop, "cancel": cancel });
        if let Some(cli) = cli {
            body["cliSha256"] = serde_json::json!(cli);
        }
        if let Some(adapter) = adapter {
            body["adapterSha256"] = serde_json::json!(adapter);
        }
        crate::broker_client::authenticated_app_post(
            crate::broker::broker_port(),
            "key-vault-desktop",
            &token,
            "/v1/apps/desktop-update",
            &body.to_string(),
        )
        .map_err(|_| "金庫接続の更新予約を仲介役へ保存できませんでした".to_owned())?;
        Ok(true)
    })
    .await
    .map_err(|_| "金庫接続の更新予約を処理できませんでした".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;

    // Detached signature generated by the release script with a disposable test key.
    const MANIFEST: &[u8] = br#"{"version":"2.0.0","platforms":{"windows-x86_64":{"url":"https://example.invalid/install.exe","signature":"test-only"}}}"#;
    const PUBLIC_KEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDExOEFEN0JBMUJDQTNERjUKUldUMVBjb2J1dGVLRWZ1NUZ0eFBMd0dvVmFrNGd1KzFPaGxKdmNkMjFLeDNIY0QxV2hyWTBZWG0K";
    const SIGNATURE: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVUMVBjb2J1dGVLRWNYeFNQOWRybDdEdjFGRC9wclNQZHFaKzRaeGd6a0o5Y2lXMkFVRWpUaGd0Zm8zWnplUEZwT3JsY2sxZnlDR3RLWVJuSlZodEpnKzNlZjlhQm51MUFJPQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzk2ODY4MjYyCWZpbGU6bGF0ZXN0Lmpzb24KN25yWXFzMlVIRk5pS0s3UG5PM1ZDSXdxVDF2MHYreVVuYi9YS0krWThjU2MzczBQSlpxY01vMHZ2VWp1NitCUVlQdUs1WGNVcTB2bUQwVEJtc1lNRFE9PQo=";

    fn packaged_updater(overlay: Option<&str>) -> Value {
        let mut config: Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        if let Some(overlay) = overlay {
            let overlay: Value = serde_json::from_str(overlay).unwrap();
            for (key, value) in overlay["plugins"]["updater"].as_object().unwrap() {
                config["plugins"]["updater"][key] = value.clone();
            }
        }
        config["plugins"]["updater"].clone()
    }

    #[test]
    fn company_build_keeps_its_feed() {
        let config = packaged_updater(None);
        let (endpoint, pubkey) = configured_feed(&config).unwrap();
        assert_eq!(
            endpoint.as_str(),
            "https://updates.example.com/desktop-updates/key-vault/latest.json"
        );
        assert_eq!(pubkey, config["pubkey"].as_str().unwrap());
    }

    #[test]
    fn public_build_without_a_feed_refuses_and_never_uses_the_company_feed() {
        let config = packaged_updater(Some(include_str!("../tauri.public.conf.json")));
        assert_eq!(
            configured_feed(&config).unwrap_err(),
            "この版には更新の配布先が設定されていません"
        );
        // The updater plugin must still accept this configuration, or the app would not start.
        serde_json::from_value::<tauri_plugin_updater::Config>(config).unwrap();
    }

    #[test]
    fn a_feed_with_only_an_address_or_only_a_key_is_refused() {
        let url = "https://updates.example.invalid/latest.json";
        for (config, error) in [
            (
                serde_json::json!({ "pubkey": "", "endpoints": [url] }),
                "更新用の公開鍵がありません",
            ),
            (
                serde_json::json!({ "pubkey": PUBLIC_KEY, "endpoints": [] }),
                "更新目録の配布先が正しくありません",
            ),
            (
                serde_json::json!({ "pubkey": PUBLIC_KEY, "endpoints": ["http://updates.example.invalid/latest.json"] }),
                "更新目録の配布先が正しくありません",
            ),
            (
                serde_json::json!({ "pubkey": PUBLIC_KEY, "endpoints": [url, url] }),
                "更新目録の配布先が正しくありません",
            ),
        ] {
            assert_eq!(configured_feed(&config).unwrap_err(), error);
        }
        let paired = serde_json::json!({ "pubkey": PUBLIC_KEY, "endpoints": [url] });
        assert_eq!(configured_feed(&paired).unwrap().0.as_str(), url);
    }

    #[test]
    fn accepts_signed_manifest_for_newer_version() {
        let manifest = verify_manifest_document(MANIFEST, SIGNATURE, PUBLIC_KEY).unwrap();
        let manifest = newer_manifest(manifest, &Version::new(1, 0, 0))
            .unwrap()
            .unwrap();
        assert_eq!(manifest["version"], "2.0.0");
    }

    #[test]
    fn rejects_manipulated_manifest() {
        let manifest = String::from_utf8_lossy(MANIFEST).replace("install.exe", "other.exe");
        let error =
            verify_manifest_document(manifest.as_bytes(), SIGNATURE, PUBLIC_KEY).unwrap_err();
        assert_eq!(error, "更新目録の署名が一致しません");
    }

    #[test]
    fn signed_manifest_cannot_roll_back_or_reinstall() {
        for current in [Version::new(2, 0, 0), Version::new(2, 1, 0)] {
            let manifest = verify_manifest_document(MANIFEST, SIGNATURE, PUBLIC_KEY).unwrap();
            assert_eq!(newer_manifest(manifest, &current).unwrap(), None);
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires actual signed and unsigned NSIS installers and an untrusted test certificate"]
    fn company_update_accepts_matching_unsigned_and_rejects_altered_or_untrusted_setups() {
        use std::path::PathBuf;
        let fixture = PathBuf::from(std::env::var_os("KEY_VAULT_COMPANY_MANIFEST_TEST").unwrap());
        let unsigned =
            PathBuf::from(std::env::var_os("KEY_VAULT_AUTHENTICODE_TEST_SETUP").unwrap());
        let signed = fixture.join("windows-signing.exe");
        let digest = "2666b735703674d63b531d96b79f8d44751080bd39973bbdbc3404ac836dd075";
        assert!(verify_company_update(&unsigned, digest).is_ok());
        assert_eq!(
            verify_company_update(&fixture.join("changed.exe"), digest).unwrap_err(),
            "セットアップの中身が更新目録と一致しません"
        );
        assert_eq!(
            verify_company_update(&signed, digest).unwrap_err(),
            "署名したセットアップの証明書または署名を確認できません"
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires an isolated PC with the test signer in LocalMachine Root and TrustedPublisher"]
    fn accepts_company_setup_on_a_preconfigured_isolated_pc() {
        let fixture =
            std::path::PathBuf::from(std::env::var_os("KEY_VAULT_COMPANY_MANIFEST_TEST").unwrap());
        let digest = "2666b735703674d63b531d96b79f8d44751080bd39973bbdbc3404ac836dd075";
        assert!(verify_company_update(&fixture.join("windows-signing.exe"), digest).is_ok());
    }
}
