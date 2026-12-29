// Tells the person that a newer public version exists. It never downloads or installs anything:
// the signed updater (native_updater.rs) stays separate and closed until its key is decided.

use semver::Version;
use serde_json::Value;
use std::{cmp::Ordering, io::Read, time::Duration};
use tauri::AppHandle;

const RELEASE_LIMIT: u64 = 1024 * 1024;
const CHECK_TIMEOUT: Duration = Duration::from_secs(15);
const CHECK_FAILED: &str = "新しい版を確かめられませんでした";

/// The GitHub repository ("owner/name") this build was packaged for. The company build has none, and
/// the public build has an empty one until it is decided; neither contacts a server.
fn configured_repository(config: Option<&Value>) -> Result<Option<String>, String> {
    let Some(config) = config.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let repository = config
        .get("repository")
        .and_then(Value::as_str)
        .ok_or("新しい版の確かめ先が正しくありません")?;
    if repository.is_empty() {
        return Ok(None);
    }
    let valid = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    };
    match repository.split_once('/') {
        Some((owner, name)) if valid(owner) && valid(name) => Ok(Some(repository.to_owned())),
        _ => Err("新しい版の確かめ先が正しくありません".into()),
    }
}

/// Built from the packaged setting only. An address inside the answer is never opened.
fn download_page(repository: &str) -> String {
    format!("https://github.com/{repository}/releases/latest")
}

fn newer_release(body: &[u8], current: &Version) -> Result<Option<String>, String> {
    let release: Value = serde_json::from_slice(body).map_err(|_| CHECK_FAILED)?;
    let tag = release
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or(CHECK_FAILED)?;
    let version = Version::parse(tag.strip_prefix('v').unwrap_or(tag)).map_err(|_| CHECK_FAILED)?;
    let newer = version.pre.is_empty() && version.cmp_precedence(current) == Ordering::Greater;
    Ok(newer.then(|| version.to_string()))
}

// https://docs.github.com/en/rest/releases/releases#get-the-latest-release (no drafts, no prereleases)
fn latest_release(repository: &str, current: &Version) -> Result<Option<String>, String> {
    let response = ureq::AgentBuilder::new()
        .https_only(true)
        .timeout(CHECK_TIMEOUT)
        // GitHub refuses a request without a User-Agent. The version in use is not sent.
        .user_agent("KagiHub")
        .build()
        .get(&format!(
            "https://api.github.com/repos/{repository}/releases/latest"
        ))
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(|_| CHECK_FAILED)?;
    let mut body = Vec::new();
    response
        .into_reader()
        .take(RELEASE_LIMIT)
        .read_to_end(&mut body)
        .map_err(|_| CHECK_FAILED)?;
    newer_release(&body, current)
}

fn repository_of(app: &AppHandle) -> Result<Option<String>, String> {
    configured_repository(app.config().plugins.0.get("release-notice"))
}

/// The page to open for a new version, or None when this build does not look for one.
#[tauri::command]
pub fn release_notice_page(app: AppHandle) -> Result<Option<String>, String> {
    Ok(repository_of(&app)?.as_deref().map(download_page))
}

#[tauri::command]
pub async fn release_notice_check(app: AppHandle) -> Result<Option<String>, String> {
    let Some(repository) = repository_of(&app)? else {
        return Ok(None);
    };
    let current = app.package_info().version.clone();
    tauri::async_runtime::spawn_blocking(move || latest_release(&repository, &current))
        .await
        .map_err(|_| CHECK_FAILED)?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packaged(config: &str) -> Value {
        serde_json::from_str::<Value>(config).unwrap()["plugins"]["release-notice"].clone()
    }

    #[test]
    fn company_build_has_no_release_notice() {
        let config = packaged(include_str!("../tauri.conf.json"));
        assert!(config.is_null());
        assert_eq!(configured_repository(Some(&config)).unwrap(), None);
        assert_eq!(configured_repository(None).unwrap(), None);
    }

    #[test]
    fn public_build_names_one_valid_repository_or_none_yet() {
        let config = packaged(include_str!("../tauri.public.conf.json"));
        assert!(config["repository"].is_string());
        configured_repository(Some(&config)).unwrap();
    }

    #[test]
    fn a_repository_that_could_change_the_address_is_refused() {
        for repository in [
            "owner",
            "owner/",
            "/name",
            "owner/name/extra",
            "owner/..",
            "owner/name?x",
            "owner/name#x",
            "own er/name",
            "owner/%2e%2e",
            "owner@host/name",
            "https://example.invalid/a",
        ] {
            let config = serde_json::json!({ "repository": repository });
            assert!(
                configured_repository(Some(&config)).is_err(),
                "{repository}"
            );
        }
        let config = serde_json::json!({ "repository": "T0y-9n/Some.app_1" });
        let repository = configured_repository(Some(&config)).unwrap().unwrap();
        assert_eq!(
            download_page(&repository),
            "https://github.com/T0y-9n/Some.app_1/releases/latest"
        );
    }

    #[test]
    fn only_a_newer_finished_version_is_reported() {
        let current = Version::new(1, 2, 3);
        let newer = |tag: &str| {
            let body =
                serde_json::json!({ "tag_name": tag, "html_url": "https://example.invalid/" });
            newer_release(body.to_string().as_bytes(), &current)
        };
        assert_eq!(newer("v1.2.4").unwrap().as_deref(), Some("1.2.4"));
        assert_eq!(newer("2.0.0").unwrap().as_deref(), Some("2.0.0"));
        for tag in ["v1.2.3", "v1.2.2", "0.9.9", "v2.0.0-beta.1"] {
            assert_eq!(newer(tag).unwrap(), None, "{tag}");
        }
        for tag in ["", "latest", "v2", "vv2.0.0"] {
            assert!(newer(tag).is_err(), "{tag}");
        }
        assert!(newer_release(b"<html>", &current).is_err());
        assert!(newer_release(b"{}", &current).is_err());
    }

    // A public repository with finished releases, read over the real connection.
    #[test]
    #[ignore = "connects to GitHub"]
    fn reads_the_latest_release_from_github() {
        let found = latest_release("vitejs/vite", &Version::new(1, 0, 0)).unwrap();
        assert!(Version::parse(&found.unwrap()).unwrap() > Version::new(7, 0, 0));
        assert_eq!(
            latest_release("vitejs/vite", &Version::new(9999, 0, 0)).unwrap(),
            None
        );
        let own = configured_repository(Some(&packaged(include_str!("../tauri.public.conf.json"))))
            .unwrap()
            .unwrap();
        assert!(latest_release(&own, &Version::new(0, 1, 0))
            .unwrap()
            .is_some());
        assert!(latest_release("vitejs/no-such-repository-here", &Version::new(1, 0, 0)).is_err());
    }
}
