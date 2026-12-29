use serde::{Deserialize, Serialize};
use std::{fs, io::Write, path::{Path, PathBuf}, sync::Mutex};

static SETTINGS_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status { Saved, Unset, Unreadable }

#[derive(Serialize)]
pub(crate) struct SettingsStatus { pub status: Status, pub url: Option<String> }

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSettings { url: String, sealed_token: String }

pub(crate) fn validate_token(token: &str) -> bool {
    token.len() == 43 && token.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

pub(crate) fn validate_url(value: &str) -> Result<(), &'static str> {
    let invalid_syntax = std::cell::Cell::new(false);
    let callback = |violation| {
        if matches!(violation, url::SyntaxViolation::ExpectedDoubleSlash | url::SyntaxViolation::EmbeddedCredentials) {
            invalid_syntax.set(true);
        }
    };
    let parsed = url::Url::options().syntax_violation_callback(Some(&callback)).parse(value).map_err(|_| "invalid_url")?;
    if invalid_syntax.get() || value.contains('%') || parsed.as_str().contains('%') || value.contains('\\') || value.chars().any(char::is_whitespace) || parsed.scheme() != "https" || parsed.host_str().map_or(true, |host| host.trim_matches('.').is_empty()) || parsed.port() == Some(0) || !parsed.username().is_empty() || parsed.password().is_some() || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("invalid_url");
    }
    Ok(())
}

fn path() -> Result<PathBuf, &'static str> {
    let root = std::env::var_os("LOCALAPPDATA").ok_or("storage_error")?;
    Ok(PathBuf::from(root).join("com.ryuko.keyvault").join("codeworks-sender").join("settings.json"))
}

fn read_at(path: &Path) -> Result<Option<(StoredSettings, String)>, &'static str> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("unreadable"),
    };
    let settings: StoredSettings = serde_json::from_slice(&raw).map_err(|_| "unreadable")?;
    let token = crate::broker::open_sealed(&settings.sealed_token).map_err(|_| "unreadable")?;
    if !validate_token(&token) || validate_url(&settings.url).is_err() || settings.url.contains(&token) { return Err("unreadable"); }
    Ok(Some((settings, token)))
}

pub(crate) struct SenderToken(String);

impl SenderToken {
    pub(crate) fn as_str(&self) -> &str { &self.0 }
}

pub(crate) fn sender_credentials() -> Result<(String, SenderToken), &'static str> {
    let _guard = SETTINGS_LOCK.lock().map_err(|_| "unreadable")?;
    let (settings, token) = read_at(&path()?)?.ok_or("unset")?;
    Ok((settings.url, SenderToken(token)))
}

pub(crate) fn load_at(path: &Path) -> SettingsStatus {
    match read_at(path) {
        Ok(Some((settings, _))) => SettingsStatus { status: Status::Saved, url: Some(settings.url) },
        Ok(None) => SettingsStatus { status: Status::Unset, url: None },
        Err(_) => SettingsStatus { status: Status::Unreadable, url: None },
    }
}

pub(crate) fn save_at(path: &Path, url: &str, token: &str) -> Result<(), &'static str> {
    validate_url(url)?;
    let existing = read_at(path)?;
    let normalized = url::Url::parse(url).map_err(|_| "invalid_url")?;
    let lower_url = url.to_ascii_lowercase();
    let lower_normalized = normalized.as_str().to_ascii_lowercase();
    if let Some((_, old_token)) = &existing {
        let old_token = old_token.to_ascii_lowercase();
        if lower_url.contains(&old_token) || lower_normalized.contains(&old_token) { return Err("invalid_url"); }
    }
    let (sealed_token, token) = if token.is_empty() {
        let (settings, token) = existing.ok_or("token_required")?;
        let previous = url::Url::parse(&settings.url).map_err(|_| "unreadable")?;
        if previous.origin() != normalized.origin() { return Err("origin_changed"); }
        (settings.sealed_token, token)
    } else {
        if !validate_token(token) { return Err("invalid_token"); }
        (crate::broker::seal(token).map_err(|_| "storage_error")?, token.to_owned())
    };
    let token = token.to_ascii_lowercase();
    if lower_url.contains(&token) || lower_normalized.contains(&token) { return Err("invalid_url"); }
    let bytes = serde_json::to_vec(&StoredSettings { url: normalized.as_str().to_owned(), sealed_token }).map_err(|_| "storage_error")?;
    let parent = path.parent().ok_or("storage_error")?;
    fs::create_dir_all(parent).map_err(|_| "storage_error")?;
    let temporary = parent.join(format!(".settings-{:016x}.tmp", rand::random::<u64>()));
    let result = (|| {
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    if result.is_err() { let _ = fs::remove_file(&temporary); }
    result.map_err(|_| "storage_error")
}

pub(crate) fn clear_at(path: &Path) -> Result<(), &'static str> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("storage_error"),
    }
}

#[tauri::command]
pub(crate) fn codeworks_settings_read() -> SettingsStatus {
    let Ok(_guard) = SETTINGS_LOCK.lock() else { return SettingsStatus { status: Status::Unreadable, url: None }; };
    match path() { Ok(path) => load_at(&path), Err(_) => SettingsStatus { status: Status::Unreadable, url: None } }
}

#[tauri::command]
pub(crate) fn codeworks_settings_save(url: String, token: String) -> Result<(), &'static str> {
    let _guard = SETTINGS_LOCK.lock().map_err(|_| "storage_error")?;
    save_at(&path()?, &url, &token)
}

#[tauri::command]
pub(crate) fn codeworks_settings_clear() -> Result<(), &'static str> {
    let _guard = SETTINGS_LOCK.lock().map_err(|_| "storage_error")?;
    clear_at(&path()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(windows)]
    fn changed_origin_requires_token_without_changing_file() {
        let dir = std::env::temp_dir().join(format!("kv-origin-{}-{}", std::process::id(), rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("settings.json");
        let token = "a".repeat(43);
        save_at(&path, "https://example.com/base", &token).unwrap();
        let original = fs::read(&path).unwrap();
        let result = save_at(&path, "https://other.example/base", "");
        let after = fs::read(&path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(result, Err("origin_changed"));
        assert_eq!(after, original);
    }

    #[test]
    #[cfg(windows)]
    fn same_origin_retains_token_for_changed_path_and_default_port() {
        let dir = std::env::temp_dir().join(format!("kv-origin-{}-{}", std::process::id(), rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("settings.json");
        let token = "a".repeat(43);
        save_at(&path, "https://example.com/base", &token).unwrap();
        save_at(&path, "https://EXAMPLE.com:443/other", "").unwrap();
        let retained = read_at(&path).unwrap().unwrap().1;
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(retained, token);
    }

    #[test]
    fn rejects_percent_encoded_and_normalized_urls() {
        assert_eq!(validate_url("https://example.com/%61"), Err("invalid_url"));
        assert_eq!(validate_url("https://example.com/日本語"), Err("invalid_url"));
    }

    #[cfg(windows)]
    fn rejects_token_urls_without_changing_file(urls: impl FnOnce(&str, &str) -> Vec<String>) {
        struct TempDir(PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
        }
        let dir = std::env::temp_dir().join(format!("kv-sender-test-{}-{}", std::process::id(), rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let dir = TempDir(dir);
        let path = dir.0.join("settings.json");
        let old_token = "A".repeat(43);
        let new_token = "B".repeat(43);
        save_at(&path, "https://example.com/base", &old_token).unwrap();
        let original = fs::read(&path).unwrap();
        for url in urls(&old_token, &new_token) {
            assert_eq!(save_at(&path, &url, &new_token), Err("invalid_url"));
            assert_eq!(fs::read(&path).unwrap(), original);
            assert_eq!(read_at(&path).unwrap().unwrap().1, old_token);
        }
    }

    #[test]
    #[cfg(windows)]
    fn rejects_encoded_old_token() {
        rejects_token_urls_without_changing_file(|_, _| vec![format!("https://example.com/{}", "%41".repeat(43))]);
    }

    #[test]
    #[cfg(windows)]
    fn rejects_old_token_in_normalized_host() {
        rejects_token_urls_without_changing_file(|old_token, _| vec![format!("https://{}.example.com", old_token.to_ascii_lowercase()), format!("https://{old_token}.example.com")]);
    }

    #[test]
    #[cfg(windows)]
    fn rejects_encoded_new_token() {
        rejects_token_urls_without_changing_file(|_, _| vec![format!("https://example.com/{}", "%42".repeat(43))]);
    }

    #[test]
    #[cfg(windows)]
    fn rejects_new_token_in_normalized_host() {
        rejects_token_urls_without_changing_file(|_, new_token| vec![format!("https://{}.example.com", new_token.to_ascii_lowercase())]);
    }

    #[test]
    fn validates_token_and_url_boundaries() {
        assert!(!validate_token(&"a".repeat(42)));
        assert!(validate_token(&"a".repeat(43)));
        assert!(!validate_token(&"a".repeat(44)));
        assert!(!validate_token(&format!("{}!", "a".repeat(42))));
        assert!(validate_url("https://example.com/base").is_ok());
        assert!(validate_url("HTTPS://example.com").is_ok());
        for url in ["https://.", "https://example.com:0", "https:///example.com"] {
            assert!(validate_url(url).is_err(), "{url}");
        }
        for url in ["http://example.com", "https://user@example.com", "https://@example.com", "https://example.com/?q=x", "https://example.com/#x", "https://"] {
            assert!(validate_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn rejects_two_dot_host() {
        assert_eq!(validate_url("https://.."), Err("invalid_url"));
    }

    #[test]
    fn rejects_three_dot_host() {
        assert_eq!(validate_url("https://..."), Err("invalid_url"));
    }

    #[test]
    #[cfg(windows)]
    fn rejects_old_token_in_url_when_replacing_token() {
        struct TempDir(PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let dir = std::env::temp_dir().join(format!("kv-sender-test-{}-{}", std::process::id(), rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let dir = TempDir(dir);
        let path = dir.0.join("settings.json");
        let old_token = "a".repeat(43);
        let new_token = "b".repeat(43);
        save_at(&path, "https://example.com/base", &old_token).unwrap();
        let original = fs::read(&path).unwrap();
        assert_eq!(save_at(&path, &format!("https://example.com/{old_token}"), &new_token), Err("invalid_url"));
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(read_at(&path).unwrap().unwrap().1, old_token);
    }

    #[test]
    #[cfg(windows)]
    fn sealed_file_roundtrip_and_corruption() {
        struct TempDir(PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let dir = std::env::temp_dir().join(format!("kv-sender-test-{}-{}", std::process::id(), rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let dir = TempDir(dir);
        let path = dir.0.join("settings.json");
        assert_eq!(load_at(&path).status, Status::Unset);
        let token = "a".repeat(43);
        assert_eq!(save_at(&path, "https://example.com", ""), Err("token_required"));
        save_at(&path, "https://example.com/base", &token).unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(&token));
        let loaded = load_at(&path);
        assert_eq!(loaded.status, Status::Saved);
        assert_eq!(loaded.url.as_deref(), Some("https://example.com/base"));
        let sealed = serde_json::from_str::<StoredSettings>(&raw).unwrap().sealed_token;
        save_at(&path, "HTTPS://EXAMPLE.COM:443", "").unwrap();
        let updated: StoredSettings = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(updated.sealed_token, sealed);
        assert_eq!(updated.url, "https://example.com/");
        assert_eq!(save_at(&path, &format!("https://example.org/{token}"), ""), Err("invalid_url"));
        fs::write(&path, serde_json::json!({"url":"https://example.com", "sealed_token":token}).to_string()).unwrap();
        assert_eq!(load_at(&path).status, Status::Unreadable);
        fs::write(&path, serde_json::json!({"url":"http://example.com", "sealed_token":sealed}).to_string()).unwrap();
        assert_eq!(load_at(&path).status, Status::Unreadable);
        fs::write(&path, serde_json::json!({"url":"https://example.com", "sealed_token":sealed, "extra":true}).to_string()).unwrap();
        assert_eq!(load_at(&path).status, Status::Unreadable);
        fs::write(&path, raw).unwrap();
        save_at(&path, "https://example.org", &token).unwrap();
        assert_eq!(load_at(&path).url.as_deref(), Some("https://example.org/"));
        fs::write(&path, "broken").unwrap();
        assert_eq!(load_at(&path).status, Status::Unreadable);
        assert_eq!(save_at(&path, "https://example.com", &token), Err("unreadable"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "broken");
        clear_at(&path).unwrap();
        assert_eq!(load_at(&path).status, Status::Unset);
    }
}
