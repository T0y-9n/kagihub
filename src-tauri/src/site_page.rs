//! Opens a site's page (the password change page) in the person's default browser.
//! The desktop window cannot reach the browser extension, so the change is prepared in the vault and the
//! person finishes it on the site in their own browser, where they are signed in.

/// Accepts only an HTTP(S) URL with a host and no credentials, and returns it normalized.
fn site_page_url(raw: &str) -> Result<String, String> {
    let url = url::Url::parse(raw).map_err(|_| "SITE_PAGE_INVALID".to_string())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err("SITE_PAGE_INVALID".into());
    }
    Ok(url.into())
}

#[tauri::command]
pub fn open_site_page(url: String) -> Result<(), String> {
    let url = site_page_url(&url)?;
    // explorer.exe hands an HTTP(S) URL to the default browser. The URL is a single argument (no shell),
    // and it has been parsed and re-serialized above, so it cannot carry a second command.
    #[cfg(target_os = "windows")]
    let mut command = std::process::Command::new("explorer.exe");
    #[cfg(target_os = "macos")]
    let mut command = std::process::Command::new("open");
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = std::process::Command::new("xdg-open");
    command
        .arg(url)
        .spawn()
        .map(|_| ())
        .map_err(|_| "SITE_PAGE_UNAVAILABLE".to_string())
}

/// Accepts only `mailto:` with exactly one plain address: no list (comma), no headers (`?cc=`, `?body=`)
/// and no percent escapes, so a note cannot add hidden recipients or text. The note view
/// (src/integrations/sitePage.ts `mailLinkUrl`) checks the same shape before it asks for this.
fn mail_link_url(raw: &str) -> Result<String, String> {
    let invalid = || "MAIL_LINK_INVALID".to_string();
    let scheme = raw.get(..7).ok_or_else(invalid)?;
    if !scheme.eq_ignore_ascii_case("mailto:") {
        return Err(invalid());
    }
    let address = &raw[7..];
    if address.len() > 254 {
        return Err(invalid());
    }
    let (local, domain) = address.split_once('@').ok_or_else(invalid)?;
    let local_ok = !local.is_empty()
        && local.len() <= 64
        && local.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
        });
    let labels: Vec<&str> = domain.split('.').collect();
    let domain_ok = labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !local_ok || !domain_ok {
        return Err(invalid());
    }
    Ok(format!("mailto:{address}"))
}

#[tauri::command]
pub fn open_mail_link(url: String) -> Result<(), String> {
    let url = mail_link_url(&url)?;
    // The same shell hand-off as a site page: the default mail app receives a single checked argument.
    #[cfg(target_os = "windows")]
    let mut command = std::process::Command::new("explorer.exe");
    #[cfg(target_os = "macos")]
    let mut command = std::process::Command::new("open");
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = std::process::Command::new("xdg-open");
    command
        .arg(url)
        .spawn()
        .map(|_| ())
        .map_err(|_| "MAIL_LINK_UNAVAILABLE".to_string())
}

#[cfg(test)]
mod tests {
    use super::{mail_link_url, site_page_url};

    #[test]
    fn opens_only_a_mailto_link_with_one_well_formed_address() {
        assert_eq!(
            mail_link_url("mailto:desk@example.test").as_deref(),
            Ok("mailto:desk@example.test")
        );
        assert_eq!(
            mail_link_url("MAILTO:Desk.Name+kv@Mail.Example.test").as_deref(),
            Ok("mailto:Desk.Name+kv@Mail.Example.test")
        );
        let too_long = format!("mailto:{}@example.test", "a".repeat(250));
        for raw in [
            "mailto:a@example.test,b@example.test",
            "mailto:a@example.test?bcc=b@example.test",
            "mailto:a%0D%0A@example.test",
            "mailto:a@localhost",
            "mailto:.a@example.test",
            "mailto:a..b@example.test",
            "mailto:a@example..test",
            "mailto:a@-bad.example.test",
            "mailto:",
            "mailto:a@example.test\" /c calc",
            too_long.as_str(),
            "https://example.test/",
            "javascript:alert(1)",
            "",
        ] {
            assert!(mail_link_url(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn opens_only_http_and_https_pages_without_credentials() {
        assert_eq!(
            site_page_url("https://accounts.example.com/.well-known/change-password").as_deref(),
            Ok("https://accounts.example.com/.well-known/change-password")
        );
        assert_eq!(
            site_page_url("http://docs.example.com/guide").as_deref(),
            Ok("http://docs.example.com/guide")
        );
        // URLs with an ID (and a password) are built from parts so the repository holds no URL with credentials.
        let mut with_id = url::Url::parse("https://accounts.example.com/").unwrap();
        with_id.set_username("someone").unwrap();
        let mut with_password = with_id.clone();
        with_password.set_password(Some("not-a-password")).unwrap();
        for raw in [
            with_id.as_str(),
            with_password.as_str(),
            "file:///C:/Windows/System32/calc.exe",
            "javascript:alert(1)",
            "ms-settings:",
            "not a url",
            "",
        ] {
            assert!(site_page_url(raw).is_err(), "{raw}");
        }
    }
}
