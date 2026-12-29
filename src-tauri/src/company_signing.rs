use jpki_card::CardError;
use crate::ui_text::ui;
use serde::Serialize;
use std::{fs::File, io, os::windows::fs::OpenOptionsExt, sync::Mutex};
use tauri::WebviewWindow;
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
use yubikey_piv::{
    create_code_signing_key, list_code_signing_cards, provision_code_signing_certificate,
    read_code_signing_certificate, read_code_signing_key, sign_code_digest, validate_company_name,
    validate_pin,
};
use zeroize::Zeroizing;

static ENROLLMENT: Mutex<()> = Mutex::new(());

#[derive(Serialize)]
pub(crate) struct SigningCard {
    serial: u32,
    occupied: bool,
}

#[derive(Serialize)]
pub(crate) struct RestoredSigningEnrollment {
    key_fingerprint: [u8; 32],
    company_name: String,
    certificate: Vec<u8>,
}

#[derive(Serialize)]
pub(crate) struct SigningEnrollment {
    key_fingerprint: [u8; 32],
    certificate: Result<Vec<u8>, String>,
}

#[tauri::command]
pub(crate) async fn company_signing_cards(
    window: WebviewWindow,
) -> Result<Vec<SigningCard>, String> {
    require_main_window(&window)?;
    tauri::async_runtime::spawn_blocking(|| {
        list_code_signing_cards()
            .map(|cards| {
                cards
                    .into_iter()
                    .map(|card| SigningCard {
                        serial: card.serial,
                        occupied: card.occupied,
                    })
                    .collect()
            })
            .map_err(|error| error.code())
    })
    .await
    .map_err(|_| "COMPANY_SIGNING_TASK".to_owned())?
}

#[tauri::command]
pub(crate) async fn company_signing_read_card(
    window: WebviewWindow,
    serial: u32,
) -> Result<Option<RestoredSigningEnrollment>, String> {
    require_main_window(&window)?;
    tauri::async_runtime::spawn_blocking(move || {
        read_code_signing_certificate(serial)
            .map(|stored| {
                stored.map(|stored| RestoredSigningEnrollment {
                    key_fingerprint: stored.key_fingerprint,
                    company_name: stored.company_name,
                    certificate: stored.der,
                })
            })
            .map_err(|error| error.code())
    })
    .await
    .map_err(|_| "COMPANY_SIGNING_TASK".to_owned())?
}

#[tauri::command]
pub(crate) async fn company_signing_enroll(
    window: WebviewWindow,
    company_name: String,
    serial: u32,
    pin: String,
    key_fingerprint: Option<[u8; 32]>,
    management_key: Option<String>,
) -> Result<Option<SigningEnrollment>, String> {
    require_main_window(&window)?;
    let pin = Zeroizing::new(pin);
    let management_key = management_key.map(Zeroizing::new);
    tauri::async_runtime::spawn_blocking(move || {
        let _exclusive = ENROLLMENT.try_lock().map_err(|_| "COMPANY_SIGNING_BUSY".to_owned())?;
        let company_name = validate_company_name(&company_name).map_err(|error| error.code())?;
        validate_pin(&pin).map_err(|error| error.code())?;
        let action = if key_fingerprint.is_some() {
            ui("この鍵で証明書の作成を再試行します。", "This will try again to create a certificate with this key.")
        } else {
            ui("YubiKey の空いている 9c 枠に社内署名の鍵を作ります。", "This will create a company signing key in the empty 9c slot of the YubiKey.")
        };
        if !confirm(&window, &ui(format!("会社名: {company_name}\nYubiKey 番号: {serial}\n\n{action}"), format!("Company: {company_name}\nYubiKey serial number: {serial}\n\n{action}"))) {
            return Ok(None);
        }
        let mut confirm_protection = || {
            confirm(&window, ui("この YubiKey は出荷時の管理鍵を使っています。管理鍵を PIN で保護される鍵に変更しますか？", "This YubiKey still uses the factory management key. Change it to a key protected by the PIN?"))
                .then_some(())
                .ok_or(CardError::BadRequest("PIV_PROTECTION_CANCELLED"))
        };
        let mut read_management_key = || decode_management_key(management_key.as_deref().map(String::as_str));
        let key = match key_fingerprint {
            Some(expected) => read_code_signing_key(serial, &expected),
            None => create_code_signing_key(serial, &pin, &mut confirm_protection, &mut read_management_key),
        }
        .map_err(|error| error.code())?;
        let key_fingerprint = *key.fingerprint();
        let certificate = provision_code_signing_certificate(
            company_name, key, &pin, confirm_protection, read_management_key,
        )
        .map_err(|error| error.code());
        Ok(Some(SigningEnrollment { key_fingerprint, certificate }))
    })
    .await
    .map_err(|_| "COMPANY_SIGNING_TASK".to_owned())?
}

fn require_main_window(window: &WebviewWindow) -> Result<(), String> {
    if window.label() == "main" {
        Ok(())
    } else {
        Err("COMPANY_SIGNING_WINDOW".to_owned())
    }
}

#[tauri::command]
pub(crate) async fn company_signing_sign_setup(
    window: WebviewWindow,
    serial: u32,
    key_fingerprint: [u8; 32],
    pin: String,
    timestamp_url: Option<String>,
) -> Result<Option<String>, String> {
    use tauri::Manager;
    require_main_window(&window)?;
    let pin = Zeroizing::new(pin);
    validate_pin(&pin).map_err(|error| error.code())?;
    let timestamp_url = timestamp_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(|url| {
            url::Url::parse(url)
                .ok()
                .filter(|url| {
                    url.scheme() == "https"
                        && url.host().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.fragment().is_none()
                })
                .ok_or("COMPANY_SIGNING_TIMESTAMP_URL")
        })
        .transpose()?;
    let select_window = window.clone();
    let input = tauri::async_runtime::spawn_blocking(move || {
        select_window
            .dialog()
            .file()
            .set_parent(&select_window)
            .add_filter(ui("鍵ハブセットアップ", "KagiHub setup"), &["exe"])
            .blocking_pick_file()
    })
    .await
    .map_err(|_| "COMPANY_SIGNING_TASK")?;
    let Some(input) = input else { return Ok(None) };
    let input = input
        .into_path()
        .map_err(|_| "COMPANY_SIGNING_SETUP_PATH")?;
    let (_, manifest) = crate::native_updater::fetch_signed_manifest(window.app_handle()).await?;
    tauri::async_runtime::spawn_blocking(move || {
        let _exclusive = ENROLLMENT.try_lock().map_err(|_| "COMPANY_SIGNING_BUSY")?;
        let name = input
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("COMPANY_SIGNING_SETUP_PATH")?;
        let staging = tempfile::tempdir().map_err(|_| "COMPANY_SIGNING_STAGING")?;
        let staged = staging.path().join("setup.exe");
        let mut original = File::open(&input).map_err(|_| "COMPANY_SIGNING_SETUP_PATH")?;
        let mut copy = File::create_new(&staged).map_err(|_| "COMPANY_SIGNING_STAGING")?;
        io::copy(&mut original, &mut copy).map_err(|_| "COMPANY_SIGNING_STAGING")?;
        drop(copy);
        let mut copy = open_setup_for_verification(&staged)?;
        let digest = verify_selected_setup(&mut copy, name, &manifest)?;
        drop(copy);
        let certificate = read_code_signing_certificate(serial)
            .map_err(|error| error.code())?
            .filter(|certificate| certificate.key_fingerprint == key_fingerprint)
            .ok_or("CARD_ERROR:PIV_CERTIFICATE_MISMATCH")?;
        let key = read_code_signing_key(serial, &key_fingerprint).map_err(|error| error.code())?;
        if !confirm(
            &window,
            &ui(
                format!("{name}\n会社名: {}\nYubiKey 番号: {serial}\n\n照合したセットアップに署名します。", certificate.company_name),
                format!("{name}\nCompany: {}\nYubiKey serial number: {serial}\n\nThis will sign the verified setup file.", certificate.company_name),
            ),
        ) {
            return Ok(None);
        }
        let Some(output) = window
            .dialog()
            .file()
            .set_parent(&window)
            .add_filter(ui("署名済みセットアップ", "Signed setup"), &["exe"])
            .set_file_name(&format!("{}-signed.exe", name.trim_end_matches(".exe")))
            .blocking_save_file()
        else {
            return Ok(None);
        };
        let output = output.into_path().map_err(|_| "COMPANY_SIGNING_OUTPUT")?;
        let destination = output.parent().ok_or("COMPANY_SIGNING_OUTPUT")?;
        if output.exists()
            || output
                .extension()
                .and_then(|ext| ext.to_str())
                .is_none_or(|ext| !ext.eq_ignore_ascii_case("exe"))
        {
            return Err("COMPANY_SIGNING_OUTPUT".into());
        }
        let mut writable = File::options()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&staged)
            .map_err(|_| "COMPANY_SIGNING_STAGING")?;
        if unsigned_setup_hash(&mut writable)? != digest {
            return Err("セットアップの中身が更新目録と一致しません".into());
        }
        io::Seek::rewind(&mut writable).map_err(|_| "COMPANY_SIGNING_STAGING")?;
        crate::company_authenticode::sign_setup(
            &staged,
            &writable,
            &certificate.der,
            timestamp_url.as_ref().map(url::Url::as_str),
            &|digest| {
                sign_code_digest(&key, &pin, digest)
                    .map(|signature| signature.to_vec())
                    .map_err(|error| error.code())
            },
        )?;
        drop(writable);
        let mut signed = open_setup_for_verification(&staged)?;
        if signed_setup_hash(&mut signed)? != digest {
            return Err("署名したセットアップの中身が更新目録と一致しません".into());
        }
        crate::company_authenticode::verify_own_signature(&staged, &signed, &certificate.der)?;
        let mut output_file =
            tempfile::NamedTempFile::new_in(destination).map_err(|_| "COMPANY_SIGNING_OUTPUT")?;
        io::Seek::rewind(&mut signed).map_err(|_| "COMPANY_SIGNING_OUTPUT")?;
        io::copy(&mut signed, &mut output_file).map_err(|_| "COMPANY_SIGNING_OUTPUT")?;
        output_file
            .as_file()
            .sync_all()
            .map_err(|_| "COMPANY_SIGNING_OUTPUT")?;
        output_file
            .persist_noclobber(&output)
            .map_err(|_| "COMPANY_SIGNING_OUTPUT")?;
        Ok(Some(digest))
    })
    .await
    .map_err(|_| "COMPANY_SIGNING_TASK".to_owned())?
}

pub(crate) fn open_setup_for_verification(path: &std::path::Path) -> Result<File, String> {
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    // Hold a read-only share while verifying and copying the signed installer.
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|_| "COMPANY_SIGNING_STAGING".into())
}

fn confirm(window: &WebviewWindow, message: &str) -> bool {
    window
        .dialog()
        .message(message)
        .title(ui("鍵ハブ — 社内の署名", "KagiHub — Company signing"))
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::YesNo)
        .blocking_show()
}

fn decode_management_key(value: Option<&str>) -> Result<Zeroizing<Vec<u8>>, CardError> {
    let invalid = CardError::BadRequest("PIV_MANAGEMENT_INPUT");
    let value = value
        .filter(|text| matches!(text.len(), 32 | 48 | 64) && text.is_ascii())
        .ok_or_else(|| invalid.clone())?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(value.len() / 2));
    for offset in (0..value.len()).step_by(2) {
        let byte =
            u8::from_str_radix(&value[offset..offset + 2], 16).map_err(|_| invalid.clone())?;
        bytes.push(byte);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_key_input_rejects_unicode_and_invalid_hex() {
        for input in [None, Some("１２３"), Some("z".repeat(48).as_str())] {
            assert!(decode_management_key(input).is_err());
        }
        let input = "0a".repeat(24);
        assert_eq!(
            decode_management_key(Some(&input)).unwrap().as_slice(),
            [10; 24]
        );
    }
}

fn verify_selected_setup(
    setup: &mut File,
    name: &str,
    manifest: &serde_json::Value,
) -> Result<String, String> {
    let version = manifest["version"]
        .as_str()
        .and_then(|version| semver::Version::parse(version).ok())
        .ok_or("更新目録の版を読み取れません")?;
    let platform = if name == format!("Key-Vault_{version}_x64-setup.exe") {
        "windows-x86_64"
    } else if name == format!("Key-Vault_{version}_arm64-setup.exe") {
        "windows-aarch64"
    } else {
        return Err("更新目録とセットアップの名前または版が一致しません".into());
    };
    let digest = manifest["platforms"][platform]["setup_pe_sha256"]
        .as_str()
        .ok_or("更新目録にセットアップのダイジェストがありません")?;
    if unsigned_setup_hash(setup)? != digest {
        return Err("セットアップの中身が更新目録と一致しません".into());
    }
    Ok(digest.to_owned())
}

fn unsigned_setup_hash(file: &mut std::fs::File) -> Result<String, String> {
    let (digest, signed) = setup_pe_hash(file)?;
    if signed {
        return Err("このセットアップにはすでに署名があります".into());
    }
    Ok(digest)
}

fn signed_setup_hash(file: &mut std::fs::File) -> Result<String, String> {
    let (digest, signed) = setup_pe_hash(file)?;
    if !signed {
        return Err("セットアップの署名欄が正しくありません".into());
    }
    Ok(digest)
}

pub(crate) fn setup_pe_hash(file: &mut std::fs::File) -> Result<(String, bool), String> {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null;
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminReleaseContext,
    };

    let bad_image = || "セットアップを読み取れません".to_owned();
    let mut dos = [0; 64];
    file.seek(SeekFrom::Start(0)).map_err(|_| bad_image())?;
    file.read_exact(&mut dos).map_err(|_| bad_image())?;
    if &dos[..2] != b"MZ" {
        return Err(bad_image());
    }
    let pe_offset = u64::from(u32::from_le_bytes(dos[60..64].try_into().unwrap()));
    if pe_offset < 64 {
        return Err(bad_image());
    }
    let mut pe = [0; 26];
    file.seek(SeekFrom::Start(pe_offset))
        .map_err(|_| bad_image())?;
    file.read_exact(&mut pe).map_err(|_| bad_image())?;
    if &pe[..4] != b"PE\0\0" {
        return Err(bad_image());
    }
    let certificate_entry = match u16::from_le_bytes([pe[24], pe[25]]) {
        0x10b => 128,
        0x20b => 144,
        _ => return Err(bad_image()),
    };
    if u64::from(u16::from_le_bytes([pe[20], pe[21]])) < certificate_entry + 8 {
        return Err(bad_image());
    }
    let mut certificate = [0; 44];
    file.seek(SeekFrom::Start(pe_offset + 24 + certificate_entry - 36))
        .map_err(|_| bad_image())?;
    file.read_exact(&mut certificate).map_err(|_| bad_image())?;
    if u32::from_le_bytes(certificate[..4].try_into().unwrap()) < 5 {
        return Err(bad_image());
    }
    let offset = u64::from(u32::from_le_bytes(certificate[36..40].try_into().unwrap()));
    let size = u64::from(u32::from_le_bytes(certificate[40..44].try_into().unwrap()));
    let signed = offset != 0 || size != 0;
    if signed {
        let length = file.metadata().map_err(|_| bad_image())?.len();
        if offset < pe_offset + 24 + certificate_entry + 8
            || offset % 8 != 0
            || size < 8
            || offset + size != length
        {
            return Err("セットアップの署名欄が正しくありません".into());
        }
    }
    file.seek(SeekFrom::Start(0)).map_err(|_| bad_image())?;

    let sha256 = [
        b'S' as u16,
        b'H' as u16,
        b'A' as u16,
        b'2' as u16,
        b'5' as u16,
        b'6' as u16,
        0,
    ];
    let mut catalog = 0;
    // The explicit SHA-256 selection keeps the catalog hash independent of system defaults.
    if unsafe { CryptCATAdminAcquireContext2(&mut catalog, null(), sha256.as_ptr(), null(), 0) }
        == 0
    {
        return Err("Windows のセットアップ照合を開始できません".into());
    }
    let mut digest = [0; 32];
    let mut length = digest.len() as u32;
    let success = unsafe {
        let result = CryptCATAdminCalcHashFromFileHandle2(
            catalog,
            file.as_raw_handle(),
            &mut length,
            digest.as_mut_ptr(),
            0,
        );
        CryptCATAdminReleaseContext(catalog, 0);
        result != 0
    };
    if !success || length != 32 {
        return Err("Windows がセットアップのダイジェストを計算できませんでした".into());
    }
    Ok((data_encoding::HEXLOWER.encode(&digest), signed))
}

#[cfg(test)]
mod setup_tests {
    use super::*;

    #[test]
    #[ignore = "requires the actual NSIS installer and a detached test signature"]
    fn company_signing_checks_the_signed_manifest_and_the_selected_setup() {
        let fixture =
            std::path::PathBuf::from(std::env::var_os("KEY_VAULT_COMPANY_MANIFEST_TEST").unwrap());
        let path = std::path::PathBuf::from(
            std::env::var_os("KEY_VAULT_AUTHENTICODE_TEST_SETUP").unwrap(),
        );
        let manifest = std::fs::read(fixture.join("latest.json")).unwrap();
        let signature = std::fs::read_to_string(fixture.join("latest.json.sig")).unwrap();
        let key = std::fs::read_to_string(fixture.join("qa.key.pub")).unwrap();
        let verified =
            crate::native_updater::verify_manifest_document(&manifest, &signature, &key).unwrap();
        let open_setup = std::fs::File::open;
        let mut file = open_setup(&path).unwrap();
        let name = path.file_name().unwrap().to_str().unwrap();
        assert_eq!(
            verify_selected_setup(&mut file, name, &verified).unwrap(),
            "2666b735703674d63b531d96b79f8d44751080bd39973bbdbc3404ac836dd075"
        );
        let mut altered_setup = open_setup(&fixture.join("changed.exe")).unwrap();
        assert_eq!(
            verify_selected_setup(&mut altered_setup, name, &verified).unwrap_err(),
            "セットアップの中身が更新目録と一致しません"
        );
        let mut changed = manifest.clone();
        changed.push(b' ');
        assert!(
            crate::native_updater::verify_manifest_document(&changed, &signature, &key).is_err()
        );
        assert!(
            verify_selected_setup(&mut file, "Key-Vault_0.1.75_x64-setup.exe", &verified).is_err()
        );
    }

    #[test]
    #[ignore = "requires the actual NSIS installer signed by Windows"]
    fn pe_digest_still_matches_after_windows_signs_the_nsis_installer() {
        let fixture =
            std::path::PathBuf::from(std::env::var_os("KEY_VAULT_COMPANY_MANIFEST_TEST").unwrap());
        let path = std::env::var_os("KEY_VAULT_AUTHENTICODE_TEST_SETUP").unwrap();
        let mut unsigned = std::fs::File::open(path).unwrap();
        let signed_path = fixture.join("windows-signing.exe");
        let mut signed = open_setup_for_verification(&signed_path).unwrap();
        assert_eq!(
            unsigned_setup_hash(&mut unsigned).unwrap(),
            signed_setup_hash(&mut signed).unwrap()
        );
        assert!(unsigned_setup_hash(&mut signed).is_err());
        let mut certificate = std::fs::read(fixture.join("authenticode.cer")).unwrap();
        crate::company_authenticode::verify_own_signature(&signed_path, &signed, &certificate)
            .unwrap();
        certificate[0] ^= 1;
        assert!(crate::company_authenticode::verify_own_signature(
            &signed_path,
            &signed,
            &certificate
        )
        .is_err());
    }

    #[test]
    #[ignore = "requires the actual unsigned 0.1.76 NSIS installer"]
    fn unsigned_setup_hash_matches_windows_on_the_real_nsis_installer() {
        let path = std::env::var_os("KEY_VAULT_AUTHENTICODE_TEST_SETUP")
            .expect("set KEY_VAULT_AUTHENTICODE_TEST_SETUP to the exact unsigned 0.1.76 installer");
        let open_setup = std::fs::File::open;
        let mut file = open_setup(path).unwrap();
        let expected = "2666b735703674d63b531d96b79f8d44751080bd39973bbdbc3404ac836dd075";
        assert_eq!(unsigned_setup_hash(&mut file).unwrap(), expected);
    }
}
