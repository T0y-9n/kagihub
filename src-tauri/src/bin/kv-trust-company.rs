#[cfg(windows)]
#[path = "../ui_text.rs"]
#[allow(dead_code)]
mod ui_text;

#[cfg(windows)]
mod windows {
    use std::ffi::CStr;
    use std::fs::File;
    use std::io::{Error, Read};
    use std::mem::size_of;
    use std::ptr::{null, null_mut};
    use std::slice;

    use sha2::{Digest, Sha256};
    use windows_sys::Win32::Foundation::{CRYPT_E_NOT_FOUND, ERROR_FILE_NOT_FOUND};
    use windows_sys::Win32::Security::Cryptography::*;

    use crate::ui_text::ui;

    struct Certificate(*mut CERT_CONTEXT);
    struct Store(HCERTSTORE);

    impl Drop for Certificate {
        fn drop(&mut self) {
            unsafe { CertFreeCertificateContext(self.0) };
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            unsafe { CertCloseStore(self.0, 0) };
        }
    }

    const LIMIT: u64 = 64 * 1024;
    const USAGE: &str = "使い方: kv-trust-company inspect <証明書.cer>\n        kv-trust-company install|remove <証明書.cer> <照合したSHA-256指紋>";

    const USAGE_ENGLISH: &str = "Usage: kv-trust-company inspect <certificate.cer>\n       kv-trust-company install|remove <certificate.cer> <checked SHA-256 fingerprint>";

    fn subject(certificate: &Certificate) -> Result<String, String> {
        let size = unsafe {
            CertGetNameStringW(
                certificate.0,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                null(),
                null_mut(),
                0,
            )
        };
        if size <= 1 {
            return Err(ui("証明書の会社名を読み取れません。", "The company name in the certificate can't be read.").into());
        }
        let mut buffer = vec![0; size as usize];
        let length = unsafe {
            CertGetNameStringW(
                certificate.0,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                null(),
                buffer.as_mut_ptr(),
                size,
            )
        };
        if length != size {
            return Err(ui("証明書の会社名を読み取れません。", "The company name in the certificate can't be read.").into());
        }
        let name = String::from_utf16_lossy(&buffer[..length as usize - 1]);
        if name.chars().any(char::is_control) {
            return Err(ui("証明書の会社名に制御文字が含まれています。", "The company name in the certificate contains control characters.").into());
        }
        Ok(name)
    }

    fn check_certificate(certificate: &Certificate) -> Result<(), String> {
        let info = unsafe { &*(*certificate.0).pCertInfo };
        let self_signed = unsafe {
            CertCompareCertificateName(X509_ASN_ENCODING, &info.Subject, &info.Issuer) != 0
                && CryptVerifyCertificateSignatureEx(
                    0,
                    X509_ASN_ENCODING,
                    CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT,
                    certificate.0.cast(),
                    CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT,
                    certificate.0.cast(),
                    0,
                    null_mut(),
                ) != 0
        };
        if !self_signed {
            return Err(ui("自己署名を検証できません。", "The self-signature can't be verified.").into());
        }

        let bounds = unsafe {
            CertFindExtension(szOID_BASIC_CONSTRAINTS2, info.cExtension, info.rgExtension)
        };
        if bounds.is_null() || !unsafe { is_end_entity(&*bounds) } {
            return Err(ui("認証局ではないことが明記された証明書を指定してください。", "Choose a certificate that is marked as not being a certificate authority.").into());
        }

        let mut size = 0;
        let flags = CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG;
        if unsafe { CertGetEnhancedKeyUsage(certificate.0, flags, null_mut(), &mut size) } == 0
            || (size as usize) < size_of::<CTL_USAGE>()
        {
            return Err(ui("証明書に拡張キー使用法がありません。", "The certificate has no extended key usage.").into());
        }
        let mut buffer = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
        let usage = buffer.as_mut_ptr().cast::<CTL_USAGE>();
        let read = unsafe { CertGetEnhancedKeyUsage(certificate.0, flags, usage, &mut size) };
        if read == 0
            || unsafe {
                (*usage).cUsageIdentifier != 1
                    || CStr::from_ptr((*(*usage).rgpszUsageIdentifier).cast()).to_bytes()
                        != b"1.3.6.1.5.5.7.3.3"
            }
        {
            return Err(ui("コード署名専用の証明書を指定してください。", "Choose a certificate that is only for code signing.").into());
        }
        Ok(())
    }

    unsafe fn is_end_entity(extension: &CERT_EXTENSION) -> bool {
        let mut constraints = CERT_BASIC_CONSTRAINTS2_INFO::default();
        let mut size = size_of::<CERT_BASIC_CONSTRAINTS2_INFO>() as u32;
        let decoded = CryptDecodeObjectEx(
            X509_ASN_ENCODING,
            X509_BASIC_CONSTRAINTS2,
            extension.Value.pbData,
            extension.Value.cbData,
            0,
            null(),
            (&mut constraints as *mut CERT_BASIC_CONSTRAINTS2_INFO).cast(),
            &mut size,
        );
        decoded != 0 && constraints.fCA == 0 && constraints.fPathLenConstraint == 0
    }

    fn open_store(name: &str, install: bool) -> Result<Option<Store>, String> {
        let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
        let flags = CERT_SYSTEM_STORE_LOCAL_MACHINE
            | if install {
                0
            } else {
                CERT_STORE_OPEN_EXISTING_FLAG
            };
        let handle = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_REGISTRY_W,
                0,
                0,
                flags,
                wide.as_ptr().cast(),
            )
        };
        if !handle.is_null() {
            return Ok(Some(Store(handle)));
        }
        let error = Error::last_os_error();
        if !install && error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
            return Ok(None);
        }
        Err(ui(
            format!("{name} を開けません。管理者として開いた端末で実行してください。{error}"),
            format!("Couldn't open {name}. Run this in a terminal opened as administrator. {error}"),
        ))
    }

    /// Returns whether the store changed.
    fn update_store(
        store: &Store,
        certificate: &Certificate,
        der: &[u8],
        install: bool,
    ) -> Result<bool, String> {
        let found = unsafe {
            CertFindCertificateInStore(
                store.0,
                X509_ASN_ENCODING,
                0,
                CERT_FIND_EXISTING,
                certificate.0.cast(),
                null(),
            )
        };
        if found.is_null() {
            let error = Error::last_os_error();
            if error.raw_os_error() != Some(CRYPT_E_NOT_FOUND) {
                return Err(ui(format!("登録済みの証明書を確認できません。{error}"), format!("Couldn't look up the registered certificate. {error}")));
            }
            if install
                && unsafe {
                    CertAddCertificateContextToStore(
                        store.0,
                        certificate.0,
                        CERT_STORE_ADD_NEW,
                        null_mut(),
                    )
                } == 0
            {
                let error = Error::last_os_error();
                return Err(ui(format!("証明書を登録できません。{error}"), format!("Couldn't register the certificate. {error}")));
            }
            Ok(install)
        } else {
            let same = unsafe {
                slice::from_raw_parts((*found).pbCertEncoded, (*found).cbCertEncoded as usize)
                    == der
            };
            if same && !install {
                // The delete call consumes the context even when deletion fails.
                if unsafe { CertDeleteCertificateFromStore(found) } == 0 {
                    let error = Error::last_os_error();
                    return Err(ui(format!("証明書を外せません。{error}"), format!("Couldn't remove the certificate. {error}")));
                }
                Ok(true)
            } else {
                unsafe { CertFreeCertificateContext(found) };
                if !same {
                    return Err(ui("発行者と番号が同じ別の証明書があります。", "There is a different certificate with the same issuer and serial number.").into());
                }
                Ok(false)
            }
        }
    }

    /// Adds the certificate to every store, or takes back what this run added.
    fn install_everywhere(stores: &[(&str, Store)], certificate: &Certificate, der: &[u8]) -> Result<(), String> {
        let mut added = Vec::new();
        for (name, store) in stores {
            match update_store(store, certificate, der, true) {
                Ok(true) => added.push((name, store)),
                Ok(false) => {}
                Err(error) => {
                    let mut message = format!("{name} — {error}");
                    for (name, store) in added {
                        if let Err(left) = update_store(store, certificate, der, false) {
                            message.push_str(&format!("\n{name} — {left}"));
                        }
                    }
                    return Err(message);
                }
            }
        }
        Ok(())
    }

    /// Windows and other tools print a fingerprint with separators.
    fn same_fingerprint(given: &str, fingerprint: &str) -> bool {
        given.replace([':', ' ', '-'], "").eq_ignore_ascii_case(fingerprint)
    }

    pub fn run() -> Result<(), String> {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        let (action, path, confirmed) = match args.as_slice() {
            [action, path] if action == "inspect" => ("inspect", path, None),
            [action, path, fingerprint] if action == "install" => {
                ("install", path, fingerprint.to_str())
            }
            [action, path, fingerprint] if action == "remove" => {
                ("remove", path, fingerprint.to_str())
            }
            _ => return Err(ui(USAGE, USAGE_ENGLISH).into()),
        };
        let mut der = Vec::new();
        File::open(path)
            .and_then(|file| file.take(LIMIT + 1).read_to_end(&mut der))
            .map_err(|error| ui(format!("証明書を読めません。{error}"), format!("Couldn't read the certificate. {error}")))?;
        if der.is_empty() || der.len() as u64 > LIMIT {
            return Err(ui("証明書ファイルの大きさが範囲外です。", "The certificate file is empty or too large.").into());
        }
        let context = unsafe {
            CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32)
        };
        if context.is_null() {
            return Err(ui("DER 形式の証明書を読み取れません。", "The file isn't a certificate in DER format.").into());
        }
        let certificate = Certificate(context);
        check_certificate(&certificate)?;
        let fingerprint = format!("{:X}", Sha256::digest(&der));
        println!("{} {}", ui("会社名", "Company"), subject(&certificate)?);
        println!("{} {fingerprint}", ui("SHA-256 指紋", "SHA-256 fingerprint"));
        if action == "inspect" {
            return Ok(());
        }
        if !confirmed.is_some_and(|value| same_fingerprint(value, &fingerprint)) {
            return Err(
                ui(
                    "管理者から別途受け取った SHA-256 指紋と照らし、確認した指紋を指定してください。",
                    "Compare with the SHA-256 fingerprint your administrator gave you separately, then pass the fingerprint you checked.",
                )
                .into(),
            );
        }

        let install = action == "install";
        if install && unsafe { CertVerifyTimeValidity(null(), (*certificate.0).pCertInfo) } != 0 {
            return Err(ui("証明書が有効期間内にありません。", "The certificate isn't within its validity period.").into());
        }
        let root = open_store("Root", install)?;
        let publisher = open_store("TrustedPublisher", install)?;
        // Establish publisher trust before adding the root, and revoke the root first.
        if install {
            let stores: Vec<_> = [("TrustedPublisher", publisher), ("Root", root)]
                .into_iter()
                .filter_map(|(name, store)| Some((name, store?)))
                .collect();
            install_everywhere(&stores, &certificate, &der)?;
            for (name, _) in &stores {
                println!("{name} {}", ui("登録済み", "registered"));
            }
        } else {
            for (name, store) in [("Root", root), ("TrustedPublisher", publisher)] {
                if let Some(store) = store {
                    update_store(&store, &certificate, &der, false).map_err(|error| format!("{name} — {error}"))?;
                }
                println!("{name} {}", ui("登録なし", "not registered"));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use rcgen::{CertificateParams, KeyPair};

        fn store_of(provider: windows_sys::core::PCSTR) -> Store {
            let handle = unsafe { CertOpenStore(provider, 0, 0, 0, null()) };
            assert!(!handle.is_null());
            Store(handle)
        }

        #[test]
        fn a_failed_registration_leaves_only_what_was_there_before() {
            let generated = CertificateParams::default().self_signed(&KeyPair::generate().unwrap()).unwrap();
            let der = generated.der().as_ref();
            let context = unsafe {
                CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32)
            };
            assert!(!context.is_null());
            let certificate = Certificate(context);
            let present = |store: &Store| {
                let entry = unsafe { CertEnumCertificatesInStore(store.0, null()) };
                !entry.is_null() && unsafe { CertFreeCertificateContext(entry) } != 0
            };
            for already_there in [false, true] {
                // Windows refuses to add to a collection that has no store in it.
                let stores = [("first", store_of(CERT_STORE_PROV_MEMORY)), ("second", store_of(CERT_STORE_PROV_COLLECTION))];
                if already_there {
                    update_store(&stores[0].1, &certificate, der, true).unwrap();
                }
                assert!(install_everywhere(&stores, &certificate, der).unwrap_err().starts_with("second"));
                assert_eq!(present(&stores[0].1), already_there);
            }
        }

        #[test]
        fn a_fingerprint_is_accepted_with_the_usual_separators() {
            for given in ["AB12CD", "ab12cd", "AB:12:CD", "ab 12 cd", "AB-12-CD"] {
                assert!(same_fingerprint(given, "AB12CD"), "{given}");
            }
            assert!(!same_fingerprint("AB12CE", "AB12CD"));
            assert!(!same_fingerprint("", "AB12CD"));
        }

        #[test]
        fn registration_and_removal_are_repeatable_in_a_windows_memory_store() {
            let generated = CertificateParams::default()
                .self_signed(&KeyPair::generate().unwrap())
                .unwrap();
            let der = generated.der().as_ref();
            let context = unsafe {
                CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32)
            };
            assert!(!context.is_null());
            let certificate = Certificate(context);
            let handle = unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, null()) };
            assert!(!handle.is_null());
            let store = Store(handle);

            update_store(&store, &certificate, der, true).unwrap();
            update_store(&store, &certificate, der, true).unwrap();
            let entry = unsafe { CertEnumCertificatesInStore(store.0, null()) };
            assert!(!entry.is_null());
            assert_eq!(
                unsafe {
                    slice::from_raw_parts((*entry).pbCertEncoded, (*entry).cbCertEncoded as usize)
                },
                der
            );
            assert!(unsafe { CertEnumCertificatesInStore(store.0, entry) }.is_null());

            update_store(&store, &certificate, der, false).unwrap();
            update_store(&store, &certificate, der, false).unwrap();
            assert!(unsafe { CertEnumCertificatesInStore(store.0, null()) }.is_null());
        }
    }
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    match windows::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("This tool runs on Windows. / この道具は Windows で使います。");
    std::process::ExitCode::FAILURE
}
