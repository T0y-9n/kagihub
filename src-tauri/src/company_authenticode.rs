use std::{
    ffi::c_void,
    mem::size_of,
    os::windows::ffi::OsStrExt,
    os::windows::io::AsRawHandle,
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Security::Cryptography::*,
    Security::WinTrust::*,
    System::Memory::{LocalAlloc, LMEM_FIXED},
};

struct SigningCertificate(*mut CERT_CONTEXT);
impl Drop for SigningCertificate {
    fn drop(&mut self) {
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

struct SigningStore(HCERTSTORE);
impl Drop for SigningStore {
    fn drop(&mut self) {
        unsafe { CertCloseStore(self.0, 0) };
    }
}

struct DigestSigner<'a> {
    sign: &'a dyn Fn(&[u8; 32]) -> Result<Vec<u8>, String>,
    error: Option<String>,
}

unsafe extern "system" fn sign_callback(
    _certificate: *const CERT_CONTEXT,
    metadata: *const CRYPT_INTEGER_BLOB,
    algorithm: ALG_ID,
    digest: *const u8,
    digest_length: u32,
    signature: *mut CRYPT_INTEGER_BLOB,
) -> i32 {
    const INVALID_ARGUMENT: i32 = 0x80070057_u32 as i32;
    const FAILED: i32 = 0x80004005_u32 as i32;
    const OUT_OF_MEMORY: i32 = 0x8007000e_u32 as i32;
    if algorithm != CALG_SHA_256 || digest_length != 32 || digest.is_null() || signature.is_null() {
        return INVALID_ARGUMENT;
    }
    let Some(metadata) = (unsafe { metadata.as_ref() }) else {
        return INVALID_ARGUMENT;
    };
    if metadata.cbData as usize != size_of::<*mut DigestSigner<'_>>() || metadata.pbData.is_null() {
        return INVALID_ARGUMENT;
    }
    // The opaque blob contains a pointer owned by the synchronous SignerSignEx3 call.
    let state = unsafe {
        metadata
            .pbData
            .cast::<*mut DigestSigner<'_>>()
            .read_unaligned()
    };
    let Some(state) = (unsafe { state.as_mut() }) else {
        return INVALID_ARGUMENT;
    };
    let digest = unsafe { &*digest.cast::<[u8; 32]>() };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (state.sign)(digest)));
    let bytes = match result {
        Ok(Ok(bytes)) if bytes.len() == 256 => bytes,
        Ok(Err(error)) => {
            state.error = Some(error);
            return FAILED;
        }
        _ => return FAILED,
    };
    // Windows releases the digest buffer, which must use the local allocator.
    let memory = unsafe { LocalAlloc(LMEM_FIXED, bytes.len()) };
    if memory.is_null() {
        return OUT_OF_MEMORY;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), memory.cast::<u8>(), bytes.len());
        (*signature).pbData = memory.cast();
        (*signature).cbData = bytes.len() as u32;
    }
    0
}

/// Signs an isolated setup copy with a certificate and a SHA-256 RSA signer.
pub(crate) fn sign_setup(
    path: &Path,
    setup: &std::fs::File,
    der: &[u8],
    timestamp_url: Option<&str>,
    sign: &dyn Fn(&[u8; 32]) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    let encoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    let der_length = u32::try_from(der.len()).map_err(|_| "COMPANY_SIGNING_CERTIFICATE")?;
    let certificate = SigningCertificate(unsafe {
        CertCreateCertificateContext(encoding, der.as_ptr(), der_length)
    });
    if certificate.0.is_null() {
        return Err("COMPANY_SIGNING_CERTIFICATE".into());
    }
    let store = SigningStore(unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, null()) });
    if store.0.is_null()
        || unsafe {
            CertAddCertificateContextToStore(
                store.0,
                certificate.0,
                CERT_STORE_ADD_ALWAYS,
                null_mut(),
            )
        } == 0
    {
        return Err("COMPANY_SIGNING_CERTIFICATE_STORE".into());
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut file = SIGNER_FILE_INFO {
        cbSize: size_of::<SIGNER_FILE_INFO>() as u32,
        pwszFileName: wide.as_ptr(),
        hFile: setup.as_raw_handle(),
    };
    let mut index = 0;
    let subject = SIGNER_SUBJECT_INFO {
        cbSize: size_of::<SIGNER_SUBJECT_INFO>() as u32,
        pdwIndex: &mut index,
        dwSubjectChoice: SIGNER_SUBJECT_FILE,
        Anonymous: SIGNER_SUBJECT_INFO_0 {
            pSignerFileInfo: &mut file,
        },
    };
    let mut store_info = SIGNER_CERT_STORE_INFO {
        cbSize: size_of::<SIGNER_CERT_STORE_INFO>() as u32,
        pSigningCert: certificate.0,
        dwCertPolicy: SIGNER_CERT_POLICY_STORE,
        hCertStore: store.0,
    };
    let signer_certificate = SIGNER_CERT {
        cbSize: size_of::<SIGNER_CERT>() as u32,
        dwCertChoice: SIGNER_CERT_STORE,
        Anonymous: SIGNER_CERT_0 {
            pCertStoreInfo: &mut store_info,
        },
        hwnd: null_mut(),
    };
    let signature = SIGNER_SIGNATURE_INFO {
        cbSize: size_of::<SIGNER_SIGNATURE_INFO>() as u32,
        algidHash: CALG_SHA_256,
        dwAttrChoice: SIGNER_NO_ATTR,
        ..Default::default()
    };
    let mut state = DigestSigner { sign, error: None };
    let mut state_ptr = std::ptr::from_mut(&mut state);
    let mut metadata = CRYPT_INTEGER_BLOB {
        cbData: size_of_val(&state_ptr) as u32,
        pbData: std::ptr::from_mut(&mut state_ptr).cast(),
    };
    let digest_sign = SIGNER_DIGEST_SIGN_INFO_V1 {
        cbSize: size_of::<SIGNER_DIGEST_SIGN_INFO_V1>() as u32,
        pfnAuthenticodeDigestSign: Some(sign_callback),
        pMetadataBlob: &mut metadata,
    };
    let timestamp: Option<Vec<u16>> =
        timestamp_url.map(|url| url.encode_utf16().chain([0]).collect());
    let (timestamp_flags, timestamp_oid, timestamp_ptr) =
        timestamp.as_ref().map_or((0, null(), null()), |url| {
            (SIGNER_TIMESTAMP_RFC3161, szOID_NIST_sha256, url.as_ptr())
        });
    let mut context = null_mut();
    let result = unsafe {
        let result = SignerSignEx3(
            SPC_DIGEST_SIGN_FLAG,
            &subject,
            &signer_certificate,
            &signature,
            null(),
            timestamp_flags,
            timestamp_oid,
            timestamp_ptr,
            null(),
            null::<c_void>(),
            &mut context,
            null(),
            std::ptr::from_ref(&digest_sign).cast(),
            null(),
        );
        if !context.is_null() {
            SignerFreeSignerContext(context);
        }
        result
    };
    if result < 0 {
        return Err(state
            .error
            .unwrap_or_else(|| format!("COMPANY_SIGNING_WINDOWS:{result:08X}")));
    }
    Ok(())
}

/// Validates the newly written signature against the card certificate. The signing
/// PC need not have imported that self-signed certificate into its trust stores.
pub(crate) fn verify_own_signature(
    path: &Path,
    file: &std::fs::File,
    expected_der: &[u8],
) -> Result<(), String> {
    verify_signature(path, file, Some(expected_der))
}

pub(crate) fn verify_trusted_company_signature(
    path: &Path,
    file: &std::fs::File,
) -> Result<(), String> {
    verify_signature(path, file, None)
}

fn verify_signature(
    path: &Path,
    file: &std::fs::File,
    own_certificate: Option<&[u8]>,
) -> Result<(), String> {
    use windows_sys::Win32::Foundation::CERT_E_UNTRUSTEDROOT;

    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        hFile: file.as_raw_handle(),
        pgKnownSubject: null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let matches = unsafe {
        let status = WinVerifyTrust(
            null_mut(),
            &mut action,
            std::ptr::from_mut(&mut data).cast(),
        );
        let matches = if (status == 0
            || (own_certificate.is_some() && status == CERT_E_UNTRUSTEDROOT))
            && !data.hWVTStateData.is_null()
        {
            let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
            let signer = if provider.is_null() {
                null_mut()
            } else {
                WTHelperGetProvSignerFromChain(provider, 0, 0, 0)
            };
            let leaf = if signer.is_null() {
                null_mut()
            } else {
                WTHelperGetProvCertFromChain(signer, 0)
            };
            leaf.as_ref()
                .and_then(|leaf| leaf.pCert.as_ref())
                .filter(|cert| !cert.pbCertEncoded.is_null())
                .is_some_and(|cert| match own_certificate {
                    Some(expected) => certificate_matches(cert, expected),
                    None => {
                        in_machine_store(cert, "TrustedPublisher") && in_machine_store(cert, "Root")
                    }
                })
        } else {
            false
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(
            null_mut(),
            &mut action,
            std::ptr::from_mut(&mut data).cast(),
        );
        matches
    };
    if !matches {
        return Err("署名したセットアップの証明書または署名を確認できません".into());
    }
    Ok(())
}

fn certificate_matches(cert: &CERT_CONTEXT, expected: &[u8]) -> bool {
    !cert.pbCertEncoded.is_null()
        && cert.cbCertEncoded as usize == expected.len()
        && unsafe { std::slice::from_raw_parts(cert.pbCertEncoded, expected.len()) } == expected
}

fn in_machine_store(cert: &CERT_CONTEXT, name: &str) -> bool {
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let store = SigningStore(unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE
                | CERT_STORE_OPEN_EXISTING_FLAG
                | CERT_STORE_READONLY_FLAG,
            wide.as_ptr().cast(),
        )
    });
    if store.0.is_null() {
        return false;
    }
    let Some(der) = (!cert.pbCertEncoded.is_null()).then(|| unsafe {
        std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize)
    }) else {
        return false;
    };
    let mut existing = null_mut();
    loop {
        existing = unsafe { CertEnumCertificatesInStore(store.0, existing) };
        let Some(candidate) = (unsafe { existing.as_ref() }) else {
            return false;
        };
        if certificate_matches(candidate, der) {
            unsafe { CertFreeCertificateContext(existing) };
            return true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        os::windows::fs::OpenOptionsExt,
        process::{Command, Stdio},
    };

    fn openssl_output(command: &mut Command, input: &[u8]) -> Vec<u8> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "OpenSSL failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    #[test]
    #[ignore = "requires an actual NSIS installer and OpenSSL"]
    fn windows_signer_embeds_rsa_signature_in_real_nsis_image() {
        let temporary = tempfile::tempdir().unwrap();
        let image = temporary.path().join("setup.exe");
        let digest_path = temporary.path().join("digest.bin");
        let unsigned = std::env::var_os("KEY_VAULT_AUTHENTICODE_TEST_SETUP").unwrap();
        std::fs::copy(unsigned, &image).unwrap();
        let openssl = std::env::var_os("KEY_VAULT_TEST_OPENSSL").unwrap();
        let key = temporary.path().join("signing.key");
        let certificate = openssl_output(
            Command::new(&openssl)
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "2",
                    "-subj",
                    "/CN=KeyVault-Offline-QA",
                    "-addext",
                    "extendedKeyUsage=codeSigning",
                    "-addext",
                    "keyUsage=digitalSignature",
                    "-addext",
                    "basicConstraints=critical,CA:FALSE",
                    "-outform",
                    "DER",
                    "-keyout",
                ])
                .arg(&key),
            &[],
        );
        let file = std::fs::File::options()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&image)
            .unwrap();
        sign_setup(&image, &file, &certificate, None, &|digest| {
            std::fs::write(&digest_path, digest).map_err(|error| error.to_string())?;
            Ok(openssl_output(
                Command::new(&openssl)
                    .args(["pkeyutl", "-sign", "-inkey"])
                    .arg(&key)
                    .args(["-pkeyopt", "digest:sha256", "-in"])
                    .arg(&digest_path),
                &[],
            ))
        })
        .unwrap();
        drop(file);
        let file = std::fs::File::open(&image).unwrap();
        verify_own_signature(&image, &file, &certificate).unwrap();
        let fixture =
            std::path::PathBuf::from(std::env::var_os("KEY_VAULT_COMPANY_MANIFEST_TEST").unwrap());
        let other = std::fs::read(fixture.join("authenticode.cer")).unwrap();
        assert!(verify_own_signature(&image, &file, &other).is_err());
    }
}
