use super::{
    authorize_generation, card_error, code_signing_key, code_signing_public_key, expect_ok, field,
    get_object, sign_code_digest, slot_metadata, tlv, transmit, validate_pin, verify,
    with_selected_yubikey, CodeSigningKey, CODE_SIGNING_SLOT,
};
use jpki_card::CardError;
use rand::{rngs::OsRng, RngCore};
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    RemoteKeyPair, SignatureAlgorithm, PKCS_RSA_SHA256,
};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime};
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

const SIGNATURE_CERTIFICATE: [u8; 3] = [0x5f, 0xc1, 0x0a];

fn encode_piv_certificate(der: &[u8]) -> Result<Vec<u8>, CardError> {
    if der.is_empty() || der.len() > usize::from(u16::MAX) - 16 {
        return Err(card_error("PIV_CERTIFICATE_FORMAT"));
    }
    let mut data = tlv(0x70, der);
    // CertInfo is uncompressed. The LRC field has length zero.
    data.extend_from_slice(&[0x71, 0x01, 0x00, 0xfe, 0x00]);
    Ok(data)
}

fn decode_piv_certificate(data: &[u8]) -> Result<&[u8], CardError> {
    let der = field(data, 0x70)?;
    if der.is_empty() || field(data, 0x71)? != [0] || !field(data, 0xfe)?.is_empty() {
        return Err(card_error("PIV_CERTIFICATE_FORMAT"));
    }
    Ok(der)
}

fn public_key_der(key: &CodeSigningKey) -> Vec<u8> {
    yasna::construct_der(|writer| {
        writer.write_sequence(|sequence| {
            sequence.next().write_bigint_bytes(&key.modulus, true);
            sequence.next().write_bigint_bytes(&key.exponent, true);
        });
    })
}

fn company_on_certificate(der: &[u8], key: &CodeSigningKey) -> Result<String, CardError> {
    let mismatch = || card_error("PIV_CERTIFICATE_MISMATCH");
    let (remaining, certificate) = X509Certificate::from_der(der).map_err(|_| mismatch())?;
    if !remaining.is_empty()
        || certificate.public_key().subject_public_key.data.as_ref() != public_key_der(key)
        || certificate.subject() != certificate.issuer()
        || certificate.is_ca()
        || certificate.verify_signature(None).is_err()
    {
        return Err(mismatch());
    }
    let usage = certificate
        .extended_key_usage()
        .map_err(|_| mismatch())?
        .ok_or_else(mismatch)?
        .value;
    if !usage.code_signing
        || usage.any
        || usage.server_auth
        || usage.client_auth
        || usage.email_protection
        || usage.time_stamping
        || usage.ocsp_signing
        || !usage.other.is_empty()
    {
        return Err(mismatch());
    }
    let mut names = certificate.subject().iter_common_name();
    let name = names
        .next()
        .ok_or_else(mismatch)?
        .as_str()
        .map_err(|_| mismatch())?;
    if names.next().is_some() || validate_company_name(name)? != name {
        return Err(mismatch());
    }
    Ok(name.to_owned())
}

pub struct StoredCodeSigningCertificate {
    pub key_fingerprint: [u8; 32],
    pub company_name: String,
    pub der: Vec<u8>,
}

/// Reads public material from the selected card and checks it against the 9c key.
pub fn read_code_signing_certificate(
    serial: u32,
) -> Result<Option<StoredCodeSigningCertificate>, CardError> {
    with_selected_yubikey(serial, |channel| {
        let Some(data) = get_object(channel, &SIGNATURE_CERTIFICATE)? else {
            return Ok(None);
        };
        let metadata = slot_metadata(channel, CODE_SIGNING_SLOT)?
            .ok_or_else(|| card_error("PIV_SLOT_MISSING"))?;
        let key = code_signing_public_key(serial, &metadata)?;
        let der = decode_piv_certificate(&data)?.to_vec();
        let company_name = company_on_certificate(&der, &key)?;
        Ok(Some(StoredCodeSigningCertificate {
            key_fingerprint: *key.fingerprint(),
            company_name,
            der,
        }))
    })
}

/// Issues and saves the certificate on the same key. Retries reuse an existing
/// matching certificate and never replace an occupied certificate object.
pub fn provision_code_signing_certificate(
    company_name: &str,
    key: CodeSigningKey,
    pin: &str,
    mut confirm_protection: impl FnMut() -> Result<(), CardError>,
    mut management_key: impl FnMut() -> Result<Zeroizing<Vec<u8>>, CardError>,
) -> Result<Vec<u8>, CardError> {
    validate_pin(pin)?;
    let company_name = validate_company_name(company_name)?;
    let existing = |data: &[u8]| {
        let der = decode_piv_certificate(data)?;
        if company_on_certificate(der, &key)? != company_name {
            return Err(card_error("PIV_CERTIFICATE_MISMATCH"));
        }
        Ok(der.to_vec())
    };
    if let Some(stored) = with_selected_yubikey(key.serial, |channel| {
        code_signing_key(channel, key.serial, key.fingerprint())?;
        get_object(channel, &SIGNATURE_CERTIFICATE)
    })? {
        return existing(&stored);
    }
    let der =
        issue_code_signing_certificate(company_name, key.clone(), Zeroizing::new(pin.to_owned()))?;
    let object = encode_piv_certificate(&der)?;
    with_selected_yubikey(key.serial, |channel| {
        code_signing_key(channel, key.serial, key.fingerprint())?;
        if let Some(stored) = get_object(channel, &SIGNATURE_CERTIFICATE)? {
            return existing(&stored);
        }
        verify(channel, pin, true)?;
        authorize_generation(channel, &mut confirm_protection, &mut management_key)?;
        let mut request = tlv(0x5c, &SIGNATURE_CERTIFICATE);
        request.extend_from_slice(&tlv(0x53, &object));
        expect_ok(transmit(channel, 0xdb, 0x3f, 0xff, &request)?)?;
        let stored = get_object(channel, &SIGNATURE_CERTIFICATE)?
            .ok_or_else(|| card_error("PIV_CERTIFICATE_WRITE"))?;
        if decode_piv_certificate(&stored)? != der {
            return Err(card_error("PIV_CERTIFICATE_WRITE"));
        }
        Ok(der.clone())
    })
}

/// Validates the certificate name before the caller provisions a card slot.
pub fn validate_company_name(company_name: &str) -> Result<&str, CardError> {
    let company_name = company_name.trim();
    if company_name.is_empty()
        || company_name.chars().count() > 64
        || company_name.chars().any(char::is_control)
    {
        return Err(CardError::BadRequest("COMPANY_SIGNING_NAME"));
    }
    Ok(company_name)
}

fn certificate_params(
    company_name: &str,
    start: OffsetDateTime,
) -> Result<CertificateParams, CardError> {
    let company_name = validate_company_name(company_name)?;
    let year = start.year() + 10;
    let day = if (start.month(), start.day()) == (Month::February, 29) {
        28
    } else {
        start.day()
    };
    let end_date = Date::from_calendar_date(year, start.month(), day)
        .map_err(|_| card_error("COMPANY_SIGNING_VALIDITY"))?;
    let mut serial = [0; 16];
    OsRng
        .try_fill_bytes(&mut serial)
        .map_err(|_| card_error("COMPANY_SIGNING_RANDOM"))?;
    serial[0] = (serial[0] & 0x3f) | 0x40;

    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, company_name);
    params.not_before = start;
    params.not_after = PrimitiveDateTime::new(end_date, start.time()).assume_utc();
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    Ok(params)
}

struct CertificateSigner {
    key: CodeSigningKey,
    pin: Zeroizing<String>,
    public_key_der: Vec<u8>,
    error: Arc<Mutex<Option<CardError>>>,
}

impl RemoteKeyPair for CertificateSigner {
    fn public_key(&self) -> &[u8] {
        &self.public_key_der
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        match sign_code_digest(&self.key, &self.pin, &Sha256::digest(message).into()) {
            Ok(signature) => Ok(signature.to_vec()),
            Err(error) => {
                if let Ok(mut last_error) = self.error.lock() {
                    *last_error = Some(error);
                }
                Err(rcgen::Error::RemoteKeyError)
            }
        }
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_RSA_SHA256
    }
}

/// Issues a DER-encoded, self-signed certificate using the selected PIV key.
fn issue_code_signing_certificate(
    company_name: &str,
    key: CodeSigningKey,
    pin: Zeroizing<String>,
) -> Result<Vec<u8>, CardError> {
    validate_pin(&pin)?;
    let params = certificate_params(company_name, OffsetDateTime::now_utc())?;
    let public_key_der = public_key_der(&key);
    let error = Arc::new(Mutex::new(None));
    let signer = KeyPair::from_remote(Box::new(CertificateSigner {
        key,
        pin,
        public_key_der,
        error: Arc::clone(&error),
    }))
    .map_err(|_| card_error("COMPANY_SIGNING_CERTIFICATE"))?;
    params
        .self_signed(&signer)
        .map(|certificate| certificate.der().to_vec())
        .map_err(|_| {
            error
                .lock()
                .ok()
                .and_then(|mut last_error| last_error.take())
                .unwrap_or_else(|| card_error("COMPANY_SIGNING_CERTIFICATE"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn company_certificate_has_the_exact_usage_name_and_ten_year_expiry() {
        let start = Date::from_calendar_date(2028, Month::February, 29)
            .unwrap()
            .with_hms(12, 34, 56)
            .unwrap()
            .assume_utc();
        let signing_key = KeyPair::generate().unwrap();
        let certificate = certificate_params("検品株式会社", start)
            .unwrap()
            .self_signed(&signing_key)
            .unwrap();
        let (rest, certificate) = X509Certificate::from_der(certificate.der()).unwrap();

        assert!(rest.is_empty());
        certificate.verify_signature(None).unwrap();
        assert_eq!(certificate.subject(), certificate.issuer());
        assert_eq!(
            certificate
                .subject()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            "検品株式会社"
        );
        assert_eq!(
            certificate.validity().not_before.timestamp(),
            start.unix_timestamp()
        );
        let end = Date::from_calendar_date(2038, Month::February, 28)
            .unwrap()
            .with_time(start.time())
            .assume_utc();
        assert_eq!(
            certificate.validity().not_after.timestamp(),
            end.unix_timestamp()
        );
        assert_eq!(certificate.key_usage().unwrap().unwrap().value.flags, 1);
        assert!(!certificate.is_ca());
        assert_eq!(
            certificate.extended_key_usage().unwrap().unwrap().value,
            &x509_parser::extensions::ExtendedKeyUsage {
                any: false,
                server_auth: false,
                client_auth: false,
                code_signing: true,
                email_protection: false,
                time_stamping: false,
                ocsp_signing: false,
                other: Vec::new(),
            }
        );
    }

    #[test]
    fn piv_certificate_object_round_trips_a_real_certificate_and_rejects_unknown_encoding() {
        let key = KeyPair::generate().unwrap();
        let certificate = certificate_params("検品株式会社", OffsetDateTime::now_utc())
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let der = certificate.der().as_ref();
        assert!(der.len() > 255);
        let object = encode_piv_certificate(der).unwrap();
        assert_eq!(decode_piv_certificate(&object).unwrap(), der);
        assert!(decode_piv_certificate(&object[..object.len() - 1]).is_err());
        let mut compressed = super::super::tlv(0x70, der);
        compressed.extend_from_slice(&[0x71, 0x01, 0x01, 0xfe, 0x00]);
        assert!(decode_piv_certificate(&compressed).is_err());
        assert!(encode_piv_certificate(&[]).is_err());
    }

    #[test]
    fn company_certificate_rejects_empty_or_control_character_names() {
        let start = OffsetDateTime::UNIX_EPOCH;
        assert!(certificate_params("   ", start).is_err());
        assert!(certificate_params("会社\n別名", start).is_err());
    }
}
