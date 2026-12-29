//! JPKI user-authentication card operations shared by Key-Vault clients.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const CHALLENGE_PREFIX: &[u8] = b"key-vault-my-number-card-challenge-v1\0";
pub const MAX_MESSAGE_BYTES: usize = 512;
const JPKI_AID: [u8; 10] = [0xd3, 0x92, 0xf0, 0x00, 0x26, 0x01, 0x00, 0x00, 0x00, 0x01];
const EF_USER_AUTH_CERTIFICATE: u16 = 0x000a;
const EF_USER_AUTH_PIN: u16 = 0x0018;
const EF_USER_AUTH_KEY: u16 = 0x0017;
const SHA256_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const READ_CHUNK: u8 = 0xf0;
const MAX_CERTIFICATE_BYTES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardError {
    NoReader,
    NoCard,
    NotJpki,
    PinWrong(u8),
    PinLastAttempt,
    PinLocked,
    Unsupported,
    BadRequest(&'static str),
    Card(String),
}

impl CardError {
    pub fn code(&self) -> String {
        match self {
            Self::NoReader => "NO_READER".into(),
            Self::NoCard => "NO_CARD".into(),
            Self::NotJpki => "NOT_JPKI".into(),
            Self::PinWrong(tries) => format!("PIN_WRONG:{tries}"),
            Self::PinLastAttempt => "PIN_LAST_ATTEMPT".into(),
            Self::PinLocked => "PIN_LOCKED".into(),
            Self::Unsupported => "UNSUPPORTED".into(),
            Self::BadRequest(what) => format!("BAD_REQUEST:{what}"),
            Self::Card(status) => format!("CARD_ERROR:{status}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinStatus {
    Verified,
    Retries(u8),
    Locked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardScope {
    User,
    System,
}

fn status_word(sw1: u8, sw2: u8) -> String {
    format!("{sw1:02X}{sw2:02X}")
}

pub fn select_ap_apdu() -> Vec<u8> {
    let mut apdu = vec![0x00, 0xa4, 0x04, 0x0c, JPKI_AID.len() as u8];
    apdu.extend_from_slice(&JPKI_AID);
    apdu
}

pub fn select_ef_apdu(file: u16) -> Vec<u8> {
    let [high, low] = file.to_be_bytes();
    vec![0x00, 0xa4, 0x02, 0x0c, 0x02, high, low]
}

pub fn verify_pin_apdu(pin: &str) -> Result<Zeroizing<Vec<u8>>, CardError> {
    if pin.len() != 4 || !pin.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(CardError::BadRequest("PIN"));
    }
    let mut apdu = Zeroizing::new(vec![0x00, 0x20, 0x00, 0x80, 0x04]);
    apdu.extend_from_slice(pin.as_bytes());
    Ok(apdu)
}

pub fn pin_status_apdu() -> [u8; 4] {
    [0x00, 0x20, 0x00, 0x80]
}

pub fn read_binary_apdu(offset: u16, length: u8) -> Vec<u8> {
    let [high, low] = offset.to_be_bytes();
    vec![0x00, 0xb0, high, low, length]
}

pub fn sign_apdu(digest_info: &[u8]) -> Vec<u8> {
    let mut apdu = vec![0x80, 0x2a, 0x00, 0x80, digest_info.len() as u8];
    apdu.extend_from_slice(digest_info);
    apdu.push(0x00);
    apdu
}

pub fn digest_info_for(message: &[u8]) -> Result<Vec<u8>, CardError> {
    if message.len() <= CHALLENGE_PREFIX.len()
        || message.len() > MAX_MESSAGE_BYTES
        || !message.starts_with(CHALLENGE_PREFIX)
    {
        return Err(CardError::BadRequest("MESSAGE"));
    }
    let mut value = SHA256_DIGEST_INFO_PREFIX.to_vec();
    value.extend_from_slice(&Sha256::digest(message));
    Ok(value)
}

pub fn pin_status_from_verify(sw1: u8, sw2: u8) -> Result<PinStatus, CardError> {
    match (sw1, sw2) {
        (0x90, 0x00) => Ok(PinStatus::Verified),
        (0x63, 0xc0) | (0x69, 0x83) | (0x69, 0x84) => Ok(PinStatus::Locked),
        (0x63, tries) if tries & 0xf0 == 0xc0 => Ok(PinStatus::Retries(tries & 0x0f)),
        _ => Err(CardError::Card(status_word(sw1, sw2))),
    }
}

pub fn pin_result(sw1: u8, sw2: u8) -> Result<(), CardError> {
    match pin_status_from_verify(sw1, sw2)? {
        PinStatus::Verified => Ok(()),
        PinStatus::Retries(tries) => Err(CardError::PinWrong(tries)),
        PinStatus::Locked => Err(CardError::PinLocked),
    }
}

pub fn der_total_length(header: &[u8]) -> Option<usize> {
    if header.len() < 2 || header[0] != 0x30 {
        return None;
    }
    match header[1] {
        length @ 0x00..=0x7f => Some(2 + length as usize),
        0x81 if header.len() >= 3 => Some(3 + header[2] as usize),
        0x82 if header.len() >= 4 => Some(4 + ((header[2] as usize) << 8 | header[3] as usize)),
        _ => None,
    }
}

pub trait CardChannel {
    fn transmit(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u8, u8), CardError>;
}

pub fn exchange(
    channel: &mut dyn CardChannel,
    apdu: &[u8],
) -> Result<(Vec<u8>, u8, u8), CardError> {
    let (mut data, mut sw1, mut sw2) = channel.transmit(apdu)?;
    if sw1 == 0x6c {
        let mut again = Zeroizing::new(apdu.to_vec());
        if let Some(last) = again.last_mut() {
            *last = sw2;
        }
        (data, sw1, sw2) = channel.transmit(&again)?;
    }
    let mut rounds = 0;
    while sw1 == 0x61 && rounds < 16 {
        let (more, next1, next2) = channel.transmit(&[0x00, 0xc0, 0x00, 0x00, sw2])?;
        data.extend_from_slice(&more);
        (sw1, sw2) = (next1, next2);
        rounds += 1;
    }
    Ok((data, sw1, sw2))
}

fn expect_ok(channel: &mut dyn CardChannel, apdu: &[u8]) -> Result<Vec<u8>, CardError> {
    let (data, sw1, sw2) = exchange(channel, apdu)?;
    if (sw1, sw2) != (0x90, 0x00) {
        return Err(CardError::Card(status_word(sw1, sw2)));
    }
    Ok(data)
}

fn select_jpki(channel: &mut dyn CardChannel) -> Result<(), CardError> {
    let (_, sw1, sw2) = exchange(channel, &select_ap_apdu())?;
    match (sw1, sw2) {
        (0x90, 0x00) => Ok(()),
        (0x6a, 0x82) | (0x6a, 0x81) => Err(CardError::NotJpki),
        _ => Err(CardError::Card(status_word(sw1, sw2))),
    }
}

pub fn read_certificate(channel: &mut dyn CardChannel) -> Result<Vec<u8>, CardError> {
    select_jpki(channel)?;
    expect_ok(channel, &select_ef_apdu(EF_USER_AUTH_CERTIFICATE))?;
    let header = expect_ok(channel, &read_binary_apdu(0, 4))?;
    let total = der_total_length(&header).ok_or_else(|| CardError::Card("CERT".into()))?;
    if total > MAX_CERTIFICATE_BYTES {
        return Err(CardError::Card("CERT".into()));
    }
    let mut certificate = Vec::with_capacity(total);
    while certificate.len() < total {
        let length = (total - certificate.len()).min(READ_CHUNK as usize) as u8;
        let chunk = expect_ok(channel, &read_binary_apdu(certificate.len() as u16, length))?;
        if chunk.is_empty() {
            return Err(CardError::Card("CERT".into()));
        }
        certificate.extend_from_slice(&chunk);
    }
    certificate.truncate(total);
    Ok(certificate)
}

pub fn query_pin_status(channel: &mut dyn CardChannel) -> Result<PinStatus, CardError> {
    select_jpki(channel)?;
    expect_ok(channel, &select_ef_apdu(EF_USER_AUTH_PIN))?;
    let (_, sw1, sw2) = exchange(channel, &pin_status_apdu())?;
    pin_status_from_verify(sw1, sw2)
}

pub fn sign_challenge(
    channel: &mut dyn CardChannel,
    message: &[u8],
    pin: &str,
) -> Result<(Vec<u8>, Vec<u8>), CardError> {
    let digest_info = digest_info_for(message)?;
    let verify = verify_pin_apdu(pin)?;
    let certificate = read_certificate(channel)?;
    expect_ok(channel, &select_ef_apdu(EF_USER_AUTH_PIN))?;
    let (_, sw1, sw2) = exchange(channel, &verify)?;
    pin_result(sw1, sw2)?;
    expect_ok(channel, &select_ef_apdu(EF_USER_AUTH_KEY))?;
    let signature = expect_ok(channel, &sign_apdu(&digest_info))?;
    if signature.len() != 256 {
        return Err(CardError::Card("SIGNATURE".into()));
    }
    Ok((signature, certificate))
}

#[cfg(windows)]
mod winscard {
    use super::{CardChannel, CardError, CardScope};
    use windows_sys::Win32::Security::Credentials::{
        SCardBeginTransaction, SCardConnectW, SCardDisconnect, SCardEndTransaction,
        SCardEstablishContext, SCardListReadersW, SCardReleaseContext, SCardTransmit,
        SCARD_IO_REQUEST, SCARD_LEAVE_CARD, SCARD_PROTOCOL_T0, SCARD_PROTOCOL_T1,
        SCARD_SCOPE_SYSTEM, SCARD_SCOPE_USER, SCARD_SHARE_SHARED,
    };

    const SCARD_RESET_CARD: u32 = 1;
    fn scard_error(result: i32) -> CardError {
        match result as u32 {
            0x8010_002e | 0x8010_001d | 0x8010_001e => CardError::NoReader,
            0x8010_000c | 0x8010_0069 | 0x8010_0067 | 0x8010_0066 => CardError::NoCard,
            other => CardError::Card(format!("{other:08X}")),
        }
    }
    struct Context(usize);
    impl Drop for Context {
        fn drop(&mut self) {
            unsafe { SCardReleaseContext(self.0) };
        }
    }
    struct Card {
        handle: usize,
        protocol: u32,
    }
    impl Drop for Card {
        fn drop(&mut self) {
            unsafe {
                SCardEndTransaction(self.handle, SCARD_LEAVE_CARD);
                SCardDisconnect(self.handle, SCARD_RESET_CARD);
            }
        }
    }
    impl CardChannel for Card {
        fn transmit(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u8, u8), CardError> {
            let request = SCARD_IO_REQUEST {
                dwProtocol: self.protocol,
                cbPciLength: std::mem::size_of::<SCARD_IO_REQUEST>() as u32,
            };
            let mut buffer = vec![0u8; 258];
            let mut length = buffer.len() as u32;
            let result = unsafe {
                SCardTransmit(
                    self.handle,
                    &request,
                    apdu.as_ptr(),
                    apdu.len() as u32,
                    std::ptr::null_mut(),
                    buffer.as_mut_ptr(),
                    &mut length,
                )
            };
            if result != 0 {
                return Err(scard_error(result));
            }
            if length < 2 {
                return Err(CardError::Card("SHORT".into()));
            }
            buffer.truncate(length as usize);
            let sw2 = buffer.pop().unwrap_or(0);
            let sw1 = buffer.pop().unwrap_or(0);
            Ok((buffer, sw1, sw2))
        }
    }
    fn readers(context: usize) -> Result<Vec<Vec<u16>>, CardError> {
        let mut length = 0u32;
        let result = unsafe {
            SCardListReadersW(context, std::ptr::null(), std::ptr::null_mut(), &mut length)
        };
        if result != 0 {
            return Err(scard_error(result));
        }
        let mut names = vec![0u16; length as usize];
        let result = unsafe {
            SCardListReadersW(context, std::ptr::null(), names.as_mut_ptr(), &mut length)
        };
        if result != 0 {
            return Err(scard_error(result));
        }
        let values = names
            .split(|unit| *unit == 0)
            .filter(|name| !name.is_empty())
            .map(|name| name.iter().copied().chain(std::iter::once(0)).collect())
            .collect::<Vec<_>>();
        if values.is_empty() {
            Err(CardError::NoReader)
        } else {
            Ok(values)
        }
    }
    pub(super) fn with_card<T>(
        scope: CardScope,
        absent: CardError,
        mut work: impl FnMut(&mut dyn CardChannel) -> Option<Result<T, CardError>>,
    ) -> Result<T, CardError> {
        let scope = if scope == CardScope::System {
            SCARD_SCOPE_SYSTEM
        } else {
            SCARD_SCOPE_USER
        };
        let mut handle = 0usize;
        let result = unsafe {
            SCardEstablishContext(scope, std::ptr::null(), std::ptr::null(), &mut handle)
        };
        if result != 0 {
            return Err(scard_error(result));
        }
        let context = Context(handle);
        let mut last = CardError::NoCard;
        for reader in readers(context.0)? {
            let mut card = 0usize;
            let mut protocol = 0u32;
            let result = unsafe {
                SCardConnectW(
                    context.0,
                    reader.as_ptr(),
                    SCARD_SHARE_SHARED,
                    SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
                    &mut card,
                    &mut protocol,
                )
            };
            if result != 0 {
                last = scard_error(result);
                continue;
            }
            let result = unsafe { SCardBeginTransaction(card) };
            if result != 0 {
                unsafe { SCardDisconnect(card, SCARD_LEAVE_CARD) };
                last = scard_error(result);
                continue;
            }
            let mut connected = Card {
                handle: card,
                protocol,
            };
            let outcome = work(&mut connected);
            drop(connected);
            match outcome {
                None => last = absent.clone(),
                Some(result) => return result,
            }
        }
        Err(last)
    }
}

pub fn with_jpki_card<T>(
    scope: CardScope,
    mut work: impl FnMut(&mut dyn CardChannel) -> Result<T, CardError>,
) -> Result<T, CardError> {
    with_card(scope, CardError::NotJpki, |channel| match work(channel) {
        Err(CardError::NotJpki) => None,
        result => Some(result),
    })
}

/// Holds a PC/SC transaction during the callback. Return None to scan the next reader.
#[cfg(windows)]
pub fn with_card<T>(
    scope: CardScope,
    absent: CardError,
    work: impl FnMut(&mut dyn CardChannel) -> Option<Result<T, CardError>>,
) -> Result<T, CardError> {
    winscard::with_card(scope, absent, work)
}

#[cfg(not(windows))]
pub fn with_card<T>(
    _scope: CardScope,
    _absent: CardError,
    _work: impl FnMut(&mut dyn CardChannel) -> Option<Result<T, CardError>>,
) -> Result<T, CardError> {
    Err(CardError::Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    #[test]
    fn constructs_jpki_commands() {
        assert_eq!(hex(&select_ap_apdu()), "00a4040c0ad392f000260100000001");
        assert_eq!(hex(&select_ef_apdu(0x000a)), "00a4020c02000a");
        assert_eq!(hex(&verify_pin_apdu("1234").unwrap()), "002000800431323334");
    }
    #[test]
    fn challenge_is_limited_to_key_vault_namespace() {
        let mut challenge = CHALLENGE_PREFIX.to_vec();
        challenge.extend_from_slice(b"windows-logon-v1\0S-1-5-21\0salt");
        assert_eq!(digest_info_for(&challenge).unwrap().len(), 51);
        assert_eq!(
            digest_info_for(b"another service"),
            Err(CardError::BadRequest("MESSAGE"))
        );
    }
    #[test]
    fn reports_pin_retries_without_spending_one() {
        assert_eq!(
            pin_status_from_verify(0x63, 0xc2),
            Ok(PinStatus::Retries(2))
        );
        assert_eq!(
            pin_status_from_verify(0x63, 0xc1),
            Ok(PinStatus::Retries(1))
        );
        assert_eq!(pin_status_from_verify(0x63, 0xc0), Ok(PinStatus::Locked));
    }
}
