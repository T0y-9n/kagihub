use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use jpki_card::{CardChannel, CardError, CardScope};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::ops::Range;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(feature = "certificate")]
mod certificate;
#[cfg(feature = "certificate")]
pub use certificate::{
    provision_code_signing_certificate, read_code_signing_certificate, validate_company_name,
};

const LOGON_SLOT: u8 = 0x95;
const CODE_SIGNING_SLOT: u8 = 0x9c;
const RSA_2048: u8 = 0x07;
const PIV_PIN: u8 = 0x80;
const MANAGEMENT_SLOT: u8 = 0x9b;
const PIN_ALWAYS: u8 = 0x03;
const PIVMAN_OBJECT: [u8; 3] = [0x5f, 0xff, 0x00];
const PROTECTED_OBJECT: [u8; 3] = [0x5f, 0xc1, 0x09];
const PROTECTED_FLAG: u8 = 0x02;
const SELECT_PIV: [u8; 11] = [0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8, 0];
const FACTORY_MANAGEMENT_KEY: [u8; 24] = [
    1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
];

fn card_error(code: &str) -> CardError {
    CardError::Card(code.into())
}

fn with_piv<T>(
    scope: CardScope,
    mut work: impl FnMut(&mut dyn CardChannel) -> Option<Result<T, CardError>>,
) -> Result<T, CardError> {
    jpki_card::with_card(
        scope,
        card_error("PIV_NOT_MATCHED"),
        |channel| match jpki_card::exchange(channel, &SELECT_PIV) {
            Ok((_, 0x90, 0)) => work(channel),
            _ => None,
        },
    )
}

fn transmit(
    channel: &mut dyn CardChannel,
    instruction: u8,
    algorithm: u8,
    slot: u8,
    data: &[u8],
) -> Result<(Vec<u8>, u8, u8), CardError> {
    let mut chunks = data.chunks(255).peekable();
    while let Some(chunk) = chunks.next() {
        let more = chunks.peek().is_some();
        let cla = if more { 0x10 } else { 0 };
        let mut apdu = Zeroizing::new(vec![cla, instruction, algorithm, slot, chunk.len() as u8]);
        apdu.extend_from_slice(chunk);
        if !more {
            apdu.push(0);
            return jpki_card::exchange(channel, &apdu);
        }
        expect_ok(channel.transmit(&apdu)?)?;
    }
    jpki_card::exchange(channel, &[0, instruction, algorithm, slot, 0])
}

fn expect_ok((data, sw1, sw2): (Vec<u8>, u8, u8)) -> Result<Vec<u8>, CardError> {
    if (sw1, sw2) == (0x90, 0) {
        Ok(data)
    } else {
        Err(CardError::Card(format!("{sw1:02X}{sw2:02X}")))
    }
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut result = vec![tag];
    match value.len() {
        0..=127 => result.push(value.len() as u8),
        128..=255 => result.extend_from_slice(&[0x81, value.len() as u8]),
        _ => result.extend_from_slice(&[0x82, (value.len() >> 8) as u8, value.len() as u8]),
    }
    result.extend_from_slice(value);
    result
}

fn field_range(bytes: &[u8], tag: u8) -> Result<Option<Range<usize>>, CardError> {
    let bad_response = || card_error("PIV_METADATA_FORMAT");
    let mut found = None;
    let mut data = bytes;
    while !data.is_empty() {
        let (current, rest) = data.split_first().ok_or_else(bad_response)?;
        let (&length, rest) = rest.split_first().ok_or_else(bad_response)?;
        let (size, content) = match length {
            0..=127 => (usize::from(length), rest),
            0x81 if !rest.is_empty() => (usize::from(rest[0]), &rest[1..]),
            0x82 if rest.len() >= 2 => (
                usize::from(u16::from_be_bytes([rest[0], rest[1]])),
                &rest[2..],
            ),
            _ => return Err(bad_response()),
        };
        let (value, remaining) = content.split_at_checked(size).ok_or_else(bad_response)?;
        if *current == tag {
            let start = bytes.len() - content.len();
            if found.replace(start..start + value.len()).is_some() {
                return Err(bad_response());
            }
        }
        data = remaining;
    }
    Ok(found)
}

fn field(data: &[u8], tag: u8) -> Result<&[u8], CardError> {
    field_range(data, tag)?
        .map(|range| &data[range])
        .ok_or_else(|| card_error("PIV_METADATA_FORMAT"))
}

fn slot_metadata(channel: &mut dyn CardChannel, slot: u8) -> Result<Option<Vec<u8>>, CardError> {
    let response = transmit(channel, 0xf7, 0, slot, &[])?;
    match response {
        (_, 0x6a, 0x88) => Ok(None),
        other => expect_ok(other).map(Some),
    }
}

fn fingerprint(metadata: &[u8]) -> Result<[u8; 32], CardError> {
    if field(metadata, 1)? != [RSA_2048]
        || field(metadata, 2)?.first() != Some(&PIN_ALWAYS)
        || field(metadata, 3)? != [1]
    {
        return Err(card_error("PIV_SLOT_NOT_OURS"));
    }
    let key = field(metadata, 4)?;
    if field(key, 0x81)?.len() != 256 || field(key, 0x82)?.is_empty() {
        return Err(card_error("PIV_METADATA_FORMAT"));
    }
    Ok(Sha256::digest(key).into())
}

/// Reads the slot and PIN metadata without attempting PIN verification.
pub fn probe(scope: CardScope) -> Result<bool, CardError> {
    with_piv(scope, |channel| {
        Some((|| {
            let slot = slot_metadata(channel, LOGON_SLOT)?;
            if let Some(metadata) = &slot {
                let key = field(&metadata, 4)?;
                if key.is_empty() {
                    return Err(card_error("PIV_METADATA_FORMAT"));
                }
            }
            pin_metadata(channel)?;
            management_metadata(channel)?;
            Ok(slot.is_some())
        })())
    })
}

fn pin_metadata(channel: &mut dyn CardChannel) -> Result<(bool, u8), CardError> {
    let metadata = expect_ok(transmit(channel, 0xf7, 0, PIV_PIN, &[])?)?;
    match (field(&metadata, 5)?, field(&metadata, 6)?) {
        ([factory @ (0 | 1)], [total, remaining]) if remaining <= total => {
            Ok((*factory == 1, *remaining))
        }
        _ => Err(card_error("PIV_METADATA_FORMAT")),
    }
}

pub fn validate_pin(pin: &str) -> Result<(), CardError> {
    if (6..=8).contains(&pin.chars().count()) && pin.len() <= 8 && !pin.contains('\0') {
        Ok(())
    } else {
        Err(CardError::BadRequest("PIV_PIN"))
    }
}

/// Never spends the last try: a wrong PIN there would block the key.
fn tries_left(remaining: u8) -> Result<(), CardError> {
    match remaining {
        0 => Err(CardError::PinLocked),
        1 => Err(CardError::PinLastAttempt),
        _ => Ok(()),
    }
}

fn verify(channel: &mut dyn CardChannel, pin: &str, enrolling: bool) -> Result<(), CardError> {
    validate_pin(pin)?;
    let (factory, remaining) = pin_metadata(channel)?;
    if enrolling && (factory || pin == "123456") {
        return Err(card_error("PIV_FACTORY_PIN"));
    }
    tries_left(remaining)?;
    let mut apdu = Zeroizing::new([0xff; 13]);
    apdu[..5].copy_from_slice(&[0, 0x20, 0, PIV_PIN, 8]);
    apdu[5..5 + pin.len()].copy_from_slice(pin.as_bytes());
    let (_, sw1, sw2) = channel.transmit(&*apdu)?;
    jpki_card::pin_result(sw1, sw2)
}

pub fn signature_block(challenge: &[u8]) -> Result<[u8; 256], CardError> {
    Ok(rsa_signature_block(&jpki_card::digest_info_for(challenge)?))
}

fn rsa_signature_block(digest_info: &[u8]) -> [u8; 256] {
    let mut block = [0xff; 256];
    block[..2].copy_from_slice(&[0, 1]);
    let start = block.len() - digest_info.len();
    block[start - 1] = 0;
    block[start..].copy_from_slice(digest_info);
    block
}

fn sign(
    channel: &mut dyn CardChannel,
    slot: u8,
    block: &[u8; 256],
) -> Result<Zeroizing<Vec<u8>>, CardError> {
    let mut request = tlv(0x82, &[]);
    request.extend_from_slice(&tlv(0x81, block));
    let response = Zeroizing::new(expect_ok(transmit(
        channel,
        0x87,
        RSA_2048,
        slot,
        &tlv(0x7c, &request),
    )?)?);
    let signature = field(field(&response, 0x7c)?, 0x82)?;
    if signature.len() != 256 {
        return Err(card_error("PIV_SIGNATURE_SIZE"));
    }
    Ok(Zeroizing::new(signature.to_vec()))
}

pub fn sign_registered(
    challenge: &[u8],
    pin: &str,
    expected: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, CardError> {
    validate_pin(pin)?;
    let block = signature_block(challenge)?;
    with_piv(CardScope::System, |channel| {
        let metadata = match slot_metadata(channel, LOGON_SLOT) {
            Ok(Some(metadata)) => metadata,
            Ok(None) => return None,
            Err(error) => return Some(Err(error)),
        };
        if fingerprint(&metadata).ok().as_ref() != Some(expected) {
            return None;
        }
        Some(verify(channel, pin, false).and_then(|()| sign(channel, LOGON_SLOT, &block)))
    })
}

pub fn enroll(
    challenge: &[u8],
    pin: &str,
    expected: Option<&[u8; 32]>,
    mut confirm_protection: impl FnMut() -> Result<(), CardError>,
    mut management_key: impl FnMut() -> Result<Zeroizing<Vec<u8>>, CardError>,
) -> Result<(Zeroizing<Vec<u8>>, [u8; 32]), CardError> {
    validate_pin(pin)?;
    let block = signature_block(challenge)?;
    with_piv(CardScope::User, |channel| {
        Some((|| {
            let public_key = match slot_metadata(channel, LOGON_SLOT)? {
                Some(metadata) => {
                    let actual = fingerprint(&metadata)?;
                    if Some(&actual) != expected {
                        return Err(card_error("PIV_SLOT_OCCUPIED"));
                    }
                    verify(channel, pin, true)?;
                    let (algorithm, factory) = management_metadata(channel)?;
                    if factory {
                        protect_factory_management_key(
                            channel,
                            algorithm,
                            &mut confirm_protection,
                        )?;
                        verify(channel, pin, true)?;
                    }
                    actual
                }
                None if expected.is_some() => return Err(card_error("PIV_NOT_MATCHED")),
                None => {
                    verify(channel, pin, true)?;
                    authorize_generation(channel, &mut confirm_protection, &mut management_key)?;
                    let metadata = generate_key(channel, LOGON_SLOT)?;
                    let actual = fingerprint(&metadata)?;
                    verify(channel, pin, true)?;
                    actual
                }
            };
            Ok((sign(channel, LOGON_SLOT, &block)?, public_key))
        })())
    })
}

fn generate_key(channel: &mut dyn CardChannel, slot: u8) -> Result<Vec<u8>, CardError> {
    // The occupancy check and key generation share the PC/SC transaction.
    if slot_metadata(channel, slot)?.is_some() {
        return Err(card_error("PIV_SLOT_OCCUPIED"));
    }
    let policy = [0xac, 6, 0x80, 1, RSA_2048, 0xaa, 1, PIN_ALWAYS];
    expect_ok(transmit(channel, 0x47, 0, slot, &policy)?)?;
    slot_metadata(channel, slot)?.ok_or_else(|| card_error("PIV_SLOT_MISSING"))
}

/// The public half of a card-generated RSA 2048 key in slot 9c.
#[derive(Clone)]
pub struct CodeSigningKey {
    serial: u32,
    fingerprint: [u8; 32],
    #[cfg(feature = "certificate")]
    modulus: [u8; 256],
    #[cfg(feature = "certificate")]
    exponent: Vec<u8>,
}

impl CodeSigningKey {
    pub fn fingerprint(&self) -> &[u8; 32] {
        &self.fingerprint
    }
}

/// Inventory for an administrator to choose the physical signing key.
pub struct CodeSigningCard {
    pub serial: u32,
    pub occupied: bool,
}

fn read_serial(channel: &mut dyn CardChannel) -> Result<u32, CardError> {
    // Yubico PIV GET SERIAL returns four bytes in big-endian order.
    let bytes = expect_ok(transmit(channel, 0xf8, 0, 0, &[])?)?;
    bytes
        .as_slice()
        .try_into()
        .map(u32::from_be_bytes)
        .map_err(|_| card_error("PIV_SERIAL_FORMAT"))
}

/// Reads serials and 9c occupancy without trying a PIN or changing a slot.
pub fn list_code_signing_cards() -> Result<Vec<CodeSigningCard>, CardError> {
    let mut cards = Vec::new();
    let result: Result<(), CardError> = with_piv(CardScope::User, |channel| {
        let serial = read_serial(channel).ok()?;
        let occupied = match slot_metadata(channel, CODE_SIGNING_SLOT) {
            Ok(metadata) => metadata.is_some(),
            Err(error) => return Some(Err(error)),
        };
        cards.push(CodeSigningCard { serial, occupied });
        None
    });
    match result {
        Err(CardError::NoReader | CardError::NoCard) => Ok(cards),
        Err(CardError::Card(ref code)) if code == "PIV_NOT_MATCHED" => Ok(cards),
        Err(error) => Err(error),
        Ok(()) => Ok(cards),
    }
}

fn with_selected_yubikey<T>(
    serial: u32,
    mut work: impl FnMut(&mut dyn CardChannel) -> Result<T, CardError>,
) -> Result<T, CardError> {
    with_piv(CardScope::User, |channel| match read_serial(channel) {
        Ok(actual) if actual == serial => Some(work(channel)),
        _ => None,
    })
}

fn code_signing_public_key(serial: u32, metadata: &[u8]) -> Result<CodeSigningKey, CardError> {
    let fingerprint = fingerprint(metadata)?;
    Ok(CodeSigningKey {
        serial,
        fingerprint,
        #[cfg(feature = "certificate")]
        modulus: field(field(metadata, 4)?, 0x81)?
            .try_into()
            .map_err(|_| card_error("PIV_METADATA_FORMAT"))?,
        #[cfg(feature = "certificate")]
        exponent: field(field(metadata, 4)?, 0x82)?.to_vec(),
    })
}

/// Creates a key in the selected YubiKey's empty 9c slot. The caller must
/// obtain authorization from the current owner or administrator.
pub fn create_code_signing_key(
    serial: u32,
    pin: &str,
    mut confirm_protection: impl FnMut() -> Result<(), CardError>,
    mut management_key: impl FnMut() -> Result<Zeroizing<Vec<u8>>, CardError>,
) -> Result<CodeSigningKey, CardError> {
    validate_pin(pin)?;
    with_selected_yubikey(serial, |channel| {
        if slot_metadata(channel, CODE_SIGNING_SLOT)?.is_some() {
            return Err(card_error("PIV_SLOT_OCCUPIED"));
        }
        verify(channel, pin, true)?;
        authorize_generation(channel, &mut confirm_protection, &mut management_key)?;
        code_signing_public_key(serial, &generate_key(channel, CODE_SIGNING_SLOT)?)
    })
}

fn code_signing_key(
    channel: &mut dyn CardChannel,
    serial: u32,
    expected: &[u8; 32],
) -> Result<CodeSigningKey, CardError> {
    let metadata =
        slot_metadata(channel, CODE_SIGNING_SLOT)?.ok_or_else(|| card_error("PIV_SLOT_MISSING"))?;
    let key = code_signing_public_key(serial, &metadata)?;
    if key.fingerprint() != expected {
        return Err(card_error("PIV_SLOT_NOT_OURS"));
    }
    Ok(key)
}

/// Reads an existing signing key by its recorded card serial and fingerprint.
pub fn read_code_signing_key(
    serial: u32,
    expected: &[u8; 32],
) -> Result<CodeSigningKey, CardError> {
    with_selected_yubikey(serial, |channel| {
        code_signing_key(channel, serial, expected)
    })
}

/// Signs a SHA-256 digest with the exact card and key selected earlier.
pub fn sign_code_digest(
    key: &CodeSigningKey,
    pin: &str,
    digest: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, CardError> {
    validate_pin(pin)?;
    const SHA256_DIGEST_INFO: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    let mut digest_info = [0; 51];
    digest_info[..19].copy_from_slice(&SHA256_DIGEST_INFO);
    digest_info[19..].copy_from_slice(digest);
    let block = rsa_signature_block(&digest_info);
    with_selected_yubikey(key.serial, |channel| {
        code_signing_key(channel, key.serial, key.fingerprint())?;
        verify(channel, pin, true)?;
        sign(channel, CODE_SIGNING_SLOT, &block)
    })
}

fn authorize_generation(
    channel: &mut dyn CardChannel,
    confirm_protection: &mut impl FnMut() -> Result<(), CardError>,
    prompt: &mut impl FnMut() -> Result<Zeroizing<Vec<u8>>, CardError>,
) -> Result<(), CardError> {
    let (algorithm, factory) = management_metadata(channel)?;
    if factory {
        return protect_factory_management_key(channel, algorithm, confirm_protection);
    }
    let metadata = pivman_metadata(channel)?;
    if pivman_flags(&metadata)? & PROTECTED_FLAG != 0 {
        let stored = get_object(channel, &PROTECTED_OBJECT)?
            .ok_or_else(|| card_error("PIV_PROTECTED_MANAGEMENT_MISSING"))?;
        return authenticate(channel, algorithm, protected_key(&stored)?);
    }
    authenticate(channel, algorithm, &prompt()?)
}

fn get_object(
    channel: &mut dyn CardChannel,
    id: &[u8; 3],
) -> Result<Option<Zeroizing<Vec<u8>>>, CardError> {
    match transmit(channel, 0xcb, 0x3f, 0xff, &tlv(0x5c, id))? {
        (_, 0x6a, 0x82) => Ok(None),
        other => {
            let data = Zeroizing::new(expect_ok(other)?);
            Ok(Some(Zeroizing::new(field(&data, 0x53)?.to_vec())))
        }
    }
}

fn write_command(
    channel: &mut dyn CardChannel,
    instruction: u8,
    p1: u8,
    p2: u8,
    data: &[u8],
) -> Result<(), CardError> {
    let len = u8::try_from(data.len()).map_err(|_| card_error("PIV_METADATA_FORMAT"))?;
    let mut apdu = Zeroizing::new(vec![0, instruction, p1, p2, len]);
    apdu.extend_from_slice(data);
    expect_ok(channel.transmit(&apdu)?).map(drop)
}

fn put_object(channel: &mut dyn CardChannel, id: &[u8; 3], data: &[u8]) -> Result<(), CardError> {
    let mut request = Zeroizing::new(tlv(0x5c, id));
    request.extend_from_slice(&Zeroizing::new(tlv(0x53, data)));
    write_command(channel, 0xdb, 0x3f, 0xff, &request)
}

fn pivman_metadata(channel: &mut dyn CardChannel) -> Result<Vec<u8>, CardError> {
    match get_object(channel, &PIVMAN_OBJECT)? {
        Some(data) => Ok(field(&data, 0x80)?.to_vec()),
        None => Ok(Vec::new()),
    }
}

fn pivman_flags(metadata: &[u8]) -> Result<u8, CardError> {
    match field_range(metadata, 0x81)?.map(|range| &metadata[range]) {
        Some([flags]) => Ok(*flags),
        None => Ok(0),
        _ => Err(card_error("PIV_METADATA_FORMAT")),
    }
}

fn protected_pivman_data(metadata: &[u8]) -> Result<Vec<u8>, CardError> {
    let flags = pivman_flags(metadata)? | PROTECTED_FLAG;
    let mut updated = metadata.to_vec();
    match field_range(metadata, 0x81)? {
        Some(range) => updated[range.start] = flags,
        None => updated.extend_from_slice(&[0x81, 1, flags]),
    }
    Ok(tlv(0x80, &updated))
}

fn protected_key(data: &[u8]) -> Result<&[u8], CardError> {
    let payload = field(data, 0x88)?;
    let key = field(payload, 0x89)?;
    if data.len() != payload.len() + 2
        || payload.len() != key.len() + 2
        || !matches!(key.len(), 16 | 24 | 32)
    {
        return Err(card_error("PIV_PROTECTED_OBJECT_IN_USE"));
    }
    Ok(key)
}

fn protect_factory_management_key(
    channel: &mut dyn CardChannel,
    algorithm: u8,
    confirm: &mut impl FnMut() -> Result<(), CardError>,
) -> Result<(), CardError> {
    if !matches!(algorithm, 0x03 | 0x0a) {
        return Err(card_error("PIV_MANAGEMENT_ALGORITHM"));
    }
    let metadata = pivman_metadata(channel)?;
    if field_range(&metadata, 0x82)?.is_some() {
        return Err(card_error("PIV_PROTECTED_OBJECT_IN_USE"));
    }
    if let Some(existing) = get_object(channel, &PROTECTED_OBJECT)? {
        protected_key(&existing)?;
    }
    let marker = protected_pivman_data(&metadata)?;
    confirm()?;
    let mut key = Zeroizing::new([0; 24]);
    OsRng
        .try_fill_bytes(&mut *key)
        .map_err(|_| card_error("PIV_RANDOM"))?;
    authenticate(channel, algorithm, &FACTORY_MANAGEMENT_KEY)?;

    // Persist and check the PIN-protected copy before activating the new key.
    let value = Zeroizing::new(tlv(0x89, &*key));
    put_object(
        channel,
        &PROTECTED_OBJECT,
        &Zeroizing::new(tlv(0x88, &value)),
    )?;
    let stored = get_object(channel, &PROTECTED_OBJECT)?
        .ok_or_else(|| card_error("PIV_PROTECTED_MANAGEMENT_MISSING"))?;
    if !bool::from(protected_key(&stored)?.ct_eq(&*key)) {
        return Err(card_error("PIV_PROTECTED_MANAGEMENT_MISSING"));
    }
    put_object(channel, &PIVMAN_OBJECT, &marker)?;
    if pivman_flags(&pivman_metadata(channel)?)? & PROTECTED_FLAG == 0 {
        return Err(card_error("PIV_PROTECTED_MANAGEMENT_MISSING"));
    }
    let mut request = Zeroizing::new(vec![algorithm, MANAGEMENT_SLOT, key.len() as u8]);
    request.extend_from_slice(&*key);
    write_command(channel, 0xff, 0xff, 0xff, &request)?;
    if management_metadata(channel)? != (algorithm, false) {
        return Err(card_error("PIV_MANAGEMENT_RESPONSE"));
    }
    authenticate(channel, algorithm, &*key)
}

fn management_metadata(channel: &mut dyn CardChannel) -> Result<(u8, bool), CardError> {
    let metadata = expect_ok(transmit(channel, 0xf7, 0, MANAGEMENT_SLOT, &[])?)?;
    let algorithm = match field(&metadata, 1)? {
        [algorithm @ (0x03 | 0x08 | 0x0a | 0x0c)] => *algorithm,
        _ => return Err(card_error("PIV_MANAGEMENT_ALGORITHM")),
    };
    match field(&metadata, 5)? {
        [factory @ (0 | 1)] => Ok((algorithm, *factory == 1)),
        _ => Err(card_error("PIV_METADATA_FORMAT")),
    }
}

fn crypt_block<C: KeyInit + BlockEncrypt + BlockDecrypt>(
    key: &[u8],
    bytes: &mut [u8],
    encrypt: bool,
) -> Result<(), CardError> {
    if bytes.len() != C::block_size() {
        return Err(card_error("PIV_MANAGEMENT_RESPONSE"));
    }
    let cipher = C::new_from_slice(key).map_err(|_| card_error("PIV_MANAGEMENT_LENGTH"))?;
    let block = aes::cipher::Block::<C>::from_mut_slice(bytes);
    if encrypt {
        cipher.encrypt_block(block);
    } else {
        cipher.decrypt_block(block);
    }
    Ok(())
}

fn authenticate(channel: &mut dyn CardChannel, alg: u8, key: &[u8]) -> Result<(), CardError> {
    let crypt = |bytes: &mut [u8], encrypt| match alg {
        0x03 => crypt_block::<des::TdesEde3>(key, bytes, encrypt),
        0x08 => crypt_block::<aes::Aes128>(key, bytes, encrypt),
        0x0a => crypt_block::<aes::Aes192>(key, bytes, encrypt),
        0x0c => crypt_block::<aes::Aes256>(key, bytes, encrypt),
        _ => Err(card_error("PIV_MANAGEMENT_ALGORITHM")),
    };
    let response = expect_ok(transmit(
        channel,
        0x87,
        alg,
        MANAGEMENT_SLOT,
        &[0x7c, 2, 0x80, 0],
    )?)?;
    let mut witness = Zeroizing::new(field(field(&response, 0x7c)?, 0x80)?.to_vec());
    crypt(&mut witness, false)?;
    let mut challenge = Zeroizing::new(vec![0; witness.len()]);
    OsRng.fill_bytes(&mut challenge);
    let mut request = Zeroizing::new(tlv(0x80, &witness));
    request.extend_from_slice(&Zeroizing::new(tlv(0x81, &challenge)));
    let response = expect_ok(transmit(
        channel,
        0x87,
        alg,
        MANAGEMENT_SLOT,
        &Zeroizing::new(tlv(0x7c, &request)),
    )?)?;
    crypt(&mut challenge, true)?;
    if !bool::from(field(field(&response, 0x7c)?, 0x82)?.ct_eq(&challenge)) {
        return Err(card_error("PIV_MANAGEMENT_RESPONSE"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_pin_try_is_named_and_never_spent() {
        assert_eq!(tries_left(0), Err(CardError::PinLocked));
        assert_eq!(tries_left(1), Err(CardError::PinLastAttempt));
        assert_eq!(tries_left(2), Ok(()));
    }

    #[test]
    fn protected_management_marker_preserves_other_pivman_fields() {
        let input = [0x81, 1, 1, 0x83, 4, 0, 0, 0, 7, 0x85, 1, 9];
        assert_eq!(
            protected_pivman_data(&input).unwrap(),
            [0x80, 12, 0x81, 1, 3, 0x83, 4, 0, 0, 0, 7, 0x85, 1, 9]
        );
        assert_eq!(protected_pivman_data(&[]).unwrap(), [0x80, 3, 0x81, 1, 2]);
        assert!(protected_pivman_data(&[0x81, 2, 0, 0]).is_err());
    }
}
