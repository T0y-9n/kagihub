import { fromBase64Url, randomBytes, sha256, toBase64Url, utf8 } from './encoding'
import { isIdentityUuid } from './identityUuid'

const TRANSFER_VERSION = 2
const INVITE_SECRET_BYTES = 16
const CONFIRMATION_TAG_BYTES = 32
const CONFIRMATION_TAG_LENGTH = 43
const TRANSFER_DOMAIN = 'key-vault-transfer-confirmation-v2'

type ConfirmationSide = 'sender' | 'recipient'

interface TransferParticipant {
  userId: string
  role: string
  publicKey: string
  deviceId?: string
}

export interface TransferTranscript {
  version: number
  purpose: 'staff-provisioning' | 'owner-transfer' | 'device-pairing'
  syncBaseUrl: string
  transferId: string
  organizationId: string
  sender: TransferParticipant
  recipient: TransferParticipant
  recipientDeviceName: string
  recipientSigningKey?: { publicKey: string; generation: number; keyId?: string }
  pairingMode?: 'new-device' | 'reconnect-current'
  staffRecovery?: true
  expiresAt: number
}

export function createTransferInviteSecret(): Uint8Array {
  return randomBytes(INVITE_SECRET_BYTES)
}

function participantFields({ userId, role, publicKey, deviceId }: TransferParticipant) {
  return [userId, role, publicKey, deviceId ?? null]
}

function encodeTranscript(transcript: TransferTranscript): Uint8Array {
  if (transcript.version !== TRANSFER_VERSION) throw new Error('Unsupported key transfer version')
  if (transcript.purpose === 'device-pairing' &&
      transcript.pairingMode !== 'new-device' && transcript.pairingMode !== 'reconnect-current') {
    throw new Error('Unsupported device pairing mode')
  }
  if (!Number.isSafeInteger(transcript.expiresAt) || transcript.expiresAt <= Date.now()) {
    throw new Error('Key transfer has expired')
  }

  const signingKey = transcript.recipientSigningKey
  if (transcript.staffRecovery && (transcript.purpose !== 'device-pairing' ||
      transcript.pairingMode !== 'new-device' || transcript.recipient.role === 'owner' || !signingKey)) {
    throw new Error('Invalid staff recovery data')
  }
  if (transcript.purpose === 'owner-transfer' && !isIdentityUuid(signingKey?.keyId)) {
    throw new Error('Invalid successor signing key identifier')
  }
  if (signingKey !== undefined) {
    if (!signingKey || typeof signingKey.publicKey !== 'string' ||
        signingKey.publicKey.length !== 43 || !Number.isSafeInteger(signingKey.generation) || signingKey.generation < 1) {
      throw new Error('Invalid recipient signing key')
    }
    const raw = fromBase64Url(signingKey.publicKey)
    if (raw.length !== 32 || toBase64Url(raw) !== signingKey.publicKey) throw new Error('Invalid recipient signing key')
  }

  // A fixed array defines the field order and preserves boundaries between values.
  return utf8(JSON.stringify([
    TRANSFER_DOMAIN, transcript.version, transcript.purpose, transcript.syncBaseUrl,
    transcript.transferId, transcript.organizationId, participantFields(transcript.sender),
    participantFields(transcript.recipient), transcript.recipientDeviceName, transcript.expiresAt,
    ...(transcript.purpose === 'device-pairing' ? [transcript.pairingMode] : []),
    ...(transcript.staffRecovery ? ['staff-recovery'] : []),
    ...(signingKey ? [[
      'recipient-signing-key', signingKey.generation, signingKey.publicKey,
      ...(transcript.purpose === 'owner-transfer' ? [signingKey.keyId] : []),
    ]] : []),
  ]))
}

async function confirmationKey(
  secret: Uint8Array,
  side: ConfirmationSide,
  usage: 'sign' | 'verify',
): Promise<CryptoKey> {
  if (secret.length !== INVITE_SECRET_BYTES) throw new Error('Invalid key transfer invitation secret')
  const material = await crypto.subtle.importKey('raw', secret as BufferSource, 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0),
      info: utf8(`${TRANSFER_DOMAIN}/${side}`) as BufferSource,
    },
    material,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    [usage],
  )
}

export async function signTransferConfirmation(
  secret: Uint8Array,
  side: ConfirmationSide,
  transcript: TransferTranscript,
): Promise<string> {
  const data = encodeTranscript(transcript)
  const key = await confirmationKey(secret, side, 'sign')
  return toBase64Url(new Uint8Array(await crypto.subtle.sign('HMAC', key, data as BufferSource)))
}

export async function verifyTransferConfirmation(
  secret: Uint8Array,
  side: ConfirmationSide,
  transcript: TransferTranscript,
  tag: string,
): Promise<boolean> {
  if (typeof tag !== 'string' || tag.length !== CONFIRMATION_TAG_LENGTH) return false
  try {
    const signature = fromBase64Url(tag)
    // Check the wire encoding before Web Crypto verifies the tag.
    if (signature.length !== CONFIRMATION_TAG_BYTES || toBase64Url(signature) !== tag) return false
    const data = encodeTranscript(transcript)
    const expiresAt = transcript.expiresAt
    const key = await confirmationKey(secret, side, 'verify')
    const verified = await crypto.subtle.verify('HMAC', key, signature as BufferSource, data as BufferSource)
    return verified && expiresAt > Date.now()
  } catch {
    return false
  }
}

export async function transferTranscriptDigest(transcript: TransferTranscript): Promise<Uint8Array> {
  return sha256(encodeTranscript(transcript))
}

export async function transferConfirmationCode(transcript: TransferTranscript): Promise<string> {
  const digest = await transferTranscriptDigest(transcript)
  const value = new DataView(digest.buffer, digest.byteOffset, digest.byteLength).getUint32(0)
  return String(value % 1_000_000).padStart(6, '0')
}
