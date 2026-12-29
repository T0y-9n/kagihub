// §25.10.14 UseOnlyCredentialCapsuleV1: ECDH-P256 + HKDF-SHA256 + AES-256-GCM.
// HKDF info is part of the sealed envelope contract; both Owner seal and Native open must use this exact string.
import {
  createCipheriv, createDecipheriv, createECDH, createHash, hkdfSync, randomBytes,
} from 'node:crypto'

export const USE_ONLY_CAPSULE_ALGORITHM = 'ECDH-P256+HKDF-SHA256+AES-256-GCM'
export const USE_ONLY_HKDF_INFO = 'key-vault-use-only-v1'
const CATALOG_HKDF_INFO = 'key-vault-use-only-catalog-v1'

interface FillEnvelope {
  schema_version: 1
  algorithm: typeof USE_ONLY_CAPSULE_ALGORITHM
  sender_public_key: string
  salt: string
  nonce: string
  ciphertext: string
  ciphertext_sha256: string
}

interface FillRecipient {
  share_id: string
  entry_ref: string
  recipient_device_id: string
  device_fill_key_id: string
}

export interface UseOnlyCapsuleFields extends FillEnvelope, FillRecipient {
  capsule_revision: number
}

interface CatalogContext extends FillRecipient {
  key_generation: number
  catalog_revision: number
}

export interface UseOnlyCatalogEnvelope extends FillEnvelope, CatalogContext {}

export interface FillPlaintext {
  fields: Array<{
    purpose: 'username' | 'password' | 'totp' | 'card-holder' | 'card-number' | 'card-expiry' | 'card-cvc'
    label?: string
    value: string
  }>
  macro_id: string | null
}

export interface FillKeyPair {
  deviceFillKeyId: string
  publicKeyUncompressed: Buffer
  privateKey: Buffer
}

function base64Url(bytes: Buffer): string {
  return bytes.toString('base64url')
}

function fromBase64Url(value: string): Buffer {
  const decoded = Buffer.from(value, 'base64url')
  if (decoded.length === 0 || decoded.toString('base64url') !== value) {
    throw new Error('INVALID_CAPSULE')
  }
  return decoded
}

export function generateFillKeyPair(deviceFillKeyId: string): FillKeyPair {
  const ecdh = createECDH('prime256v1')
  ecdh.generateKeys()
  const encodedPrivateKey = ecdh.getPrivateKey()
  const publicKeyUncompressed = ecdh.getPublicKey(null, 'uncompressed')
  if (encodedPrivateKey.length > 32 || publicKeyUncompressed.length !== 65 || publicKeyUncompressed[0] !== 0x04) {
    encodedPrivateKey.fill(0)
    throw new Error('INVALID_FILL_KEY')
  }
  const privateKey = Buffer.alloc(32)
  encodedPrivateKey.copy(privateKey, 32 - encodedPrivateKey.length)
  encodedPrivateKey.fill(0)
  return { deviceFillKeyId, publicKeyUncompressed, privateKey }
}

export function capsuleAad(input: {
  share_id: string
  entry_ref: string
  recipient_device_id: string
  device_fill_key_id: string
  capsule_revision: number
  allowed_origins: readonly string[]
}): Buffer {
  return Buffer.from(JSON.stringify([
    1,
    input.share_id,
    input.entry_ref,
    input.recipient_device_id,
    input.device_fill_key_id,
    input.capsule_revision,
    input.allowed_origins,
  ]), 'utf8')
}

function deriveWrapKey(privateKey: Buffer, peerPublicKey: Buffer, salt: Buffer, info = USE_ONLY_HKDF_INFO): Buffer {
  const ecdh = createECDH('prime256v1')
  ecdh.setPrivateKey(privateKey)
  const shared = ecdh.computeSecret(peerPublicKey)
  try {
    return Buffer.from(hkdfSync('sha256', shared, salt, info, 32))
  } finally {
    shared.fill(0)
  }
}

export function sealUseOnlyCapsule(input: {
  share_id: string
  entry_ref: string
  recipient_device_id: string
  device_fill_key_id: string
  capsule_revision: number
  allowed_origins: readonly string[]
  recipientPublicKey: Buffer
  plaintext: FillPlaintext
}): UseOnlyCapsuleFields {
  if (input.recipientPublicKey.length !== 65 || input.recipientPublicKey[0] !== 0x04) {
    throw new Error('INVALID_FILL_KEY')
  }
  const sender = createECDH('prime256v1')
  sender.generateKeys()
  const senderPrivate = sender.getPrivateKey()
  const senderPublic = sender.getPublicKey(null, 'uncompressed')
  const salt = randomBytes(32)
  const nonce = randomBytes(12)
  const key = deriveWrapKey(senderPrivate, input.recipientPublicKey, salt)
  const aad = capsuleAad(input)
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  cipher.setAAD(aad)
  const body = Buffer.from(JSON.stringify(plaintextWithoutSecretsMeta(input.plaintext)), 'utf8')
  const encrypted = Buffer.concat([cipher.update(body), cipher.final()])
  const ciphertext = Buffer.concat([encrypted, cipher.getAuthTag()])
  senderPrivate.fill(0)
  key.fill(0)
  return {
    schema_version: 1,
    share_id: input.share_id,
    entry_ref: input.entry_ref,
    recipient_device_id: input.recipient_device_id,
    device_fill_key_id: input.device_fill_key_id,
    capsule_revision: input.capsule_revision,
    algorithm: USE_ONLY_CAPSULE_ALGORITHM,
    sender_public_key: base64Url(senderPublic),
    salt: base64Url(salt),
    nonce: base64Url(nonce),
    ciphertext: base64Url(ciphertext),
    ciphertext_sha256: createHash('sha256').update(ciphertext).digest('hex'),
  }
}

export function openUseOnlyCapsule(
  capsule: UseOnlyCapsuleFields,
  recipientPrivateKey: Buffer,
  allowedOrigins: readonly string[],
): FillPlaintext {
  const parsed = openEnvelope(capsule, recipientPrivateKey, capsuleAad({ ...capsule, allowed_origins: allowedOrigins }), USE_ONLY_HKDF_INFO) as FillPlaintext
  if (!parsed || !Array.isArray(parsed.fields)) throw new Error('INVALID_CAPSULE')
  return parsed
}

export function openUseOnlyCatalog(envelope: UseOnlyCatalogEnvelope, privateKey: Buffer, expected: CatalogContext) {
  const { share_id, entry_ref, recipient_device_id, device_fill_key_id, key_generation, catalog_revision } = expected
  if (envelope.share_id !== share_id || envelope.entry_ref !== entry_ref ||
    envelope.recipient_device_id !== recipient_device_id || envelope.device_fill_key_id !== device_fill_key_id ||
    envelope.key_generation !== key_generation || envelope.catalog_revision !== catalog_revision) {
    throw new Error('INVALID_CAPSULE')
  }
  const aad = Buffer.from(JSON.stringify([
    1, share_id, entry_ref, recipient_device_id, device_fill_key_id, key_generation, catalog_revision,
  ]))
  const data = openEnvelope(envelope, privateKey, aad, CATALOG_HKDF_INFO) as {
    display_title: unknown
    category_path: unknown
    allowed_origins: unknown
  } | null
  if (!data || typeof data.display_title !== 'string' || typeof data.category_path !== 'string' ||
    !Array.isArray(data.allowed_origins) || !data.allowed_origins.every(isHttpsOrigin)) {
    throw new Error('INVALID_CAPSULE')
  }
  return { display_title: data.display_title, category_path: data.category_path, allowed_origins: data.allowed_origins }
}

function isHttpsOrigin(value: unknown): value is string {
  if (typeof value !== 'string') return false
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && url.origin === value
  } catch {
    return false
  }
}

function openEnvelope(capsule: FillEnvelope, recipientPrivateKey: Buffer, aad: Buffer, info: string): unknown {
  if (capsule.algorithm !== USE_ONLY_CAPSULE_ALGORITHM || capsule.schema_version !== 1) {
    throw new Error('INVALID_CAPSULE')
  }
  const ciphertext = fromBase64Url(capsule.ciphertext)
  const digest = createHash('sha256').update(ciphertext).digest('hex')
  if (digest !== capsule.ciphertext_sha256) throw new Error('INVALID_CAPSULE')
  if (ciphertext.length < 16) throw new Error('INVALID_CAPSULE')
  const senderPublic = fromBase64Url(capsule.sender_public_key)
  const salt = fromBase64Url(capsule.salt)
  const nonce = fromBase64Url(capsule.nonce)
  if (senderPublic.length !== 65 || senderPublic[0] !== 0x04 || salt.length !== 32 || nonce.length !== 12) {
    throw new Error('INVALID_CAPSULE')
  }
  const key = deriveWrapKey(recipientPrivateKey, senderPublic, salt, info)
  const tag = ciphertext.subarray(ciphertext.length - 16)
  const encrypted = ciphertext.subarray(0, ciphertext.length - 16)
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce)
    decipher.setAAD(aad)
    decipher.setAuthTag(tag)
    const plain = decipher.update(encrypted)
    try {
      decipher.final()
      return JSON.parse(plain.toString('utf8'))
    } finally {
      plain.fill(0)
    }
  } catch {
    throw new Error('INVALID_CAPSULE')
  } finally {
    key.fill(0)
  }
}

function plaintextWithoutSecretsMeta(plaintext: FillPlaintext): FillPlaintext {
  return {
    fields: plaintext.fields.map((field) => ({
      purpose: field.purpose,
      ...(field.label === undefined ? {} : { label: field.label }),
      value: field.value,
    })),
    macro_id: plaintext.macro_id,
  }
}
