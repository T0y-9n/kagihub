// Browser/WebCrypto seal for UseOnlyCredentialCapsuleV1. Must stay aligned with broker/src/fill-crypto.ts.
import { toBase64Url } from './encoding'

const HKDF_INFO = 'key-vault-use-only-v1'
const CATALOG_HKDF_INFO = 'key-vault-use-only-catalog-v1'
const UNCOMPRESSED = 65

export interface BrowserFillPlaintext {
  fields: Array<{
    purpose: 'username' | 'password' | 'totp' | 'card-holder' | 'card-number' | 'card-expiry' | 'card-cvc'
    label?: string
    value: string
  }>
  macro_id: string | null
}

// Chunked: the desktop seals the whole vault here, far past the engine's argument limit for a spread.
function b64url(bytes: ArrayBuffer): string {
  return toBase64Url(new Uint8Array(bytes))
}

function fromB64url(value: string): Uint8Array {
  const padded = value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - (value.length % 4)) % 4)
  return Uint8Array.from(atob(padded), (ch) => ch.charCodeAt(0))
}

function aad(input: {
  share_id: string
  entry_ref: string
  recipient_device_id: string
  device_fill_key_id: string
  capsule_revision: number
  allowed_origins: readonly string[]
}): Uint8Array {
  return new TextEncoder().encode(JSON.stringify([
    1, input.share_id, input.entry_ref, input.recipient_device_id, input.device_fill_key_id,
    input.capsule_revision, input.allowed_origins,
  ]))
}

export async function sealUseOnlyCapsuleWeb(input: {
  share_id: string
  entry_ref: string
  recipient_device_id: string
  device_fill_key_id: string
  capsule_revision: number
  allowed_origins: readonly string[]
  recipientPublicKey: Uint8Array
  plaintext: BrowserFillPlaintext
}): Promise<Record<string, unknown>> {
  const body = {
    fields: input.plaintext.fields.map((field) => ({
      purpose: field.purpose,
      ...(field.label === undefined ? {} : { label: field.label }),
      value: field.value,
    })),
    macro_id: input.plaintext.macro_id,
  }
  return {
    schema_version: 1,
    share_id: input.share_id,
    entry_ref: input.entry_ref,
    recipient_device_id: input.recipient_device_id,
    device_fill_key_id: input.device_fill_key_id,
    capsule_revision: input.capsule_revision,
    ...await seal(input.recipientPublicKey, aad(input), HKDF_INFO, body),
  }
}

export interface UseOnlyCatalogContext {
  share_id: string
  entry_ref: string
  recipient_device_id: string
  device_fill_key_id: string
  key_generation: number
  catalog_revision: number
}

export interface UseOnlyCatalogMetadata {
  display_title: string
  category_path: string
  allowed_origins: readonly string[]
}

export async function sealUseOnlyCatalogWeb(input: UseOnlyCatalogContext & {
  recipientPublicKey: Uint8Array
  metadata: UseOnlyCatalogMetadata
}) {
  const { share_id, entry_ref, recipient_device_id, device_fill_key_id, key_generation, catalog_revision } = input
  const { display_title, category_path, allowed_origins } = input.metadata
  const context = { share_id, entry_ref, recipient_device_id, device_fill_key_id, key_generation, catalog_revision }
  const additionalData = new TextEncoder().encode(JSON.stringify([
    1, share_id, entry_ref, recipient_device_id, device_fill_key_id, key_generation, catalog_revision,
  ]))
  return {
    schema_version: 1 as const,
    ...context,
    ...await seal(input.recipientPublicKey, additionalData, CATALOG_HKDF_INFO, {
      display_title, category_path, allowed_origins,
    }),
  }
}

async function seal(recipientPublicKey: Uint8Array, additionalData: Uint8Array, info: string, body: object) {
  if (recipientPublicKey.length !== UNCOMPRESSED || recipientPublicKey[0] !== 0x04) {
    throw new Error('INVALID_FILL_KEY')
  }
  const sender = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
  const recipient = await crypto.subtle.importKey(
    'raw', recipientPublicKey as BufferSource, { name: 'ECDH', namedCurve: 'P-256' }, false, [],
  )
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: recipient }, sender.privateKey, 256)
  const salt = crypto.getRandomValues(new Uint8Array(32))
  const nonce = crypto.getRandomValues(new Uint8Array(12))
  const hkdfKey = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits'])
  const wrap = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) }, hkdfKey, 256)
  const aes = await crypto.subtle.importKey('raw', wrap, 'AES-GCM', false, ['encrypt'])
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce as BufferSource, additionalData: additionalData as BufferSource, tagLength: 128 },
    aes,
    new TextEncoder().encode(JSON.stringify(body)),
  )
  const senderRaw = await crypto.subtle.exportKey('raw', sender.publicKey)
  const cipherBytes = new Uint8Array(ciphertext)
  const digest = await crypto.subtle.digest('SHA-256', cipherBytes)
  return {
    algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM' as const,
    sender_public_key: b64url(senderRaw),
    salt: b64url(salt.buffer),
    nonce: b64url(nonce.buffer),
    ciphertext: b64url(cipherBytes.buffer),
    ciphertext_sha256: [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join(''),
  }
}

export { fromB64url }
