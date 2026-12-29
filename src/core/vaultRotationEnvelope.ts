import { fromBase64Url, randomBytes, toBase64Url, utf8 } from './encoding'
import { isIdentityUuid } from './identityUuid'
import { deriveP256EnvelopeKey, generatePairingKeyPair, type PairingKeyPair } from './pairing'

export interface VaultRotationDestination {
  organizationId: string
  spaceId: string
  revision: number
  userId: string
  deviceId: string
  recipientGeneration: number
}

export interface VaultRotationEnvelope {
  senderPublicKey: string
  salt: string
  iv: string
  ciphertext: string
}

function envelopeData(destination: VaultRotationDestination, sender: string, recipient: string): Uint8Array {
  const { organizationId, spaceId, revision, userId, deviceId, recipientGeneration } = destination
  if (![organizationId, userId, deviceId].every(isIdentityUuid) ||
      typeof spaceId !== 'string' || spaceId.length === 0 ||
      !Number.isSafeInteger(revision) || revision < 1 ||
      !Number.isSafeInteger(recipientGeneration) || recipientGeneration < 1) {
    throw new Error('Invalid vault rotation destination')
  }
  return utf8(JSON.stringify(['key-vault/vault-rotation-envelope/v1', organizationId, spaceId, revision,
    userId, deviceId, recipientGeneration, sender, recipient]))
}

function decodeField(value: string, size: number): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string' || value.length !== Math.ceil(size * 4 / 3)) {
    throw new Error('Invalid vault rotation envelope')
  }
  const bytes = fromBase64Url(value)
  if (bytes.length !== size || toBase64Url(bytes) !== value) throw new Error('Invalid vault rotation envelope')
  return new Uint8Array(bytes)
}

export async function sealVaultRotationEnvelope(
  dek: Uint8Array,
  destination: VaultRotationDestination,
  recipientPublicKey: string,
): Promise<VaultRotationEnvelope> {
  if (dek.length !== 32) throw new Error('Invalid vault rotation key')
  decodeField(recipientPublicKey, 65)
  const sender = await generatePairingKeyPair()
  const salt = randomBytes(32)
  const iv = randomBytes(12)
  const data = envelopeData(destination, sender.publicKey, recipientPublicKey)
  const key = await deriveP256EnvelopeKey(sender.privateKey, recipientPublicKey, data, salt)
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: data as BufferSource }, key, dek as BufferSource,
  )
  return { senderPublicKey: sender.publicKey, salt: toBase64Url(salt), iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ciphertext)) }
}

/** Low-level authenticated decryption. The caller must verify the signed rotation record before applying the result. */
export async function openVaultRotationEnvelope(
  envelope: VaultRotationEnvelope,
  destination: VaultRotationDestination,
  recipient: PairingKeyPair,
): Promise<Uint8Array> {
  const { senderPublicKey, salt, iv, ciphertext } = envelope
  decodeField(senderPublicKey, 65)
  const data = envelopeData(destination, senderPublicKey, recipient.publicKey)
  const key = await deriveP256EnvelopeKey(recipient.privateKey, senderPublicKey, data, decodeField(salt, 32))
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: decodeField(iv, 12), additionalData: data as BufferSource }, key, decodeField(ciphertext, 48),
  ))
}
