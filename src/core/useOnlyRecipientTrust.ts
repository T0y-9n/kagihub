import { fromBase64Url, toBase64Url, utf8 } from './encoding'
import { isIdentityUuid } from './identityUuid'

export interface RecipientFillKey {
  device_id: string
  device_fill_key_id: string
  key_generation: number
  public_key_base64url: string
}

export interface TrustedRecipientDevice {
  organizationId: string
  userId: string
  deviceId: string
  signingPublicKey: string
  minimumFillKeyGeneration: number
  revoked: boolean
}

function canonicalBytes(value: unknown, size: number): Uint8Array | null {
  if (typeof value !== 'string' || value.length !== Math.ceil(size * 4 / 3)) return null
  try {
    const bytes = fromBase64Url(value)
    return bytes.length === size && toBase64Url(bytes) === value ? bytes : null
  } catch {
    return null
  }
}

function readCandidate(value: unknown): RecipientFillKey | null {
  if (typeof value !== 'object' || value === null) return null
  const { device_id, device_fill_key_id, key_generation, public_key_base64url } = value as Record<string, unknown>
  if (!isIdentityUuid(device_id) || !isIdentityUuid(device_fill_key_id) ||
      typeof key_generation !== 'number' || !Number.isSafeInteger(key_generation) || key_generation < 1 ||
      typeof public_key_base64url !== 'string' || canonicalBytes(public_key_base64url, 65)?.[0] !== 4) return null
  return { device_id, device_fill_key_id, key_generation, public_key_base64url }
}

export function recipientFillKeyProofBytes(organizationId: string, userId: string, key: RecipientFillKey): Uint8Array {
  return utf8(JSON.stringify(['key-vault/use-only-fill-key/v1', organizationId, userId,
    key.device_id, key.device_fill_key_id, key.key_generation, key.public_key_base64url]))
}

export async function verifyUseOnlyDeviceSignature(
  signingPublicKey: string,
  message: Uint8Array,
  signature: unknown,
): Promise<boolean> {
  const signer = canonicalBytes(signingPublicKey, 32)
  const proof = canonicalBytes(signature, 64)
  if (!signer || !proof) return false
  try {
    const verifier = await crypto.subtle.importKey('raw', signer as BufferSource, 'Ed25519', false, ['verify'])
    return await crypto.subtle.verify('Ed25519', verifier, proof as BufferSource, message as BufferSource)
  } catch {
    return false
  }
}

async function verifyProof(key: RecipientFillKey, signature: unknown, trusted: TrustedRecipientDevice): Promise<boolean> {
  if (!Number.isSafeInteger(trusted.minimumFillKeyGeneration) || trusted.minimumFillKeyGeneration < 1 ||
      key.key_generation < trusted.minimumFillKeyGeneration) return false
  const message = recipientFillKeyProofBytes(trusted.organizationId, trusted.userId, key)
  if (!await verifyUseOnlyDeviceSignature(trusted.signingPublicKey, message, signature)) return false
  try {
    await crypto.subtle.importKey('raw', fromBase64Url(key.public_key_base64url) as BufferSource,
      { name: 'ECDH', namedCurve: 'P-256' }, false, [])
    return true
  } catch {
    return false
  }
}

export async function selectTrustedRecipientFillKeys(input: {
  organizationId: string
  userId: string
  candidates: readonly unknown[]
  trustedDevices: readonly TrustedRecipientDevice[]
}): Promise<RecipientFillKey[]> {
  const trusted = new Map(input.trustedDevices
    .filter((device) => device.organizationId === input.organizationId && device.userId === input.userId)
    .map((device) => [device.deviceId, device]))
  const verified = new Map<string, { key: RecipientFillKey; conflict: boolean }>()
  for (const value of input.candidates) {
    const key = readCandidate(value)
    const authority = key && trusted.get(key.device_id)
    if (!key || !authority || authority.revoked || !await verifyProof(key, (value as { signature?: unknown }).signature, authority)) continue
    const current = verified.get(key.device_id)
    if (!current || key.key_generation > current.key.key_generation) {
      verified.set(key.device_id, { key, conflict: false })
    } else if (key.key_generation === current.key.key_generation &&
        (key.device_fill_key_id !== current.key.device_fill_key_id || key.public_key_base64url !== current.key.public_key_base64url)) {
      current.conflict = true
    }
  }
  return [...verified.values()].filter(({ conflict }) => !conflict).map(({ key }) => key)
}
