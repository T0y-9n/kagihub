import { concatBytes, decodeUtf8, fromBase64Url, randomBytes, sha256, toBase64Url, utf8 } from './encoding'
import { isIdentityUuid } from './identityUuid'
import { isLiveKeyBuffer } from './liveKey'
import type { UseOnlyDeviceIdentity } from './useOnlyDeviceCertificate'
import { t } from '../i18n/translate.ts'

interface UseOnlyTrustDeviceState {
  deviceId: string
  minimumSigningGeneration: number
  minimumFillKeyGeneration: number
  revoked: boolean
}

export interface UseOnlyTrustRegistry {
  revision: number
  roots: UseOnlyDeviceIdentity[]
  devices: UseOnlyTrustDeviceState[]
}

export interface SealedUseOnlyTrustRegistry {
  revision: number
  iv: string
  ciphertext: string
}

export interface UseOnlyTrustCheckpoint {
  revision: number
  digest: string
}

const DOMAIN = 'key-vault/use-only-trust-registry/v1'
const MAX_CIPHERTEXT_LENGTH = 1_000_000

function validRevision(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 1
}

function canonicalKey(value: unknown): boolean {
  if (typeof value !== 'string' || value.length !== 43) return false
  const key = fromBase64Url(value)
  return key.length === 32 && toBase64Url(key) === value
}

function validateRegistry(registry: UseOnlyTrustRegistry, organizationId: string): void {
  if (!registry || !validRevision(registry.revision) || !Array.isArray(registry.roots) || !Array.isArray(registry.devices) ||
      new Set(registry.roots.map((root) => root?.deviceId)).size !== registry.roots.length ||
      new Set(registry.devices.map((device) => device?.deviceId)).size !== registry.devices.length ||
      !registry.roots.every((root) => root && root.organizationId === organizationId && isIdentityUuid(root.userId) &&
        isIdentityUuid(root.deviceId) && validRevision(root.signingGeneration) && canonicalKey(root.signingPublicKey)) ||
      !registry.devices.every((device) => device && isIdentityUuid(device.deviceId) &&
        validRevision(device.minimumSigningGeneration) && validRevision(device.minimumFillKeyGeneration) &&
        typeof device.revoked === 'boolean')) {
    throw new Error(t('受取端末の信頼記録を検証できません。'))
  }
}

export function addAuthenticatedUseOnlyRoot(
  organizationId: string,
  current: UseOnlyTrustRegistry | null,
  root: UseOnlyDeviceIdentity,
  { allowSigningKeyRotation = false }: { allowSigningKeyRotation?: boolean } = {},
): UseOnlyTrustRegistry {
  const existing = current?.roots.find((entry) => entry.deviceId === root.deviceId)
  const state = current?.devices.find((entry) => entry.deviceId === root.deviceId)
  const rotating = allowSigningKeyRotation && existing &&
    root.signingGeneration > existing.signingGeneration && root.signingPublicKey !== existing.signingPublicKey
  if (state?.revoked || root.signingGeneration < (state?.minimumSigningGeneration ?? 1) ||
      (existing && (existing.organizationId !== root.organizationId || existing.userId !== root.userId ||
        (!rotating && (existing.signingGeneration !== root.signingGeneration ||
          existing.signingPublicKey !== root.signingPublicKey))))) {
    throw new Error(t('照合した端末は既存の信頼記録と一致しません。'))
  }
  if (current && existing && !rotating) return current
  const roots = (current?.roots ?? []).filter((entry) => entry.deviceId !== root.deviceId)
  const devices = [...(current?.devices ?? [])]
  if (rotating) {
    const updated = { deviceId: root.deviceId, minimumSigningGeneration: root.signingGeneration,
      minimumFillKeyGeneration: state?.minimumFillKeyGeneration ?? 1, revoked: false }
    const index = devices.findIndex((entry) => entry.deviceId === root.deviceId)
    if (index === -1) devices.push(updated)
    else devices[index] = updated
  }
  const next = { revision: (current?.revision ?? 0) + 1, roots: [...roots, root], devices }
  validateRegistry(next, organizationId)
  return next
}

export function recordUseOnlyDeviceRevocations(
  organizationId: string,
  current: UseOnlyTrustRegistry,
  revokedDeviceIds: readonly string[],
): UseOnlyTrustRegistry {
  const devices = new Map(current.devices.map((device) => [device.deviceId, device]))
  let changed = false
  for (const deviceId of revokedDeviceIds) {
    const previous = devices.get(deviceId)
    if (previous?.revoked) continue
    devices.set(deviceId, { deviceId, minimumSigningGeneration: previous?.minimumSigningGeneration ?? 1,
      minimumFillKeyGeneration: previous?.minimumFillKeyGeneration ?? 1, revoked: true })
    changed = true
  }
  if (!changed) return current
  const next = { ...current, revision: current.revision + 1, devices: [...devices.values()] }
  validateRegistry(next, organizationId)
  return next
}

export function recordUseOnlyFillKeyGenerations(
  organizationId: string,
  current: UseOnlyTrustRegistry,
  verifiedKeys: readonly { device_id: string; key_generation: number }[],
): UseOnlyTrustRegistry {
  const devices = new Map(current.devices.map((device) => [device.deviceId, device]))
  let changed = false
  for (const { device_id: deviceId, key_generation: generation } of verifiedKeys) {
    const state = devices.get(deviceId)
    if (state?.revoked || generation <= (state?.minimumFillKeyGeneration ?? 1)) continue
    devices.set(deviceId, { deviceId, minimumSigningGeneration: state?.minimumSigningGeneration ?? 1,
      minimumFillKeyGeneration: generation, revoked: false })
    changed = true
  }
  if (!changed) return current
  const next = { ...current, revision: current.revision + 1, devices: [...devices.values()] }
  validateRegistry(next, organizationId)
  return next
}

export async function deriveUseOnlyTrustKey(organizationId: string, omk: Uint8Array): Promise<Uint8Array> {
  if (!isIdentityUuid(organizationId) || !isLiveKeyBuffer(omk)) throw new Error(t('会社管理鍵を確認できません。'))
  const material = await crypto.subtle.importKey('raw', omk as BufferSource, 'HKDF', false, ['deriveBits'])
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256',
    salt: utf8(organizationId) as BufferSource, info: utf8(DOMAIN) as BufferSource }, material, 256))
}

function authenticatedFields(organizationId: string, revision: number): Uint8Array {
  return utf8(JSON.stringify([DOMAIN, organizationId, revision]))
}

export async function sealUseOnlyTrustRegistry(
  organizationId: string,
  omk: Uint8Array,
  registry: UseOnlyTrustRegistry,
): Promise<SealedUseOnlyTrustRegistry> {
  const trustKey = await deriveUseOnlyTrustKey(organizationId, omk)
  try {
    return await sealUseOnlyTrustRegistryWithKey(organizationId, trustKey, registry)
  } finally {
    trustKey.fill(0)
  }
}

export async function sealUseOnlyTrustRegistryWithKey(
  organizationId: string,
  trustKey: Uint8Array,
  registry: UseOnlyTrustRegistry,
): Promise<SealedUseOnlyTrustRegistry> {
  validateRegistry(registry, organizationId)
  if (!isLiveKeyBuffer(trustKey)) throw new Error(t('受取端末の信頼記録の鍵がありません。'))
  const key = await crypto.subtle.importKey('raw', trustKey as BufferSource, 'AES-GCM', false, ['encrypt'])
  const iv = randomBytes(12)
  const plaintext = utf8(JSON.stringify(registry))
  try {
    const ciphertext = await crypto.subtle.encrypt({
      name: 'AES-GCM', iv: iv as BufferSource, additionalData: authenticatedFields(organizationId, registry.revision) as BufferSource,
    }, key, plaintext as BufferSource)
    if (!isLiveKeyBuffer(trustKey)) throw new Error(t('受取端末の信頼記録の鍵がありません。'))
    const encoded = toBase64Url(new Uint8Array(ciphertext))
    if (encoded.length > MAX_CIPHERTEXT_LENGTH) throw new Error(t('受取端末の信頼記録が大きすぎます。'))
    return { revision: registry.revision, iv: toBase64Url(iv), ciphertext: encoded }
  } finally {
    plaintext.fill(0)
  }
}

export async function openUseOnlyTrustRegistry(
  organizationId: string,
  omk: Uint8Array,
  sealed: SealedUseOnlyTrustRegistry,
  previous?: UseOnlyTrustCheckpoint,
): Promise<{ registry: UseOnlyTrustRegistry; checkpoint: UseOnlyTrustCheckpoint }> {
  const trustKey = await deriveUseOnlyTrustKey(organizationId, omk)
  try {
    return await openUseOnlyTrustRegistryWithKey(organizationId, trustKey, sealed, previous)
  } finally {
    trustKey.fill(0)
  }
}

export async function openUseOnlyTrustRegistryWithKey(
  organizationId: string,
  trustKey: Uint8Array,
  sealed: SealedUseOnlyTrustRegistry,
  previous?: UseOnlyTrustCheckpoint,
): Promise<{ registry: UseOnlyTrustRegistry; checkpoint: UseOnlyTrustCheckpoint }> {
  if (!validRevision(sealed.revision) || sealed.revision < (previous?.revision ?? 1) ||
      typeof sealed.iv !== 'string' || sealed.iv.length !== 16 ||
      typeof sealed.ciphertext !== 'string' || sealed.ciphertext.length < 22 || sealed.ciphertext.length > MAX_CIPHERTEXT_LENGTH) {
    throw new Error(t('受取端末の信頼記録の世代または形式が正しくありません。'))
  }
  const iv = fromBase64Url(sealed.iv)
  const ciphertext = fromBase64Url(sealed.ciphertext)
  const digest = toBase64Url(await sha256(concatBytes(iv, ciphertext)))
  if (previous?.revision === sealed.revision && previous.digest !== digest) {
    throw new Error(t('同じ世代の信頼記録が一致しません。'))
  }
  if (!isLiveKeyBuffer(trustKey)) throw new Error(t('受取端末の信頼記録の鍵がありません。'))
  const key = await crypto.subtle.importKey('raw', trustKey as BufferSource, 'AES-GCM', false, ['decrypt'])
  const plaintext = new Uint8Array(await crypto.subtle.decrypt({
    name: 'AES-GCM', iv: iv as BufferSource, additionalData: authenticatedFields(organizationId, sealed.revision) as BufferSource,
  }, key, ciphertext as BufferSource))
  try {
    if (!isLiveKeyBuffer(trustKey)) throw new Error(t('受取端末の信頼記録の鍵がありません。'))
    const registry = JSON.parse(decodeUtf8(plaintext)) as UseOnlyTrustRegistry
    validateRegistry(registry, organizationId)
    if (registry.revision !== sealed.revision) throw new Error(t('受取端末の信頼記録の世代が一致しません。'))
    return { registry, checkpoint: { revision: registry.revision, digest } }
  } finally {
    plaintext.fill(0)
  }
}
