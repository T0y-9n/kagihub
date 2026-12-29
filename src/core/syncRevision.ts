import { fromBase64Url, sha256, toBase64Url, utf8 } from './encoding'
import type { VaultEnvelope } from './types'

const PURPOSE = 'key-vault/sync-revision/v1'

export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(',')}]`
  if (typeof value === 'object' && value !== null) {
    const record = value as Record<string, unknown>
    const keys = Object.keys(record).filter((key) => record[key] !== undefined).sort()
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(',')}}`
  }
  return JSON.stringify(value) ?? 'null'
}

async function envelopeDigest(envelope: VaultEnvelope): Promise<string> {
  const { syncRevision: _proof, ...fields } = envelope
  return toBase64Url(await sha256(utf8(canonicalJson(fields))))
}

async function revisionInput(envelope: VaultEnvelope, revision: number): Promise<Uint8Array> {
  return utf8(JSON.stringify([PURPOSE, revision, await envelopeDigest(envelope)]))
}

/** Confirms the returned bytes match the exact previously signed envelope. */
export async function matchesSignedEnvelope(value: unknown, expected: VaultEnvelope): Promise<boolean> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || !expected.syncRevision) return false
  const candidate = value as VaultEnvelope
  const proof = candidate.syncRevision
  return !!proof && Object.keys(proof).length === 2 && proof.revision === expected.syncRevision.revision &&
    proof.mac === expected.syncRevision.mac && await envelopeDigest(candidate) === await envelopeDigest(expected)
}

async function revisionKey(dek: Uint8Array, usage: 'sign' | 'verify'): Promise<CryptoKey> {
  if (dek.length !== 32) throw new Error('Space DEK must be exactly 32 bytes')
  const material = await crypto.subtle.importKey('raw', dek as BufferSource, 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: utf8(PURPOSE) as BufferSource },
    material, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, [usage],
  )
}

export async function withSyncRevision(dek: Uint8Array, envelope: VaultEnvelope, revision: number): Promise<VaultEnvelope> {
  if (envelope.formatVersion !== 2 || !Number.isSafeInteger(revision) || revision < 1) {
    throw new Error('A positive v2 sync revision is required')
  }
  const input = await revisionInput(envelope, revision)
  const signature = await crypto.subtle.sign('HMAC', await revisionKey(dek, 'sign'), input as BufferSource)
  return { ...envelope, syncRevision: { revision, mac: toBase64Url(new Uint8Array(signature)) } }
}

export async function verifySyncRevision(
  dek: Uint8Array,
  envelope: VaultEnvelope,
  revision: number,
  known?: NonNullable<VaultEnvelope['syncRevision']>,
): Promise<boolean> {
  const proof = envelope.syncRevision
  if (envelope.formatVersion !== 2 || !Number.isSafeInteger(revision) || revision < 1 ||
      !proof || proof.revision !== revision || Object.keys(proof).length !== 2 ||
      typeof proof.mac !== 'string' || proof.mac.length !== 43) return false
  if (known && (revision < known.revision ||
      (revision === known.revision && proof.mac !== known.mac))) return false
  try {
    const mac = fromBase64Url(proof.mac)
    if (mac.length !== 32 || toBase64Url(mac) !== proof.mac) return false
    const input = await revisionInput(envelope, revision)
    return await crypto.subtle.verify('HMAC', await revisionKey(dek, 'verify'), mac as BufferSource, input as BufferSource)
  } catch {
    return false
  }
}
