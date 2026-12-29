import { constantTimeEqual, fromBase64Url, toBase64Url, utf8 } from './encoding'
import type { KdfParameters, WrappedSpaceKey } from './types'

/**
 * Authentication tag for an unlock-key rewrap.
 *
 * Only a holder of the Space DEK can compute it, so a stolen device token alone cannot
 * push a newer-generation wrap that other devices would adopt. The server checks the
 * shape only; receivers verify it with the DEK they already hold while unlocked.
 */
const REWRAP_INFO = utf8('kv-rewrap-v1')
const RECIPIENT_PROOF_INFO = utf8('kv-recipient-proof-v1')

export interface RewrapTagContext {
  vaultId: string
  spaceId: string
}

/** The management key wrap is tagged with the personal Space DEK under its own context. */
export function managementRewrapContext(organizationId: string): RewrapTagContext {
  return { vaultId: `organization:${organizationId}`, spaceId: 'management' }
}

function canonicalKdf(kdf: KdfParameters | undefined): unknown {
  if (!kdf) return null
  return [kdf.name, kdf.salt, kdf.userKekSalt, kdf.memoryKiB, kdf.iterations, kdf.parallelism]
}

function wrapFields(context: RewrapTagContext, wrapped: WrappedSpaceKey): unknown[] {
  // A JSON array keeps every field length-delimited, so no two inputs share an encoding.
  return [
    context.vaultId, context.spaceId, wrapped.recipientType, wrapped.recipientId,
    wrapped.generation ?? 0, wrapped.algorithm, wrapped.iv, wrapped.ciphertext, canonicalKdf(wrapped.kdf),
  ]
}

function tagInput(context: RewrapTagContext, wrapped: WrappedSpaceKey): Uint8Array {
  return utf8(JSON.stringify(['kv-rewrap-v1', ...wrapFields(context, wrapped)]))
}

async function tagKey(dek: Uint8Array, purpose = REWRAP_INFO, usage: 'sign' | 'verify' = 'sign'): Promise<CryptoKey> {
  if (dek.length !== 32) throw new Error('Space DEK must be exactly 32 bytes')
  const material = await crypto.subtle.importKey('raw', dek as BufferSource, 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0) as BufferSource, info: purpose as BufferSource },
    material,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    [usage],
  )
}

/** HMAC-SHA256 under HKDF(DEK, "kv-rewrap-v1") over the wrap's identity, generation, ciphertext and KDF. */
export async function rewrapTag(dek: Uint8Array, context: RewrapTagContext, wrapped: WrappedSpaceKey): Promise<string> {
  const signature = await crypto.subtle.sign('HMAC', await tagKey(dek), tagInput(context, wrapped) as BufferSource)
  return toBase64Url(new Uint8Array(signature))
}

/** Returns the wrap with a fresh tag; any previous tag is replaced. */
export async function withRewrapTag(
  dek: Uint8Array,
  context: RewrapTagContext,
  wrapped: WrappedSpaceKey,
): Promise<WrappedSpaceKey> {
  const { rewrapTag: _previous, ...untagged } = wrapped
  return { ...untagged, rewrapTag: await rewrapTag(dek, context, untagged) }
}

/** True only for a wrap whose tag was made with this DEK for exactly these fields. */
export async function verifyRewrapTag(dek: Uint8Array, context: RewrapTagContext, wrapped: WrappedSpaceKey): Promise<boolean> {
  if (typeof wrapped.rewrapTag !== 'string') return false
  let actual: Uint8Array
  try { actual = fromBase64Url(wrapped.rewrapTag) } catch { return false }
  if (actual.length !== 32) return false
  const expected = fromBase64Url(await rewrapTag(dek, context, wrapped))
  return constantTimeEqual(actual, expected)
}

export interface RecipientProofContext extends RewrapTagContext {
  organizationId: string
}

function recipientProofInput(context: RecipientProofContext, wrapped: WrappedSpaceKey): Uint8Array {
  return utf8(JSON.stringify([
    'kv-recipient-proof-v1', context.organizationId, ...wrapFields(context, wrapped), wrapped.rewrapTag ?? null,
  ]))
}

export async function withRecipientProof(
  personalDek: Uint8Array, context: RecipientProofContext, wrapped: WrappedSpaceKey,
): Promise<WrappedSpaceKey> {
  if (wrapped.recipientType !== 'user') throw new Error('A recipient proof requires a user wrap')
  const input = recipientProofInput(context, wrapped)
  const proof = await crypto.subtle.sign('HMAC', await tagKey(personalDek, RECIPIENT_PROOF_INFO), input as BufferSource)
  return { ...wrapped, recipientProof: toBase64Url(new Uint8Array(proof)) }
}

export async function verifyRecipientProof(
  personalDek: Uint8Array, context: RecipientProofContext, wrapped: WrappedSpaceKey,
): Promise<boolean> {
  if (wrapped.recipientType !== 'user' || typeof wrapped.recipientProof !== 'string') return false
  let proof: Uint8Array
  try { proof = fromBase64Url(wrapped.recipientProof) } catch { return false }
  if (proof.length !== 32 || toBase64Url(proof) !== wrapped.recipientProof) return false
  const input = recipientProofInput(context, wrapped)
  return crypto.subtle.verify('HMAC', await tagKey(personalDek, RECIPIENT_PROOF_INFO, 'verify'),
    proof as BufferSource, input as BufferSource)
}
