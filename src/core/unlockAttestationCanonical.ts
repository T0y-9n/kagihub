// ---- The bytes signed by UnlockAttestationV1 ----
//
// This covers only the **Ed25519 canonical bytes** of the spec.
// Handshake, verification, revocation list and ledger do not belong here.
//
// Why lengths are prefixed
//   Joining with delimiters alone means that **once a value contains the delimiter, different content
//   yields the same bytes**. Without a canonical form one attestation could be encoded two ways and
//   verify under only one. The broker's `canonicalAuth` and `canonicalSigningBytes` already use
//   `<utf8 byte length>:<value>`, so **follow the same form**: one product, one encoding style.
//
// Why the challenge is nested and length-prefixed as a single field
//   If its fields were flattened into the attestation's, **the bytes would not show where the
//   challenge ends**. Adding one challenge field later could produce the same bytes as a different,
//   older attestation. Wrapping the nested part as one field keeps the boundary in the encoding.
//
// What goes into the signature
//   The **whole** challenge. Signing only the nonce would let the same nonce be attached to another
//   command. `commandSha256` is included, which binds the proof to that command.
//   **Values claimed by the webview never enter the challenge**, or one line in the renderer could
//   choose what the proof says.
//
// Fields deliberately excluded by the spec
//   `revokedAt`  A signing-time value, so it **cannot prove a later revocation**. Revocation is checked
//                against the current revocation list at consume time.
//   `expiresAt`  Not held by the attestation. The only deadline is the challenge's, about 10 seconds.
//                The 15 minutes belong to the root grant's expiry, a different layer.

import { utf8 } from './encoding'

/**
 * Domain separator.
 *
 * Prevents **one purpose's bytes from passing as another's** when the same key signs for another
 * purpose. Same position and construction as the broker's `KV-CLIENT-V2`.
 */
const DOMAIN = 'KV-UNLOCK-ATTESTATION-V1'
const SUBJECT_FIELDS = new Set([
  'version', 'id', 'actorId', 'realmId', 'deviceId', 'unlockEpoch', 'signingKeyId', 'challenge',
  'issuedAt',
])
const CHALLENGE_FIELDS = new Set([
  'version', 'nonce', 'commandSha256', 'trustedChannelId', 'kernelInstanceId', 'kernelGeneration',
  'expiresAt',
])
const RFC3339_UTC_MILLIS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u

/** Challenge issued by Code:Rei. **All of it is signed.** */
export interface UnlockChallengeV1 {
  version: 1
  /** Single use. Consumed only once. */
  nonce: string
  /** Hash of the command itself. **The body is not included** (so secret values appear nowhere). */
  commandSha256: string
  /** Which entry point the command came from. */
  trustedChannelId: string
  kernelInstanceId: string
  /** Changes when the kernel restarts. */
  kernelGeneration: number
  /** About 10 seconds. **Only the challenge has an expiry.** */
  expiresAt: string
}

/**
 * What is signed: `UnlockAttestationV1` minus `signature`.
 *
 * The complete type including `signature`, and the handshake, belong elsewhere, so this holds
 * **only the fields needed for the preimage**.
 */
export interface UnlockAttestationSubjectV1 {
  version: 1
  /** The unit of revocation and consumption. */
  id: string
  /** Registered stable UUID. **Not a fixed role name**: that would be the same string in another realm too,
   * and we could not say which registration the proof is for. */
  actorId: string
  /** Same as above. */
  realmId: string
  /** Random per device. **No shared value such as `pwa-local`.** */
  deviceId: string
  /** Increases on every unlock. Invalidated by locking. */
  unlockEpoch: number
  signingKeyId: string
  challenge: UnlockChallengeV1
  issuedAt: string
}

/**
 * The single failure of this module.
 *
 * This is **not a refusal reason that goes on the wire**. It only happens when the caller passes a
 * value that cannot be canonically encoded, which is a construction error. Reasons are not broken
 * down, to avoid adding protocol states the spec does not have.
 */
const CANONICAL_INVALID = 'UNLOCK_ATTESTATION_CANONICAL_INVALID'

/**
 * Encode one integer field.
 *
 * Allowing non-integers breaks canonical form: `1`, `1.0` and `-0` are equal in JavaScript,
 * yet their `String()` results differ (`'1'` / `'1'` / `'0'`), `1e21` becomes
 * `'1e+21'`, and beyond the safe integer range **different values give the same string**.
 * The range is therefore narrowed to keep "one value = one representation".
 */
function integerField(value: unknown): string {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || Object.is(value, -0)) {
    throw new Error(CANONICAL_INVALID)
  }
  return String(value)
}

/** Encode one string field. The content is not checked: the length prefix makes any character unambiguous. */
function stringField(value: unknown): string {
  if (typeof value !== 'string') throw new Error(CANONICAL_INVALID)
  return value
}

function exactKeys(value: object, expected: ReadonlySet<string>): boolean {
  const keys = Object.keys(value)
  return keys.length === expected.size && keys.every((key) => expected.has(key))
}

function timestampField(value: unknown): string {
  const timestamp = stringField(value)
  if (!RFC3339_UTC_MILLIS.test(timestamp)) throw new Error(CANONICAL_INVALID)
  const parsed = new Date(timestamp)
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== timestamp) {
    throw new Error(CANONICAL_INVALID)
  }
  return timestamp
}

/**
 * Join already-encoded fields as `<utf8 byte length>:<value>`.
 *
 * Length is counted in **UTF-8 bytes**. JavaScript's `String.length` counts UTF-16 code units, which
 * differs from the byte count for emoji or combining characters; with a wrong length prefixed, the
 * verifier cannot reproduce the same boundaries.
 */
function joinFields(fields: readonly string[]): string {
  return fields.map((value) => `${utf8(value).length}:${value}`).join('')
}

/** Fold the challenge into one field. The outer length prefix carries the boundary. */
function canonicalChallenge(challenge: UnlockChallengeV1): string {
  if (!exactKeys(challenge, CHALLENGE_FIELDS) || challenge.version !== 1) {
    throw new Error(CANONICAL_INVALID)
  }
  return joinFields([
    integerField(challenge.version),
    stringField(challenge.nonce),
    stringField(challenge.commandSha256),
    stringField(challenge.trustedChannelId),
    stringField(challenge.kernelInstanceId),
    integerField(challenge.kernelGeneration),
    timestampField(challenge.expiresAt),
  ])
}

/**
 * Derive the exact bytes an unlock attestation signs over.
 *
 * **Signing and verification both use only this function.** If the preimage were built in two places,
 * fixing one would leave the other stale, producing a bug where **a verification failure cannot be told
 * apart from a forgery**.
 *
 * Not a single byte of secret goes in: at most the challenge's `commandSha256` (hash of the command),
 * never the command body or a key.
 */
export function unlockAttestationCanonicalBytes(subject: UnlockAttestationSubjectV1): Uint8Array {
  if (!subject || typeof subject !== 'object' || !exactKeys(subject, SUBJECT_FIELDS) || subject.version !== 1) {
    throw new Error(CANONICAL_INVALID)
  }
  if (!subject.challenge || typeof subject.challenge !== 'object') throw new Error(CANONICAL_INVALID)
  const body = joinFields([
    integerField(subject.version),
    stringField(subject.id),
    stringField(subject.actorId),
    stringField(subject.realmId),
    stringField(subject.deviceId),
    integerField(subject.unlockEpoch),
    stringField(subject.signingKeyId),
    canonicalChallenge(subject.challenge),
    timestampField(subject.issuedAt),
  ])
  return utf8(`${DOMAIN}\n${body}`)
}
