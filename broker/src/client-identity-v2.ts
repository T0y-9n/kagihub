// Ed25519 client identities: the registered clients and the verification of their signatures.
//
// External schema: `broker/schema/client_identity_v2.schema.json` is authoritative for the fields.
//
// ★The difference from v1 (challenge-auth.ts) comes down to one point.
//   v1 is an HMAC with a shared secret, so **the verifier holds the same key as the signer.**
//   It therefore cannot prove to a third party who signed. v2 uses Ed25519 per client, and
//   **the broker holds only public keys.** Even if the whole broker leaks, no key in it can impersonate
//   anyone.
//
// ★Separation of purposes. The authentication key and the audit-signing key must not be the same key.
//   An authentication key dies immediately on revocation, while the value of an audit signature is that
//   **past records can still be verified later**. With one key, revoking it would make every past audit
//   record unverifiable.
//
// ★realm_id is **allocated only by the Code:Rei control plane.**
//   KagiHub only stores the Space mapping; **it neither allocates ids nor hashes names into them.**
//   Words such as `company` / `personal` / `staff` are **kinds and slugs, not identifiers.**
//   The string realms that exist in various places today are handled by a separate, versioned migration
//   gate (they are not silently turned into aliases).
//
// timingSafeEqual is not needed: Ed25519 verification does not treat signature contents as secret
// (verifying with a public key has no secret that could leak through comparison timing). The v1 HMAC path
// does need timingSafeEqual, because the side doing the comparison holds the secret.
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto'

export type KeyPurpose = 'authentication' | 'audit-signing'
export type ClientKind = 'local' | 'extension' | 'paired-app'

export interface PublicKeyDescriptor {
  key_id: string
  algorithm: 'ed25519'
  public_key_b64: string
  purpose: KeyPurpose
}

export interface ClientIdentityV2 {
  schema_version: 2
  /** ★Non-nil UUID allocated by the control plane. KagiHub does not allocate it. */
  realm_id: string
  /** ★Not an identifier. A kind for people to read (company / personal / staff and so on). */
  realm_kind?: string
  /** ★Not an identifier. A short name for people to read. */
  realm_slug?: string
  client_id: string
  /** ★The appId from the HMAC era, stored as is. Never renamed or overloaded. */
  external_client_id: string
  registration_ref: string
  client_kind: ClientKind
  key_generation: number
  authentication_key: PublicKeyDescriptor
  audit_signing_key?: PublicKeyDescriptor
  binary_sha256?: string
  actor_id?: string
  registered_at: number
  revoked_at?: number | null
  locked?: boolean
}

export interface SignedRequestInput {
  realmId: string
  clientId: string
  keyGeneration: number
  bootId: string
  challengeNonce: string
  clientNonce: string
  expiresAt: number
  method: string
  path: string
  bodySha256: string
  actorId?: string
}

export interface VerifiedClientContext {
  readonly realmId: string
  readonly clientId: string
  readonly externalClientId: string
  readonly registrationRef: string
  readonly clientKind: ClientKind
  readonly keyId: string
  readonly keyGeneration: number
  readonly actorId?: string
  readonly verifiedAt: number
}

export type VerifyRefusal =
  | 'BOOT_MISMATCH'
  | 'UNKNOWN_CLIENT'
  | 'REVOKED'
  | 'LOCKED'
  | 'GENERATION_STALE'
  | 'ACTOR_MISMATCH'
  | 'EXPIRED'
  | 'REPLAYED'
  | 'BAD_SIGNATURE'

export type VerifyResult =
  | { ok: true; context: VerifiedClientContext }
  | { ok: false; reason: VerifyRefusal }

export class ClientIdentityError extends Error {
  constructor(readonly code: string, detail?: string) {
    super(detail ? `${code}: ${detail}` : code)
    this.name = 'ClientIdentityError'
  }
}

const B64URL_32 = /^[A-Za-z0-9_-]{43}$/u
const B64URL_64 = /^[A-Za-z0-9_-]{86}$/u
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u
const NIL_UUID = '00000000-0000-0000-0000-000000000000'
const EXTERNAL_ID = /^[a-z0-9][a-z0-9-]{0,63}$/u
const OPAQUE_REF = /^[A-Za-z0-9_-]{22,64}$/u
const SHA256_HEX = /^[a-f0-9]{64}$/u
const CLIENT_KINDS = new Set<ClientKind>(['local', 'extension', 'paired-app'])

// ---------------------------------------------------------------- Runtime validation at the entry point
//
// ★Types exist only at compile time. **Unless values are checked on entry, unknown fields go straight into
// the ledger.** A secret field was once passed through this way, so the schema rules are also applied at
// runtime.

/**
 * Names used for secret material. **Rejected by name alone, without reading the content**: removing them
 * later is too late.
 */
const SECRET_FIELD_NAMES = new Set([
  'd', 'k', 'private_key', 'privateKey', 'private_key_b64', 'secret', 'secret_key',
  'token', 'password', 'passphrase', 'seed', 'salt',
])

const IDENTITY_FIELDS = new Set([
  'schema_version', 'realm_id', 'realm_kind', 'realm_slug', 'client_id', 'external_client_id',
  'registration_ref', 'client_kind', 'key_generation', 'authentication_key', 'audit_signing_key',
  'binary_sha256', 'actor_id', 'registered_at', 'revoked_at', 'locked',
])
const DESCRIPTOR_FIELDS = new Set(['key_id', 'algorithm', 'public_key_b64', 'purpose'])

function checkFieldNames(value: object, allowed: Set<string>, where: string): void {
  for (const name of Object.keys(value)) {
    if (SECRET_FIELD_NAMES.has(name)) throw new ClientIdentityError('SECRET_FIELD', `${where}.${name}`)
    if (!allowed.has(name)) throw new ClientIdentityError('UNKNOWN_FIELD', `${where}.${name}`)
  }
}

function requireUuid(value: unknown, field: string): string {
  if (typeof value !== 'string' || !UUID.test(value)) throw new ClientIdentityError('BAD_UUID', field)
  if (value === NIL_UUID) throw new ClientIdentityError('NIL_UUID', field)
  return value
}

function checkDescriptor(raw: unknown, expected: KeyPurpose, where: string): PublicKeyDescriptor {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new ClientIdentityError('BAD_KEY_DESCRIPTOR', where)
  }
  checkFieldNames(raw, DESCRIPTOR_FIELDS, where)
  const descriptor = raw as PublicKeyDescriptor
  if (descriptor.algorithm !== 'ed25519') throw new ClientIdentityError('UNSUPPORTED_ALGORITHM', where)
  if (typeof descriptor.public_key_b64 !== 'string' || !B64URL_32.test(descriptor.public_key_b64)) {
    throw new ClientIdentityError('BAD_PUBLIC_KEY', where)
  }
  if (descriptor.purpose !== expected) {
    throw new ClientIdentityError('PURPOSE_MISMATCH', `${where}: ${String(descriptor.purpose)} != ${expected}`)
  }
  if (descriptor.key_id !== keyIdFor(descriptor.public_key_b64)) {
    throw new ClientIdentityError('KEY_ID_MISMATCH', where)
  }
  return descriptor
}

/** Applies the schema rules at runtime. **Only what passes gets into the ledger.** */
function validateIdentity(raw: unknown): ClientIdentityV2 {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new ClientIdentityError('BAD_IDENTITY')
  }
  checkFieldNames(raw, IDENTITY_FIELDS, 'identity')
  const identity = raw as ClientIdentityV2
  if (identity.schema_version !== 2) throw new ClientIdentityError('UNSUPPORTED_SCHEMA_VERSION')
  requireUuid(identity.realm_id, 'realm_id')
  requireUuid(identity.client_id, 'client_id')
  if (identity.actor_id !== undefined) requireUuid(identity.actor_id, 'actor_id')
  if (typeof identity.external_client_id !== 'string' || !EXTERNAL_ID.test(identity.external_client_id)) {
    throw new ClientIdentityError('BAD_EXTERNAL_CLIENT_ID')
  }
  if (typeof identity.registration_ref !== 'string' || !OPAQUE_REF.test(identity.registration_ref)) {
    throw new ClientIdentityError('BAD_REGISTRATION_REF')
  }
  if (!CLIENT_KINDS.has(identity.client_kind)) throw new ClientIdentityError('BAD_CLIENT_KIND')
  if (!Number.isSafeInteger(identity.key_generation) || identity.key_generation < 1) {
    throw new ClientIdentityError('BAD_KEY_GENERATION')
  }
  if (!Number.isSafeInteger(identity.registered_at) || identity.registered_at < 0) {
    throw new ClientIdentityError('BAD_REGISTERED_AT')
  }
  if (identity.binary_sha256 !== undefined && !SHA256_HEX.test(identity.binary_sha256)) {
    throw new ClientIdentityError('BAD_BINARY_SHA256')
  }
  if (identity.locked !== undefined && typeof identity.locked !== 'boolean') {
    throw new ClientIdentityError('BAD_LOCKED')
  }
  for (const field of ['realm_kind', 'realm_slug'] as const) {
    const value = identity[field]
    if (value !== undefined && (typeof value !== 'string' || value.length < 1 || value.length > 64)) {
      throw new ClientIdentityError('BAD_REALM_LABEL', field)
    }
  }
  checkDescriptor(identity.authentication_key, 'authentication', 'authentication_key')
  if (identity.audit_signing_key !== undefined) {
    checkDescriptor(identity.audit_signing_key, 'audit-signing', 'audit_signing_key')
    // ★The crux: with one key for both purposes, revoking it would make past audit records unverifiable.
    if (identity.audit_signing_key.public_key_b64 === identity.authentication_key.public_key_b64) {
      throw new ClientIdentityError('PURPOSE_CONFLICT', 'authentication key reused for audit signing')
    }
  }
  return identity
}

/** A copy detached from both input and output. **It cannot be changed afterwards.** */
function frozenCopy(identity: ClientIdentityV2): ClientIdentityV2 {
  const copy = structuredClone(identity)
  Object.freeze(copy.authentication_key)
  if (copy.audit_signing_key) Object.freeze(copy.audit_signing_key)
  return Object.freeze(copy)
}

/**
 * A canonical string that does not depend on field order.
 *
 * > [!warning] Do not use `JSON.stringify(value, Object.keys(value).sort())`
 * > The second argument is a replacer, and **passing an array makes it a filter that keeps only those
 * names.**
 * > Nested field names are not in the list, so the whole content of `authentication_key` is dropped and
 * > **two identities with different keys look the same.** This really happened and a test caught it.
 */
function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null'
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, item]) => item !== undefined)
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
  return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonicalJson(item)}`).join(',')}}`
}

function sameIdentity(left: ClientIdentityV2, right: ClientIdentityV2): boolean {
  return canonicalJson(left) === canonicalJson(right)
}

// ---------------------------------------------------------------- Context boundary

interface ContextBinding {
  registry: ClientRegistryV2
  clientId: string
  keyGeneration: number
  keyId: string
  bootId: string
}

/**
 * ★A verified context can only be created inside this module. **That alone is not enough.**
 *
 * If membership were the only check, **a context would survive a revocation made after it was issued.**
 * So besides membership, every use also checks it **against the current ledger** (`assertVerified` below).
 */
const contextBindings = new WeakMap<VerifiedClientContext, ContextBinding>()

/**
 * Checks that this context really passed verification **and is still valid**.
 *
 * Throws if not. The return value exists only so the caller can narrow the type.
 */
export function assertVerified(candidate: unknown): VerifiedClientContext {
  if (typeof candidate !== 'object' || candidate === null) {
    throw new ClientIdentityError('CONTEXT_NOT_VERIFIED')
  }
  const binding = contextBindings.get(candidate as VerifiedClientContext)
  if (!binding) throw new ClientIdentityError('CONTEXT_NOT_VERIFIED')
  const reason = binding.registry.stillCurrent(binding)
  if (reason) throw new ClientIdentityError('CONTEXT_STALE', reason)
  return candidate as VerifiedClientContext
}

// ---------------------------------------------------------------- Bytes to be signed

function joinFields(fields: Array<string | number>): string {
  return fields
    .map((field) => {
      const value = String(field)
      return `${Buffer.byteLength(value, 'utf8')}:${value}`
    })
    .join('')
}

/**
 * ★The bytes to be signed.
 *
 * Why they start with `KV-CLIENT-V2` and the purpose: the v1 HMAC input starts with a length prefix, so
 * **without separate domains a signature from one could be reused in the other context.**
 */
export function canonicalSigningBytes(purpose: KeyPurpose, input: SignedRequestInput): Buffer {
  const body = joinFields([
    2,
    purpose,
    input.realmId,
    input.clientId,
    input.actorId ?? '',
    input.keyGeneration,
    input.bootId,
    input.challengeNonce,
    input.clientNonce,
    input.expiresAt,
    input.method.toUpperCase(),
    input.path,
    input.bodySha256,
  ])
  return Buffer.from(`KV-CLIENT-V2\n${purpose}\n${body}`, 'utf8')
}

/** `key_id` is **derived from the public key itself**, so key and id can never disagree. */
export function keyIdFor(publicKeyB64: string): string {
  if (!B64URL_32.test(publicKeyB64)) throw new ClientIdentityError('BAD_PUBLIC_KEY')
  return createHash('sha256').update(Buffer.from(publicKeyB64, 'base64url')).digest('base64url')
}

function publicKeyOf(descriptor: PublicKeyDescriptor) {
  return createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: descriptor.public_key_b64 },
    format: 'jwk',
  })
}

// ---------------------------------------------------------------- Ledger

export class ClientRegistryV2 {
  private readonly clients = new Map<string, ClientIdentityV2>()
  /** Public key -> client_id. **One key must not be bound to two identities.** */
  private readonly keyOwners = new Map<string, string>()
  private readonly consumedNonces = new Set<string>()

  constructor(readonly bootId: string) {
    if (!/^[A-Za-z0-9_-]{22,43}$/u.test(bootId)) throw new ClientIdentityError('BAD_BOOT_ID')
  }

  /**
   * ★Re-registration is accepted only as a resend of exactly the same content.
   *
   * Overwriting freely would let **a mere re-registration undo a revocation and roll back the generation.**
   * That is a way around revocation and destroys its meaning.
   */
  register(raw: ClientIdentityV2): void {
    const identity = validateIdentity(raw)
    const existing = this.clients.get(identity.client_id)
    if (existing) {
      if (sameIdentity(existing, identity)) return // Only a resend of the same content is accepted silently
      throw new ClientIdentityError(
        'CONFLICT',
        `client ${identity.client_id} is already registered with different content`,
      )
    }
    for (const descriptor of [identity.authentication_key, identity.audit_signing_key]) {
      if (!descriptor) continue
      const owner = this.keyOwners.get(descriptor.public_key_b64)
      if (owner !== undefined && owner !== identity.client_id) {
        throw new ClientIdentityError('KEY_ALREADY_BOUND', `key belongs to ${owner}`)
      }
    }
    const stored = frozenCopy(identity)
    this.clients.set(stored.client_id, stored)
    for (const descriptor of [stored.authentication_key, stored.audit_signing_key]) {
      if (descriptor) this.keyOwners.set(descriptor.public_key_b64, stored.client_id)
    }
  }

  /** Revoke. **The generation advances too**, so signatures claiming the old generation never match again. */
  revoke(clientId: string, now: number): void {
    const identity = this.clients.get(clientId)
    if (!identity) throw new ClientIdentityError('UNKNOWN_CLIENT')
    this.clients.set(
      clientId,
      frozenCopy({ ...identity, revoked_at: now, key_generation: identity.key_generation + 1 }),
    )
  }

  /** Advances only the generation, for example when a key is replaced. */
  bumpGeneration(clientId: string): void {
    const identity = this.clients.get(clientId)
    if (!identity) throw new ClientIdentityError('UNKNOWN_CLIENT')
    this.clients.set(clientId, frozenCopy({ ...identity, key_generation: identity.key_generation + 1 }))
  }

  /** Lock. **Unlike revocation it can be undone.** The refusal reason is separate as well. */
  setLocked(clientId: string, locked: boolean): void {
    const identity = this.clients.get(clientId)
    if (!identity) throw new ClientIdentityError('UNKNOWN_CLIENT')
    this.clients.set(clientId, frozenCopy({ ...identity, locked }))
  }

  /**
   * The form written out from the ledger. **Public keys only; changing the returned copy does not affect the
   * ledger.**
   */
  exportForLedger(): ClientIdentityV2[] {
    return [...this.clients.values()].map((identity) => structuredClone(identity))
  }

  /**
   * Whether an issued context **is still good now**.
   * Returns why it is not (`null` if it is). Called from `assertVerified`.
   */
  stillCurrent(binding: ContextBinding): string | null {
    if (binding.bootId !== this.bootId) return 'BOOT_CHANGED'
    const identity = this.clients.get(binding.clientId)
    if (!identity) return 'CLIENT_GONE'
    if (identity.revoked_at !== undefined && identity.revoked_at !== null) return 'REVOKED'
    if (identity.locked === true) return 'LOCKED'
    if (identity.key_generation !== binding.keyGeneration) return 'GENERATION_CHANGED'
    if (identity.authentication_key.key_id !== binding.keyId) return 'KEY_CHANGED'
    return null
  }

  /**
   * Verifies the signature and **creates a verified context** only if it passes.
   *
   * The order of refusals matters. Revocation is checked before the generation: revoking also advances the
   * generation, so the reverse order would turn "revoked" into "stale generation" and change the reason
   * shown.
   */
  verify(input: SignedRequestInput, signatureB64: string, now: number): VerifyResult {
    if (input.bootId !== this.bootId) return { ok: false, reason: 'BOOT_MISMATCH' }
    const identity = this.clients.get(input.clientId)
    if (!identity) return { ok: false, reason: 'UNKNOWN_CLIENT' }
    if (identity.revoked_at !== undefined && identity.revoked_at !== null) return { ok: false, reason: 'REVOKED' }
    if (identity.locked === true) return { ok: false, reason: 'LOCKED' }
    if (input.keyGeneration !== identity.key_generation) return { ok: false, reason: 'GENERATION_STALE' }
    // ★Compare the signed actor with the ledger's actor, **including whether there is one**.
    // An actor inside the signature means nothing unless it is checked against the ledger.
    if ((input.actorId ?? null) !== (identity.actor_id ?? null)) return { ok: false, reason: 'ACTOR_MISMATCH' }
    if (input.realmId !== identity.realm_id) return { ok: false, reason: 'BAD_SIGNATURE' }
    // ★The boundary is inclusive: at the exact moment of expiry it no longer passes.
    if (now >= input.expiresAt) return { ok: false, reason: 'EXPIRED' }

    const nonceKey = `${input.clientId} ${input.challengeNonce}`
    if (this.consumedNonces.has(nonceKey)) return { ok: false, reason: 'REPLAYED' }
    if (!B64URL_64.test(signatureB64)) return { ok: false, reason: 'BAD_SIGNATURE' }

    const bytes = canonicalSigningBytes('authentication', input)
    let good = false
    try {
      good = cryptoVerify(null, bytes, publicKeyOf(identity.authentication_key), Buffer.from(signatureB64, 'base64url'))
    } catch {
      good = false
    }
    if (!good) return { ok: false, reason: 'BAD_SIGNATURE' }

    // ★The nonce is consumed only when verification succeeds.
    // If failed attempts consumed it, anyone could kill a legitimate request just by sending its nonce.
    this.consumedNonces.add(nonceKey)

    const context: VerifiedClientContext = Object.freeze({
      realmId: identity.realm_id,
      clientId: identity.client_id,
      externalClientId: identity.external_client_id,
      registrationRef: identity.registration_ref,
      clientKind: identity.client_kind,
      keyId: identity.authentication_key.key_id,
      keyGeneration: identity.key_generation,
      ...(identity.actor_id ? { actorId: identity.actor_id } : {}),
      verifiedAt: now,
    })
    contextBindings.set(context, {
      registry: this,
      clientId: identity.client_id,
      keyGeneration: identity.key_generation,
      keyId: identity.authentication_key.key_id,
      bootId: this.bootId,
    })
    return { ok: true, context }
  }
}

// ---------------------------------------------------------------- v1 capability table

/**
 * ★Capabilities **allowed** to a client authenticated with v1 (HMAC). **Everything not listed is refused.**
 *
 * A deny list was fail-open: a new capability missing from it would pass silently.
 * **With an allow list, unknown capabilities fall on the refused side.**
 */
export const V1_ALLOWED_CAPABILITIES = Object.freeze(['read-request-status', 'list-candidates'] as const)

/**
 * Whether a v1 context may use the capability. **Unknown capabilities are false.**
 *
 * Why v1 cannot do powerful operations: it uses a shared secret, so it cannot prove to a third party who
 * signed. Issuing a root grant or an independent audit signature is therefore impossible in principle.
 * Decisions based on the generation are impossible too, as the shared-token path has no generation.
 */
export function v1MayUse(capability: string): boolean {
  return (V1_ALLOWED_CAPABILITIES as readonly string[]).includes(capability)
}
