/**
 * Grant v2: types and checks so that **unlocking does not mean unconditional full authority**.
 *
 * **Nothing is saved here.** New fields must not be written into a production vault under schema v1.
 * All this stage does is **define the shape** and **map old grants to "unusable"**.
 *
 * Old grants have neither expiry nor identity. Passing what is missing as "probably fine" would keep
 * permanent full authority alive, so **anything missing is read as a refusal**.
 */

import policy from './grantPolicy.v1.json'

/** **The only** readable policy version. Whoever adds one decides how to interpret it. */
export const SUPPORTED_POLICY_VERSION = 1

/** Shape of an executable fingerprint: only **64 lowercase hex digits** are accepted. */
const BINARY_SHA256 = /^[0-9a-f]{64}$/

/**
 * Id of a registered peer. It is **matched against the client_id of a signed registration**,
 * so it differs from the existing `AppGrant.appId` slug (such as `mail-thunder`).
 * Allowing ambiguous slugs would break the mapping to the authenticated peer.
 */
const CLIENT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const NIL_CLIENT_ID = '00000000-0000-0000-0000-000000000000'

/** RFC3339 shape. **`Date.parse` accepts far too much**, so we define the shape ourselves. */
const RFC3339 =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})$/

/**
 * Whether it reads as RFC3339 and is **a time that actually exists**.
 *
 * A well-formed February 30 does not exist. **Check shape and content separately.**
 */
export function isRfc3339Instant(value: unknown): boolean {
  if (typeof value !== 'string') return false
  const matched = RFC3339.exec(value)
  if (!matched) return false
  const [, year, month, day, hour, minute, second, offset] = matched
  const y = Number(year)
  const mo = Number(month)
  const d = Number(day)
  const h = Number(hour)
  const mi = Number(minute)
  const sec = Number(second)
  if (mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59 || sec > 59) return false
  const built = new Date(Date.UTC(y, mo - 1, d, h, mi, sec))
  // A date like February 30 rolls over into the next month when built. If it rolls over, it does not exist.
  if (built.getUTCFullYear() !== y || built.getUTCMonth() !== mo - 1 || built.getUTCDate() !== d) {
    return false
  }
  if (offset !== 'Z') {
    if (Number(offset.slice(1, 3)) > 23 || Number(offset.slice(4, 6)) > 59) return false
  }
  return true
}

/** Identity. **Peers prove it in different ways**, so it cannot be forced into one shape. */
export type GrantSubject =
  | {
      /** Peers whose executable can be pinned (existing native apps). **Do not break this shape.** */
      kind: 'executable'
      binaryPath: string
      binarySha256: string
      realm: string
      intentId: string
      purpose: string
    }
  | {
      /** Peers whose executable cannot be pinned (Code:Rei). Identified by a signed registration. */
      kind: 'registered_client'
      clientId: string
      keyId: string
      /** **Only moves forward.** Raising it detaches grants bound to earlier epochs. */
      keyGeneration: number
      registrationRef: string
      realm: string
      intentId: string
      purpose: string
    }

/** How a grant ends. **All are terminal; there is no way back.** */
export type GrantTerminal =
  | 'CLOSED'
  | 'EXPIRED'
  | 'REVOKED'
  | 'SUPERSEDED'
  | 'LEGACY_DISABLED'

/** Policy values. **Not secret**, so they live in a bundled, versioned JSON file. */
export interface GrantPolicy {
  configVersion: number
  appGrant: { defaultTtlSeconds: number; maxTtlSeconds: number }
  commanderRootGrant: { maxTtlSeconds: number }
  credentialCapability: { ttlSeconds: number; maxUses: number }
}

/** Whether the value reads as a policy. **If not, do not issue** (fail-closed). */
export function readGrantPolicy(source: unknown = policy): GrantPolicy | null {
  if (!source || typeof source !== 'object') return null
  const value = source as Record<string, unknown>
  const positive = (candidate: unknown): candidate is number =>
    typeof candidate === 'number' && Number.isSafeInteger(candidate) && candidate > 0
  const app = value.appGrant as Record<string, unknown> | undefined
  const root = value.commanderRootGrant as Record<string, unknown> | undefined
  const capability = value.credentialCapability as Record<string, unknown> | undefined
  // Accept only known versions. Passing an unknown one as "probably readable" would later read
  //   fields whose meaning changed with the old interpretation.
  if (value.configVersion !== SUPPORTED_POLICY_VERSION) return null
  if (!app || !positive(app.defaultTtlSeconds) || !positive(app.maxTtlSeconds)) return null
  if (app.defaultTtlSeconds > app.maxTtlSeconds) return null
  if (!root || !positive(root.maxTtlSeconds)) return null
  if (!capability || !positive(capability.ttlSeconds) || !positive(capability.maxUses)) return null
  return {
    configVersion: value.configVersion,
    appGrant: {
      defaultTtlSeconds: app.defaultTtlSeconds,
      maxTtlSeconds: app.maxTtlSeconds,
    },
    commanderRootGrant: { maxTtlSeconds: root.maxTtlSeconds },
    credentialCapability: {
      ttlSeconds: capability.ttlSeconds,
      maxUses: capability.maxUses,
    },
  }
}

/** Reasons for refusing to issue. **A single doubtful input is enough to refuse.** */
export type IssueRefusal =
  | 'POLICY_UNREADABLE'
  | 'TTL_MISSING'
  | 'TTL_ABOVE_MAX'
  | 'SUBJECT_INCOMPLETE'

/** Whether the identity is complete. **All 7 fields (3 common + per-kind) are required.** */
export function subjectIsComplete(subject: GrantSubject | null | undefined): boolean {
  if (!subject) return false
  const filled = (value: unknown): boolean => typeof value === 'string' && value.trim() !== ''
  if (!filled(subject.realm) || !filled(subject.intentId) || !filled(subject.purpose)) return false
  if (subject.kind === 'executable') {
    // Accepting mixed case or short values **could make it look like another executable's fingerprint**.
    return filled(subject.binaryPath) && BINARY_SHA256.test(subject.binarySha256)
  }
  return (
    CLIENT_ID.test(subject.clientId) &&
    subject.clientId !== NIL_CLIENT_ID &&
    filled(subject.keyId) &&
    filled(subject.registrationRef) &&
    Number.isSafeInteger(subject.keyGeneration) &&
    // Epochs start at 1. Accepting 0 would make "not registered yet"
    //   indistinguishable from registered.
    subject.keyGeneration >= 1
  )
}

/**
 * Whether a grant may be issued. **Nothing is saved yet**: this only decides.
 *
 * Omitting `requestedTtlSeconds` uses the policy default. Exceeding the maximum is refused.
 */
export function decideIssue(
  subject: GrantSubject | null | undefined,
  requestedTtlSeconds?: number,
  source: unknown = policy,
): { ttlSeconds: number } | { refused: IssueRefusal } {
  const readPolicy = readGrantPolicy(source)
  if (!readPolicy) return { refused: 'POLICY_UNREADABLE' }
  if (!subjectIsComplete(subject)) return { refused: 'SUBJECT_INCOMPLETE' }
  const ttl = requestedTtlSeconds ?? readPolicy.appGrant.defaultTtlSeconds
  if (!Number.isSafeInteger(ttl) || ttl <= 0) return { refused: 'TTL_MISSING' }
  if (ttl > readPolicy.appGrant.maxTtlSeconds) return { refused: 'TTL_ABOVE_MAX' }
  return { ttlSeconds: ttl }
}

/**
 * Read an old grant. **Does not rewrite it.**
 *
 * A record with no expiry and no identity is read as **unusable**. Passing it silently would leave
 * permanent full authority alive. This is a read-side mapping, not a step that saves to the vault.
 */
export function readLegacyTerminal(stored: unknown): GrantTerminal | null {
  if (!stored || typeof stored !== 'object') return 'LEGACY_DISABLED'
  const value = stored as Record<string, unknown>
  if (typeof value.revokedAt === 'string' && value.revokedAt !== '') return 'REVOKED'
  // An unreadable expiry is **worse than none**: passing it would count as
  // "has an expiry". If it cannot be read, treat the grant as unusable.
  const rawExpiry = value.expiresAt
  const expiryPresent = typeof rawExpiry === 'string' && rawExpiry !== ''
  if (expiryPresent && !isRfc3339Instant(rawExpiry)) {
    return 'LEGACY_DISABLED'
  }
  const hasExpiry = expiryPresent
  const hasSubject = subjectIsComplete(value.subject as GrantSubject | undefined)
  if (!hasExpiry || !hasSubject) return 'LEGACY_DISABLED'
  return null // Nothing missing = not this function's concern
}
