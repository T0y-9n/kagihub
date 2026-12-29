import * as z from 'zod/v4'
import { isReadableSignatureMessage } from './app-signature.js'
import type { HandoffPurpose } from './types.js'
import { hasAsciiControlCharacter, normalizeAutofillOrigin, normalizeBrowserLoginUrl } from './url-policy.js'
import { parseServerInstallDestination } from './server-install-destination.js'

const autofillOrigin = z.string().min(1).max(512).transform((value, context) => {
  try {
    return normalizeAutofillOrigin(value)
  } catch {
    context.addIssue({ code: 'custom', message: 'Autofill origin is not allowed' })
    return z.NEVER
  }
})

export const sessionEntrySchema = z.strictObject({
  id: z.string().min(1).max(200),
  origins: z.array(autofillOrigin).min(1).max(20),
  searchMetadata: z.strictObject({
    title: z.string(), aliases: z.array(z.string()), purpose: z.string(), hosts: z.array(z.string()).max(1),
  }).optional(),
})

export const createSessionSchema = z.strictObject({
  activeTab: z.strictObject({
    origin: autofillOrigin,
    tabId: z.number().int().nonnegative(),
    windowId: z.number().int().nonnegative(),
    documentId: z.string().min(1).max(200),
  }),
  entries: z.array(sessionEntrySchema).max(10),
  expiresAt: z.number().int().positive(),
}).superRefine((value, context) => {
  value.entries.forEach((entry, index) => {
    if (entry.origins.length !== 1 || entry.origins[0] !== value.activeTab.origin ||
        entry.searchMetadata?.hosts.some(host => host !== new URL(value.activeTab.origin).hostname)) {
      context.addIssue({
        code: 'custom',
        path: ['entries', index, 'origins'],
        message: 'Entry origin must exactly match the active tab origin',
      })
    }
  })
})

export const emptyBodySchema = z.strictObject({})
export const searchQuerySchema = z.strictObject({ query: z.string().trim().min(1).max(256) })
const reasonSchema = z.enum(['title', 'alias', 'purpose', 'host'])
const anonymousCandidate = z.strictObject({
  candidateLabel: z.string().regex(/^candidate-(?:[1-9]|10)$/u),
  reasons: z.tuple([reasonSchema], reasonSchema),
})
export const searchOutputShape = {
  state: z.enum(['none', 'single', 'multiple']),
  candidates: z.array(anonymousCandidate).max(10),
}
export const searchResultSchema = z.discriminatedUnion('state', [
  z.strictObject({ state: z.literal('none'), candidates: z.tuple([]) }),
  z.strictObject({ state: z.literal('single'), candidates: z.tuple([anonymousCandidate]) }),
  z.strictObject({ state: z.literal('multiple'), candidates: z.tuple([anonymousCandidate, anonymousCandidate], anonymousCandidate) }),
])
export const candidateHandleBodySchema = z.strictObject({ handle: z.string().regex(/^[A-Za-z0-9_-]{43}$/u) })
export const requestHandleBodySchema = z.strictObject({ requestHandle: z.string().regex(/^[A-Za-z0-9_-]{43}$/u) })

const browserLoginUrl = z.string().min(1).max(2048).transform((value, context) => {
  try {
    return normalizeBrowserLoginUrl(value)
  } catch {
    context.addIssue({ code: 'custom', message: 'Browser login URL must be an HTTPS URL without embedded credentials' })
    return z.NEVER
  }
})

const entryPathHint = z.string().min(1).max(512).refine(
  (value) => value === value.trim() && !hasAsciiControlCharacter(value),
  'Entry path hint is invalid',
)

export const requestLoginBodySchema = z.strictObject({
  targetUrl: browserLoginUrl,
  entryPath: entryPathHint.nullable().optional(),
})

export const credentialUseBodySchema = z.strictObject({
  operationKey: z.string().uuid(),
  entryRef: z.string().uuid(),
})

export const requestCardFillBodySchema = z.strictObject({
  host: z.string().min(1).max(253).regex(/^[a-z0-9.-]+$/iu).toLowerCase().optional(),
  merchant: z.string().trim().min(1).max(120).refine(value => !/\p{C}/u.test(value)).optional(),
  amount: z.string().regex(/^(?:0|[1-9][0-9]{0,9})(?:\.[0-9]{1,3})?$/u).optional(),
  currency: z.string().regex(/^[A-Z]{3}$/u).optional(),
})

export const requestInstallBodySchema = z.strictObject({
  dest: z.string().min(1).max(4096),
  entryHint: entryPathHint.nullable().optional(),
  operationKey: z.string().uuid(),
})

export const fillResultSchema = z.discriminatedUnion('status', [
  z.strictObject({
    sessionId: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    status: z.literal('executing'),
  }),
  z.strictObject({
    sessionId: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    status: z.literal('filled'),
    executionToken: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  }),
  z.strictObject({
    sessionId: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    status: z.literal('denied'),
  }),
  z.strictObject({
    sessionId: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    status: z.literal('failed'),
    executionToken: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    errorCode: z.enum([
      'NO_ACTIVE_TAB',
      'URL_MISMATCH',
      'FORM_NOT_FOUND',
      'LOCKED',
      'USER_CANCELLED',
      'INTERNAL_ERROR',
      'PAYMENT_NOT_FOUND',
      'PAYMENT_MISMATCH',
      'PAYMENT_CHANGED',
      'PAYMENT_EXPIRED',
    ]),
  }),
])

const OPAQUE = /^[A-Za-z0-9_-]{43}$/u
const APP_ID = /^[a-z0-9][a-z0-9-]{0,63}$/u
const HOSTNAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/u

export function isLoopbackDeliverUrl(value: string): boolean {
  let parsed: URL
  try { parsed = new URL(value) } catch { return false }
  return parsed.protocol === 'http:' && parsed.hostname === '127.0.0.1' && parsed.port !== '' && !parsed.username && !parsed.password
    && !parsed.search && !parsed.hash && parsed.pathname.startsWith('/')
}

const deliverKey = z.string().regex(OPAQUE).refine((value) => Buffer.from(value, 'base64url').toString('base64url') === value, 'deliverKeyB64 must be 32 bytes')

export const registerAppSchema = z.strictObject({
  appId: z.string().regex(APP_ID),
  displayName: z.string().min(1).max(80),
  deliverUrl: z.string().max(512).refine(isLoopbackDeliverUrl, 'deliverUrl must be http://127.0.0.1:<port>/...'),
  deliverKeyB64: deliverKey,
  deliveryProtocol: z.literal(2).optional(),
  expiresAt: z.number().int().positive(),
})

/**
 * pair-request. **The only route an app without a token can call**, so it accepts just the two values the
 * app declares about itself. Neither the executable path nor its hash is taken from the body
 * (the broker observes them from the connection).
 */
export const pairRequestSchema = z.strictObject({
  appId: z.string().regex(APP_ID),
  displayName: z.string().min(1).max(80),
  // The app will show the returned number to the person. Without it the approval screen says there is no number.
  showsCode: z.literal(true).optional(),
})

/**
 * Report from the extension to the broker. `locked` keeps the request and only marks it as locked for now.
 */
export const pairingResultSchema = z.strictObject({
  status: z.enum(['approve', 'denied', 'locked']),
})

/**
 * The purposes whose delivery carries XServer API material next to the credential: a rotation changes the
 * password at the provider (§8.4) and a provisioning run creates the mailbox there (§9.1). Only these may
 * carry a second matcher, and only these may select an entry by host alone.
 */
export const API_BEARING_PURPOSES: readonly HandoffPurpose[] = ['mail_password_rotation', 'mail_account_provision']

// `email: ''` selects by host alone (§8.4: the XServer API key entry is found by api.xserver.ne.jp and has
// a server ID, not an address, as its username). Only an API-bearing handoff may leave it empty, and only
// when it names at least one host - a matcher with neither would ask the extension to offer the whole vault.
const handoffMatchSchema = z.strictObject({
  email: z.union([z.literal(''), z.string().min(3).max(254).regex(/^[^\s@]+@[^\s@]+$/u)]),
  hosts: z.array(z.string().max(253).transform((value) => value.toLowerCase()).refine((value) => HOSTNAME.test(value))).max(10),
  profileHint: z.string().min(1).max(512).refine(
    (value) => value === value.trim() && !hasAsciiControlCharacter(value),
    'profileHint is invalid',
  ).optional(),
  fieldHints: z.array(z.string().min(1).max(80).refine(
    (value) => value === value.trim() && !hasAsciiControlCharacter(value),
    'fieldHint is invalid',
  )).min(1).max(8).optional(),
})

const existingHandoffRequestSchema = z.strictObject({
  requestId: z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu),
  purpose: z.enum(['mail_account', 'mail_password_rotation', 'mail_account_provision', 'site_login', 'app_unlock', 'vault_cli_list', 'vault_cli_get']),
  match: handoffMatchSchema,
  /** API-bearing purposes only: the provider API key entry, delivered with the mailbox credential in the same approval. */
  apiMatch: handoffMatchSchema.optional(),
  expiresAt: z.number().int().positive(),
}).superRefine((value, context) => {
  const carriesApi = API_BEARING_PURPOSES.includes(value.purpose)
  if (!carriesApi && value.apiMatch !== undefined) {
    context.addIssue({ code: 'custom', path: ['apiMatch'], message: 'apiMatch is only valid for an API-bearing purpose' })
  }
  if (value.purpose !== 'app_unlock' && value.purpose !== 'vault_cli_get' && value.match.fieldHints !== undefined) {
    context.addIssue({ code: 'custom', path: ['match', 'fieldHints'], message: 'fieldHints is only valid for app_unlock or vault_cli_get' })
  }
  for (const [path, match] of [['match', value.match], ['apiMatch', value.apiMatch]] as const) {
    if (!match) continue
    if (match.email === '') {
      const profileOnlyAppUnlock = path === 'match' && value.purpose === 'app_unlock'
        && match.hosts.length === 0 && match.profileHint !== undefined
      const profileOnlyCli = path === 'match' && (value.purpose === 'vault_cli_list' || value.purpose === 'vault_cli_get')
        && match.hosts.length === 0 && match.profileHint !== undefined
      const hostScopedSiteLogin = path === 'match' && value.purpose === 'site_login'
        && match.hosts.length > 0
      if (!profileOnlyAppUnlock && !profileOnlyCli && !hostScopedSiteLogin && (!carriesApi || match.hosts.length === 0)) {
        context.addIssue({ code: 'custom', path: [path, 'email'], message: 'email may only be empty on app_unlock with profileHint or an API-bearing host matcher' })
      }
    }
  }
})

const serverInstallHandoffSchema = z.strictObject({
  requestId: z.string().uuid(),
  purpose: z.literal('server_secret_install'),
  match: z.strictObject({ profileHint: z.string().max(512).refine((value) => value === value.trim() && !hasAsciiControlCharacter(value)) }),
  target: z.strictObject({ dest: z.string().transform((value, context) => {
    try { return parseServerInstallDestination(value).dest } catch { context.addIssue({ code: 'custom', message: 'DEST_INVALID' }); return z.NEVER }
  }) }),
  expiresAt: z.number().int().positive(),
})

/** No matcher: a signature request never selects a vault item. */
const appSignatureHandoffSchema = z.strictObject({
  requestId: z.string().uuid(),
  purpose: z.literal('app_signature'),
  message: z.string().refine(isReadableSignatureMessage),
  expiresAt: z.number().int().positive(),
}).transform((value) => ({ ...value, match: { email: '', hosts: [] as string[] } }))

export const handoffRequestSchema = z.union([existingHandoffRequestSchema, serverInstallHandoffSchema, appSignatureHandoffSchema])

/** §8.3 promote/rollback report. Accepted once, and only on a delivered mail_password_rotation handoff. */
export const rotationReportSchema = z.strictObject({
  outcome: z.enum(['promote', 'rollback']),
  verified: z.boolean(),
})

export const handoffResultSchema = z.discriminatedUnion('status', [
  z.strictObject({ status: z.literal('seen'), candidateCount: z.number().int().min(0).max(1000) }),
  z.strictObject({ status: z.literal('approve'), deliveryProtocol: z.literal(2).optional() }),
  z.strictObject({ status: z.literal('delivered'), executionToken: z.string().regex(OPAQUE) }),
  z.strictObject({ status: z.literal('denied') }),
  z.strictObject({
    status: z.literal('failed'),
    executionToken: z.string().regex(OPAQUE),
    errorCode: z.enum(['DELIVER_UNREACHABLE', 'DELIVER_REJECTED', 'LOCKED', 'USER_CANCELLED', 'INTERNAL_ERROR']),
  }),
])
