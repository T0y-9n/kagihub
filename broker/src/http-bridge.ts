import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { win32 } from 'node:path'
import { z } from 'zod'
import type { BrokerConfig } from './config.js'
import { observeAppIdentity } from './app-identity.js'
import { isReleaseAppId, verifyReleaseApp } from './release-app-identity.js'
import { isManagedApp } from './managed-apps.js'
import { bootstrapPeerIsBrowser } from './bootstrap-peer.js'
import { AppPairingStore } from './app-pairing.js'
import { describeFailure } from './failure-line.js'
import { bodySha256, BrokerChallengeStore, issueProof, responseProof, type BrokerChallenge } from './challenge-auth.js'
import { candidateHandleBodySchema, createSessionSchema, credentialUseBodySchema, emptyBodySchema, fillResultSchema, handoffRequestSchema, handoffResultSchema, pairRequestSchema, pairingResultSchema, registerAppSchema, requestHandleBodySchema, requestInstallBodySchema, requestLoginBodySchema, rotationReportSchema, searchQuerySchema } from './schemas.js'
import { requestCardFillBodySchema } from './schemas.js'
import { ServerInstallCoordinator } from './server-install.js'
import { signingAckSchema, signerSessionProjectionSchema, signingRequestSchema, signingTerminalSchema } from './signing-contract.js'
import { SigningBrokerService, SigningServiceError } from './signing-service.js'
import { SigningQueue } from './signing-queue.js'
import { BrokerError, BrokerStore } from './store.js'
import { VaultHolderState } from './vault-holder-state.js'
import { ENV_PROBE_PATH, HTTPS_PROBE_PATH, SSH_PROBE_PATH, sshProbeRequestSchema } from './ssh-probe-contract.js'
import { SshProbeQueue, envProbeResultSchema, sshProbeDecisionSchema, sshProbeResultSchema, type ProbeRequester } from './ssh-probe-queue.js'

const BODY_LIMIT = 64 * 1024
const SIGNING_MAX_DEADLINE_AHEAD_MS = 120_000
const SIGNING_MAX_ISSUED_AHEAD_MS = 5_000
/** A token-free route has no reason to accept a large body: the two self-declared names are enough. */
const PAIR_REQUEST_BODY_LIMIT = 1024
const OPAQUE_ID = /^[A-Za-z0-9_-]{43}$/u
const APP_ID = /^[a-z0-9][a-z0-9-]{0,63}$/u
const LEGACY_CHALLENGE_APPS = new Set(['mail-thunder', 'code-rei-adapter-host'])
const UNKNOWN_APP_CHALLENGE_KEY = randomBytes(32)
const CLI_APP_ID = 'key-vault-cli'
const DESKTOP_APP_ID = 'key-vault-desktop'
const DESKTOP_PAIRING_PATH = '/v1/local-mcp/desktop-pairing'
function reservedPairingError(appId: string | undefined): string | undefined {
  if (appId === CLI_APP_ID) return 'CLI_UPDATE_REQUIRED'
  if (appId === DESKTOP_APP_ID || appId === 'code-rei-adapter-host') return 'DEDICATED_PAIRING_REQUIRED'
}

const DESKTOP_UPDATE_PATH = '/v1/apps/desktop-update'
const DESKTOP_UPDATE_BODY = z.object({
  path: z.string().min(1).max(1024),
  sha256: z.string().regex(/^[0-9a-f]{64}$/u),
  cliSha256: z.string().regex(/^[0-9a-f]{64}$/u).optional(),
  adapterSha256: z.string().regex(/^[0-9a-f]{64}$/u).optional(),
  cancel: z.boolean(),
}).strict()
const CLI_PAIRING_PATH = '/v1/local-mcp/cli-pairing'
const ADAPTER_PAIRING_PATH = '/v1/local-mcp/adapter-pairing'
const CLI_PAIRING_IDENTITY = z.object({
  path: z.string().min(1).max(1024),
  sha256: z.string().regex(/^[0-9a-f]{64}$/u),
}).strict()
const CLI_PAIRING_START = CLI_PAIRING_IDENTITY.extend({ showsCode: z.literal(true).optional() }).strict()
const CLI_PAIRING_CLAIM = CLI_PAIRING_IDENTITY.extend({ pairingId: z.string().regex(OPAQUE_ID) }).strict()
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u
const LOOPBACK_ADDRESS = '127.0.0.1'
const HOLDER_STATE_PATH = '/v1/vault/holder-state'
const responseAuth = new WeakMap<ServerResponse, { token: Buffer; challenge: BrokerChallenge }>()
const bodyCache = new WeakMap<IncomingMessage, Buffer>()

class HttpError extends Error {
  constructor(public readonly status: number, public readonly code: string) {
    super(code)
    this.name = 'HttpError'
  }
}

function writeJson(response: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body)
  const auth = responseAuth.get(response)
  response.writeHead(status, {
    'cache-control': 'no-store',
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(payload),
    'x-content-type-options': 'nosniff',
    ...(auth ? { 'x-kv-response-proof': responseProof(auth.token, auth.challenge, status, bodySha256(Buffer.from(payload))) } : {}),
  })
  response.end(payload)
}

function writeEmpty(response: ServerResponse, status = 204): void {
  const auth = responseAuth.get(response)
  response.writeHead(status, {
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...(auth ? { 'x-kv-response-proof': responseProof(auth.token, auth.challenge, status, bodySha256(Buffer.alloc(0))) } : {}),
  })
  response.end()
}

function rawHeaderCount(request: IncomingMessage, name: string): number {
  let count = 0
  for (let index = 0; index < request.rawHeaders.length; index += 2) {
    if (request.rawHeaders[index]?.toLowerCase() === name) count += 1
  }
  return count
}

// Firefox gives every install of an extension a random lowercase UUID origin, so it cannot be pinned the way the
// Chromium extension ID is. A web page can never send a moz-extension Origin, and every route that accepts one
// still requires the broker token proof, so the token stays the gate. The bootstrap never accepts this origin.
const FIREFOX_EXTENSION_ORIGIN = /^moz-extension:\/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u

function isExtensionOrigin(origin: string, config: BrokerConfig): boolean {
  return origin === config.extensionOrigin || FIREFOX_EXTENSION_ORIGIN.test(origin)
}

function assertTransportBoundary(request: IncomingMessage, config: BrokerConfig, localProcessRoute: boolean, authenticated: boolean,
  firefoxOriginAllowed = authenticated): void {
  if (request.socket.remoteAddress !== LOOPBACK_ADDRESS) throw new HttpError(403, 'FORBIDDEN')
  if (rawHeaderCount(request, 'host') !== 1 || rawHeaderCount(request, 'authorization') !== 0) {
    throw new HttpError(403, 'FORBIDDEN')
  }
  if (request.headers.host !== `${LOOPBACK_ADDRESS}:${config.port}`) throw new HttpError(403, 'FORBIDDEN')
  if (request.headers.forwarded || request.headers['x-forwarded-for'] || request.headers['x-forwarded-host']
    || request.headers['x-forwarded-proto']) throw new HttpError(403, 'FORBIDDEN')
  const originCount = rawHeaderCount(request, 'origin')
  if (originCount > 1) throw new HttpError(403, 'FORBIDDEN')
  if (localProcessRoute) {
    if (originCount !== 0) throw new HttpError(403, 'FORBIDDEN')
  } else if (config.extensionOrigin) {
    const origin = request.headers.origin
    const originRequired = request.method !== 'GET'
    // Only token-signed routes may carry the unpinnable Firefox origin (see FIREFOX_EXTENSION_ORIGIN).
    const originAllowed = origin === undefined || origin === config.extensionOrigin
      || (firefoxOriginAllowed && isExtensionOrigin(origin, config))
    if ((originRequired && originCount !== 1) || !originAllowed) {
      throw new HttpError(403, 'FORBIDDEN')
    }
  }
  if (authenticated) {
    for (const name of ['x-kv-auth-version', 'x-kv-boot-id', 'x-kv-challenge', 'x-kv-client-nonce', 'x-kv-expires-at', 'x-kv-body-sha256', 'x-kv-signature']) {
      if (rawHeaderCount(request, name) !== 1) throw new HttpError(401, 'UNAUTHORIZED')
    }
  }
}

async function readBody(request: IncomingMessage, limit = BODY_LIMIT): Promise<Buffer> {
  const cached = bodyCache.get(request)
  if (cached) {
    if (cached.length > limit) throw new HttpError(413, 'BODY_TOO_LARGE')
    return cached
  }
  const chunks: Buffer[] = []; let size = 0
  for await (const rawChunk of request) {
    const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk)
    size += chunk.length
    if (size > limit) throw new HttpError(413, 'BODY_TOO_LARGE')
    chunks.push(chunk)
  }
  const body = Buffer.concat(chunks); bodyCache.set(request, body); return body
}

async function readJson(request: IncomingMessage, limit = BODY_LIMIT): Promise<unknown> {
  const contentType = request.headers['content-type']?.split(';', 1)[0]?.trim().toLowerCase()
  if (contentType !== 'application/json') throw new HttpError(415, 'UNSUPPORTED_MEDIA_TYPE')
  try {
    const body = (await readBody(request, limit)).toString('utf8')
    return body === '' ? {} : JSON.parse(body)
  } catch (error) {
    if (error instanceof HttpError) throw error
    throw new HttpError(400, 'INVALID_JSON')
  }
}

function parseId(value: string | undefined): string {
  if (!value || !OPAQUE_ID.test(value)) throw new HttpError(404, 'NOT_FOUND')
  return value
}

function parseAppId(value: string | undefined): string {
  if (!value || !APP_ID.test(value)) throw new HttpError(404, 'NOT_FOUND')
  return value
}

function parseUuid(value: string | undefined): string {
  if (!value || !UUID.test(value)) throw new HttpError(404, 'NOT_FOUND')
  return value
}

// Local-app handoff routes: MT (local process) registers, requests, and polls;
// the extension lists pending handoffs and reports approval results.
function isAppLocalRoute(pathname: string): boolean {
  return pathname === '/v1/apps/register'
    || /^\/v1\/apps\/[^/]+\/handoff(?:\/[^/]+)?$/u.test(pathname)
    // §8.3: the promote/rollback report comes from the local app, never from the extension.
    || /^\/v1\/apps\/[^/]+\/handoff\/[^/]+\/rotation$/u.test(pathname)
}

// The vault holder may be either the Chromium extension or the unlocked
// desktop vault. The desktop may arrive without an Origin header. Keep this separate from paired-app routes:
// an app-scoped token must never list or decide another app's handoff.
function isVaultHolderRoute(method: string, pathname: string): boolean {
  if (method === 'GET' && (pathname === '/v1/apps/pending' || pathname === '/v1/apps/pairings'
    || pathname === '/v1/apps/paired')) return true
  return method === 'POST'
    && (/^\/v1\/apps\/[^/]+\/handoff\/[^/]+\/result$/u.test(pathname)
      || /^\/v1\/apps\/pairings\/[A-Za-z0-9_-]{43}\/result$/u.test(pathname))
}

function brokerErrorStatus(error: BrokerError): number {
  if (error.code === 'INVALID_EXPIRY' || error.code === 'INVALID_REQUEST' || error.code === 'INVALID_ENTRY_PATH'
    || error.code === 'INVALID_LOGIN_TARGET' || error.code === 'INVALID_HANDLE') return 400
  if (error.code === 'REQUEST_ALREADY_COMPLETED' || error.code === 'INVALID_STATE_TRANSITION' || error.code === 'DUPLICATE_REQUEST_ID'
    || error.code === 'ROTATION_NOT_APPLICABLE' || error.code === 'TOKEN_ALREADY_TAKEN'
    || error.code === 'DELIVERY_PROTOCOL_MISMATCH' || error.code === 'SESSION_EXPIRED' || error.code === 'REQUEST_CONFLICT') return 409
  if (error.code === 'APP_NOT_REGISTERED') return 404
  // Do not give the token to another process holding the pairingId: refuse if it differs from the executable
  // the person saw.
  if (error.code === 'APP_IDENTITY_MISMATCH') return 403
  if (error.code === 'PAIRING_KEY_UNAVAILABLE') return 503
  if (error.code === 'RATE_LIMITED' || error.code === 'PAIRING_QUEUE_FULL' || error.code === 'REQUEST_QUEUE_FULL') return 429
  return 404
}

// Legacy extension pairing (DETAILED_DESIGN §25.7): the process that owns this
// broker (Mail-Thunder) generated the token and named the one extension origin that
// may receive it. The token is handed out exactly once per broker boot, only to a
// POST whose exact Origin is that extension (Chromium omits Origin on extension GET
// requests, so GET is never accepted here). After that the route is 404 for good.
function extensionToken(root: Buffer): Buffer {
  return createHmac('sha256', root).update('key-vault/broker-extension/v1').digest()
}

function isExtensionRoute(method: string, pathname: string): boolean {
  if (isVaultHolderRoute(method, pathname)) return true
  if (method === 'GET') return pathname === '/v1/requests/pending' || pathname === '/v1/apps/rotations'
  return method === 'POST' && (pathname === '/v1/session'
    || /^\/v1\/session\/[A-Za-z0-9_-]{43}\/revoke$/u.test(pathname)
    || /^\/v1\/requests\/[A-Za-z0-9_-]{43}\/result$/u.test(pathname)
    || /^\/v1\/apps\/paired\/[a-z0-9][a-z0-9-]{0,63}\/revoke$/u.test(pathname))
}

interface BootstrapState { consumed: boolean; observing: boolean }

export function bootstrapConsumed(server: Server): boolean {
  return bootstrapStates.get(server)?.consumed === true
}

const bootstrapStates = new WeakMap<Server, BootstrapState>()

async function routeBootstrap(request: IncomingMessage, response: ServerResponse, config: BrokerConfig, bootstrap: BootstrapState): Promise<void> {
  if (config.protectedBootstrap) throw new HttpError(403, 'EXTENSION_UPDATE_REQUIRED')
  if (!config.extensionOrigin || bootstrap.consumed) throw new HttpError(404, 'NOT_FOUND')
  if (rawHeaderCount(request, 'origin') !== 1 || request.headers.origin !== config.extensionOrigin) throw new HttpError(403, 'FORBIDDEN')
  // Origin is only unforgeable inside a browser. Ask the OS who owns this connection (src/bootstrap-peer.ts).
  if (!config.allowNonBrowserBootstrap) {
    // One observation at a time: each one runs netstat and PowerShell, and a flood must not pile them up.
    if (bootstrap.observing) throw new HttpError(429, 'RATE_LIMITED')
    bootstrap.observing = true
    let browser: boolean
    try { browser = await bootstrapPeerIsBrowser(request.socket.remotePort, config.port) }
    finally { bootstrap.observing = false }
    if (!browser) throw new HttpError(403, 'FORBIDDEN')
    // The extension gives up after 10 s (security.js). If it already left, keep the one shot for its next attempt
    // instead of spending it on a closed socket; and another request may have won while we waited.
    if (request.socket.destroyed || response.writableEnded) return
    if (bootstrap.consumed) throw new HttpError(404, 'NOT_FOUND')
  }
  bootstrap.consumed = true
  writeJson(response, 200, { version: 1, token: extensionToken(config.token).toString('base64url') })
}

/**
 * Routes a paired app may use with its own token. **Only the ones listed here.**
 *
 * Why an allow list: tokens differ but the challenge mechanism is the same, so without it a paired app could
 * read `/v1/apps/pending` and **approve handoffs meant for other apps**.
 * The claimed name (`X-KV-App-Id`) must also match the appId in the path.
 */
function isProbeRequester(appId: string | null): appId is ProbeRequester {
  return appId === 'code-rei-adapter-host' || appId === 'key-vault-cli'
}

const probeRoots = [SSH_PROBE_PATH, HTTPS_PROBE_PATH, ENV_PROBE_PATH] as const
type ProbeRoot = typeof probeRoots[number]
const probeHandlePath = /^\/v1\/(?:ssh|https|env)\/probe\/([A-Za-z0-9_-]{43})(?:\/(decision|result))?$/u

function probeRootFor(pathname: string): ProbeRoot | undefined {
  return probeRoots.find(root => pathname === root || pathname.startsWith(`${root}/`))
}

function isPairedAppRoute(appId: string, method: string, pathname: string): boolean {
  // `/v1/health` is a public route answered before authentication, so it never gets here.
  if (method === 'POST' && pathname === '/v1/apps/register') return true
  const prefix = `/v1/apps/${appId}/handoff`
  if (method === 'POST' && pathname === prefix) return true
  if (method === 'GET' && new RegExp(`^${prefix.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')}/[^/]+$`, 'u').test(pathname)) return true
  if (method === 'POST' && new RegExp(`^${prefix.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')}/[^/]+/rotation$`, 'u').test(pathname)) return true
  if (appId === 'key-vault-cli' && method === 'GET' && pathname === '/v1/cli/status') return true
  if ((appId === 'key-vault-cli' || appId === 'code-rei-adapter-host') && method === 'POST' &&
    (pathname === '/v1/local-mcp/request-install' || pathname === '/v1/local-mcp/request-status')) return true
  const probeRoot = probeRootFor(pathname)
  if (probeRoot) {
    const handle = probeHandlePath.exec(pathname)
    if (isProbeRequester(appId)) {
      return (method === 'POST' && pathname === probeRoot)
        || (method === 'GET' && handle !== null && handle[2] === undefined)
    }
    return appId === 'key-vault-desktop' && (
      (method === 'GET' && pathname === `${probeRoot}/pending`)
        || (method === 'POST' && handle !== null && handle[2] !== undefined)
    )
  }
  if (appId === 'code-rei-adapter-host') {
    if (method === 'POST' && pathname === '/v1/signing/requests') return true
    if (method === 'GET' && /^\/v1\/signing\/requests\/[0-9a-f-]{36}\/result$/u.test(pathname)) return true
    if (method === 'POST' && /^\/v1\/signing\/requests\/[0-9a-f-]{36}\/ack$/u.test(pathname)) return true
    if (method === 'GET' && pathname === '/v1/signing/session') return true
  }
  if (appId === 'key-vault-desktop') {
    if (method === 'GET' && pathname === '/v1/signing/requests/pending') return true
    if (method === 'POST' && /^\/v1\/signing\/requests\/[0-9a-f-]{36}\/result$/u.test(pathname)) return true
    if (method === 'PUT' && pathname === '/v1/signing/session') return true
  }
  return false
}

async function route(request: IncomingMessage, response: ServerResponse, config: BrokerConfig, store: BrokerStore, challenges: BrokerChallengeStore, legacyChallenges: BrokerChallengeStore, bootstrap: BootstrapState, pairings: AppPairingStore, signing: SigningBrokerService | null, serverInstall: ServerInstallCoordinator, holder: VaultHolderState, probes: Readonly<Record<ProbeRoot, SshProbeQueue>>): Promise<void> {
  const url = new URL(request.url ?? '/', `http://${LOOPBACK_ADDRESS}:${config.port}`)
  const bootstrapRoute = request.method === 'POST' && url.pathname === '/v1/auth/bootstrap'
  // The two routes an app without a token can call. Both are loopback only, no Origin (local process route).
  const releasePairRequest = request.method === 'POST' && url.pathname === '/v1/apps/release-pair-request'
  const pairRequestRoute = releasePairRequest || (request.method === 'POST' && url.pathname === '/v1/apps/pair-request')
  const pairStatusMatch = /^\/v1\/apps\/pair-request\/([^/]+)$/u.exec(url.pathname)
  const pairStatusRoute = request.method === 'GET' && pairStatusMatch !== null
  const publicRoute = bootstrapRoute || pairRequestRoute || pairStatusRoute
    || (request.method === 'GET' && (url.pathname === '/v1/health' || url.pathname === '/v1/auth/challenge'))
  const requestedClient = url.pathname === '/v1/auth/challenge' ? url.searchParams.get('client') : null
  // A paired app authenticates with its own token and names itself in a header
  // (register has the appId only in the body, which cannot be read until the challenge has passed).
  if (rawHeaderCount(request, 'x-kv-app-id') > 1) throw new HttpError(403, 'FORBIDDEN')
  const appIdHeader = request.headers['x-kv-app-id']
  const pairedAppId = typeof appIdHeader === 'string' ? appIdHeader : null
  const installDetails = /^\/v1\/server-install\/([A-Za-z0-9_-]{43})\/(host-keys|result)$/u.exec(url.pathname)
  if (pairedAppId !== null && !APP_ID.test(pairedAppId)) throw new HttpError(401, 'UNAUTHORIZED')
  const localProcessRoute = url.pathname === '/v1/health' || url.pathname === '/v1/auth/verify' || url.pathname === '/v1/auth/extension-token' || url.pathname.startsWith('/v1/local-mcp/')
    || isAppLocalRoute(url.pathname) || requestedClient === 'local' || pairRequestRoute || pairStatusRoute || pairedAppId !== null
    || (request.headers.origin === undefined && isVaultHolderRoute(request.method ?? 'GET', url.pathname))
    || (request.headers.origin === undefined && url.pathname === HOLDER_STATE_PATH) || installDetails !== null
  // Firefox's per-install origin is permitted for token proofs only, never for HTTP bootstrap.
  const extensionChallengeRoute = request.method === 'GET' && url.pathname === '/v1/auth/challenge' && requestedClient === 'extension'
  assertTransportBoundary(request, config, localProcessRoute, !publicRoute, !publicRoute || extensionChallengeRoute)

  if (bootstrapRoute) {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    await readBody(request)
    await routeBootstrap(request, response, config, bootstrap)
    return
  }

  // ---- Local app pairing (the only routes that need no token) ----
  if (pairRequestRoute) {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    if (pairedAppId !== null) throw new HttpError(400, 'INVALID_REQUEST')
    const parsed = pairRequestSchema.safeParse(await readJson(request, PAIR_REQUEST_BODY_LIMIT))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    const releaseIdentity = releasePairRequest && isReleaseAppId(parsed.data.appId)
      ? config.releaseAppIdentities?.[parsed.data.appId]
      : undefined
    const managedRequest = releasePairRequest && !releaseIdentity && config.managedApps !== undefined
      && Object.hasOwn(config.managedApps.apps, parsed.data.appId)
    if (releasePairRequest && !releaseIdentity && !managedRequest) throw new HttpError(403, 'RELEASE_APP_IDENTITY_REQUIRED')
    // Same observation as for app identity. **Where identity cannot be obtained, pairing is not accepted**:
    // showing an approval screen without being able to say who is asking is more dangerous, so fail closed.
    const reserved = config.protectedBootstrap && reservedPairingError(parsed.data.appId)
    if (reserved) throw new HttpError(403, reserved)
    const identity = await observeAppIdentity(request.socket.remotePort, config.port)
    if (!identity) throw new HttpError(503, 'APP_IDENTITY_UNAVAILABLE')
    if (releaseIdentity && !await verifyReleaseApp(identity, releaseIdentity)) {
      throw new HttpError(403, 'RELEASE_APP_IDENTITY_REQUIRED')
    }
    if (managedRequest && !isManagedApp(config.managedApps, parsed.data.appId, identity.path)) {
      throw new HttpError(403, 'RELEASE_APP_IDENTITY_REQUIRED')
    }
    // Approving without a person writes the ledger record, so the token key must exist first, as on the approve route.
    if (managedRequest) await pairings.prepareTokenKey(true)
    writeJson(response, 202, pairings.request({ appId: parsed.data.appId, displayName: parsed.data.displayName, identity }, { managed: managedRequest, showsCode: parsed.data.showsCode === true }))
    return
  }

  if (pairStatusRoute && pairStatusMatch) {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const pairingId = parseId(pairStatusMatch[1])
    // Measure the executable again only when approved, so that polling before approval does not read tens of
    // MB
    // each time (no hashing on every request).
    const reserved = config.protectedBootstrap && reservedPairingError(pairings.appIdFor(pairingId))
    if (reserved) throw new HttpError(403, reserved)
    const state = pairings.peekState(pairingId)
    const observed = state === 'APPROVED' ? await observeAppIdentity(request.socket.remotePort, config.port) : null
    writeJson(response, 200, pairings.claim(pairingId, observed))
    return
  }

  if (request.method === 'GET' && url.pathname === '/v1/auth/challenge') {
    // With `app` this is a paired app: the key is that app's token, not the broker token.
    const challengeAppId = url.searchParams.get('app')
    const expectedParams = challengeAppId === null ? 2 : 3
    if (url.searchParams.size !== expectedParams || !url.searchParams.has('clientNonce') || (requestedClient !== 'local' && requestedClient !== 'extension')) throw new HttpError(400, 'INVALID_REQUEST')
    if (challengeAppId !== null && (requestedClient !== 'local' || !APP_ID.test(challengeAppId))) throw new HttpError(400, 'INVALID_REQUEST')
    if (requestedClient === 'extension' && request.headers.origin !== undefined && !isExtensionOrigin(request.headers.origin, config)) throw new HttpError(403, 'FORBIDDEN')
    if (challengeAppId !== null) await pairings.prepareTokenKey(false, challengeAppId)
    const challengeToken = challengeAppId === null ? config.token : pairings.tokenFor(challengeAppId)
    const nonce = url.searchParams.get('clientNonce') ?? ''
    const context = challengeAppId !== null ? `local-app:${challengeAppId}`
      : requestedClient === 'extension' ? 'extension' : 'local-process'
    const expires = request.headers['x-kv-issue-expires-at']
    const proof = request.headers['x-kv-issue-proof']
    const legacy = expires === undefined && proof === undefined
      && (challengeAppId === null
        ? config.legacyRootChallenge === true && requestedClient === 'local'
        : LEGACY_CHALLENGE_APPS.has(challengeAppId))
    let issueKey = challengeToken ?? UNKNOWN_APP_CHALLENGE_KEY
    try {
      if (legacy) {
        writeJson(response, 200, legacyChallenges.issue(issueKey, nonce, requestedClient, context))
      } else {
        if (rawHeaderCount(request, 'x-kv-issue-expires-at') !== 1
          || rawHeaderCount(request, 'x-kv-issue-proof') !== 1
          || typeof expires !== 'string' || !/^\d{13}$/u.test(expires) || typeof proof !== 'string') {
          throw new Error('UNAUTHORIZED')
        }
        if (requestedClient === 'extension') {
          const scoped = extensionToken(config.token)
          const expected = Buffer.from(issueProof(scoped, 'extension', context, nonce, Number(expires)))
          const supplied = Buffer.from(proof)
          // The fallback key is the current management credential for unscoped clients.
          if (supplied.length === expected.length && timingSafeEqual(supplied, expected)) issueKey = scoped
        }
        const result = challenges.issueVerified(
          issueKey, nonce, requestedClient, context, Number(expires), proof, Date.now(), challengeToken !== null,
        )
        writeJson(response, 200, result)
      }
    } catch (error) {
      if (error instanceof Error && error.message === 'CHALLENGE_LIMIT') throw new HttpError(429, 'CHALLENGE_LIMIT')
      throw new HttpError(401, 'UNAUTHORIZED')
    }
    return
  }

  if (request.method === 'GET' && url.pathname === '/v1/health') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, { status: 'ok', version: '0.2.0', bind: LOOPBACK_ADDRESS,
      ...(config.packageId && config.releasePath ? { packageId: config.packageId, releasePath: config.releasePath } : {}) })
    return
  }

  const body = request.method === 'GET' ? Buffer.alloc(0) : await readBody(request)
  // Verify with the claimed app's token. If unpaired or revoked no key exists, so 401.
  if (pairedAppId !== null) await pairings.prepareTokenKey(false, pairedAppId)
  let authToken = pairedAppId === null ? config.token : pairings.tokenFor(pairedAppId)
  if (!authToken) throw new HttpError(401, 'UNAUTHORIZED')
  const extensionContext = 'extension'
  // Chromium sends no Origin on an extension's GET, so an Origin-less vault-holder route is either the
  // desktop vault (local challenge) or the extension (extension challenge). Both hold the root token.
  const vaultHolderWithoutOrigin = request.headers.origin === undefined && isVaultHolderRoute(request.method ?? 'GET', url.pathname)
  const context: string | readonly string[] = pairedAppId !== null ? `local-app:${pairedAppId}`
    : vaultHolderWithoutOrigin ? ['local-process', extensionContext]
    : localProcessRoute ? 'local-process' : extensionContext
  let challenge = challenges.consume(authToken, request.headers, context, request.method ?? 'GET', request.url ?? '/', body)
    ?? ((pairedAppId === null ? config.legacyRootChallenge : LEGACY_CHALLENGE_APPS.has(pairedAppId))
      ? legacyChallenges.consume(authToken, request.headers, context, request.method ?? 'GET', request.url ?? '/', body)
      : null)
  let scopedExtension = false
  if (!challenge && pairedAppId === null && (!localProcessRoute || vaultHolderWithoutOrigin)) {
    const scoped = extensionToken(config.token)
    challenge = challenges.consume(scoped, request.headers, extensionContext, request.method ?? 'GET', request.url ?? '/', body)
    if (challenge) {
      scopedExtension = true
      authToken = scoped
    }
  }
  if (!challenge) throw new HttpError(401, 'UNAUTHORIZED')
  responseAuth.set(response, { token: authToken, challenge })
  // A legacy Code:Rei Node pairing remains valid for its registered executable and token.
  // Moving to a dedicated executable still requires local approval.
  if (pairedAppId === 'key-vault-desktop'
    || pairedAppId === 'code-rei-adapter-host'
    || (pairedAppId === CLI_APP_ID && pairings.hasDedicatedCli())) {
    const identity = await observeAppIdentity(request.socket.remotePort, config.port)
    if (!pairings.identityMatches(pairedAppId, identity) || !pairings.tokenFor(pairedAppId)?.equals(authToken)) {
      throw new HttpError(403, 'APP_IDENTITY_MISMATCH')
    }
    if (pairedAppId === 'key-vault-desktop' && request.method === 'POST' && url.pathname === DESKTOP_UPDATE_PATH) {
      if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
      const update = DESKTOP_UPDATE_BODY.safeParse(await readJson(request, PAIR_REQUEST_BODY_LIMIT))
      if (!update.success || !identity) throw new HttpError(400, 'INVALID_REQUEST')
      if (win32.normalize(update.data.path).toLowerCase() !== win32.normalize(identity.path).toLowerCase()) {
        throw new HttpError(403, 'APP_IDENTITY_MISMATCH')
      }
      if (update.data.cancel) pairings.cancelDesktopUpdate(identity, update.data.sha256, update.data.cliSha256, update.data.adapterSha256)
      else pairings.reserveDesktopUpdate(identity, update.data.sha256, update.data.cliSha256, update.data.adapterSha256)
      writeJson(response, 200, { reserved: !update.data.cancel })
      return
    }
  }
  if (config.protectedBootstrap && challenge.clientKind === 'extension') bootstrap.consumed = true
  // Narrow the routes after authentication: a paired app must not touch the extension's routes
  // (approving other apps' handoffs).
  if (pairedAppId !== null && !isPairedAppRoute(pairedAppId, request.method ?? 'GET', url.pathname)) throw new HttpError(403, 'FORBIDDEN')

  if (scopedExtension && !isExtensionRoute(request.method ?? 'GET', url.pathname)) throw new HttpError(403, 'FORBIDDEN')
  if (request.method === 'GET' && url.pathname === '/v1/auth/extension-token') {
    if (url.search !== '' || pairedAppId !== null || challenge.clientKind !== 'local') throw new HttpError(403, 'FORBIDDEN')
    writeJson(response, 200, { version: 2, token: extensionToken(config.token).toString('base64url') })
    return
  }

  if (installDetails) {
    if (request.method !== 'GET' || request.headers.origin !== undefined || pairedAppId !== null ||
      challenge.clientKind !== 'local') throw new HttpError(403, 'FORBIDDEN')
    if (installDetails[2] === 'result' && !url.search) {
      const status = serverInstall.requestStatus(installDetails[1]!)
      if (!status) throw new HttpError(404, 'REQUEST_NOT_FOUND')
      writeJson(response, 200, { code: status.resultCode })
      return
    }
    if (installDetails[2] !== 'host-keys' || (url.search !== '' && url.search !== '?migration=1')) {
      throw new HttpError(400, 'INVALID_REQUEST')
    }
    writeJson(response, 200, await serverInstall.hostKeysForHandoff(installDetails[1]!, url.search !== ''))
    return
  }

  if (request.method === 'POST' && (url.pathname === DESKTOP_PAIRING_PATH || url.pathname === DESKTOP_PAIRING_PATH + '/claim')) {
    if (pairedAppId !== null || challenge.clientKind !== 'local' || url.search !== '') throw new HttpError(403, 'FORBIDDEN')
    if (!config.protectedBootstrap) throw new HttpError(404, 'NOT_FOUND')
    const payload = await readJson(request, PAIR_REQUEST_BODY_LIMIT)
    let pairingId: string | undefined
    if (url.pathname.endsWith('/claim')) {
      const claim = z.object({ pairingId: z.string().regex(OPAQUE_ID) }).strict().safeParse(payload)
      if (!claim.success) throw new HttpError(400, 'INVALID_REQUEST')
      pairingId = claim.data.pairingId
    } else if (!emptyBodySchema.safeParse(payload).success) {
      throw new HttpError(400, 'INVALID_REQUEST')
    }
    const identity = await observeAppIdentity(request.socket.remotePort, config.port)
    if (!identity || !config.releasePath || !config.packageId || identity.sha256 !== config.packageId
      || win32.normalize(identity.path).toLowerCase() !== win32.join(config.releasePath, 'key-vault-desktop.exe').toLowerCase()) {
      throw new HttpError(403, 'APP_IDENTITY_MISMATCH')
    }
    if (pairingId === undefined) {
      writeJson(response, 202, pairings.request({ appId: DESKTOP_APP_ID, displayName: 'Key Vault Desktop', identity }))
    } else {
      const appId = pairings.appIdFor(pairingId)
      if (appId !== undefined && appId !== DESKTOP_APP_ID) throw new HttpError(403, 'FORBIDDEN')
      writeJson(response, 200, appId === undefined ? { state: 'EXPIRED' } : pairings.claim(pairingId, identity))
    }
    return
  }

  const protectedPairing = [CLI_PAIRING_PATH, ADAPTER_PAIRING_PATH]
    .find(path => url.pathname === path || url.pathname === path + '/claim')
  if (request.method === 'POST' && protectedPairing) {
    if (!config.protectedBootstrap || pairedAppId !== null || url.search !== '') throw new HttpError(403, 'FORBIDDEN')
    const adapter = protectedPairing === ADAPTER_PAIRING_PATH
    const appId = adapter ? 'code-rei-adapter-host' : CLI_APP_ID
    const payload = await readJson(request, PAIR_REQUEST_BODY_LIMIT)
    if (url.pathname === protectedPairing) {
      const start = CLI_PAIRING_START.safeParse(payload)
      if (!start.success) throw new HttpError(400, 'INVALID_REQUEST')
      const { showsCode, ...identity } = start.data
      // The desktop measured this connector; when it is the one the Key-Vault installer registered,
      // a reinstall or update keeps it paired without a person.
      const managed = adapter && isManagedApp(config.managedApps, appId, identity.path)
      if (managed) await pairings.prepareTokenKey(true)
      writeJson(response, 202, pairings.request({ appId, displayName: adapter ? 'Code:Rei Adapter Host' : 'Key-Vault CLI', identity }, { managed, showsCode: showsCode === true }))
    } else {
      const claim = CLI_PAIRING_CLAIM.safeParse(payload)
      if (!claim.success) throw new HttpError(400, 'INVALID_REQUEST')
      const { pairingId, ...identity } = claim.data
      if (pairings.appIdFor(pairingId) !== appId) throw new HttpError(404, 'NOT_FOUND')
      writeJson(response, 200, pairings.claim(pairingId, identity))
    }
    return
  }

  const probeRoot = probeRootFor(url.pathname)
  if (probeRoot) {
    const probe = probes[probeRoot]
    if (pairedAppId === null || url.search !== '') throw new HttpError(403, 'FORBIDDEN')
    if (request.method === 'POST' && url.pathname === probeRoot) {
      if (!isProbeRequester(pairedAppId)) throw new HttpError(403, 'FORBIDDEN')
      const parsed = sshProbeRequestSchema.safeParse(await readJson(request))
      if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
      writeJson(response, 202, probe.enqueue(pairedAppId, parsed.data.operationKey))
      return
    }
    if (request.method === 'GET' && url.pathname === `${probeRoot}/pending`) {
      writeJson(response, 200, { requests: probe.pending() })
      return
    }
    const match = probeHandlePath.exec(url.pathname)
    if (!match) throw new HttpError(404, 'NOT_FOUND')
    const [, handle, action] = match
    if (request.method === 'GET' && action === undefined) {
      if (!isProbeRequester(pairedAppId)) throw new HttpError(403, 'FORBIDDEN')
      writeJson(response, 200, probe.status(pairedAppId, parseId(handle)))
      return
    }
    if (request.method === 'POST' && action === 'decision') {
      const parsed = sshProbeDecisionSchema.safeParse(await readJson(request))
      if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
      writeJson(response, 200, probe.decide(parseId(handle), parsed.data.decision))
      return
    }
    if (request.method === 'POST' && action === 'result') {
      const resultSchema = probeRoot === ENV_PROBE_PATH ? envProbeResultSchema : sshProbeResultSchema
      const parsed = resultSchema.safeParse(await readJson(request))
      if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
      writeJson(response, 200, probe.complete(parseId(handle), parsed.data.status))
      return
    }
    throw new HttpError(404, 'NOT_FOUND')
  }

  // Closed signing transport. Producer and consumer routes are intentionally disjoint;
  // successful paired-app authentication is not authority to reverse either role.
  if (request.method === 'POST' && url.pathname === '/v1/signing/requests') {
    if (url.search !== '' || pairedAppId !== 'code-rei-adapter-host') throw new HttpError(403, 'FORBIDDEN')
    if (!signing) throw new HttpError(503, 'SIGNING_STATE_UNAVAILABLE')
    const parsed = signingRequestSchema.safeParse(await readJson(request))
    if (!parsed.success || parsed.data.kind !== 'key_vault.signing.request.compact') {
      throw new HttpError(400, 'INVALID_REQUEST')
    }
    const now = Date.now()
    const { deadline_unix_ms: deadline, issued_at_unix_ms: issued } = parsed.data
    if (deadline < issued || deadline > now + SIGNING_MAX_DEADLINE_AHEAD_MS ||
        issued > now + SIGNING_MAX_ISSUED_AHEAD_MS) {
      throw new SigningServiceError('INVALID_INPUT')
    }
    writeJson(response, 202, signing.enqueue(parsed.data))
    return
  }

  if (request.method === 'GET' && url.pathname === '/v1/signing/requests/pending') {
    if (url.search !== '' || pairedAppId !== 'key-vault-desktop') throw new HttpError(403, 'FORBIDDEN')
    if (!signing) throw new HttpError(503, 'SIGNING_STATE_UNAVAILABLE')
    writeJson(response, 200, { requests: signing.pending() })
    return
  }

  const signingResult = /^\/v1\/signing\/requests\/([^/]+)\/result$/u.exec(url.pathname)
  if (request.method === 'GET' && signingResult) {
    if (url.search !== '' || pairedAppId !== 'code-rei-adapter-host') throw new HttpError(403, 'FORBIDDEN')
    if (!signing) throw new HttpError(503, 'SIGNING_STATE_UNAVAILABLE')
    writeJson(response, 200, signing.readback(parseUuid(signingResult[1])))
    return
  }
  if (request.method === 'POST' && signingResult) {
    if (url.search !== '' || pairedAppId !== 'key-vault-desktop') throw new HttpError(403, 'FORBIDDEN')
    if (!signing) throw new HttpError(503, 'SIGNING_STATE_UNAVAILABLE')
    const requestId = parseUuid(signingResult[1])
    const parsed = signingTerminalSchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    if (parsed.data.request_id !== requestId) throw new HttpError(409, 'SIGNING_CONFLICT')
    writeJson(response, 200, signing.submitTerminal(parsed.data))
    return
  }

  const signingAck = /^\/v1\/signing\/requests\/([^/]+)\/ack$/u.exec(url.pathname)
  if (request.method === 'POST' && signingAck) {
    if (url.search !== '' || pairedAppId !== 'code-rei-adapter-host') throw new HttpError(403, 'FORBIDDEN')
    if (!signing) throw new HttpError(503, 'SIGNING_STATE_UNAVAILABLE')
    const requestId = parseUuid(signingAck[1])
    const parsed = signingAckSchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    if (parsed.data.request_id !== requestId) throw new HttpError(409, 'SIGNING_CONFLICT')
    writeJson(response, 200, signing.acknowledge(parsed.data))
    return
  }

  if (request.method === 'GET' && url.pathname === '/v1/signing/session') {
    if (url.search !== '' || pairedAppId !== 'code-rei-adapter-host') throw new HttpError(403, 'FORBIDDEN')
    if (!signing) throw new HttpError(503, 'SIGNING_STATE_UNAVAILABLE')
    writeJson(response, 200, signing.readSession())
    return
  }
  if (request.method === 'GET' && url.pathname === '/v1/cli/status') {
    if (url.search !== '' || pairedAppId !== 'key-vault-cli') throw new HttpError(403, 'FORBIDDEN')
    // The desktop's own fresh report first: the signer session comes only after Code:Rei signing has started.
    const reported = holder.current()
    if (reported !== null) { writeJson(response, 200, { state: reported ? 'unlocked' : 'locked' }); return }
    if (!signing) throw new HttpError(503, 'SIGNING_STATE_UNAVAILABLE')
    writeJson(response, 200, { state: signing.readSession().kind === 'key_vault.signer_session.unlocked' ? 'unlocked' : 'locked' })
    return
  }
  if (url.pathname === HOLDER_STATE_PATH) {
    // Only the desktop vault reports this: the root token, no Origin (the extension sends one), no app token.
    if (request.method !== 'PUT' || url.search !== '' || pairedAppId !== null || request.headers.origin !== undefined) throw new HttpError(403, 'FORBIDDEN')
    const value = await readJson(request)
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 1
      || typeof (value as { unlocked?: unknown }).unlocked !== 'boolean') throw new HttpError(400, 'INVALID_REQUEST')
    holder.report((value as { unlocked: boolean }).unlocked)
    writeJson(response, 200, { ok: true })
    return
  }
  if (request.method === 'PUT' && url.pathname === '/v1/signing/session') {
    if (url.search !== '' || pairedAppId !== 'key-vault-desktop') throw new HttpError(403, 'FORBIDDEN')
    if (!signing) throw new HttpError(503, 'SIGNING_STATE_UNAVAILABLE')
    const parsed = signerSessionProjectionSchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, signing.publishSession(parsed.data))
    return
  }

  if (request.method === 'GET' && url.pathname === '/v1/auth/verify') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, { authenticated: true, extensionPaired: bootstrap.consumed })
    return
  }

  if (request.method === 'GET' && url.pathname === '/v1/local-mcp/candidates') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, { candidates: store.candidatesForActiveTab() })
    return
  }

  if (request.method === 'POST' && url.pathname === '/v1/local-mcp/search') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const parsed = searchQuerySchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, store.searchCandidates(parsed.data.query))
    return
  }

  if (request.method === 'POST' && url.pathname === '/v1/local-mcp/request-fill') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const parsed = candidateHandleBodySchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, store.requestFill(parsed.data.handle))
    return
  }

  if (request.method === 'POST' && url.pathname === '/v1/local-mcp/request-login') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const parsed = requestLoginBodySchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, store.requestLogin(parsed.data.targetUrl, parsed.data.entryPath ?? null))
    return
  }

  if (request.method === 'POST' && url.pathname === '/v1/local-mcp/request-card-fill') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const parsed = requestCardFillBodySchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, store.requestCardFill(parsed.data))
    return
  }

  if (request.method === 'POST' && url.pathname === '/v1/local-mcp/credential-use') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const parsed = credentialUseBodySchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, store.requestCredentialUse(parsed.data.entryRef, parsed.data.operationKey))
    return
  }

  if (request.method === 'POST' && url.pathname === '/v1/local-mcp/request-install') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const parsed = requestInstallBodySchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    try {
      const identity = await observeAppIdentity(request.socket.remotePort, config.port)
      writeJson(response, 200, await serverInstall.requestInstall(parsed.data.dest, parsed.data.entryHint ?? null,
        parsed.data.operationKey, { appId: pairedAppId, identity }))
    } catch (error) {
      if (error instanceof BrokerError && error.code === 'DEST_INVALID') throw new HttpError(400, error.code)
      if (error instanceof BrokerError && error.code === 'CONFLICT') throw new HttpError(409, error.code)
      throw error
    }
    return
  }

  if (request.method === 'POST' && url.pathname === '/v1/local-mcp/request-status') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const parsed = requestHandleBodySchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    const install = serverInstall.requestStatus(parsed.data.requestHandle, pairedAppId)
    if (pairedAppId !== null && !install) throw new HttpError(404, 'NOT_FOUND')
    writeJson(response, 200, install ?? store.requestStatus(parsed.data.requestHandle))
    return
  }

  if (request.method === 'POST' && url.pathname === '/v1/apps/register') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const parsed = registerAppSchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    // With a pairing token, the claimed name and the appId in the body must be the same.
    // Allowing registration under another name would defeat having a separate token per app.
    if (pairedAppId !== null && parsed.data.appId !== pairedAppId) throw new HttpError(403, 'FORBIDDEN')
    // §25.10.8: measured from the loopback connection this very request arrived on, never from its body.
    // Only here - hashing an executable on every handoff would read tens of megabytes per request.
    const appIdentity = await observeAppIdentity(request.socket.remotePort, config.port)
    const app = store.registerApp({ ...parsed.data, appIdentity })
    writeJson(response, 200, { appId: app.appId, registeredAt: app.registeredAt, expiresAt: app.expiresAt, appIdentity: app.appIdentity })
    return
  }

  const handoffCreate = /^\/v1\/apps\/([^/]+)\/handoff$/u.exec(url.pathname)
  if (request.method === 'POST' && handoffCreate) {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const appId = parseAppId(handoffCreate[1])
    const parsed = handoffRequestSchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 202, store.requestHandoff(appId, parsed.data))
    return
  }

  const rotationReport = /^\/v1\/apps\/([^/]+)\/handoff\/([^/]+)\/rotation$/u.exec(url.pathname)
  if (request.method === 'POST' && rotationReport) {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const appId = parseAppId(rotationReport[1])
    const handoffId = parseId(rotationReport[2])
    const parsed = rotationReportSchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, store.reportRotation(appId, handoffId, parsed.data))
    return
  }

  if (request.method === 'GET' && url.pathname === '/v1/apps/rotations') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, { rotations: store.rotations() })
    return
  }

  const handoffStatus = /^\/v1\/apps\/([^/]+)\/handoff\/([^/]+)$/u.exec(url.pathname)
  if (request.method === 'GET' && handoffStatus) {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, store.handoffStatus(parseAppId(handoffStatus[1]), parseId(handoffStatus[2])))
    return
  }

  // ---- Routes used by the approval UI (extension). A person's single action goes through here ----
  if (request.method === 'GET' && url.pathname === '/v1/apps/pairings') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, { pairings: pairings.pending() })
    return
  }

  const pairingResult = /^\/v1\/apps\/pairings\/([^/]+)\/result$/u.exec(url.pathname)
  if (request.method === 'POST' && pairingResult) {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const pairingId = parseId(pairingResult[1])
    const parsed = pairingResultSchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    if (parsed.data.status === 'approve') await pairings.prepareTokenKey(true)
    writeJson(response, 200, pairings.report(pairingId, parsed.data.status))
    return
  }

  if (request.method === 'GET' && url.pathname === '/v1/apps/paired') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, { apps: pairings.pairedApps() })
    return
  }

  const pairedRevoke = /^\/v1\/apps\/paired\/([^/]+)\/revoke$/u.exec(url.pathname)
  if (request.method === 'POST' && pairedRevoke) {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const appId = parseAppId(pairedRevoke[1])
    const parsed = emptyBodySchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    let result
    try { result = pairings.revoke(appId) }
    finally {
      // Also when the ledger could not be written: the app is refused from now on either way.
      challenges.revoke(`local-app:${appId}`)
      legacyChallenges.revoke(`local-app:${appId}`)
    }
    writeJson(response, 200, result)
    return
  }

  if (request.method === 'GET' && url.pathname === '/v1/apps/pending') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    writeJson(response, 200, { handoffs: store.pendingHandoffs().map(handoff => {
      const installRequester = serverInstall.requesterForHandoff(handoff)
      return installRequester ? { ...handoff, installRequester, hostKeyVersion: 1 } : handoff
    }) })
    return
  }

  const handoffResult = /^\/v1\/apps\/([^/]+)\/handoff\/([^/]+)\/result$/u.exec(url.pathname)
  if (request.method === 'POST' && handoffResult) {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const appId = parseAppId(handoffResult[1])
    const handoffId = parseId(handoffResult[2])
    const parsed = handoffResultSchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    const transition = store.submitHandoffResult(appId, handoffId, parsed.data)
    if (transition.executionToken && !serverInstall.matchesReceiver(handoffId, transition)) {
      store.submitHandoffResult(appId, handoffId, { status: 'failed', executionToken: transition.executionToken, errorCode: 'INTERNAL_ERROR' })
      throw new HttpError(403, 'FORBIDDEN')
    }
    if (transition.executionToken) writeJson(response, 200, transition)
    else writeEmpty(response)
    return
  }

  if (request.method === 'POST' && url.pathname === '/v1/session') {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const parsed = createSessionSchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    const session = store.createSession(parsed.data.activeTab, parsed.data.entries, parsed.data.expiresAt)
    writeJson(response, 201, { sessionId: session.id, expiresAt: session.expiresAt })
    return
  }

  const revoke = /^\/v1\/session\/([^/]+)\/revoke$/.exec(url.pathname)
  if (request.method === 'POST' && revoke) {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const sessionId = parseId(revoke[1])
    const body = emptyBodySchema.safeParse(await readJson(request))
    if (!body.success) throw new HttpError(400, 'INVALID_REQUEST')
    if (!store.revokeSession(sessionId)) throw new HttpError(404, 'NOT_FOUND')
    writeEmpty(response)
    return
  }

  if (request.method === 'GET' && url.pathname === '/v1/requests/pending') {
    const keys = [...url.searchParams.keys()]
    if (keys.length !== 1 || keys[0] !== 'sessionId') throw new HttpError(400, 'INVALID_REQUEST')
    const sessionId = parseId(url.searchParams.get('sessionId') ?? undefined)
    writeJson(response, 200, { requests: store.pendingRequests(sessionId) })
    return
  }

  const result = /^\/v1\/requests\/([^/]+)\/result$/.exec(url.pathname)
  if (request.method === 'POST' && result) {
    if (url.search !== '') throw new HttpError(400, 'INVALID_REQUEST')
    const requestId = parseId(result[1])
    const parsed = fillResultSchema.safeParse(await readJson(request))
    if (!parsed.success) throw new HttpError(400, 'INVALID_REQUEST')
    const transition = store.submitResult(requestId, parsed.data.sessionId, parsed.data)
    if (transition.executionToken) writeJson(response, 200, transition)
    else writeEmpty(response)
    return
  }

  throw new HttpError(404, 'NOT_FOUND')
}

export function createHttpBridge(config: BrokerConfig, store: BrokerStore, injectedSigning?: SigningBrokerService): Server {
  const serverInstall = new ServerInstallCoordinator(config)
  const challenges = new BrokerChallengeStore()
  const legacyChallenges = new BrokerChallengeStore()
  const bootstrap: BootstrapState = { consumed: false, observing: false }
  // A config without a ledger path (when a test builds the config directly) is memory only.
  const pairings = new AppPairingStore(config.pairingStatePath ?? null)
  const pairingReady = pairings.prepareTokenKey(false)
  const signing = injectedSigning ?? (config.signingStatePath
    ? new SigningBrokerService(new SigningQueue(config.signingStatePath, {
        ...(config.atomicReplaceHelper ? { atomicReplaceHelper: config.atomicReplaceHelper } : {}),
      }))
    : null)
  const holder = new VaultHolderState()
  const probes = {
    [SSH_PROBE_PATH]: new SshProbeQueue(),
    [HTTPS_PROBE_PATH]: new SshProbeQueue(),
    [ENV_PROBE_PATH]: new SshProbeQueue(),
  }
  const server = createServer({ requestTimeout: 5000, headersTimeout: 5000, keepAliveTimeout: 5000 }, (request, response) => {
    void pairingReady.then(() =>
      route(request, response, config, store, challenges, legacyChallenges, bootstrap, pairings, signing, serverInstall, holder, probes)
    ).catch((error: unknown) => {
      if (response.headersSent) {
        response.destroy()
        return
      }
      if (error instanceof HttpError) {
        writeJson(response, error.status, { error: error.code })
        return
      }
      if (error instanceof BrokerError) {
        writeJson(response, brokerErrorStatus(error), { error: error.code })
        return
      }
      if (error instanceof SigningServiceError) {
        const status = error.code === 'INVALID_INPUT' ? 400
          : error.code === 'NOT_FOUND' ? 404
            : error.code === 'CONFLICT' ? 409
              : error.code === 'QUEUE_FULL' ? 429 : 503
        writeJson(response, status, { error: error.code === 'STATE_UNAVAILABLE' ? 'SIGNING_STATE_UNAVAILABLE' : `SIGNING_${error.code}` })
        return
      }
      process.stderr.write(`KagiHub broker request failed: ${describeFailure(error)}\n`)
      writeJson(response, 500, { error: 'INTERNAL_ERROR' })
    })
  })
  bootstrapStates.set(server, bootstrap)
  server.once('close', () => { void serverInstall.close() })
  return server
}

export async function listenHttpBridge(server: Server, port: number): Promise<AddressInfo> {
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, LOOPBACK_ADDRESS, () => {
      server.off('error', reject)
      resolve()
    })
  })
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('HTTP bridge did not bind to TCP')
  return address
}
