import { createHash, randomUUID } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { realpath } from 'node:fs/promises'
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
// Node has no IndexedDB, where the worker keeps the key that seals a generated password (rotation-store.js).
import 'fake-indexeddb/auto'
// The real extension modules, not a re-statement of them: this file exists because the delivery body is
// the one thing both sides have to agree on, and a test that rebuilds the body itself proves nothing.
import { createHandoff } from '../../extension/background/handoff.js'
import { generateMailboxPassword } from '../../extension/password-rotation.js'
import { authenticatedBrokerFetch, handoffCandidates, isLoopbackDeliverUrl, isValidIntegrationToken, signHandoffDelivery, usernameHint } from '../../extension/security.js'
import { startBroker, startReceiver, type BrokerHarness, type Receiver } from './handoff-harness.js'

/**
 * Contract §3 / §8 / §9, from the extension's side: one real broker over loopback HTTP, the real
 * `createHandoff` worker logic, and the real Mail-Thunder-shaped receiver. What is asserted is the body
 * that lands at `/v1/keyvault/deliver`, because Mail-Thunder's receiver
 * (`src-tauri/src/mail/keyvault.rs`) binds the accepted shape to the purpose and refuses anything else:
 *
 *   mail_account            neither `rotation` nor `api`
 *   mail_password_rotation  `rotation` { newPassword, apiKey, serverName, mailAccount? }, no `api`
 *   mail_account_provision  `api` { apiKey, serverName? }, no `rotation`
 *
 * Chrome's storage and badge APIs do not exist in Node, so the worker is given working implementations of
 * those two interfaces (they really store and really record). Everything the test is about - the broker,
 * the HTTP, the HMAC, the candidate matching, the body construction, the delivery - is the shipping code.
 */

const TOKEN_TEXT = Buffer.alloc(32, 23).toString('base64url')
const DELIVER_KEY = Buffer.alloc(32, 29)

/** Synthetic vault entries. No value here is a real credential. */
const MAILBOX_VALUE = 'mailbox-value-not-real'
const API_VALUE = 'xserver-api-value-not-real'
const credentials = [
  { id: 'mailbox', title: 'メールボックス', space: 'shared', path: '共有 / メール / user', username: 'user@example.test', password: MAILBOX_VALUE, urls: ['https://mail.example.test'], autoTypeRules: [], searchHints: ['メールボックス', 'user@example.test'] },
  // §8.4 shape: username is the XServer server ID, password is the API key, and the entry is found by host.
  { id: 'xserver-api', title: 'XServer API (メール権限)', space: 'shared', path: '共有 / XServer API', username: 'xs123453', password: API_VALUE, urls: ['https://api.xserver.ne.jp'], autoTypeRules: [], searchHints: ['xserver api'] },
  { id: 'desktop', title: 'Desktop App', space: 'personal', path: '個人 / Apps / Desktop', username: 'profile-a', password: 'desktop-value-not-real', urls: [], autoTypeRules: [], searchHints: ['desktop app', 'pc-prime-core', 'profile-a'] },
  { id: 'unrelated', title: 'Other', space: 'shared', path: '共有 / Other', username: 'someone@other.test', password: 'other-value-not-real', urls: ['https://other.test'], autoTypeRules: [], searchHints: ['other'] },
]

/** A working chrome.storage.StorageArea over a Map: set stores, get returns only the keys asked for. */
function storageArea() {
  const values = new Map<string, unknown>()
  const clone = (value: unknown): unknown => (value === undefined ? undefined : structuredClone(value))
  return {
    async get(keys: string | string[]) {
      const wanted = Array.isArray(keys) ? keys : [keys]
      const result: Record<string, unknown> = {}
      for (const key of wanted) if (values.has(key)) result[key] = clone(values.get(key))
      return result
    },
    async set(items: Record<string, unknown>) { for (const [key, value] of Object.entries(items)) values.set(key, clone(value)) },
    async remove(key: string) { values.delete(key) },
  }
}

function badgeArea() {
  const state = { text: '', title: '' }
  return {
    state,
    async setBadgeBackgroundColor() { /* colour is not part of what this test asserts */ },
    async setBadgeText({ text }: { text: string }) { state.text = text },
    async setTitle({ title }: { title: string }) { state.title = title },
  }
}

describe('what the extension puts on the wire for each handoff purpose', () => {
  let harness: BrokerHarness
  let receiver: Receiver
  let extensionToken: string
  let appIdentity: { path: string; sha256: string }
  let live: { credentials: typeof credentials } | null
  let session: ReturnType<typeof storageArea>
  let localArea: ReturnType<typeof storageArea>
  let action: ReturnType<typeof badgeArea>

  const registeredApp = () => ({
    appId: 'mail-thunder', displayName: 'Mail-Thunder',
    deliverUrl: `http://127.0.0.1:${receiver.port}/v1/keyvault/deliver`, deliveryProtocol: 2 as const,
    deliverKeyB64: DELIVER_KEY.toString('base64url'),
    expiresAt: Date.now() + 60 * 60 * 1000,
  })

  beforeAll(async () => {
    const path = await realpath(process.execPath)
    const hash = createHash('sha256')
    for await (const chunk of createReadStream(path)) hash.update(chunk)
    appIdentity = { path, sha256: hash.digest('hex') }
  })

  beforeEach(async () => {
    // Node sends no browser Origin. Use the broker's Origin-less loopback path and a scoped extension token.
    harness = await startBroker(TOKEN_TEXT, '')
    receiver = await startReceiver(DELIVER_KEY, 'protected')
    live = { credentials }
    session = storageArea()
    localArea = storageArea()
    action = badgeArea()
    // Use the measured test process for the starting registration. Other tests cover OS socket lookup.
    harness.store.registerApp({ ...registeredApp(), appIdentity })
    const issued = await harness.call('local', 'GET', '/v1/auth/extension-token')
    expect(issued.status).toBe(200)
    extensionToken = (issued.body as { token: string }).token
  })
  afterEach(async () => {
    await harness.close()
    await new Promise<void>((resolve) => receiver.server.close(() => resolve()))
  })

  const brokerFetch = async (path: string, init: RequestInit = {}) => {
    const response = await authenticatedBrokerFetch(`http://127.0.0.1:${harness.port}`, extensionToken, path, init)
    if (!response.ok) throw new Error(`BROKER_HTTP_${response.status}`)
    return response
  }

  const worker = () => createHandoff({
    brokerFetch, getLiveSession: async () => live, getSettings: async () => ({ aiBrokerEnabled: true }),
    aiPendingKey: 'aiBrokerPending', handoffCandidates, usernameHint, isValidIntegrationToken,
    isLoopbackDeliverUrl, signHandoffDelivery, generateMailboxPassword,
    storage: session, localStorageArea: localArea, action,
  })

  const request = async (purpose: string, match: unknown, expiresAt = Date.now() + 120_000) => {
    const requested = await harness.call('local', 'POST', '/v1/apps/mail-thunder/handoff', {
      requestId: randomUUID(), purpose, match, expiresAt,
    })
    expect(requested.status).toBe(202)
    return (requested.body as { handoffId: string }).handoffId
  }
  const statusOf = async (handoffId: string) =>
    (await harness.call('local', 'GET', `/v1/apps/mail-thunder/handoff/${handoffId}`)).body

  /** Mail-Thunder's own matcher for `mail.account.provision` (§9.1): the API host and the mail domain. */
  const provisionMatch = { email: 'user@example.test', hosts: ['api.xserver.ne.jp', 'example.test'] }
  /** `mail.password.rotate` (§8.2): IMAP/SMTP hosts and the mail domain. It sends no API matcher at all. */
  const rotationMatch = { email: 'user@example.test', hosts: ['mail.example.test', 'example.test'] }

  it.each([
    ['mail_account', rotationMatch, 'mailbox'],
    ['site_login', rotationMatch, 'mailbox'],
    ['app_unlock', { email: '', hosts: [], profileHint: 'PC-PRIME-CORE' }, 'desktop'],
  ])('%s waits for approval of the sole credential without an AppGrant', async (purpose, match, expectedId) => {
    const handoff = worker()
    const handoffId = await request(purpose, match)

    expect(await handoff.pollAppHandoffs()).toMatchObject([{ handoffId }])
    expect(await statusOf(handoffId)).toEqual({ state: 'PENDING_LOCAL_APPROVAL', candidateCount: 1, errorCode: null })
    expect(receiver.accepted).toEqual([])
    const context = await handoff.handoffContext(handoffId)
    expect(context).toMatchObject({ ok: true, canRemember: true, autoReason: 'GRANT_NOT_FOUND' })
    expect(context.candidates.map((item: { title: string }) => item.title)).toEqual([credentials.find(item => item.id === expectedId)?.title])
    expect(await handoff.approveAppHandoff(handoffId, context.selectionId, context.candidates[0].id, '')).toEqual({ ok: true })
    expect(receiver.accepted).toEqual([handoffId])
    const body = JSON.parse(receiver.bodies[0] ?? '{}')
    expect(body.credential.password).toBe(credentials.find((item) => item.id === expectedId)?.password)
    expect(body.api).toBeUndefined()
    expect(body.rotation).toBeUndefined()
    expect(await statusOf(handoffId)).toEqual({ state: 'DELIVERED', candidateCount: 1, errorCode: null })
  })

  it('reports zero candidates and keeps multiple or unidentified matches for explicit selection', async () => {
    const handoff = worker()
    const zeroId = await request('site_login', { email: 'missing@example.test', hosts: ['missing.example.test'] })
    const multipleId = await request('mail_account', { ...provisionMatch, hosts: ['api.xserver.ne.jp', 'mail.example.test'] })

    const remaining = await handoff.pollAppHandoffs()
    expect(remaining.map((item: { handoffId: string }) => item.handoffId).sort()).toEqual([multipleId, zeroId].sort())
    expect(await statusOf(zeroId)).toEqual({ state: 'PENDING_LOCAL_APPROVAL', candidateCount: 0, errorCode: null })
    // The requesting app only sees whether there is a match. The approver sees both entries.
    expect(await statusOf(multipleId)).toEqual({ state: 'PENDING_LOCAL_APPROVAL', candidateCount: 1, errorCode: null })
    expect((await handoff.handoffContext(multipleId)).candidates).toHaveLength(2)
    expect(receiver.accepted).toEqual([])

    // Registering again without an observed executable invalidates the earlier requests by design.
    harness.store.registerApp({ ...registeredApp(), appIdentity: null })
    const unidentifiedId = await request('site_login', rotationMatch)
    expect(await handoff.pollAppHandoffs()).toEqual(expect.arrayContaining([
      expect.objectContaining({ handoffId: unidentifiedId, appIdentity: null }),
    ]))
    expect(receiver.accepted).toEqual([])
    expect(await statusOf(unidentifiedId)).toEqual({ state: 'PENDING_LOCAL_APPROVAL', candidateCount: 1, errorCode: null })
    expect(await handoff.handoffContext(unidentifiedId)).toMatchObject({ ok: true, canRemember: false })
  })

  it('provision asks for two candidate groups in one popup and delivers credential + api', async () => {
    const handoff = worker()
    const handoffId = await request('mail_account_provision', provisionMatch)

    const pending = await handoff.pollAppHandoffs()
    expect(pending).toHaveLength(1)
    // The API key entry matches `api.xserver.ne.jp`, which is in `match.hosts`; it must not be counted or
    // offered as a mailbox candidate, or the person could hand the key over as the mailbox password.
    expect(await statusOf(handoffId)).toEqual({ state: 'PENDING_LOCAL_APPROVAL', candidateCount: 1, errorCode: null })

    const context = await handoff.handoffContext(handoffId)
    expect(context.ok).toBe(true)
    expect(context.purposeLabel).toBe('メールボックスの新規作成')
    expect(context.candidates.map((item: { title: string }) => item.title)).toEqual(['メールボックス'])
    expect(context.apiCandidates.map((item: { title: string }) => item.title)).toEqual(['XServer API (メール権限)'])
    // Mail-Thunder never sends a second matcher; the extension names the API host itself (§3.1 item 4).
    expect(context.apiMatch).toEqual({ email: '', hosts: ['api.xserver.ne.jp'] })
    // No value reaches the popup, and each entry's own ID is masked (the requested address is not: the
    // person has to see which mailbox is being asked for).
    expect(JSON.stringify(context)).not.toContain(MAILBOX_VALUE)
    expect(JSON.stringify(context)).not.toContain(API_VALUE)
    expect(context.candidates[0]?.usernameHint).toBe('u•••t')
    expect(context.apiCandidates[0]?.usernameHint).toBe('x•••3')

    expect(await handoff.approveAppHandoff(handoffId, context.selectionId, context.candidates[0].id, context.apiCandidates[0].id)).toEqual({ ok: true })
    expect(receiver.accepted).toEqual([handoffId])
    const body = JSON.parse(receiver.bodies[0] ?? '{}')
    expect(Object.keys(body).sort()).toEqual(['api', 'credential', 'handoffId', 'requestId', 'siteOrigin'])
    expect(body.credential).toEqual({ username: 'user@example.test', password: MAILBOX_VALUE, totpSeed: null })
    expect(body.api).toEqual({ apiKey: API_VALUE, serverName: 'xs123453' })
    expect(body.rotation).toBeUndefined()
    // A string, never null: the receiver types `siteOrigin` as a plain String that only defaults when the
    // key is absent, so an entry matched by address alone would be refused if this were `null`.
    expect(typeof body.siteOrigin).toBe('string')
    expect(await statusOf(handoffId)).toMatchObject({ state: 'DELIVERED' })
    // Provisioning opens no rotation axis: there is no old value to promote or roll back to.
    expect(await (await brokerFetch('/v1/apps/rotations')).json()).toEqual({ rotations: [] })
  })

  it('rotation delivers the flat shape Mail-Thunder validates, not a nested api object', async () => {
    const handoff = worker()
    const handoffId = await request('mail_password_rotation', rotationMatch)
    expect(await handoff.pollAppHandoffs()).toHaveLength(1)

    const context = await handoff.handoffContext(handoffId)
    expect(context.apiCandidates.map((item: { title: string }) => item.title)).toEqual(['XServer API (メール権限)'])
    expect(await handoff.approveAppHandoff(handoffId, context.selectionId, context.candidates[0].id, context.apiCandidates[0].id)).toEqual({ ok: true })

    const body = JSON.parse(receiver.bodies[0] ?? '{}')
    expect(Object.keys(body).sort()).toEqual(['credential', 'handoffId', 'requestId', 'rotation', 'siteOrigin'])
    expect(body.api).toBeUndefined()
    // §8.2 step 3: `credential.password` is still the old value; the new one travels under `rotation`.
    expect(body.credential.password).toBe(MAILBOX_VALUE)
    expect(Object.keys(body.rotation).sort()).toEqual(['apiKey', 'mailAccount', 'newPassword', 'serverName'])
    expect(body.rotation.apiKey).toBe(API_VALUE)
    // The receiver refuses a rotation whose serverName is empty, so the API entry's username has to carry it.
    expect(body.rotation.serverName).toBe('xs123453')
    expect(body.rotation.mailAccount).toBe('user@example.test')
    expect(body.rotation.newPassword).toHaveLength(24)
    expect(body.rotation.newPassword).not.toBe(MAILBOX_VALUE)
    // The generated value is staged in session storage until the PWA writes it into the entry as pending.
    const staged = (await session.get('rotationStaged')).rotationStaged as Array<{ handoffId: string; newPassword: string }>
    expect(staged.map((item) => item.handoffId)).toEqual([handoffId])
    expect(staged[0]?.newPassword).toBe(body.rotation.newPassword)
    expect((await localArea.get('rotationOutcomes')).rotationOutcomes).toBeUndefined()
  })

  it('a plain account handoff carries no api material even when it names the API host', async () => {
    const handoff = worker()
    // Both entries match their exact hosts, and the purpose only asks for a mailbox.
    const handoffId = await request('mail_account', { ...provisionMatch, hosts: ['api.xserver.ne.jp', 'mail.example.test'] })
    expect(await handoff.pollAppHandoffs()).toHaveLength(1)

    const context = await handoff.handoffContext(handoffId)
    expect(context.apiMatch).toBeNull()
    expect(context.apiCandidates).toEqual([])
    // Without an API group the key entry is an ordinary candidate again, and it is not silently used.
    expect(context.candidates.map((item: { title: string }) => item.title)).toEqual(['メールボックス', 'XServer API (メール権限)'])

    expect(await handoff.approveAppHandoff(handoffId, context.selectionId, context.candidates[0].id, '')).toEqual({ ok: true })
    const body = JSON.parse(receiver.bodies[0] ?? '{}')
    expect(Object.keys(body).sort()).toEqual(['credential', 'handoffId', 'requestId', 'siteOrigin'])
    expect(body.api).toBeUndefined()
    expect(body.rotation).toBeUndefined()
  })

  it('a locked vault holds a provision handoff, and one unlock is enough to complete it', async () => {
    const handoff = worker()
    const handoffId = await request('mail_account_provision', provisionMatch)
    live = null

    // Held, not failed. Ending it here was the defect: with a 5 minute auto-lock the vault was
    // usually shut by the time the app asked, so every registration died on arrival and had to be
    // re-requested against a vault that was open at that exact second.
    expect(await handoff.pollAppHandoffs()).toHaveLength(1)
    expect(await statusOf(handoffId)).toEqual({ state: 'PENDING_LOCAL_APPROVAL', candidateCount: null, errorCode: null })
    expect(receiver.accepted).toEqual([])
    // Nothing about the entries is readable while it waits: that still needs an open vault.
    expect(await handoff.handoffContext(handoffId)).toEqual({ ok: false, error: 'LOCKED' })
    expect(action.state.title).toMatch(/解錠/u)

    live = { credentials }
    expect(await handoff.pollAppHandoffs()).toHaveLength(1)
    const context = await handoff.handoffContext(handoffId)
    expect(context.candidates.map((item: { title: string }) => item.title)).toEqual(['メールボックス'])
    expect(await handoff.approveAppHandoff(handoffId, context.selectionId, context.candidates[0].id, context.apiCandidates[0].id)).toEqual({ ok: true })
    const body = JSON.parse(receiver.bodies[0] ?? '{}')
    expect(body.handoffId).toBe(handoffId)
    expect(body.api).toEqual({ apiKey: API_VALUE, serverName: 'xs123453' })
    expect(await statusOf(handoffId)).toEqual({ state: 'DELIVERED', candidateCount: 1, errorCode: null })
  })

  it('a request nobody opens the vault for is still reported LOCKED, before it expires', async () => {
    const handoff = worker()
    // Inside the reporting margin from the start: no one could open the vault in time, so the cause
    // is named now. Left to the broker's own expiry the app would only ever read "expired".
    const handoffId = await request('mail_account_provision', provisionMatch, Date.now() + 5_000)
    live = null

    expect(await handoff.pollAppHandoffs()).toEqual([])
    expect(await statusOf(handoffId)).toEqual({ state: 'FAILED', candidateCount: null, errorCode: 'LOCKED' })
    expect(receiver.accepted).toEqual([])
  })

  it('refuses to deliver a provision handoff when no API key entry can fill the shape', async () => {
    live = { credentials: credentials.filter((item) => item.id !== 'xserver-api') }
    const handoff = worker()
    const handoffId = await request('mail_account_provision', provisionMatch)
    expect(await handoff.pollAppHandoffs()).toHaveLength(1)
    const context = await handoff.handoffContext(handoffId)
    expect(context.apiCandidates).toEqual([])

    // The receiver would answer 400 ("api material missing"), so the extension stops before delivering.
    expect(await handoff.approveAppHandoff(handoffId, context.selectionId, context.candidates[0].id, '')).toEqual({ ok: false, error: 'CANDIDATE_MISMATCH' })
    expect(receiver.accepted).toEqual([])
    expect(await statusOf(handoffId)).toMatchObject({ state: 'DENIED' })
  })
})
