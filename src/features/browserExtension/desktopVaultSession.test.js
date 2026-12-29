import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { generateFillKeyPair, openUseOnlyCapsuleWeb } from '../../../extension/use-only.js'
import { EMPTY_APP_ACCESS } from '../appGrants/appGrants'
import { createDesktopSigningKey, importDesktopSigningKey, pairingCode, pairingCommitment, randomToken, verifyDesktopAnswer } from '../../../extension/desktop-trust.js'
import { answerDesktopVaultSessionRequest, buildDesktopVaultSessionResponse, extensionKeyStatus, fingerprint } from './desktopVaultSession'
import { desktopSigningKeySettings, readDesktopSigningKey, readTrustedExtensionKeys, trustedExtensionKeysSettings } from './trustedExtensionKeys'
import { entriesForExtension, RepromptGrants } from '../security/itemReprompt'
import { draftToEntry } from '../vault/entryDraft'

async function extensionRequest() {
  const key = await generateFillKeyPair()
  return { key, request: { request_id: crypto.randomUUID(), device_fill_key_id: key.deviceFillKeyId, public_key_base64url: key.publicKeyBase64url } }
}

const input = { entries: [], appAccess: EMPTY_APP_ACCESS, narrow: (entries) => entries }
const step = (request, name, extra = {}) => ({ ...request, request_id: crypto.randomUUID(), step: name, challenge: randomToken(), ...extra })

/** One desktop window: its signing key, the extensions it approved, and the connections it is in the middle of. */
async function desktopWindow(trusted = {}, denied = new Set()) {
  const stored = await createDesktopSigningKey()
  const key = { publicKey: stored.publicKey, privateKey: await importDesktopSigningKey(stored) }
  const trust = { trusted, denied, pairings: new Map(), signingKey: async () => key }
  return { key, trust, answer: (request, now) => answerDesktopVaultSessionRequest(request, input, trust, now) }
}

describe('desktop vault session capsule', () => {
  it('opens with the extension key, and a tampered ciphertext does not open', async () => {
    const { key, request } = await extensionRequest()
    const response = await buildDesktopVaultSessionResponse(request, { entries: [], appAccess: EMPTY_APP_ACCESS, narrow: (list) => list }, 1_000)
    expect(response.expires_at).toBe(301_000)
    expect(JSON.stringify(response)).not.toContain('credentials')
    const plain = await openUseOnlyCapsuleWeb(response.capsule, key.privateKey, [])
    const payload = JSON.parse(plain.fields[0].value)
    expect(payload.credentials).toEqual([])
    expect(payload.fillItems).toEqual([])
    expect(payload.appGrants).toEqual([])
    expect(payload.passwordCapture.id).toMatch(/^[0-9a-f-]{36}$/u)
    expect(payload.passwordCapture.publicKey).toMatch(/^[A-Za-z0-9_-]{87}$/u)
    const tampered = { ...response.capsule, ciphertext: `${response.capsule.ciphertext[0] === 'A' ? 'B' : 'A'}${response.capsule.ciphertext.slice(1)}` }
    await expect(openUseOnlyCapsuleWeb(tampered, key.privateKey, [])).rejects.toThrow()
  })

  it('leaves a re-prompt item out of the capsule until it is confirmed, like the other extension syncs', async () => {
    const common = { description: '', environment: 'other', ownerLabel: '', tags: '', favorite: false, space: 'personal', parentId: null }
    const login = (title, reprompt) => draftToEntry({ ...common, kind: 'login', title, url: `https://${title}.example.test/`,
      username: `${title}-user`, password: `pw-${crypto.randomUUID()}`, reprompt })
    const marked = login('session-marked', true)
    const plain = login('session-plain', false)
    const secret = marked.fields.find((field) => field.purpose === 'password').value
    const grants = new RepromptGrants()
    const narrow = (list) => entriesForExtension(list, grants)
    const titles = async () => {
      const { key, request } = await extensionRequest()
      const response = await buildDesktopVaultSessionResponse(request, { entries: [marked, plain], appAccess: EMPTY_APP_ACCESS, narrow })
      const plain_ = await openUseOnlyCapsuleWeb(response.capsule, key.privateKey, [])
      return { value: plain_.fields[0].value, titles: JSON.parse(plain_.fields[0].value).credentials.map((item) => item.title).sort() }
    }

    const before = await titles()
    expect(before.titles).toEqual(['session-plain'])
    expect(before.value).not.toContain(secret)

    grants.grant(marked)
    expect((await titles()).titles).toEqual(['session-marked', 'session-plain'])
  })

  it('a different extension key cannot open the capsule', async () => {
    const { request } = await extensionRequest()
    const other = await generateFillKeyPair()
    const response = await buildDesktopVaultSessionResponse(request, { entries: [], appAccess: EMPTY_APP_ACCESS, narrow: (list) => list })
    await expect(openUseOnlyCapsuleWeb(response.capsule, other.privateKey, [])).rejects.toThrow()
  })
})

describe('the window calls only commands the desktop registers', () => {
  it('every invoke in desktopVaultSession.ts is in lib.rs generate_handler', () => {
    const page = readFileSync(new URL('./desktopVaultSession.ts', import.meta.url), 'utf8')
    const lib = readFileSync(new URL('../../../src-tauri/src/lib.rs', import.meta.url), 'utf8')
    const called = [...page.matchAll(/invoke(?:<[^>]*>)?\('([a-z_]+)'/g)].map(match => match[1])
    expect(called.length).toBeGreaterThan(0)
    for (const name of called) expect(lib).toMatch(new RegExp(`fill_session::${name},`))
  })
})

describe('connecting an extension', () => {
  it('shows the number both sides compute, and hands over nothing before the person allows it', async () => {
    const { request } = await extensionRequest()
    const app = await desktopWindow()
    const nonce = randomToken()
    const started = await app.answer(step(request, 'pair_start', { commitment: await pairingCommitment(request, nonce) }))
    expect(started.response.status).toBe('pairing')
    expect(started.code).toBeUndefined()
    const confirmed = await app.answer(step(request, 'pair_confirm', { nonce }))
    expect(confirmed.response.status).toBe('consent_required')
    expect(confirmed.code).toBe(await pairingCode({ request, appPublicKey: app.key.publicKey, extensionNonce: nonce, appNonce: started.response.app_nonce }))
    expect(confirmed.response.capsule).toBeUndefined()
  })

  it('shows no number for a value that was not sealed, for a second try, or after two minutes', async () => {
    const { request } = await extensionRequest()
    const app = await desktopWindow()
    const nonce = randomToken()
    const start = async (now) => app.answer(step(request, 'pair_start', { commitment: await pairingCommitment(request, nonce) }), now)
    const confirm = (value, now) => app.answer(step(request, 'pair_confirm', { nonce: value }), now)
    const refused = async (answer) => { const { code, response } = await answer; expect([code, response.status]).toEqual([undefined, 'denied']) }

    await refused(confirm(nonce))
    await start()
    await refused(confirm(randomToken()))
    await refused(confirm(nonce))
    await start(1_000)
    await refused(confirm(nonce, 1_000 + 2 * 60_000 + 1))
    await refused(app.answer(step(request, 'pair_start')))
  })

  it('gives an extension from before the signed answers nothing, and says that it is old', async () => {
    const { request } = await extensionRequest()
    const app = await desktopWindow({ [request.device_fill_key_id]: await fingerprint(request.public_key_base64url) })
    const { response, outdated } = await app.answer(request)
    expect(response).toEqual({ schema_version: 1, request_id: request.request_id, status: 'denied' })
    expect(outdated).toBe(true)
    expect((await app.answer(step(request, 'unknown-step'))).outdated).toBe(false)
  })

  it('keeps the signing key per installation, and does not read approvals given without a number', async () => {
    const stored = await createDesktopSigningKey()
    const installation = crypto.randomUUID()
    const settings = desktopSigningKeySettings(installation, stored)
    expect(readDesktopSigningKey(settings, installation)).toEqual(stored)
    expect(readDesktopSigningKey(settings, crypto.randomUUID())).toBeNull()
    expect(readTrustedExtensionKeys({ [`desktopExtensionTrust:${installation}`]: { [crypto.randomUUID()]: 'a'.repeat(64) } }, installation)).toEqual({})
  })
})

describe('which extension keys get a capsule', () => {
  it('issues a capsule only to the approved identifier and public key', async () => {
    const { key, request: approved } = await extensionRequest()
    const { request: stranger } = await extensionRequest()
    const [request, other] = [step(approved, 'session'), step(stranger, 'session')]
    const app = await desktopWindow({ [request.device_fill_key_id]: await fingerprint(request.public_key_base64url) })

    const unregistered = await app.answer(other)
    expect(unregistered.response.status).toBe('consent_required')
    expect(unregistered.response.capsule).toBeUndefined()
    expect(unregistered.code).toBeUndefined()

    const refused = await app.answer({ ...other, device_fill_key_id: request.device_fill_key_id })
    expect(refused.response.status).toBe('denied')
    expect(refused.response.capsule).toBeUndefined()

    const accepted = await app.answer(request)
    expect(accepted.response.status).toBe('ok')
    await verifyDesktopAnswer(request, accepted.response, app.key.publicKey)
    const opened = await openUseOnlyCapsuleWeb(accepted.response.capsule, key.privateKey, [])
    expect(opened.fields[0].label).toBe('vault-session-v1')
  })

  it('trusts only the allowed id with the same public-key fingerprint', async () => {
    const { request } = await extensionRequest()
    const print = await fingerprint(request.public_key_base64url)
    expect(extensionKeyStatus(request, print, {}, new Set())).toBe('unknown')
    expect(extensionKeyStatus(request, print, { [request.device_fill_key_id]: print }, new Set())).toBe('trusted')
    // Same id, another public key: a different program reusing the id is not trusted.
    const { request: impostor } = await extensionRequest()
    const impostorPrint = await fingerprint(impostor.public_key_base64url)
    expect(extensionKeyStatus({ ...impostor, device_fill_key_id: request.device_fill_key_id }, impostorPrint,
      { [request.device_fill_key_id]: print }, new Set())).toBe('denied')
  })

  it('a refusal holds for this run only', async () => {
    const { request } = await extensionRequest()
    const print = await fingerprint(request.public_key_base64url)
    expect(extensionKeyStatus(request, print, {}, new Set([`${request.device_fill_key_id}:${print}`]))).toBe('denied')
    expect(extensionKeyStatus(request, print, {}, new Set())).toBe('unknown')
  })

  it('reads approvals only from the encrypted settings for this installation', async () => {
    const { request } = await extensionRequest()
    const fingerprintValue = await fingerprint(request.public_key_base64url)
    const approved = { [request.device_fill_key_id]: fingerprintValue }
    const installation = crypto.randomUUID()
    const settings = trustedExtensionKeysSettings(installation, approved)
    expect(readTrustedExtensionKeys(settings, installation)).toEqual(approved)
    expect(readTrustedExtensionKeys(settings, crypto.randomUUID())).toEqual({})
    expect(readTrustedExtensionKeys({ 'key-vault-desktop-extension-fill-keys-v2': approved }, installation)).toEqual({})
    expect(readTrustedExtensionKeys(trustedExtensionKeysSettings(installation, {
      ...approved, [crypto.randomUUID()]: 'invalid', ['__proto__']: fingerprintValue,
    }), installation)).toEqual(approved)
  })
})
