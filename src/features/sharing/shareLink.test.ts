import { createConnection, createServer, type Server, type Socket } from 'node:net'
import { argon2id } from 'hash-wasm'
import { afterEach, describe, expect, it } from 'vitest'
import { createShareRelay, type ShareRelay } from '../../../share-relay/relay.mjs'
import { openShareLink, readShareMeta } from '../../../share-relay/public/receiver.js'
import { draftToEntry } from '../vault/entryDraft'
import type { VaultEntry } from '../vault/types'
import {
  canShareByLink,
  createShareLink,
  DEFAULT_SHARE_FIELDS,
  normalizeRelayUrl,
  revokeShareLink,
  shareableFields,
  ShareRelayNotSetError,
  shareLinkStatus,
} from './shareLink'

// Every secret below is made fresh per run; nothing real is shared and nothing leaves 127.0.0.1.
function loginEntry(): { entry: VaultEntry; username: string; password: string; note: string; otp: string } {
  const username = `user-${crypto.randomUUID().slice(0, 8)}`
  const password = crypto.randomUUID()
  const note = `note ${crypto.randomUUID()}`
  const otp = crypto.randomUUID().replaceAll('-', '').toUpperCase()
  const entry = draftToEntry({
    kind: 'login', title: '共有の試験', url: 'https://example.com/login', username, password,
    parentId: null, space: 'shared', tags: '', description: note, environment: 'other', ownerLabel: '', favorite: false,
  })
  entry.fields.push({ id: crypto.randomUUID(), label: 'ワンタイム', purpose: 'otp-secret', value: otp, sensitive: true, autofill: false })
  return { entry, username, password, note, otp }
}

/** A loopback TCP hop in front of the relay that keeps every byte the relay is sent. */
async function recordingHop(targetPort: number): Promise<{ port: number; received: () => string; close: () => Promise<void> }> {
  const chunks: Buffer[] = []
  const sockets = new Set<Socket>()
  const server: Server = createServer(client => {
    const upstream = createConnection({ host: '127.0.0.1', port: targetPort })
    sockets.add(client).add(upstream)
    client.on('data', chunk => { chunks.push(Buffer.from(chunk)) })
    client.pipe(upstream).pipe(client)
    const end = () => { client.destroy(); upstream.destroy() }
    client.on('error', end).on('close', end)
    upstream.on('error', end).on('close', end)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('no port')
  return {
    port: address.port,
    received: () => Buffer.concat(chunks).toString('latin1'),
    close: async () => { for (const socket of sockets) socket.destroy(); await new Promise<void>(resolve => server.close(() => resolve())) },
  }
}

let clock = Date.now()
let relay: ShareRelay | undefined
let hop: Awaited<ReturnType<typeof recordingHop>> | undefined

async function startRelay(): Promise<string> {
  clock = Date.now()
  relay = createShareRelay({ now: () => clock })
  const port = await relay.listen(0, '127.0.0.1')
  hop = await recordingHop(port)
  return `http://127.0.0.1:${hop.port}`
}

afterEach(async () => {
  await hop?.close()
  await relay?.close()
  hop = undefined
  relay = undefined
})

const open = (link: string, passphrase?: string) => openShareLink(link, { passphrase, argon2id })

describe('share links through a real relay', () => {
  it('the receiver opens what the vault sealed: user name, password and URL by default', async () => {
    const relayUrl = await startRelay()
    const { entry, username, password } = loginEntry()
    const { link, record } = await createShareLink({ relayUrl, entry, fields: DEFAULT_SHARE_FIELDS, expiresInSeconds: 86_400, maxViews: 1 })
    expect(link.startsWith(`${relayUrl}/s/${record.id}#`)).toBe(true)
    const opened = await open(link)
    expect(opened.title).toBe('共有の試験')
    expect(opened.items.map(item => [item.kind, item.value])).toEqual([
      ['username', username], ['password', password], ['url', 'https://example.com/login'],
    ])
  })

  it('notes and the one-time code secret go along only when chosen', async () => {
    const relayUrl = await startRelay()
    const { entry, note, otp } = loginEntry()
    expect(shareableFields(entry).map(field => field.kind)).toEqual(['username', 'password', 'url', 'notes', 'totp'])
    const { link } = await createShareLink({ relayUrl, entry, fields: ['password', 'notes', 'totp'], expiresInSeconds: 3_600, maxViews: 1 })
    const opened = await open(link)
    expect(opened.items.map(item => item.kind)).toEqual(['password', 'notes', 'totp'])
    expect(opened.items.find(item => item.kind === 'notes')?.value).toBe(note)
    expect(opened.items.find(item => item.kind === 'totp')?.value).toBe(otp)
  })

  it('a link opened as many times as allowed cannot be opened again', async () => {
    const relayUrl = await startRelay()
    const { entry } = loginEntry()
    const { link, record } = await createShareLink({ relayUrl, entry, fields: DEFAULT_SHARE_FIELDS, expiresInSeconds: 3_600, maxViews: 5 })
    for (let index = 0; index < 5; index += 1) await open(link)
    await expect(open(link)).rejects.toMatchObject({ code: 'gone' })
    expect(await shareLinkStatus(record)).toBeNull()
  })

  it('the creator sees the remaining count, and a revoked link cannot be opened', async () => {
    const relayUrl = await startRelay()
    const { entry } = loginEntry()
    const { link, record } = await createShareLink({ relayUrl, entry, fields: DEFAULT_SHARE_FIELDS, expiresInSeconds: 3_600, maxViews: 10 })
    await open(link)
    expect(await shareLinkStatus(record)).toMatchObject({ remaining: 9 })
    await revokeShareLink(record)
    await expect(open(link)).rejects.toMatchObject({ code: 'gone' })
    expect(await shareLinkStatus(record)).toBeNull()
  })

  it('a link past its time cannot be opened', async () => {
    const relayUrl = await startRelay()
    const { entry } = loginEntry()
    const { link, record } = await createShareLink({ relayUrl, entry, fields: DEFAULT_SHARE_FIELDS, expiresInSeconds: 3_600, maxViews: 10 })
    expect(record.expiresAt).toBe(new Date(clock + 3_600_000).toISOString())
    clock += 3_600_000 + 1
    await expect(open(link)).rejects.toMatchObject({ code: 'gone' })
  })

  it('the key after # never reaches the relay, nor the passphrase or the secrets', async () => {
    const relayUrl = await startRelay()
    const { entry, username, password } = loginEntry()
    const passphrase = crypto.randomUUID()
    const { link } = await createShareLink({ relayUrl, entry, fields: DEFAULT_SHARE_FIELDS, expiresInSeconds: 3_600, maxViews: 1, passphrase })
    await open(link, passphrase)
    const key = new URL(link).hash.slice(1)
    expect(key.length).toBeGreaterThanOrEqual(43)
    const seen = hop!.received()
    expect(seen).toContain('POST /api/shares')
    expect(seen).toContain(`GET /api/shares/${new URL(link).pathname.split('/').pop()}`)
    for (const secret of [key, passphrase, password, username]) expect(seen).not.toContain(secret)
  })

  it('a changed key opens nothing and does not use up the link', async () => {
    const relayUrl = await startRelay()
    const { entry, password } = loginEntry()
    const { link, record } = await createShareLink({ relayUrl, entry, fields: DEFAULT_SHARE_FIELDS, expiresInSeconds: 3_600, maxViews: 1 })
    const url = new URL(link)
    const key = url.hash.slice(1)
    url.hash = (key[0] === 'A' ? 'B' : 'A') + key.slice(1)
    await expect(open(url.toString())).rejects.toMatchObject({ code: 'denied' })
    expect(await shareLinkStatus(record)).toMatchObject({ remaining: 1 })
    expect((await open(link)).items.find(item => item.kind === 'password')?.value).toBe(password)
  })

  it('a wrong passphrase opens nothing; the right one still opens it', async () => {
    const relayUrl = await startRelay()
    const { entry, password } = loginEntry()
    const passphrase = crypto.randomUUID()
    const { link, record } = await createShareLink({ relayUrl, entry, fields: DEFAULT_SHARE_FIELDS, expiresInSeconds: 3_600, maxViews: 1, passphrase })
    expect((await readShareMeta(link)).needsPassphrase).toBe(true)
    await expect(open(link, crypto.randomUUID())).rejects.toMatchObject({ code: 'denied' })
    await expect(open(link)).rejects.toMatchObject({ code: 'denied' })
    expect(await shareLinkStatus(record)).toMatchObject({ remaining: 1 })
    expect((await open(link, passphrase)).items.find(item => item.kind === 'password')?.value).toBe(password)
  })

  it('without a relay address the link is not made', async () => {
    const { entry } = loginEntry()
    await expect(createShareLink({ relayUrl: '', entry, fields: DEFAULT_SHARE_FIELDS, expiresInSeconds: 3_600, maxViews: 1 }))
      .rejects.toBeInstanceOf(ShareRelayNotSetError)
  })

  it('the relay address must be https, except on this computer', () => {
    expect(normalizeRelayUrl(' https://share.example.com/ ')).toBe('https://share.example.com')
    expect(normalizeRelayUrl('http://127.0.0.1:8080')).toBe('http://127.0.0.1:8080')
    expect(() => normalizeRelayUrl('http://share.example.com')).toThrow()
    expect(() => normalizeRelayUrl('ftp://share.example.com')).toThrow()
  })

  it('an ordinary item may be shared by link', () => {
    expect(canShareByLink(loginEntry().entry)).toEqual({ allowed: true })
  })

  it('a fill-only item may not leave by link, and says why in Japanese', () => {
    const { entry } = loginEntry()
    entry.fillOnly = true
    expect(canShareByLink(entry)).toEqual({ allowed: false, reason: '入力だけの項目はリンクで渡せません' })
  })

  it('creating a link for a fill-only item is refused before anything is sent', async () => {
    const { entry } = loginEntry()
    entry.fillOnly = true
    // The refusal comes before the relay is contacted, so no relay runs for this case.
    await expect(createShareLink({
      relayUrl: 'http://127.0.0.1:9', entry, fields: DEFAULT_SHARE_FIELDS, expiresInSeconds: 3_600, maxViews: 1,
    })).rejects.toThrow('入力だけの項目はリンクで渡せません')
  })
})
