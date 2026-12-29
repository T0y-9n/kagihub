import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import { mkdtemp, readFile, rmdir, unlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Worker } from 'node:worker_threads'
import { Credentials, Kdbx, KdbxUuid, ProtectedValue } from 'kdbxweb'
import { afterEach, describe, expect, it } from 'vitest'
import {
  deriveUserKek,
  encryptVaultDocument,
  generateKeyFile,
  generateSpaceDek,
  parseOtpAuthUri,
  readKeyFileSecret,
  sha256,
  wrapSpaceKey,
  type VaultDocument,
} from '../../core'
import { importBrowserCsv, importedRowToDraft, parseCsv } from '../import/csv'
import { applyKeePassImport, keePassHistoryLimitNote, parseKeePassXml, planKeePassImport, verifyKeePassImport } from '../import/keepass'
import { parseKeePassKdbx } from '../import/keepass-kdbx'
import { attachmentBytes } from '../vault/attachments'
import { createCustomIcon, customIconKdbxUuid } from '../vault/customIcons'
import { REAL_SVG, realPng } from '../../../test/fixtures/real-images.mjs'
import { itemFieldsFor } from '../vault/itemKinds'
import type { VaultEntry } from '../vault/types'
import { en } from '../../i18n/en'
import { setLocale } from '../../i18n/translate'
import {
  countUnresolvedReferences,
  createVerifiedVaultExport,
  exportOmissions,
  exportVaultCsv,
  exportVaultKdbx,
  runVaultExportWorker,
  VaultExportProblem,
  type VaultExportAttachment,
  type VaultExportWorkerPort,
} from './vaultExport'

Object.assign(globalThis, { DOMParser, XMLSerializer })

const at = '2026-12-02T01:00:00.000Z'

async function throughRealFile(name: string, value: string | Uint8Array | ArrayBuffer): Promise<Uint8Array> {
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-export-'))
  const path = join(directory, name)
  try {
    await writeFile(path, typeof value === 'string' ? value : new Uint8Array(value))
    return Uint8Array.from(await readFile(path))
  } finally {
    await unlink(path).catch(() => undefined)
    await rmdir(directory).catch(() => undefined)
  }
}

async function realKeyFile(): Promise<Awaited<ReturnType<typeof generateKeyFile>>> {
  const generated = await generateKeyFile()
  return JSON.parse(new TextDecoder().decode(await throughRealFile('unlock.kvkey', JSON.stringify(generated)))) as Awaited<ReturnType<typeof generateKeyFile>>
}

function realExportWorker(): { worker: Worker; port: VaultExportWorkerPort } {
  const worker = new Worker(new URL('./vaultExport.node-worker.ts', import.meta.url), {
    execArgv: ['--import', 'tsx'],
  })
  return {
    worker,
    port: {
      postMessage: (message, transfer) => worker.postMessage(message, transfer as ArrayBuffer[]),
      terminate: () => worker.terminate(),
      onMessage: (listener) => {
        worker.on('message', listener)
        return () => worker.off('message', listener)
      },
      onError: (listener) => {
        const receive = (reason: Error) => listener(reason)
        worker.on('error', receive)
        return () => worker.off('error', receive)
      },
    },
  }
}

function group(id: string, title: string): VaultEntry {
  return {
    id, parentId: null, kind: 'group', title, description: '', environment: 'other', ownerLabel: '', url: '', fields: [],
    tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
  }
}

function login(parentId: string, title: string, note: string, secret: string, otp: string, attachmentSha?: string): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId, kind: 'login', title, description: note, environment: 'cloud', ownerLabel: '担当',
    url: 'https://rain.example.test/path',
    fields: [
      { id: crypto.randomUUID(), label: 'ログインID', purpose: 'username', value: 'rain-user', sensitive: false, autofill: true },
      { id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: secret, sensitive: true, autofill: true },
      { id: crypto.randomUUID(), label: '確認コード', purpose: 'otp-secret', value: otp, sensitive: true, autofill: true },
      { id: crypto.randomUUID(), label: '部署', purpose: 'text', value: '開発', sensitive: false, autofill: false },
    ],
    ...(attachmentSha ? { attachments: [{ id: crypto.randomUUID(), name: '手順.txt', type: 'text/plain', size: 7, sha256: attachmentSha, addedAt: at }] } : {}),
    tags: ['業務', '緑'], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
  }
}

function signInWithEntries(): [VaultEntry, VaultEntry] {
  const account: VaultEntry = {
    id: crypto.randomUUID(), parentId: null, kind: 'login', title: '仕事用 Google', description: '', environment: 'cloud', ownerLabel: '',
    url: '', fields: [], tags: [], favorite: false, updatedAt: at, space: 'personal',
  }
  const service: VaultEntry = {
    id: crypto.randomUUID(), parentId: null, kind: 'login', title: '文書サービス', description: '', environment: 'cloud', ownerLabel: '',
    url: 'https://docs.example.test/login', fields: [], signInWith: { provider: 'google', accountEntryId: account.id },
    tags: [], favorite: false, updatedAt: at, space: 'personal',
  }
  return [account, service]
}

function base64url(bytes: ArrayBuffer | Uint8Array): string {
  return Buffer.from(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)).toString('base64url')
}

function pkcs8Pem(bytes: ArrayBuffer): string {
  const body = Buffer.from(bytes).toString('base64').match(/.{1,64}/g)?.join('\n') ?? ''
  return `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----`
}

function pkcs8Bytes(pem: string): ArrayBuffer {
  const body = pem.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/gu, '')
  return Uint8Array.from(Buffer.from(body, 'base64')).buffer
}

describe('vault CSV export', () => {
  it('writes the interoperable columns and preserves commas, quotes, and newlines', async () => {
    const secret = 'vault-secret!'
    const otp = 'otpauth://totp/Key%20Vault:rain-user?secret=JBSWY3DPEHPK3PXP&issuer=Key%20Vault'
    const entries = [group('folder-a', '仕事'), login('folder-a', '雨,風 "本番"', '一行目,続き\n"二行目"', secret, otp)]

    const saved = await throughRealFile('vault.csv', exportVaultCsv(entries, ['personal']))
    const csv = new TextDecoder().decode(saved)

    expect([...saved.slice(0, 3)]).toEqual([0xef, 0xbb, 0xbf])
    expect(csv.startsWith('name,url,username,password,note,totp,tags,folder,expires_at,sign_in_with,sign_in_account\r\n')).toBe(true)
    expect(csv).toContain('"雨,風 ""本番"""')
    expect(csv).toContain('"一行目,続き\n""二行目""\n部署: 開発"')
    expect(parseCsv(csv)).toEqual([
      ['name', 'url', 'username', 'password', 'note', 'totp', 'tags', 'folder', 'expires_at', 'sign_in_with', 'sign_in_account'],
      ['雨,風 "本番"', 'https://rain.example.test/path', 'rain-user', secret, '一行目,続き\n"二行目"\n部署: 開発', otp, '業務;緑', '仕事', '', '', ''],
    ])
  })

  it('writes spreadsheet-safe cells by default and preserves exact values for migration', () => {
    const entries = [login('', '=1+1', '', '+literal', ''), login('', 'plain', '', 'ordinary', '')]
    const protectedCsv = exportVaultCsv(entries, ['personal'])
    const [, first, second] = parseCsv(protectedCsv)

    expect(first?.slice(0, 4)).toEqual(["'=1+1", 'https://rain.example.test/path', 'rain-user', "'+literal"])
    expect(second?.[0]).toBe('plain')
    expect(second?.[3]).toBe('ordinary')

    const [, migrated] = parseCsv(exportVaultCsv(entries, ['personal'], 'migration'))
    expect(migrated?.[0]).toBe('=1+1')
    expect(migrated?.[3]).toBe('+literal')
  })

  it('writes the optional expiry column', () => {
    const source = { ...login('folder-a', '期限付き', '', crypto.randomUUID(), ''), expiresAt: '2027-04-05' }
    const rows = parseCsv(exportVaultCsv([group('folder-a', '仕事'), source], ['personal']))
    const expiryColumn = rows[0]!.indexOf('expires_at')
    expect(expiryColumn).toBeGreaterThan(-1)
    expect(rows[1]?.[expiryColumn]).toBe('2027-04-05')
  })

  it('keeps TOTP when the exported CSV is read through the product importer', async () => {
    const otp = 'otpauth://totp/Key%20Vault:rain-user?secret=JBSWY3DPEHPK3PXP&issuer=Key%20Vault'
    const csv = new TextDecoder().decode(await throughRealFile('vault.csv', exportVaultCsv(
      [group('folder-c', '仕事'), login('folder-c', '雨のログイン', '', crypto.randomUUID(), otp)], ['personal'],
    )))

    const [imported] = importBrowserCsv(csv, [])

    expect(parseOtpAuthUri(imported?.totp ?? '')).toMatchObject({ issuer: 'Key Vault', account: 'rain-user' })
  })

  it('round-trips sign-in-with through a real CSV file using the linked item title instead of its id', async () => {
    const [account, service] = signInWithEntries()
    const csv = new TextDecoder().decode(await throughRealFile('sign-in-with.csv', exportVaultCsv([account, service], ['personal'])))
    const row = importBrowserCsv(csv, []).find((item) => item.name === service.title)!

    expect(row.signInWith).toEqual({ provider: 'google', accountLabel: account.title })
    expect(importedRowToDraft(row).signInWith).toEqual(row.signInWith)
    expect(csv).not.toContain(account.id)
  })
})

describe('vault export reauthentication', () => {
  it('produces no file when the real vault key derivation rejects the passphrase', async () => {
    const keyFile = await realKeyFile()
    const keyFileSecret = await readKeyFileSecret(keyFile)
    const vaultPassphrase = `vault-${crypto.randomUUID()}`
    const derived = await deriveUserKek(vaultPassphrase, keyFileSecret, { memoryKiB: 19 * 1024, iterations: 2 })
    const userId = crypto.randomUUID(), vaultId = crypto.randomUUID(), spaceId = crypto.randomUUID()
    const dek = generateSpaceDek()
    const document: VaultDocument = {
      schemaVersion: 1, vaultId, spaceId, name: '試験用の小さな金庫', createdAt: at, updatedAt: at,
      entries: [], tombstones: [], changes: [], settings: {},
    }
    const wrapped = await wrapSpaceKey(dek, derived.key, 'user', userId, vaultId)
    const encrypted = await encryptVaultDocument(document, dek, [wrapped], derived.kdf)
    const envelope = JSON.parse(new TextDecoder().decode(await throughRealFile('vault.json', JSON.stringify(encrypted)))) as typeof encrypted
    let produced: Awaited<ReturnType<typeof createVerifiedVaultExport>> | undefined

    try {
      produced = await createVerifiedVaultExport({
        passphrase: `wrong-${crypto.randomUUID()}`, keyFile, envelope, userId, entries: [], spaces: ['personal'], format: 'csv', attachments: [],
      })
    } catch { /* Rejection is the required outcome. */ }

    expect(produced).toBeUndefined()
    const verified = await createVerifiedVaultExport({
      passphrase: vaultPassphrase, keyFile, envelope, userId, entries: [], spaces: ['personal'], format: 'csv', attachments: [],
    })
    expect(verified).toMatchObject({ extension: 'csv', count: 0 })
    expect(new TextDecoder().decode(await throughRealFile('verified.csv', verified.bytes))).toContain('name,url,username,password,note,totp,tags,folder')

    const kdbxRequest: Parameters<typeof createVerifiedVaultExport>[0] = {
      passphrase: vaultPassphrase, keyFile, envelope, userId, entries: [], spaces: ['personal'], format: 'kdbx', attachments: [],
    }
    const shortPassphraseError = await createVerifiedVaultExport({ ...kdbxRequest, exportPassphrase: 'a'.repeat(11) })
      .then(() => null, (error: unknown) => error)
    expect(shortPassphraseError).toMatchObject({ message: 'KeePass用パスワードは12文字以上にしてください。' })
    await expect(createVerifiedVaultExport({ ...kdbxRequest, exportPassphrase: 'a'.repeat(12) }))
      .resolves.toMatchObject({ extension: 'kdbx', count: 0 })

    const brokenPasskey: VaultEntry = { ...login('', '壊れたパスキー', '', '', ''), kind: 'passkey', fields: [] }
    const cxfFailure = await createVerifiedVaultExport({ ...kdbxRequest, format: 'cxf', entries: [brokenPasskey] })
      .then(() => null, (error: unknown) => error)
    expect(cxfFailure).toBeInstanceOf(VaultExportProblem)
    expect(cxfFailure).toMatchObject({ message: expect.stringContaining('「壊れたパスキー」') })

    let wrongKeyProduced: Awaited<ReturnType<typeof createVerifiedVaultExport>> | undefined
    try {
      wrongKeyProduced = await createVerifiedVaultExport({
        passphrase: vaultPassphrase, keyFile: await realKeyFile(), envelope, userId, entries: [], spaces: ['personal'], format: 'csv', attachments: [],
      })
    } catch { /* Rejection is the required outcome. */ }
    expect(wrongKeyProduced).toBeUndefined()

    keyFileSecret.fill(0); derived.key.fill(0); dek.fill(0)
  })

  it('stops after real reauthentication when the export is cancelled', async () => {
    const keyFile = await realKeyFile()
    const keyFileSecret = await readKeyFileSecret(keyFile)
    const vaultPassphrase = `vault-${crypto.randomUUID()}`
    const derived = await deriveUserKek(vaultPassphrase, keyFileSecret, { memoryKiB: 19 * 1024, iterations: 2 })
    const userId = crypto.randomUUID(), vaultId = crypto.randomUUID(), spaceId = crypto.randomUUID()
    const dek = generateSpaceDek()
    const document: VaultDocument = {
      schemaVersion: 1, vaultId, spaceId, name: '取消試験の金庫', createdAt: at, updatedAt: at,
      entries: [], tombstones: [], changes: [], settings: {},
    }
    const wrapped = await wrapSpaceKey(dek, derived.key, 'user', userId, vaultId)
    const encrypted = await encryptVaultDocument(document, dek, [wrapped], derived.kdf)
    const envelope = JSON.parse(new TextDecoder().decode(await throughRealFile('vault.json', JSON.stringify(encrypted)))) as typeof encrypted
    const controller = new AbortController()

    await expect(createVerifiedVaultExport({
      passphrase: vaultPassphrase, keyFile, envelope, userId, entries: [], spaces: ['personal'], format: 'kdbx',
      exportPassphrase: `keepass-${crypto.randomUUID()}`, signal: controller.signal,
      attachments: async () => { controller.abort(); return [] },
    })).rejects.toMatchObject({ name: 'AbortError' })

    keyFileSecret.fill(0); derived.key.fill(0); dek.fill(0)
  })

  it('does not export an item shared to the current member', async () => {
    const keyFile = await realKeyFile()
    const keyFileSecret = await readKeyFileSecret(keyFile)
    const vaultPassphrase = `vault-${crypto.randomUUID()}`
    const derived = await deriveUserKek(vaultPassphrase, keyFileSecret, { memoryKiB: 19 * 1024, iterations: 2 })
    const userId = crypto.randomUUID(), vaultId = crypto.randomUUID(), spaceId = crypto.randomUUID()
    const dek = generateSpaceDek()
    const received = login('', '共有を受けた項目', '', `received-${crypto.randomUUID()}`, '')
    const owned = login('', '自分の項目', '', `owned-${crypto.randomUUID()}`, '')
    received.space = 'shared'; owned.space = 'shared'
    const document: VaultDocument = {
      schemaVersion: 1, vaultId, spaceId, name: '共有を含む試験金庫', createdAt: at, updatedAt: at,
      entries: [], tombstones: [], changes: [], settings: { itemShares: [{
        id: crypto.randomUUID(), entryId: received.id, memberId: userId, memberLabel: '共有した人', createdAt: at,
        createdByDeviceId: crypto.randomUUID(), revokedAt: null, rotatedAt: null, accessMode: 'use_only',
      }] },
    }
    const wrapped = await wrapSpaceKey(dek, derived.key, 'user', userId, vaultId)
    const envelope = await encryptVaultDocument(document, dek, [wrapped], derived.kdf)

    const exported = await createVerifiedVaultExport({
      passphrase: vaultPassphrase, keyFile, envelope, userId, entries: [received, owned], spaces: ['shared'], format: 'csv', attachments: [],
    })
    const rows = parseCsv(new TextDecoder().decode(await throughRealFile('shared.csv', exported.bytes)))

    expect(rows.slice(1).map((row) => row[0])).toEqual([owned.title])
    expect(new TextDecoder().decode(exported.bytes)).not.toContain(received.fields.find((field) => field.purpose === 'password')?.value)
    keyFileSecret.fill(0); derived.key.fill(0); dek.fill(0)
  })
})

describe('vault KDBX export', () => {
  it('round-trips browser visibility and never carries auto-submit through KeePassXC custom data', async () => {
    const hidden = login('', 'ブラウザに出さない', '', crypto.randomUUID(), '')
    hidden.browserFill = { mode: 'never' }
    const sending = login('', 'ふつうのログイン', '', crypto.randomUUID(), '')
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const bytes = await throughRealFile('browser-fill.kdbx', await exportVaultKdbx([hidden, sending], ['personal'], exportPassphrase, []))

    const credentials = new Credentials(ProtectedValue.fromString(exportPassphrase))
    await credentials.ready
    const database = await Kdbx.load(Uint8Array.from(bytes).buffer, credentials)
    const byTitle = new Map(Array.from(database.getDefaultGroup().allEntries(), entry => [String(entry.fields.get('Title')), entry] as const))
    expect(byTitle.get(hidden.title)?.customData?.get('BrowserHideEntry')?.value).toBe('true')
    expect(byTitle.get(hidden.title)?.customData?.get('BrowserSkipAutoSubmit')?.value).toBe('true')
    expect(byTitle.get(sending.title)?.customData?.get('BrowserSkipAutoSubmit')?.value).toBe('true')
    const csv = exportVaultCsv([hidden, sending], ['personal'])
    expect(csv).not.toContain('BrowserHideEntry')
    expect(csv).not.toContain('BrowserSkipAutoSubmit')

    // KeePassXC may have auto-submit switched on for an entry; Key-Vault still must not import any submit behavior.
    byTitle.get(sending.title)!.customData!.set('BrowserSkipAutoSubmit', { value: 'false' })
    const editedBytes = await throughRealFile('browser-fill-keepassxc.kdbx', new Uint8Array(await database.save()))
    const document = await parseKeePassKdbx(Uint8Array.from(editedBytes).buffer, exportPassphrase)
    const applied = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
    expect(applied.entries.find(entry => entry.title === hidden.title)?.browserFill).toEqual({ mode: 'never' })
    expect(applied.entries.find(entry => entry.title === sending.title)).not.toHaveProperty('browserFill')
    await credentials.setPassword(null)
  })

  it('uses the Key Vault item id as the KDBX entry UUID so a later sync can match it', async () => {
    const source = login('', '同期する項目', '', crypto.randomUUID(), '')
    source.id = '00112233-4455-4677-8899-aabbccddeeff'
    const unlock = `keepass-${crypto.randomUUID()}`

    const data = await throughRealFile('stable-uuid.kdbx', await exportVaultKdbx([source], ['personal'], unlock, []))
    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, unlock)

    expect(document.entries.find((entry) => entry.title === source.title)?.uuid).toBe('ABEiM0RVRneImaq7zN3u/w==')
  })


  it('keeps a referenced TOTP field without treating the reference as a Base32 secret', async () => {
    const target = login('', 'TOTP seed source', '', crypto.randomUUID(), '')
    const source = login('', 'Referenced TOTP', '', crypto.randomUUID(), `{REF:P@I:${target.id}}`)
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const data = await throughRealFile('referenced-totp.kdbx', await exportVaultKdbx([target, source], ['personal'], exportPassphrase, []))

    const credentials = new Credentials(ProtectedValue.fromString(exportPassphrase))
    await credentials.ready
    const database = await Kdbx.load(Uint8Array.from(data).buffer, credentials)
    const entries = [...database.getDefaultGroup().allEntries()]
    const exportedTarget = entries.find((entry) => entry.fields.get('Title') === target.title)!
    const exportedSource = entries.find((entry) => entry.fields.get('Title') === source.title)!
    const otp = exportedSource.fields.get('otp')

    expect(otp instanceof ProtectedValue ? otp.getText() : otp).toBe(`{REF:P@I:${exportedTarget.uuid.id}}`)
    expect(exportedSource.fields.has('TimeOtp-Secret-Base32')).toBe(false)
    await credentials.setPassword(null)
  })

  it('round-trips Steam Guard through a real encrypted KDBX file with KeePass fields', async () => {
    const steamUri = 'otpauth://totp/Steam:test?secret=63BEDWCQZKTQWPESARIERL5DTTQFCJTK&issuer=Steam&algorithm=SHA1&digits=5&period=30&encoder=steam'
    const source = login('', 'Steam Guard', '', crypto.randomUUID(), steamUri)
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const data = await throughRealFile('steam-guard.kdbx', await exportVaultKdbx([source], ['personal'], exportPassphrase, []))

    const credentials = new Credentials(ProtectedValue.fromString(exportPassphrase))
    await credentials.ready
    const rawDatabase = await Kdbx.load(Uint8Array.from(data).buffer, credentials)
    const rawEntry = [...rawDatabase.getDefaultGroup().allEntries()].find((entry) => entry.fields.get('Title') === source.title)!
    const text = (name: string) => {
      const value = rawEntry.fields.get(name)
      return value instanceof ProtectedValue ? value.getText() : value
    }
    expect(text('otp')).toContain('encoder=steam')
    expect(text('TimeOtp-Secret-Base32')).toBe('63BEDWCQZKTQWPESARIERL5DTTQFCJTK')
    expect(text('TimeOtp-Algorithm')).toBe('HMAC-SHA-1')
    expect(text('TimeOtp-Length')).toBe('5')
    expect(text('TimeOtp-Period')).toBe('30')
    await credentials.setPassword(null)

    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    const applied = applyKeePassImport(
      planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' },
    )
    const restoredUri = applied.entries.find((entry) => entry.title === source.title)!.fields
      .find((field) => field.purpose === 'otp-secret')!.value
    expect(parseOtpAuthUri(restoredUri)).toEqual(expect.objectContaining({ encoder: 'steam', digits: 5, period: 30, algorithm: 'SHA1' }))
  })

  it('round-trips hand-chosen TOTP settings through a real KDBX file, with and without the otp URI', async () => {
    const rfc6238Seed = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA'
    const chosenUri = `otpauth://totp/Lab:operator?secret=${rfc6238Seed}&issuer=Lab&algorithm=SHA512&digits=7&period=60`
    const source = login('', 'Hand-set TOTP', '', crypto.randomUUID(), chosenUri)
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const data = await throughRealFile('hand-set-totp.kdbx', await exportVaultKdbx([source], ['personal'], exportPassphrase, []))

    const credentials = new Credentials(ProtectedValue.fromString(exportPassphrase))
    await credentials.ready
    const rawDatabase = await Kdbx.load(Uint8Array.from(data).buffer, credentials)
    const rawEntry = [...rawDatabase.getDefaultGroup().allEntries()].find((entry) => entry.fields.get('Title') === source.title)!
    const text = (name: string) => {
      const value = rawEntry.fields.get(name)
      return value instanceof ProtectedValue ? value.getText() : value
    }
    expect(parseOtpAuthUri(text('otp') as string)).toMatchObject({ algorithm: 'SHA512', digits: 7, period: 60 })
    expect(text('TimeOtp-Secret-Base32')).toBe(rfc6238Seed)
    expect(text('TimeOtp-Algorithm')).toBe('HMAC-SHA-512')
    expect(text('TimeOtp-Length')).toBe('7')
    expect(text('TimeOtp-Period')).toBe('60')

    const restore = async (bytes: Uint8Array) => {
      const document = await parseKeePassKdbx(Uint8Array.from(bytes).buffer, exportPassphrase)
      const applied = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
      return parseOtpAuthUri(applied.entries.find((entry) => entry.title === source.title)!.fields.find((field) => field.purpose === 'otp-secret')!.value)
    }
    expect(await restore(data)).toMatchObject({ algorithm: 'SHA512', digits: 7, period: 60 })

    // KeePass itself writes only the TimeOtp-* fields: drop the otp URI and read the saved file again.
    rawEntry.fields.delete('otp')
    const keePassOnly = await throughRealFile('hand-set-totp-keepass.kdbx', new Uint8Array(await rawDatabase.save()))
    await credentials.setPassword(null)
    expect(await restore(keePassOnly)).toMatchObject({ algorithm: 'SHA512', digits: 7, period: 60 })
  })

  it('round-trips sign-in-with through a real encrypted KDBX file as protected custom fields', async () => {
    const [account, service] = signInWithEntries()
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const data = await throughRealFile('sign-in-with.kdbx', await exportVaultKdbx([account, service], ['personal'], exportPassphrase, []))
    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    const exported = document.entries.find((entry) => entry.title === service.title)!
    const applied = applyKeePassImport(
      planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' },
    )
    const restored = applied.entries.find((entry) => entry.title === service.title)!

    expect(exported.custom).toEqual(expect.arrayContaining([
      { key: 'KV_SIGNIN_WITH', value: 'google', protected: true },
      { key: 'KV_SIGNIN_ACCOUNT', value: account.title, protected: true },
    ]))
    expect(restored.signInWith).toEqual({ provider: 'google', accountLabel: account.title })
    expect((await verifyKeePassImport(document, applied.entries, { space: 'personal' })).ok).toBe(true)
    expect(restored.fields.some((field) => field.label.startsWith('KV_SIGNIN_'))).toBe(false)
    expect(JSON.stringify(exported)).not.toContain(account.id)
  })

  it('replaces a stored sign-in method when a real KDBX password login overwrites the item', async () => {
    const importedSecret = crypto.randomUUID()
    const imported = login('', '文書サービス', '', importedSecret, '')
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const data = await throughRealFile('password-overwrite.kdbx', await exportVaultKdbx([imported], ['personal'], exportPassphrase, []))
    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    const first = applyKeePassImport(
      planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' },
    )
    const importedEntry = first.entries.find((entry) => entry.title === imported.title)!
    const existing = { ...importedEntry, signInWith: { provider: 'google', accountEntryId: crypto.randomUUID() } as const }
    const existingEntries = first.entries.map((entry) => entry.id === existing.id ? existing : entry)
    const applied = applyKeePassImport(
      planKeePassImport(document, existingEntries, { space: 'personal' }), existingEntries, { space: 'personal', conflict: 'overwrite' },
    )
    const overwritten = applied.entries.find((entry) => entry.id === existing.id)!

    expect(applied.overwritten).toBe(1)
    expect(overwritten.signInWith).toBeUndefined()
    expect(overwritten.fields.find((field) => field.purpose === 'password')?.value).toBe(importedSecret)
  })

  it('round-trips desktop Auto-Type associations through a real KDBX file', async () => {
    const source = login('folder-auto', 'Ledger entry', '', 'ledger-key', '')
    source.parentId = null
    source.autoTypeRules = [{
      id: 'desktop-rule',
      windowTitle: '*Ledger [West]*',
      sequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}',
      enabled: true,
    }]
    const unlock = `keepass-${crypto.randomUUID()}`

    const data = await throughRealFile('autotype.kdbx', await exportVaultKdbx([source], ['personal'], unlock, []))
    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, unlock)
    const imported = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
      .entries.find(entry => entry.title === source.title)!

    expect(imported.autoTypeRules).toEqual([expect.objectContaining({
      windowTitle: '*Ledger [West]*',
      sequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}',
      enabled: true,
    })])
  })

  it('round-trips disabled desktop Auto-Type associations without enabling them', async () => {
    const source = login('folder-auto-off', 'Disabled ledger entry', '', 'ledger-key', '')
    source.parentId = null
    source.autoTypeRules = [{
      id: 'desktop-rule-off',
      windowTitle: '*Ledger archive*',
      sequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}',
      enabled: false,
    }]
    const unlock = `keepass-${crypto.randomUUID()}`

    const data = await throughRealFile('autotype-disabled.kdbx', await exportVaultKdbx([source], ['personal'], unlock, []))
    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, unlock)
    const imported = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
      .entries.find(entry => entry.title === source.title)!

    expect(imported.autoTypeRules).toEqual([expect.objectContaining({
      windowTitle: '*Ledger archive*',
      sequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}',
      enabled: false,
    })])
  })

  it('round-trips an item expiry through a real KDBX file and the product importer', async () => {
    const source = { ...login('folder-expiry', '期限付きの鍵', '', crypto.randomUUID(), ''), expiresAt: '2027-04-05' }
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const bytes = await throughRealFile('expiry.kdbx', await exportVaultKdbx([group('folder-expiry', '鍵'), source], ['personal'], exportPassphrase, []))
    const document = await parseKeePassKdbx(Uint8Array.from(bytes).buffer, exportPassphrase)
    expect(document.entries.find((entry) => entry.title === source.title)?.expires).toBe('2027-04-05T00:00:00.000Z')
    const imported = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
      .entries.find((entry) => entry.title === source.title)
    expect(imported?.expiresAt).toBe('2027-04-05')
  })

  it('round-trips a real ES256 passkey through a real KDBX file and keeps its private key out of CSV', async () => {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
    const privateKeyPem = pkcs8Pem(await crypto.subtle.exportKey('pkcs8', pair.privateKey))
    const credentialId = base64url(crypto.getRandomValues(new Uint8Array(32)))
    const userHandle = base64url(crypto.getRandomValues(new Uint8Array(16)))
    const source = {
      id: crypto.randomUUID(), parentId: null, kind: 'passkey', title: '試験サイトのパスキー', description: '', environment: 'cloud', ownerLabel: '',
      url: 'https://login.example.test', fields: [
        { id: crypto.randomUUID(), label: 'サイト', purpose: 'passkey-rp-id', value: 'login.example.test', sensitive: false, autofill: false },
        { id: crypto.randomUUID(), label: '利用者名', purpose: 'passkey-username', value: '利用者', sensitive: false, autofill: false },
        { id: crypto.randomUUID(), label: '利用者のID', purpose: 'passkey-user-handle', value: userHandle, sensitive: false, autofill: false },
        { id: crypto.randomUUID(), label: '資格情報のID', purpose: 'passkey-credential-id', value: credentialId, sensitive: false, autofill: false },
        { id: crypto.randomUUID(), label: '秘密鍵', purpose: 'passkey-private-key', value: privateKeyPem, sensitive: true, autofill: false },
        { id: crypto.randomUUID(), label: '署名の回数', purpose: 'passkey-sign-count', value: '4', sensitive: false, autofill: false },
      ], tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
    } as VaultEntry
    const exportPassphrase = `keepass-${crypto.randomUUID()}`

    const data = await throughRealFile('passkey.kdbx', await exportVaultKdbx([source], ['personal'], exportPassphrase, []))
    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    const exported = document.entries.find((entry) => entry.title === source.title)!
    expect(exported.custom.map((field) => field.key)).toEqual(expect.arrayContaining([
      'KPEX_PASSKEY_USERNAME', 'KPEX_PASSKEY_RELYING_PARTY', 'KPEX_PASSKEY_CREDENTIAL_ID', 'KPEX_PASSKEY_USER_HANDLE', 'KPEX_PASSKEY_PRIVATE_KEY_PEM',
    ]))
    expect(exported.custom.find((field) => field.key === 'KPEX_PASSKEY_PRIVATE_KEY_PEM')?.protected).toBe(true)
    const imported = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
      .entries.find((entry) => entry.title === source.title)!
    expect(imported.kind).toBe('passkey')
    expect(imported.fields.map(({ purpose, value }) => ({ purpose, value }))).toEqual(source.fields.map(({ purpose, value }) => ({ purpose, value })))

    const restoredPem = imported.fields.find((field) => field.purpose === 'passkey-private-key')?.value ?? ''
    const restoredKey = await crypto.subtle.importKey('pkcs8', pkcs8Bytes(restoredPem), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'])
    const message = crypto.getRandomValues(new Uint8Array(48))
    const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, restoredKey, message)
    expect(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pair.publicKey, signature, message)).toBe(true)
    expect(exportVaultCsv([source], ['personal'])).not.toContain(privateKeyPem)
  })

  it('opens through the existing importer with the same credential values, path, tags, TOTP, and attachment', async () => {
    const secret = 'vault-secret!'
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const otp = 'otpauth://totp/Key%20Vault:rain-user?secret=JBSWY3DPEHPK3PXP&issuer=Key%20Vault'
    const fileBytes = new TextEncoder().encode('手順です')
    const attachmentSha = [...await sha256(fileBytes)].map((byte) => byte.toString(16).padStart(2, '0')).join('')
    const entries = [group('folder-b', '仕事'), login('folder-b', '雨のログイン', '移行メモ', secret, otp, attachmentSha)]
    const attachments: VaultExportAttachment[] = [{ space: 'personal', sha256: attachmentSha, name: '手順.txt', bytes: fileBytes }]

    const data = await throughRealFile('vault.kdbx', await exportVaultKdbx(entries, ['personal'], exportPassphrase, attachments))
    const importedDocument = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    const applied = applyKeePassImport(planKeePassImport(importedDocument, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
    const imported = applied.entries.find((entry) => entry.kind === 'login')

    expect(importedDocument.entries[0]?.groupPath).toEqual(['個人', '仕事'])
    expect(imported?.title).toBe('雨のログイン')
    expect(imported?.url).toBe('https://rain.example.test/path')
    expect(imported?.description).toContain('移行メモ')
    expect(imported?.description).not.toContain('TOTP 未取込')
    expect(imported?.tags).toEqual(expect.arrayContaining(['業務', '緑']))
    expect(imported?.fields.find((field) => field.purpose === 'username')?.value).toBe('rain-user')
    expect(imported?.fields.find((field) => field.purpose === 'password')?.value).toBe(secret)
    expect(parseOtpAuthUri(imported?.fields.find((field) => field.purpose === 'otp-secret')?.value ?? '')).toMatchObject({ issuer: 'Key Vault', account: 'rain-user' })
    expect(imported?.fields.find((field) => field.label === '部署')?.value).toBe('開発')
    expect(imported?.attachments?.map((item) => item.name)).toEqual(['手順.txt'])
    expect(await attachmentBytes(applied.attachmentBlobs, imported!.attachments![0]!)).toEqual(fileBytes)
  })

  it('keeps every attachment when names collide, including repeated content', async () => {
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const firstBytes = new TextEncoder().encode('最初の内容')
    const secondBytes = new TextEncoder().encode('別の内容')
    const firstSha = [...await sha256(firstBytes)].map((byte) => byte.toString(16).padStart(2, '0')).join('')
    const secondSha = [...await sha256(secondBytes)].map((byte) => byte.toString(16).padStart(2, '0')).join('')
    const source = login('folder-d', '添付の衝突', '', crypto.randomUUID(), '')
    source.attachments = [
      { id: crypto.randomUUID(), name: '手順.txt', type: 'text/plain', size: firstBytes.byteLength, sha256: firstSha, addedAt: at },
      { id: crypto.randomUUID(), name: '手順.txt', type: 'text/plain', size: secondBytes.byteLength, sha256: secondSha, addedAt: at },
      { id: crypto.randomUUID(), name: '手順.txt', type: 'text/plain', size: firstBytes.byteLength, sha256: firstSha, addedAt: at },
    ]
    const data = await throughRealFile('vault.kdbx', await exportVaultKdbx([group('folder-d', '資料'), source], ['personal'], exportPassphrase, [
      { space: 'personal', sha256: firstSha, name: '手順.txt', bytes: firstBytes },
      { space: 'personal', sha256: secondSha, name: '手順.txt', bytes: secondBytes },
    ]))

    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    const applied = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
    const imported = applied.entries.find((entry) => entry.title === source.title)!

    expect(imported.attachments?.map((item) => item.name)).toEqual(['手順.txt', '手順 (2).txt', '手順 (3).txt'])
    expect(await Promise.all(imported.attachments!.map((item) => attachmentBytes(applied.attachmentBlobs, item)))).toEqual([firstBytes, secondBytes, firstBytes])
  })

  it('writes item icons to Meta CustomIcons once and reads them back as the same icon', async () => {
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const icon = await createCustomIcon(realPng(64, 64, [30, 110, 70, 255]))
    const first = { ...login('folder-i', '絵柄の一つ目', '', crypto.randomUUID(), ''), customIcon: icon.id }
    const second = { ...login('folder-i', '絵柄の二つ目', '', crypto.randomUUID(), ''), customIcon: icon.id }
    const plain = login('folder-i', '絵柄なし', '', crypto.randomUUID(), '')
    const iconBytes = Uint8Array.from(Buffer.from(icon.blob.data, 'base64url'))

    const data = await throughRealFile('vault.kdbx', await exportVaultKdbx([group('folder-i', '絵柄'), first, second, plain], ['personal'], exportPassphrase, [
      { space: 'personal', sha256: icon.id, name: '項目の絵柄', bytes: iconBytes },
    ]))

    const raw = await Kdbx.load(Uint8Array.from(data).buffer, new Credentials(ProtectedValue.fromString(exportPassphrase)))
    expect([...raw.meta.customIcons.values()].map((item) => new Uint8Array(item.data))).toEqual([iconBytes])
    const rawEntries = raw.getDefaultGroup().groups.flatMap((space) => space.groups.flatMap((folder) => folder.entries))
    expect(rawEntries.filter((entry) => entry.customIcon).map((entry) => entry.customIcon!.id)).toEqual([customIconKdbxUuid(icon.id), customIconKdbxUuid(icon.id)])

    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    const applied = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
    const byTitle = new Map(applied.entries.map((entry) => [entry.title, entry]))

    expect(byTitle.get('絵柄の一つ目')?.customIcon).toBe(icon.id)
    expect(byTitle.get('絵柄の二つ目')?.customIcon).toBe(icon.id)
    expect(byTitle.get('絵柄なし')?.customIcon).toBeUndefined()
    expect(applied.attachmentBlobs.filter((blob) => blob.id === icon.id)).toEqual([icon.blob])
  })

  it('leaves out a KeePass icon that is an SVG', async () => {
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const database = Kdbx.create(new Credentials(ProtectedValue.fromString(exportPassphrase)), 'svg icon')
    const uuid = KdbxUuid.random()
    database.meta.customIcons.set(uuid.id, { data: Uint8Array.from(REAL_SVG).buffer })
    const entry = database.createEntry(database.getDefaultGroup())
    entry.fields.set('Title', 'SVG の絵柄')
    entry.customIcon = uuid
    const data = await throughRealFile('svg-icon.kdbx', await database.save())

    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    const applied = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })

    expect(applied.entries.find((item) => item.title === 'SVG の絵柄')?.customIcon).toBeUndefined()
    expect(applied.attachmentBlobs).toEqual([])
  })

  it('restores secure notes, cards, identities, and environment variables through the existing importer', async () => {
    const values = {
      note: { 'note-body': '改行を含む\n秘密のメモ' },
      card: { 'card-holder': 'TARO', 'card-number': '4' + '1'.repeat(15), 'card-expiry': '12/2030', 'card-cvc': '7'.repeat(3), 'card-pin': '2'.repeat(4) },
      identity: { 'id-type': '資格証', 'id-name': '山田', 'id-number': `id-${crypto.randomUUID()}`, 'id-issued': '2026-01-02', 'id-expiry': '2030-01-02', 'id-issuer': '発行元' },
      env: { 'env-name': 'SERVICE_TOKEN', 'env-value': `env-${crypto.randomUUID()}`, 'env-target': 'windows-user' },
    } as const
    const entries: VaultEntry[] = Object.entries(values).map(([kind, itemValues]) => ({
      id: crypto.randomUUID(), parentId: null, kind: kind as VaultEntry['kind'], title: `${kind} 項目`, description: `${kind} の説明`,
      environment: 'other', ownerLabel: '', url: '', fields: itemFieldsFor(kind as 'note' | 'card' | 'identity' | 'env', itemValues, []),
      tags: [kind], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
    }))
    const exportPassphrase = `keepass-${crypto.randomUUID()}`

    const data = await throughRealFile('vault.kdbx', await exportVaultKdbx(entries, ['personal'], exportPassphrase, []))
    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    const imported = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' }).entries

    for (const source of entries) {
      const restored = imported.find((entry) => entry.title === source.title)!
      expect(restored.kind).toBe(source.kind)
      expect(restored.description).toBe(source.description)
      expect(restored.fields.map(({ purpose, value, sensitive }) => ({ purpose, value, sensitive }))).toEqual(
        source.fields.map(({ purpose, value, sensitive }) => ({ purpose, value, sensitive })),
      )
    }
  })

  it('keeps non-login secret fields and labels that collide with the export marker', async () => {
    const source: VaultEntry = {
      id: crypto.randomUUID(), parentId: null, kind: 'note', title: '秘密の補足', description: '', environment: 'other', ownerLabel: '', url: '',
      fields: [
        { id: crypto.randomUUID(), label: '補助の秘密', purpose: 'secret', value: `secret-${crypto.randomUUID()}`, sensitive: true, autofill: false },
        { id: crypto.randomUUID(), label: 'Key Vault export metadata', purpose: 'text', value: '利用者が付けた値', sensitive: false, autofill: false },
      ],
      tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
    }
    const exportPassphrase = `keepass-${crypto.randomUUID()}`

    const data = await throughRealFile('vault.kdbx', await exportVaultKdbx([source], ['personal'], exportPassphrase, []))
    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    const restored = applyKeePassImport(
      planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' },
    ).entries.find((entry) => entry.title === source.title)!

    expect(restored.fields.map(({ label, purpose, value }) => ({ label, purpose, value }))).toEqual(
      source.fields.map(({ label, purpose, value }) => ({ label, purpose, value })),
    )
  })

  it('keeps a non-login item with more than one hundred fields', async () => {
    const source: VaultEntry = {
      id: crypto.randomUUID(), parentId: null, kind: 'note', title: '欄の多いメモ', description: '', environment: 'other', ownerLabel: '', url: '',
      fields: Array.from({ length: 101 }, (_, index) => ({
        id: crypto.randomUUID(), label: `欄 ${index}`, purpose: 'text' as const, value: `値 ${index}`, sensitive: false, autofill: false,
      })),
      tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
    }
    const exportPassphrase = `keepass-${crypto.randomUUID()}`

    const data = await throughRealFile('vault.kdbx', await exportVaultKdbx([source], ['personal'], exportPassphrase, []))
    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    const restored = applyKeePassImport(
      planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' },
    ).entries.find((entry) => entry.title === source.title)!

    expect(restored.kind).toBe('note')
    expect(restored.fields.map(({ label, value }) => ({ label, value }))).toEqual(source.fields.map(({ label, value }) => ({ label, value })))
  })

  it('keeps a non-login field label longer than ten thousand characters', async () => {
    const longLabel = '欄'.repeat(10_001)
    const source: VaultEntry = {
      id: crypto.randomUUID(), parentId: null, kind: 'note', title: '長い欄名のメモ', description: '', environment: 'other', ownerLabel: '', url: '',
      fields: [{ id: crypto.randomUUID(), label: longLabel, purpose: 'text', value: '長い欄名の値', sensitive: false, autofill: false }],
      tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
    }
    const exportPassphrase = `keepass-${crypto.randomUUID()}`

    const data = await throughRealFile('long-label.kdbx', await exportVaultKdbx([source], ['personal'], exportPassphrase, []))
    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    const restored = applyKeePassImport(
      planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' },
    ).entries.find((entry) => entry.title === source.title)!

    expect(restored.kind).toBe('note')
    expect(restored.fields.map(({ label, value }) => ({ label, value }))).toEqual([{ label: longLabel, value: '長い欄名の値' }])
  })

  it('writes a real KDBX file in a worker and reads it through the existing importer', async () => {
    const source = login('', 'ワーカーの項目', 'ワーカーの説明', crypto.randomUUID(), '')
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const { port } = realExportWorker()

    const generated = await runVaultExportWorker(port, {
      entries: [source], spaces: ['personal'], exportPassphrase, attachments: [],
    })
    const data = await throughRealFile('worker.kdbx', generated)
    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    const restored = applyKeePassImport(
      planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' },
    ).entries.find((entry) => entry.title === source.title)

    expect(restored?.description).toContain(source.description)
    expect(restored?.fields.find((field) => field.purpose === 'username')?.value).toBe('rain-user')
  })

  it('terminates the real KDBX worker when cancellation arrives', async () => {
    const entries = Array.from({ length: 2000 }, (_, index) => login('', `取消 ${index}`, '', crypto.randomUUID(), ''))
    const controller = new AbortController()
    const { worker, port } = realExportWorker()
    const exporting = runVaultExportWorker(port, {
      entries, spaces: ['personal'], exportPassphrase: `keepass-${crypto.randomUUID()}`, attachments: [],
    }, controller.signal)
    setTimeout(() => controller.abort(), 0)

    const outcome = await Promise.race([
      exporting.then(() => 'saved', (reason: unknown) => reason instanceof DOMException && reason.name === 'AbortError' ? 'aborted' : 'failed'),
      new Promise<'waiting'>((resolve) => setTimeout(() => resolve('waiting'), 1000)),
    ])

    expect(outcome).toBe('aborted')
    expect(worker.threadId).toBe(-1)
  })
})

describe('vault export of related items', () => {
  // Related links point at internal item ids, which mean nothing in another manager
  // and would reveal which items belong together; neither CSV nor KDBX carries them.
  it('leaves related item links out of CSV and KDBX', async () => {
    const targetId = `related-target-${crypto.randomUUID()}`
    const target = { ...login('folder-r', '関連先', '', 'target-secret', ''), id: targetId }
    const source = { ...login('folder-r', '関連元', '', 'source-secret', ''), relatedIds: [targetId] }
    const entries = [group('folder-r', '関連'), source, target]
    const exportPassphrase = `keepass-${crypto.randomUUID()}`

    expect(exportVaultCsv(entries, ['personal'])).not.toContain(targetId)

    const data = await throughRealFile('related.kdbx', await exportVaultKdbx(entries, ['personal'], exportPassphrase, []))
    const document = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
    expect(JSON.stringify(document.entries)).not.toContain(targetId)
    const applied = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
    expect(applied.entries.filter((entry) => entry.relatedIds?.length)).toEqual([])
  })
})

describe('KeePass KDBX export key derivation', () => {
  it('protects the file with Argon2d at 64 MiB and 4 passes, not the library minimum KeePass calls weak', async () => {
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const data = await throughRealFile('kdf.kdbx', await exportVaultKdbx([], ['personal'], exportPassphrase, []))
    const database = await Kdbx.load(Uint8Array.from(data).buffer, new Credentials(ProtectedValue.fromString(exportPassphrase)))
    const kdf = database.header.kdfParameters!
    expect(new KdbxUuid(kdf.get('$UUID') as ArrayBuffer).toString()).toBe('72Nt34wpREuR96mkA+MKDA==')
    expect(Number((kdf.get('M') as { value: number }).value)).toBe(64 * 1024 * 1024)
    expect(Number((kdf.get('I') as { value: number }).value)).toBe(4)
    expect(kdf.get('P')).toBe(2)
  })
})

describe('KeePass history limit', () => {
  it('writes the vault history limit to HistoryMaxItems and reads it back on import', async () => {
    const source = login('', '履歴の上限', '', crypto.randomUUID(), '')
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    for (const [limit, written] of [[5, 5], [null, -1]] as const) {
      const data = await throughRealFile('history-limit.kdbx', await exportVaultKdbx([source], ['personal'], exportPassphrase, [], undefined, { historyMaxItems: limit }))
      const credentials = new Credentials(ProtectedValue.fromString(exportPassphrase))
      await credentials.ready
      const raw = await Kdbx.load(Uint8Array.from(data).buffer, credentials)
      expect(raw.meta.historyMaxItems).toBe(written)
      await credentials.setPassword(null)
      const imported = await parseKeePassKdbx(Uint8Array.from(data).buffer, exportPassphrase)
      expect(imported.historyMaxItems).toBe(limit)
    }
  })

  it('reads HistoryMaxItems from KeePass XML and leaves it unset when the file has none', () => {
    const xml = (meta: string) => `<?xml version="1.0" encoding="utf-8"?><KeePassFile><Meta><DatabaseName>試験</DatabaseName>${meta}</Meta><Root><Group><Name>Root</Name></Group></Root></KeePassFile>`
    expect(parseKeePassXml(xml('<HistoryMaxItems>10</HistoryMaxItems><HistoryMaxSize>6291456</HistoryMaxSize>')).historyMaxItems).toBe(10)
    expect(parseKeePassXml(xml('<HistoryMaxItems>-1</HistoryMaxItems>')).historyMaxItems).toBeNull()
    expect(parseKeePassXml(xml('')).historyMaxItems).toBeUndefined()
    expect(parseKeePassXml(xml('<HistoryMaxItems>abc</HistoryMaxItems>')).historyMaxItems).toBeUndefined()
  })

  it('tells the person what the KeePass file chose without changing the vault setting', () => {
    const base = { format: 'kdbx' as const, databaseName: '試験', groups: [], entries: [] }
    expect(keePassHistoryLimitNote({ ...base, historyMaxItems: 10 })).toBe(' / KeePass の履歴の上限 10件（この金庫の設定は変えません）')
    expect(keePassHistoryLimitNote({ ...base, historyMaxItems: null })).toBe(' / KeePass の履歴の上限 無制限（この金庫の設定は変えません）')
    expect(keePassHistoryLimitNote(base)).toBe('')
  })
})

describe('what an export says and keeps', () => {
  afterEach(() => setLocale('ja'))

  it('writes the CSV when a reference cannot be resolved, and counts it', () => {
    const broken = login('', '参照切れ', '', `{REF:P@I:gone-${crypto.randomUUID()}}`, '')
    const reference = broken.fields.find((field) => field.purpose === 'password')!.value
    const rows = parseCsv(exportVaultCsv([broken, login('', '普通', '', 'plain-secret', '')], ['personal'], 'migration'))
    expect(rows.slice(1).map((row) => [row[0], row[3]])).toEqual([['参照切れ', reference], ['普通', 'plain-secret']])
    expect(countUnresolvedReferences([broken], ['personal'])).toBe(1)
  })

  it('resolves a reference to an item of a space that is not exported', () => {
    const target = { ...login('', '共有の先', '', 'shared-secret', ''), space: 'shared' as const }
    const source = login('', '個人', '', `{REF:P@I:${target.id}}`, '')
    const rows = parseCsv(exportVaultCsv([target, source], ['personal'], 'migration'))
    expect(rows.slice(1).map((row) => [row[0], row[3]])).toEqual([['個人', 'shared-secret']])
    expect(countUnresolvedReferences([target, source], ['personal'])).toBe(0)
  })

  it('writes group and field names in the language of the screen, in the worker too', async () => {
    const exportPassphrase = `keepass-${crypto.randomUUID()}`
    const source = login('', 'English', '', 'plain-secret', '')
    source.fields.push({ id: 'extra', label: '添付ファイル', purpose: 'text', value: 'kept', sensitive: false, autofill: false })
    setLocale('en')
    const { port } = realExportWorker()
    const generated = await runVaultExportWorker(port, { entries: [source], spaces: ['personal'], exportPassphrase, attachments: [] })
    const csv = exportVaultCsv([source], ['personal'], 'migration')
    setLocale('ja')
    const document = await parseKeePassKdbx(generated, exportPassphrase)
    expect(document.databaseName).toBe(en['鍵ハブ書き出し'])
    expect(document.entries[0]!.groupPath[0]).toBe(en['個人'])
    expect(document.entries[0]!.custom.map((field) => field.key)).toContain(en['添付ファイル'])
    expect(csv).toContain(`${en['添付ファイル']}: kept`)
  }, 60_000)

  it('says which item is too large for KDBX', async () => {
    const note: VaultEntry = { ...login('', '大きすぎるメモ', '', '', ''), kind: 'note',
      fields: Array.from({ length: 20_001 }, (_, index) => ({ id: `f${index}`, label: `欄${index}`, purpose: 'text', value: 'x', sensitive: false, autofill: false })) }
    const { port } = realExportWorker()
    const failure = await runVaultExportWorker(port, { entries: [note], spaces: ['personal'], exportPassphrase: `keepass-${crypto.randomUUID()}`, attachments: [] })
      .then(() => undefined, (reason: unknown) => reason)
    expect(failure).toBeInstanceOf(VaultExportProblem)
    expect((failure as Error).message).toContain('大きすぎるメモ')
  }, 60_000)

  it('lists what the chosen format leaves out', () => {
    const plain = login('', '普通', '', 'plain-secret', '')
    const marked: VaultEntry = { ...plain, id: 'marked', archived: true, passwordMaxAgeDays: 30,
      urlRules: [{ id: 'a', url: plain.url, mode: 'host' }, { id: 'b', url: 'https://second.example.test', mode: 'exact' }] }
    expect(exportOmissions([plain], ['personal'], 'kdbx')).toEqual([])
    expect(exportOmissions([plain, marked], ['personal'], 'kdbx')).toEqual([
      { label: 'アーカイブの印', count: 1 }, { label: 'パスワードの更新期限の日数', count: 1 }, { label: 'URL の合わせ方', count: 1 }])
    expect(exportOmissions([marked], ['personal'], 'csv').map((item) => item.label)).toContain('2つ目からの URL')
    expect(exportOmissions([marked], ['shared'], 'csv')).toEqual([])
    const card: VaultEntry = { ...plain, id: 'card', kind: 'card' }
    const hotp: VaultEntry = { ...plain, id: 'hotp', fields: plain.fields.map((item) => item.purpose === 'otp-secret'
      ? { ...item, value: 'otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP&counter=1' } : item) }
    expect(exportOmissions([plain, card, hotp], ['personal'], 'cxf')).toEqual([
      { label: 'ログイン・メモ・パスキー以外の項目', count: 1 }, { label: 'この形式で表せないワンタイムパスワード', count: 1 },
      { label: '追加の欄', count: 2 }])
  })

  it('lists the fields, files and URLs a written CXF item loses', () => {
    const plain = login('', '普通', '', 'plain-secret', '')
    const full: VaultEntry = { ...plain, id: crypto.randomUUID(),
      fields: [...plain.fields, { id: crypto.randomUUID(), label: '部署', purpose: 'text', value: '開発', sensitive: false, autofill: false }],
      attachments: [{ id: crypto.randomUUID(), name: '手順.txt', type: 'text/plain', size: 7, sha256: 'a'.repeat(64), addedAt: at }],
      urlRules: [{ id: crypto.randomUUID(), url: 'https://second.example.test', mode: 'host' }] }
    const bare: VaultEntry = { ...plain, id: crypto.randomUUID(), fields: plain.fields.filter((item) => item.purpose !== 'text') }
    const card: VaultEntry = { ...full, id: crypto.randomUUID(), kind: 'card' }
    expect(exportOmissions([bare], ['personal'], 'cxf')).toEqual([])
    // The card is left out as a whole, so its parts are not counted again.
    expect(exportOmissions([bare, full, card], ['personal'], 'cxf')).toEqual([
      { label: 'ログイン・メモ・パスキー以外の項目', count: 1 }, { label: '追加の欄', count: 1 }, { label: '添付ファイル', count: 1 },
      { label: '2つ目からの URL', count: 1 }])
  })
})
