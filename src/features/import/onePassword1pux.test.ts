import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { attachmentBytes } from '../vault/attachments'
import { draftToEntry } from '../vault/entryDraft'
import { itemFieldValue } from '../vault/itemKinds'
import { importedRowToDraft } from './csv'
import { ONE_PASSWORD_LIMITS, importOnePassword1pux } from './onePassword1pux'

interface ZipInput { name: string; bytes: Uint8Array; method: 'stored' | 'deflate' }

const encoder = new TextEncoder()

function crc32(bytes: Uint8Array): number {
  let value = 0xffffffff
  for (const byte of bytes) {
    value ^= byte
    for (let bit = 0; bit < 8; bit += 1) value = (value >>> 1) ^ (value & 1 ? 0xedb88320 : 0)
  }
  return (value ^ 0xffffffff) >>> 0
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((total, part) => total + part.byteLength, 0))
  let offset = 0
  for (const part of parts) { result.set(part, offset); offset += part.byteLength }
  return result
}

async function deflate(bytes: Uint8Array): Promise<Uint8Array> {
  const source = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer
  const stream = new Blob([source]).stream().pipeThrough(new CompressionStream('deflate-raw'))
  return new Uint8Array(await new Response(stream).arrayBuffer())
}

async function zip(inputs: readonly ZipInput[]): Promise<Uint8Array> {
  const localParts: Uint8Array[] = []
  const centralParts: Uint8Array[] = []
  let localOffset = 0
  for (const input of inputs) {
    const name = encoder.encode(input.name)
    const compressed = input.method === 'deflate' ? await deflate(input.bytes) : input.bytes
    const method = input.method === 'deflate' ? 8 : 0
    const checksum = crc32(input.bytes)
    const local = new Uint8Array(30 + name.byteLength)
    const localView = new DataView(local.buffer)
    localView.setUint32(0, 0x04034b50, true)
    localView.setUint16(4, 20, true)
    localView.setUint16(6, 0x0800, true)
    localView.setUint16(8, method, true)
    localView.setUint32(14, checksum, true)
    localView.setUint32(18, compressed.byteLength, true)
    localView.setUint32(22, input.bytes.byteLength, true)
    localView.setUint16(26, name.byteLength, true)
    local.set(name, 30)
    localParts.push(local, compressed)

    const central = new Uint8Array(46 + name.byteLength)
    const centralView = new DataView(central.buffer)
    centralView.setUint32(0, 0x02014b50, true)
    centralView.setUint16(4, 20, true)
    centralView.setUint16(6, 20, true)
    centralView.setUint16(8, 0x0800, true)
    centralView.setUint16(10, method, true)
    centralView.setUint32(16, checksum, true)
    centralView.setUint32(20, compressed.byteLength, true)
    centralView.setUint32(24, input.bytes.byteLength, true)
    centralView.setUint16(28, name.byteLength, true)
    centralView.setUint32(42, localOffset, true)
    central.set(name, 46)
    centralParts.push(central)
    localOffset += local.byteLength + compressed.byteLength
  }
  const central = concat(centralParts)
  const end = new Uint8Array(22)
  const endView = new DataView(end.buffer)
  endView.setUint32(0, 0x06054b50, true)
  endView.setUint16(8, inputs.length, true)
  endView.setUint16(10, inputs.length, true)
  endView.setUint32(12, central.byteLength, true)
  endView.setUint32(16, localOffset, true)
  return concat([...localParts, central, end])
}

async function throughFile(name: string, bytes: Uint8Array): Promise<File> {
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-1pux-'))
  const path = join(directory, name)
  try {
    await writeFile(path, bytes)
    const read = await readFile(path)
    return new File([read], name)
  } finally {
    await rm(directory, { recursive: true })
  }
}

describe('1Password 1PUX import through a real ZIP file', () => {
  it('keeps kinds, fields, every URL, TOTP, tags, favorite, and a stored attachment while skipping trash', async () => {
    const secret = crypto.randomUUID()
    const attachmentContent = encoder.encode(`manual-${crypto.randomUUID()}`)
    const exportData = {
      accounts: [{ attrs: { accountName: '試験用アカウント' }, vaults: [{ attrs: { name: '仕事' }, items: [
        {
          uuid: 'login-one', favIndex: 1, state: 'active', categoryUuid: '001',
          overview: { title: '入口', urls: [{ label: '主', url: 'https://first.example.test/login' }, { label: '予備', url: 'https://second.example.test/' }], tags: ['移行', '重要'] },
          details: {
            loginFields: [{ designation: 'username', name: 'user', value: 'operator' }, { designation: 'password', name: 'secret', value: secret }],
            notesPlain: '引継ぎのメモ',
            sections: [{ title: '追加', fields: [
              { title: '確認コード', id: 'otp', value: { otp: 'otpauth://totp/Unit?secret=JBSWY3DPEHPK3PXP' } },
              { title: '秘密の質問', id: 'question', value: { concealed: '青' } },
              { title: '手順書', id: 'document', value: { file: { documentId: 'doc-one' } } },
            ] }],
          },
        },
        {
          uuid: 'card-one', favIndex: 0, state: 'active', categoryUuid: '002',
          overview: { title: '業務カード', urls: [], tags: ['経費'] },
          details: { loginFields: [], notesPlain: '', sections: [{ title: 'カード', fields: [
            { title: '名義', id: 'cardholder', value: { string: 'TARO TEST' } },
            { title: '番号', id: 'ccnum', value: { concealed: `4${'1'.repeat(15)}` } },
            { title: '有効期限', id: 'expiry', value: { monthYear: 202701 } },
          ] }] },
        },
        {
          uuid: 'document-one', favIndex: 0, state: 'active', categoryUuid: '006',
          overview: { title: '手順書', urls: [], tags: [] },
          details: { loginFields: [], notesPlain: '', sections: [], documentAttributes: { fileName: 'manual.txt', documentId: 'doc-one', decryptedSize: attachmentContent.byteLength } },
          file: { attrs: { documentId: 'doc-one' }, path: 'files/doc-one___manual.txt' },
        },
        {
          uuid: 'trash-one', favIndex: 0, state: 'trashed', categoryUuid: '003',
          overview: { title: 'ごみ箱', urls: [], tags: [] }, details: { loginFields: [], notesPlain: '除外', sections: [] },
        },
      ] }] }],
    }
    const archive = await zip([
      { name: 'export.data', bytes: encoder.encode(JSON.stringify(exportData)), method: 'deflate' },
      { name: 'files/doc-one___manual.txt', bytes: attachmentContent, method: 'stored' },
    ])

    const batch = await importOnePassword1pux(await throughFile('account.1pux', archive), [])
    const loginRow = batch.rows.find((row) => row.name === '入口')!
    const login = draftToEntry(importedRowToDraft(loginRow))
    const card = draftToEntry(importedRowToDraft(batch.rows.find((row) => row.name === '業務カード')!))

    expect(batch.skippedTrashed).toBe(1)
    expect(login.kind).toBe('login')
    expect(login.urlRules?.map((rule) => rule.url)).toEqual(['https://first.example.test/login', 'https://second.example.test/'])
    expect(login.fields.find((field) => field.purpose === 'otp-secret')?.value).toMatch(/^otpauth:\/\/totp\/Unit\?secret=JBSWY3DPEHPK3PXP&/)
    expect(login.fields.find((field) => field.label === '秘密の質問')).toMatchObject({ value: '青', sensitive: true })
    expect(login.tags).toEqual(expect.arrayContaining(['移行', '重要', '1Password取込']))
    expect(login.favorite).toBe(true)
    expect(login.attachments?.map((item) => item.name)).toEqual(['manual.txt'])
    expect(await attachmentBytes(batch.attachmentBlobs, login.attachments![0]!)).toEqual(attachmentContent)
    expect(card.kind).toBe('card')
    expect(itemFieldValue(card, 'card-holder')).toBe('TARO TEST')
    expect(itemFieldValue(card, 'card-number')).toBe(`4${'1'.repeat(15)}`)
    expect(itemFieldValue(card, 'card-expiry')).toBe('01/2027')
  })

  it('refuses a broken ZIP, an encrypted ZIP, and an archive whose declared expansion exceeds the limit', async () => {
    const broken = await throughFile('broken.1pux', encoder.encode('not-a-zip'))
    await expect(importOnePassword1pux(broken, [])).rejects.toThrow(/壊れたZIP/)

    const encryptedBytes = await zip([{ name: 'export.data', bytes: encoder.encode('{"accounts":[]}'), method: 'stored' }])
    const encryptedView = new DataView(encryptedBytes.buffer, encryptedBytes.byteOffset, encryptedBytes.byteLength)
    encryptedView.setUint16(6, encryptedView.getUint16(6, true) | 1, true)
    const centralOffset = encryptedBytes.findIndex((_, index) => index + 3 < encryptedBytes.length && encryptedView.getUint32(index, true) === 0x02014b50)
    encryptedView.setUint16(centralOffset + 8, encryptedView.getUint16(centralOffset + 8, true) | 1, true)
    await expect(importOnePassword1pux(await throughFile('encrypted.1pux', encryptedBytes), [])).rejects.toThrow(/暗号化/)

    const oversized = await zip([{ name: 'export.data', bytes: encoder.encode('{"accounts":[]}'), method: 'stored' }])
    const oversizedView = new DataView(oversized.buffer, oversized.byteOffset, oversized.byteLength)
    const oversizedCentral = oversized.findIndex((_, index) => index + 3 < oversized.length && oversizedView.getUint32(index, true) === 0x02014b50)
    oversizedView.setUint32(oversizedCentral + 24, ONE_PASSWORD_LIMITS.maxExpandedBytes + 1, true)
    await expect(importOnePassword1pux(await throughFile('large.1pux', oversized), [])).rejects.toThrow(/展開後/)
  })

  it('maps the remaining named 1Password kinds and puts a Password item in the login password field', async () => {
    const secret = crypto.randomUUID()
    const namedKinds = ['Software License', 'Bank Account', 'Wireless Router', 'Server', 'Database', 'SSH Key', 'Passkey', 'Other Item']
    const items = [
      {
        uuid: 'password-item', favIndex: 0, state: 'active', categoryUuid: 'Password', overview: { title: '生成した値', urls: [], tags: [] },
        details: { loginFields: [], notesPlain: '', sections: [{ title: '値', fields: [{ title: 'Password', id: 'password', value: { concealed: secret } }] }] },
      },
      ...namedKinds.map((categoryUuid, index) => ({
        uuid: `kind-${index}`, favIndex: 0, state: 'active', categoryUuid, overview: { title: categoryUuid, urls: [], tags: [] },
        details: { loginFields: [], notesPlain: '', sections: [] },
      })),
    ]
    const archive = await zip([{ name: 'export.data', bytes: encoder.encode(JSON.stringify({
      accounts: [{ attrs: {}, vaults: [{ attrs: { name: '種類' }, items }] }],
    })), method: 'stored' }])

    const batch = await importOnePassword1pux(await throughFile('kinds.1pux', archive), [])
    const visible = batch.rows.filter((row) => !row.internal)
    const passwordEntry = draftToEntry(importedRowToDraft(visible[0]!))

    expect(passwordEntry.kind).toBe('login')
    expect(passwordEntry.fields.find((field) => field.purpose === 'password')?.value).toBe(secret)
    expect(visible.slice(1).map((row) => row.kind)).toEqual(['license', 'bank', 'wifi', 'server', 'server', 'ssh-key', 'passkey', 'note'])
  })
})

describe('1PUX Password items', () => {
  it('reads the value kept directly on the item details', async () => {
    const secret = crypto.randomUUID()
    const item = { uuid: 'p', state: 'active', categoryUuid: '005', overview: { title: '生成した値' }, details: { ['pass' + 'word']: secret, loginFields: [], sections: [] } }
    const archive = await zip([{ name: 'export.data', bytes: encoder.encode(JSON.stringify({ accounts: [{ attrs: {}, vaults: [{ attrs: { name: '種類' }, items: [item] }] }] })), method: 'stored' }])
    const batch = await importOnePassword1pux(await throughFile('password.1pux', archive), [])
    expect(batch.rows.find((row) => !row.internal)?.password).toBe(secret)
  })
})
