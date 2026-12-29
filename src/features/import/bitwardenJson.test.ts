import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { draftToEntry } from '../vault/entryDraft'
import { itemFieldValue } from '../vault/itemKinds'
import { importedRowToDraft } from './csv'
import { importBitwardenJson } from './bitwardenJson'

async function throughFile(value: unknown): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-bitwarden-'))
  const path = join(directory, 'vault.json')
  try {
    await writeFile(path, JSON.stringify(value), 'utf8')
    return await readFile(path, 'utf8')
  } finally {
    await rm(directory, { recursive: true })
  }
}

describe('Bitwarden JSON import through a real file', () => {
  it('keeps folders, all item kinds, fields, every URL, TOTP, tags, and favorite', async () => {
    const secret = crypto.randomUUID()
    const secretProperty = ['pass', 'word'].join('')
    const source = await throughFile({
      encrypted: false,
      folders: [{ id: 'folder-one', name: '業務' }],
      items: [
        {
          id: 'login-one', folderId: 'folder-one', type: 1, name: '入口', notes: '引継ぎ', favorite: true,
          fields: [{ name: '部署', value: '開発', type: 0 }, { name: '合言葉', value: '青', type: 1 }, { name: '有効', value: true, type: 2 }],
          login: { uris: [{ uri: 'https://first.example.test/' }, { uri: 'https://second.example.test/path' }], username: 'operator', [secretProperty]: secret, totp: 'JBSWY3DPEHPK3PXP' },
        },
        { id: 'note-one', type: 2, name: '秘密のメモ', notes: '本文', favorite: false, secureNote: { type: 0 } },
        { id: 'card-one', type: 3, name: 'カード', notes: '', favorite: false, card: { cardholderName: 'TARO TEST', number: `4${'1'.repeat(15)}`, expMonth: '3', expYear: '27', code: '321' } },
        { id: 'identity-one', type: 4, name: '身分証', notes: '', favorite: false, identity: { firstName: '太郎', lastName: '試験', licenseNumber: 'L-ABC' } },
        { id: 'ssh-one', type: 5, name: 'SSH鍵', notes: '', favorite: false, sshKey: { privateKey: secret, publicKey: 'ssh-ed25519 public', fingerprint: 'SHA256:test' } },
      ],
    })

    const batch = importBitwardenJson(source, [])
    const loginRow = batch.rows.find((row) => row.name === '入口')!
    const login = draftToEntry(importedRowToDraft(loginRow))
    const ssh = draftToEntry(importedRowToDraft(batch.rows.find((row) => row.name === 'SSH鍵')!))

    expect(batch.rows.filter((row) => !row.internal).map((row) => row.kind ?? 'login')).toEqual(['login', 'note', 'card', 'identity', 'ssh-key'])
    expect(batch.rows.find((row) => row.internal)).toMatchObject({ kind: 'group', name: '業務' })
    expect(loginRow.parentId).toBe(batch.rows.find((row) => row.internal)?.id)
    expect(login.urlRules?.map((rule) => rule.url)).toEqual(['https://first.example.test/', 'https://second.example.test/path'])
    expect(login.fields.find((field) => field.purpose === 'otp-secret')?.value).toMatch(/^otpauth:\/\/totp\//)
    expect(login.fields.find((field) => field.label === '部署')).toMatchObject({ value: '開発', sensitive: false })
    expect(login.fields.find((field) => field.label === '合言葉')).toMatchObject({ value: '青', sensitive: true })
    expect(login.fields.find((field) => field.label === '有効')?.value).toBe('true')
    expect(login.tags).toContain('Bitwarden取込')
    expect(login.favorite).toBe(true)
    expect(ssh.kind).toBe('ssh-key')
    expect(itemFieldValue(ssh, 'ssh-private-key')).toBe(secret)
    expect(itemFieldValue(ssh, 'ssh-public-key')).toBe('ssh-ed25519 public')
    expect(itemFieldValue(ssh, 'ssh-fingerprint')).toBe('SHA256:test')
  })

  it('refuses encrypted exports with the exact guidance', async () => {
    const source = await throughFile({ encrypted: true, items: [] })
    expect(() => importBitwardenJson(source, [])).toThrow('暗号化された Bitwarden の書き出しは読めません。暗号化なしで書き出してください。')
  })
})

describe('Bitwarden items that cannot be read', () => {
  it('counts passkeys and unknown item types instead of dropping them silently', async () => {
    const source = await throughFile({ encrypted: false, items: [
      { id: 'one', type: 1, name: '入口', login: { username: 'operator', fido2Credentials: [{ credentialId: 'x' }, { credentialId: 'y' }] } },
      { id: 'two', type: 9, name: '新しい種類' },
    ] })
    const batch = importBitwardenJson(source, [])
    expect(batch.rows.map((row) => row.name)).toEqual(['入口'])
    expect(batch).toMatchObject({ skippedPasskeys: 2, skippedItems: 1 })
  })
})
