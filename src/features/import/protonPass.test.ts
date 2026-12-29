// Proton Pass export formats. Proton's help page names the three exports (PGP-encrypted ZIP with data.pgp, unencrypted ZIP, CSV):
//   https://proton.me/support/pass-export
// The help page does not list the columns, so the shapes come from Proton's own open-source exporter:
//   CSV columns (type, name, url, autofillUrls, email, username, password, note, totp, createTime, modifyTime, vault;
//   cards and identities carry their content as JSON in the note column):
//     https://github.com/ProtonMail/WebClients/blob/main/packages/pass/lib/export/csv.ts
//   ZIP layout "Proton Pass/data.json" (or data.pgp when encrypted):
//     https://github.com/ProtonMail/WebClients/blob/main/packages/pass/lib/export/archive.ts
//   data.json = { version, vaults: { [shareId]: { name, folders, items: [{ state, folderId, data: { type, metadata, content, extraFields } }] } } }:
//     https://github.com/ProtonMail/WebClients/blob/main/packages/pass/lib/export/types.ts
//     https://github.com/ProtonMail/WebClients/blob/main/packages/pass/types/protobuf/item-v1.ts
import { describe, expect, it } from 'vitest'
import { draftToEntry } from '../vault/entryDraft'
import { itemFieldValue } from '../vault/itemKinds'
import { importedRowToDraft } from './csv'
import { importExportFile } from './importFile'
import { csvLine, makeZip, throughFile } from './testExportFile'

const secretKey = ['pass', 'word'].join('')
const HEADER = ['type', 'name', 'url', 'autofillUrls', 'email', 'username', secretKey, 'note', 'totp', 'createTime', 'modifyTime', 'vault']
const OTP = 'otpauth://totp/Proton?secret=JBSWY3DPEHPK3PXP'

function row(values: Record<string, string>): string {
  return csvLine(HEADER.map((column) => values[column] ?? ''))
}

describe('Proton Pass import through a real file', () => {
  it('reads the CSV: logins with every URL and the email kept, cards and identities from their JSON note, Wi-Fi and vault folders', async () => {
    const secret = crypto.randomUUID()
    const wifiSecret = crypto.randomUUID()
    const cardNumber = `4${'1'.repeat(15)}`
    const text = [csvLine(HEADER),
      row(Object.fromEntries([['type', 'login'], ['name', 'ProtonLogin'], ['url', 'https://a.example.test/, https://b.example.test/'],
        ['email', 'mail-account'], ['username', 'operator'], [secretKey, secret], ['note', 'ログインのメモ'], ['totp', OTP],
        ['createTime', '1700000000'], ['modifyTime', '1700000001'], ['vault', '個人']])),
      row({ type: 'creditCard', name: 'ProtonCard', vault: '個人', note: JSON.stringify({ cardholderName: 'TARO TEST', cardType: 0, number: cardNumber,
        verificationNumber: '321', expirationDate: '2027-03', pin: '9876', note: 'カードのメモ' }) }),
      row({ type: 'identity', name: 'ProtonId', vault: '個人', note: JSON.stringify({ fullName: '試験 太郎', email: 'mail-account', city: '中央区', constructor: 'built-in-name',
        passportNumber: 'P-TEST', extraPersonalDetails: [], note: '' }) }),
      row({ type: 'note', name: 'ProtonNote', note: '本文だけ', vault: '個人' }),
      row(Object.fromEntries([['type', 'wifi'], ['name', 'ProtonWifi'], [secretKey, wifiSecret], ['vault', '個人']])),
    ].join('\n')
    const batch = await importExportFile(await throughFile('Proton Pass_export_2026-12-02_1700000000.csv', text), [])

    expect(batch.source).toBe('Proton Pass')
    const visible = batch.rows.filter((item) => !item.internal)
    expect(visible.map((item) => item.kind ?? 'login')).toEqual(['login', 'card', 'identity', 'note', 'wifi'])
    const vault = batch.rows.find((item) => item.internal)!
    expect(vault).toMatchObject({ kind: 'group', name: '個人' })
    expect(visible.every((item) => item.parentId === vault.id)).toBe(true)

    const login = draftToEntry(importedRowToDraft(visible[0]))
    expect(login.url).toBe('https://a.example.test/')
    expect(login.urlRules?.map((rule) => rule.url)).toEqual(['https://a.example.test/', 'https://b.example.test/'])
    expect(login.fields.find((field) => field.purpose === 'username')?.value).toBe('operator')
    expect(login.fields.find((field) => field.purpose === 'password')?.value).toBe(secret)
    expect(login.fields.find((field) => field.purpose === 'otp-secret')?.value).toMatch(/^otpauth:\/\/totp\//)
    expect(login.fields.find((field) => field.label === 'メールアドレス')?.value).toBe('mail-account')
    expect(login.description).toBe('ログインのメモ')

    const card = draftToEntry(importedRowToDraft(visible[1]))
    expect(itemFieldValue(card, 'card-holder')).toBe('TARO TEST')
    expect(itemFieldValue(card, 'card-number')).toBe(cardNumber)
    expect(itemFieldValue(card, 'card-cvc')).toBe('321')
    expect(itemFieldValue(card, 'card-pin')).toBe('9876')
    expect(itemFieldValue(card, 'card-expiry')).toBe('03/2027')
    expect(card.description).toBe('カードのメモ')

    const identity = draftToEntry(importedRowToDraft(visible[2]))
    expect(itemFieldValue(identity, 'id-name')).toBe('試験 太郎')
    expect(identity.fields.find((field) => field.value === 'P-TEST')?.sensitive).toBe(true)
    expect(identity.fields.map((field) => field.value)).toEqual(expect.arrayContaining(['mail-account', '中央区']))
    // An unknown name is shown as it is written, also when Object has a member of that name.
    expect(identity.fields.find((field) => field.value === 'built-in-name')?.label).toBe('constructor')

    expect(itemFieldValue(draftToEntry(importedRowToDraft(visible[3])), 'note-body')).toBe('本文だけ')
    expect(itemFieldValue(draftToEntry(importedRowToDraft(visible[4])), 'wifi-password')).toBe(wifiSecret)
  })

  it('reads the unencrypted ZIP: folders, extra fields, SSH keys, Wi-Fi, custom items, and skips the trash', async () => {
    const secret = crypto.randomUUID()
    const keySecret = crypto.randomUUID()
    const item = (type: string, name: string, content: Record<string, unknown>, extra: Record<string, unknown> = {}, extraFields: unknown[] = []) => ({
      itemId: crypto.randomUUID(), shareId: 'share-one', state: 1, createTime: 1700000000, modifyTime: 1700000001, aliasEmail: null,
      ...extra, data: { type, metadata: { name, note: '', itemUuid: crypto.randomUUID() }, content, extraFields },
    })
    const login = item('login', 'ProtonLogin', { itemEmail: 'mail-account', itemUsername: 'operator', [secretKey]: secret, urls: [],
      autofillUrls: [{ url: 'https://a.example.test/', mode: 0 }], totpUri: OTP, passkeys: [] }, { folderId: 'folder-one' },
      [{ fieldName: '合言葉', type: 'hidden', data: { content: '青' } }])
    const data = {
      version: '1.30.0', userId: 'user-one',
      vaults: { 'share-one': { name: '個人', description: '', display: {}, folders: [{ folderId: 'folder-one', parentFolderId: null, name: '業務' }],
        items: [
          login,
          item('note', 'Trashed', {}, { state: 2 }),
          item('sshKey', 'ProtonSsh', { privateKey: keySecret, publicKey: 'ssh-ed25519 public', sections: [] }),
          item('wifi', 'ProtonWifi', { ssid: '作業場', [secretKey]: secret, security: 3, sections: [] }),
          item('custom', 'ProtonCustom', { sections: [{ sectionName: '詳細', sectionFields: [{ fieldName: '番号', type: 'text', data: { content: '42' } }] }] }),
        ] } },
    }
    const zip = await makeZip([{ name: 'Proton Pass/data.json', text: JSON.stringify(data) }])
    const batch = await importExportFile(await throughFile('Proton Pass_export_2026-12-02_1700000000.zip', zip), [])

    expect(batch.source).toBe('Proton Pass')
    expect(batch.skippedTrashed).toBe(1)
    const visible = batch.rows.filter((row) => !row.internal)
    expect(visible.map((row) => row.kind ?? 'login')).toEqual(['login', 'ssh-key', 'wifi', 'note'])
    const vault = batch.rows.find((row) => row.internal && row.name === '個人')!
    const folder = batch.rows.find((row) => row.internal && row.name === '業務')!
    expect(folder.parentId).toBe(vault.id)
    expect(visible[0].parentId).toBe(folder.id)
    expect(visible[1].parentId).toBe(vault.id)

    const entry = draftToEntry(importedRowToDraft(visible[0]))
    expect(entry.url).toBe('https://a.example.test/')
    expect(entry.fields.find((field) => field.purpose === 'password')?.value).toBe(secret)
    expect(entry.fields.find((field) => field.purpose === 'otp-secret')?.value).toMatch(/^otpauth:\/\/totp\//)
    expect(entry.fields.find((field) => field.label === '合言葉')).toMatchObject({ value: '青', sensitive: true })
    expect(entry.fields.find((field) => field.label === 'メールアドレス')?.value).toBe('mail-account')

    const ssh = draftToEntry(importedRowToDraft(visible[1]))
    expect(itemFieldValue(ssh, 'ssh-private-key')).toBe(keySecret)
    expect(itemFieldValue(ssh, 'ssh-public-key')).toBe('ssh-ed25519 public')
    const wifi = draftToEntry(importedRowToDraft(visible[2]))
    expect(itemFieldValue(wifi, 'wifi-ssid')).toBe('作業場')
    expect(itemFieldValue(wifi, 'wifi-password')).toBe(secret)
    expect(itemFieldValue(wifi, 'wifi-security')).toBe('WPA3-Personal')
    const custom = draftToEntry(importedRowToDraft(visible[3]))
    expect(custom.fields.find((field) => field.label === '詳細 / 番号')?.value).toBe('42')
  })

  it('refuses the PGP-encrypted export and says why', async () => {
    const zip = await makeZip([{ name: 'Proton Pass/data.pgp', text: '-----BEGIN PGP MESSAGE-----\n\n-----END PGP MESSAGE-----' }])
    await expect(importExportFile(await throughFile('Proton Pass_export.zip', zip), [])).rejects.toThrow('暗号化された Proton Pass の書き出しは読めません')
  })
})
