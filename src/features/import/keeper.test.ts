// Keeper's export formats, as documented by Keeper:
// CSV columns "Folder,Title,Login,Password,Website Address,Notes,Shared Folder" then custom field name/value pairs,
// header row optional, subfolders split by a backslash, TOTP in the custom field "$oneTimeCode":
//   https://docs.keeper.io/en/user-guides/export-and-reports/vault-export
//   https://docs.keeper.io/en/user-guides/import-records-1/import-a-.csv-file
// JSON with "records" (title, login, password, login_url, notes, custom_fields, folders[].folder / shared_folder) and "shared_folders":
//   https://docs.keeper.io/user-guides/import-records-1/import-json.md
import { describe, expect, it } from 'vitest'
import { draftToEntry } from '../vault/entryDraft'
import { itemFieldValue } from '../vault/itemKinds'
import { importedRowToDraft, type ImportedBatch } from './csv'
import { importExportFile } from './importFile'
import { csvLine, throughFile } from './testExportFile'

const secretKey = ['pass', 'word'].join('')
const OTP = 'otpauth://totp/?secret=JBSWY3DPEHPK3PXP'

function checkKeeperBatch(batch: ImportedBatch, secret: string) {
  expect(batch.source).toBe('Keeper')
  const visible = batch.rows.filter((item) => !item.internal)
  expect(visible.map((item) => item.kind ?? 'login')).toEqual(['login', 'note'])
  const groups = batch.rows.filter((item) => item.internal)
  const work = groups.find((item) => item.name === '業務')!
  const dev = groups.find((item) => item.name === '開発')!
  const shared = groups.find((item) => item.name === '共有箱')!
  expect(dev.parentId).toBe(work.id)
  expect(visible[0].parentId).toBe(dev.id)
  expect(visible[1].parentId).toBe(shared.id)

  const login = draftToEntry(importedRowToDraft(visible[0]))
  expect(login.title).toBe('KeeperLogin')
  expect(login.url).toBe('https://keeper.example.test/')
  expect(login.fields.find((field) => field.purpose === 'username')?.value).toBe('operator')
  expect(login.fields.find((field) => field.purpose === 'password')?.value).toBe(secret)
  expect(login.fields.find((field) => field.purpose === 'otp-secret')?.value).toMatch(/^otpauth:\/\/totp\//)
  expect(login.fields.find((field) => field.label === '部署')?.value).toBe('開発')
  expect(login.description).toBe('引継ぎ')
  const note = draftToEntry(importedRowToDraft(visible[1]))
  expect(itemFieldValue(note, 'note-body')).toBe('メモ本文')
}

function keeperRows(secret: string): string[] {
  return [
    csvLine(['業務\\開発', 'KeeperLogin', 'operator', secret, 'https://keeper.example.test/', '引継ぎ', '', '$oneTimeCode', OTP, '部署', '開発']),
    csvLine(['', 'KeeperNote', '', '', '', 'メモ本文', '共有箱#edit#reshare']),
  ]
}

describe('Keeper import through a real file', () => {
  it('reads the CSV with its header row, nested folders, the shared folder, TOTP and custom fields', async () => {
    const secret = crypto.randomUUID()
    const header = csvLine(['Folder', 'Title', 'Login', ['Pass', 'word'].join(''), 'Website Address', 'Notes', 'Shared Folder', 'Custom Fields'])
    const file = await throughFile('keeper.csv', [header, ...keeperRows(secret)].join('\n'))
    checkKeeperBatch(await importExportFile(file, []), secret)
  })

  it('reads the CSV without a header row when Keeper is chosen', async () => {
    const secret = crypto.randomUUID()
    const file = await throughFile('keeper.csv', keeperRows(secret).join('\n'))
    checkKeeperBatch(await importExportFile(file, [], { keeperCsvWithoutHeader: true }), secret)
  })

  it('reads the JSON export', async () => {
    const secret = crypto.randomUUID()
    const json = JSON.stringify({
      shared_folders: [{ path: '共有箱', manage_users: false, manage_records: false, can_edit: true, can_share: true }],
      records: [
        { title: 'KeeperLogin', login: 'operator', [secretKey]: secret, login_url: 'https://keeper.example.test/', notes: '引継ぎ',
          custom_fields: { $oneTimeCode: OTP, 部署: '開発' }, folders: [{ folder: '業務\\開発' }] },
        { title: 'KeeperNote', notes: 'メモ本文', folders: [{ shared_folder: '共有箱', can_edit: true, can_share: true }] },
      ],
    })
    checkKeeperBatch(await importExportFile(await throughFile('keeper.json', json), []), secret)
  })
})

describe('Keeper custom fields', () => {
  it('hides a field unless its type is known to be plain', async () => {
    const pin = crypto.randomUUID()
    const file = await throughFile('keeper.csv', csvLine(['', 'KeeperFields', 'operator', crypto.randomUUID(), 'https://keeper.example.test/', '', '',
      '$pinCode:入口', pin, '秘密の答え', '青', '$text:部署', '開発', '$type', 'login']))
    const batch = await importExportFile(file, [], { keeperCsvWithoutHeader: true })
    const entry = draftToEntry(importedRowToDraft(batch.rows[0]!))
    expect(entry.fields.filter((field) => !field.autofill).map((field) => [field.label, field.sensitive, field.purpose])).toEqual([
      ['$pinCode:入口', true, 'secret'], ['秘密の答え', true, 'secret'], ['$text:部署', false, 'text'], ['Keeperの種類', false, 'text'],
    ])
  })
})
