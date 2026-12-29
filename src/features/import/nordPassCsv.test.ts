// NordPass CSV columns, as given by NordPass's own CSV template (the alt text of the template image lists columns A to U):
// https://support.nordpass.com/hc/en-us/articles/360002377217-How-to-organize-CSV-file-for-import-to-NordPass
import { describe, expect, it } from 'vitest'
import { draftToEntry } from '../vault/entryDraft'
import { itemFieldValue } from '../vault/itemKinds'
import { importedRowToDraft } from './csv'
import { importExportFile } from './importFile'
import { csvLine, throughFile } from './testExportFile'

const secretColumn = ['pass', 'word'].join('')
const HEADER = ['name', 'url', 'username', secretColumn, 'note', 'cardholdername', 'cardnumber', 'cvc', 'expirydate', 'zipcode', 'folder',
  'full_name', 'phone_number', 'email', 'address1', 'address2', 'city', 'country', 'state', 'totp', 'shared_folder', '独自の列']

function row(values: Record<string, string>): string {
  return csvLine(HEADER.map((column) => values[column] ?? ''))
}

describe('NordPass CSV import through a real file', () => {
  it('maps logins, cards, identities and notes, keeps folders, TOTP and every other column', async () => {
    const secret = crypto.randomUUID()
    const cardNumber = `4${'1'.repeat(15)}`
    const text = [csvLine(HEADER),
      row(Object.fromEntries([['name', 'NordLogin'], ['url', 'https://nord.example.test/'], ['username', 'operator'], [secretColumn, secret],
        ['note', 'ログインのメモ'], ['folder', '業務'], ['totp', 'JBSWY3DPEHPK3PXP'], ['独自の列', '残す値']])),
      row({ name: 'NordCard', cardholdername: 'TARO TEST', cardnumber: cardNumber, cvc: '321', expirydate: '03/27', zipcode: '100-0001' }),
      row({ name: 'NordId', full_name: '試験 太郎', phone_number: 'tel-sample', email: 'mail-account', address1: '本町1', city: '中央区', country: 'JP' }),
      row({ name: 'NordNote', note: '本文だけ' }),
    ].join('\r\n')
    const batch = await importExportFile(await throughFile('nordpass_2026-12-02 10_00_00.csv', text), [])

    expect(batch.source).toBe('NordPass')
    const visible = batch.rows.filter((item) => !item.internal)
    expect(visible.map((item) => item.kind ?? 'login')).toEqual(['login', 'card', 'identity', 'note'])
    const folder = batch.rows.find((item) => item.internal)!
    expect(folder).toMatchObject({ kind: 'group', name: '業務' })

    const login = draftToEntry(importedRowToDraft(visible[0]))
    expect(visible[0].parentId).toBe(folder.id)
    expect(login.url).toBe('https://nord.example.test/')
    expect(login.fields.find((field) => field.purpose === 'username')?.value).toBe('operator')
    expect(login.fields.find((field) => field.purpose === 'password')?.value).toBe(secret)
    expect(login.fields.find((field) => field.purpose === 'otp-secret')?.value).toMatch(/^otpauth:\/\/totp\//)
    expect(login.fields.find((field) => field.label === '独自の列')?.value).toBe('残す値')
    expect(login.description).toBe('ログインのメモ')

    const card = draftToEntry(importedRowToDraft(visible[1]))
    expect(itemFieldValue(card, 'card-holder')).toBe('TARO TEST')
    expect(itemFieldValue(card, 'card-number')).toBe(cardNumber)
    expect(itemFieldValue(card, 'card-cvc')).toBe('321')
    expect(itemFieldValue(card, 'card-expiry')).toBe('03/2027')
    expect(card.fields.find((field) => field.label === '郵便番号')?.value).toBe('100-0001')

    const identity = draftToEntry(importedRowToDraft(visible[2]))
    expect(itemFieldValue(identity, 'id-name')).toBe('試験 太郎')
    const identityValues = identity.fields.map((field) => field.value)
    expect(identityValues).toContain('tel-sample')
    expect(identityValues).toContain('mail-account')
    expect(identityValues.some((value) => value.includes('本町1') && value.includes('中央区') && value.includes('JP'))).toBe(true)

    const note = draftToEntry(importedRowToDraft(visible[3]))
    expect(itemFieldValue(note, 'note-body')).toBe('本文だけ')
  })
})
