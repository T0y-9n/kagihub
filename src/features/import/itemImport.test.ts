import { describe, expect, it } from 'vitest'
import { importBrowserCsv, importedRowToDraft } from './csv'
import { importBitwardenJson } from './bitwardenJson'
import { draftToEntry } from '../vault/entryDraft'
import { itemFieldValue } from '../vault/itemKinds'

const VISA = '4' + '1'.repeat(15)
const secret = crypto.randomUUID()

describe('Bitwarden CSV', () => {
  it('takes secure notes as notes alongside the logins', () => {
    const csv = [
      'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
      `,,login,Portal,,,0,https://portal.example.test,user,${secret},`,
      ',,note,金庫の控え,"一行目\n二行目",,0,,,,',
    ].join('\n')
    const rows = importBrowserCsv(csv, [])
    expect(rows.map(row => [row.kind ?? 'login', row.name])).toEqual([['login', 'Portal'], ['note', '金庫の控え']])
    const note = draftToEntry(importedRowToDraft(rows[1]!))
    expect(note.kind).toBe('note')
    expect(itemFieldValue(note, 'note-body')).toBe('一行目\n二行目')
    expect(note.fields.some(field => field.purpose === 'password')).toBe(false)
  })

  it('still refuses a file with no logins and no notes', () => {
    const csv = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,other,x,,,0,,,,'
    expect(() => importBrowserCsv(csv, [])).toThrow()
  })
})

describe('Bitwarden JSON (unencrypted export)', () => {
  const json = JSON.stringify({
    encrypted: false, folders: [],
    items: [
      { id: 'b1', type: 1, name: 'Portal', notes: 'メモ', favorite: false,
        login: { uris: [{ match: null, uri: 'https://portal.example.test' }], username: 'user', [['pass', 'word'].join('')]: secret, totp: null } },
      { id: 'b2', type: 2, name: '秘密のメモ', notes: '本文', favorite: false, secureNote: { type: 0 } },
      { id: 'b3', type: 3, name: '会社のカード', notes: null, favorite: false,
        card: { cardholderName: 'TARO YAMADA', brand: 'Visa', number: VISA, expMonth: '3', expYear: '2027', code: '123' } },
      { id: 'b4', type: 4, name: '運転免許証', notes: '', favorite: false,
        identity: { title: null, firstName: '太郎', middleName: null, lastName: '山田', address1: '東京都', email: '', phone: '',
          ssn: '', username: '', passportNumber: '', licenseNumber: 'L-12345', company: '' } },
    ],
  })

  it('reads logins, notes, cards and identities', () => {
    const rows = importBitwardenJson(json, []).rows.filter(row => !row.internal)
    expect(rows.map(row => [row.kind ?? 'login', row.name])).toEqual([
      ['login', 'Portal'], ['note', '秘密のメモ'], ['card', '会社のカード'], ['identity', '運転免許証'],
    ])
    expect(rows[0]).toMatchObject({ url: 'https://portal.example.test', username: 'user', password: secret, note: 'メモ' })
    const card = draftToEntry(importedRowToDraft(rows[2]!))
    expect(card.kind).toBe('card')
    expect(itemFieldValue(card, 'card-number')).toBe(VISA)
    expect(itemFieldValue(card, 'card-expiry')).toBe('03/2027')
    expect(itemFieldValue(card, 'card-cvc')).toBe('123')
    expect(itemFieldValue(card, 'card-holder')).toBe('TARO YAMADA')
    const identity = draftToEntry(importedRowToDraft(rows[3]!))
    expect(identity.kind).toBe('identity')
    expect(itemFieldValue(identity, 'id-type')).toBe('運転免許証')
    expect(itemFieldValue(identity, 'id-number')).toBe('L-12345')
    expect(itemFieldValue(identity, 'id-name')).toBe('山田 太郎')
    expect(identity.fields.find(field => field.label === '住所')?.value).toBe('東京都')
  })

  it('refuses an encrypted export instead of importing nothing silently', () => {
    expect(() => importBitwardenJson(JSON.stringify({ encrypted: true, items: [] }), [])).toThrow(/暗号化/)
  })
})
