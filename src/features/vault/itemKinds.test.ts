import { describe, expect, it } from 'vitest'
import { draftToEntry } from './entryDraft'
import {
  buildExpiryAudit, cardBrand, DEFAULT_EXPIRY_NOTICE_DAYS, isItemKind, ITEM_KIND_SPECS, itemExpiry, itemFieldValue,
  itemFieldsFor, itemSearchText, itemValuesFromEntry, luhnValid, normalizeCardExpiry, withExpiryNotice, type ItemKind,
} from './itemKinds'
import type { EntryDraft, VaultEntry } from './types'

// Public test card numbers (the ones card processors publish for testing), assembled from pieces so
// that no long digit run sits in the source.
const VISA = '4' + '1'.repeat(15)
const MASTERCARD = '5'.repeat(12) + '4444'
const AMEX = '3782' + '822463' + '10005'
const JCB = '3530' + '1113' + '3330' + '0000'
const DINERS = '3056' + '9309' + '0259' + '04'

function draft(kind: EntryDraft['kind'], itemValues: EntryDraft['itemValues']): EntryDraft {
  return {
    kind, title: '試験の項目', url: 'https://should-not-stay.example', username: 'u', password: crypto.randomUUID(), parentId: null,
    description: '', environment: 'other', ownerLabel: '', tags: '', favorite: false, space: 'personal', itemValues,
  }
}

describe('item kinds', () => {
  it('knows the item kinds and nothing else', () => {
    expect(['note', 'card', 'identity', 'license', 'bank', 'wifi', 'server', 'env', 'ssh-key', 'client-certificate', 'passkey'].every(isItemKind)).toBe(true)
    expect(isItemKind('login')).toBe(false)
    expect(isItemKind('group')).toBe(false)
    expect(Object.keys(ITEM_KIND_SPECS)).toEqual(['note', 'card', 'identity', 'license', 'bank', 'wifi', 'server', 'env', 'ssh-key', 'client-certificate', 'passkey'])
  })

  it('marks every value that must stay hidden as sensitive', () => {
    const sensitive = (kind: ItemKind) => ITEM_KIND_SPECS[kind].fields.filter(field => field.sensitive).map(field => field.purpose)
    expect(sensitive('card')).toEqual(['card-number', 'card-cvc', 'card-pin'])
    expect(sensitive('identity')).toEqual(['id-number'])
    expect(sensitive('wifi')).toEqual(['wifi-password'])
    expect(sensitive('license')).toEqual(['license-key'])
    expect(sensitive('bank')).toEqual(['bank-account-number', 'bank-pin'])
    expect(sensitive('server')).toEqual(['server-password'])
    expect(sensitive('ssh-key')).toEqual(['ssh-private-key'])
    expect(sensitive('client-certificate')).toEqual(['certificate-password'])
    expect(sensitive('passkey')).toEqual(['passkey-private-key'])
  })

  it('builds, saves and reads every new kind through the canonical item field path', () => {
    const secret = crypto.randomUUID()
    const cases: Array<[ItemKind, EntryDraft['itemValues'], string[]]> = [
      ['wifi', { 'wifi-ssid': '作業場', 'wifi-security': 'WPA3-Personal', 'wifi-password': secret },
        ['wifi-ssid', 'wifi-security', 'wifi-password', 'wifi-hidden']],
      ['license', { 'license-product': '描画ソフト', 'license-key': secret, 'license-registered-name': '制作室', 'license-purchased': '2026-12-01', 'license-expiry': '2027-04-01' },
        ['license-product', 'license-key', 'license-registered-name', 'license-purchased', 'license-expiry']],
      ['bank', { 'bank-name': '試験銀行', 'bank-branch': '中央支店', 'bank-account-type': '普通', 'bank-account-number': '12-34-56', 'bank-pin': '0420' },
        ['bank-name', 'bank-branch', 'bank-account-type', 'bank-account-number', 'bank-pin']],
      ['server', { 'server-type': 'PostgreSQL', 'server-host': 'db.internal.test', 'server-port': '5432', 'server-database': 'vault', 'server-username': 'operator', 'server-password': secret },
        ['server-type', 'server-host', 'server-port', 'server-database', 'server-username', 'server-password']],
      ['ssh-key', { 'ssh-private-key': secret, 'ssh-public-key': 'ssh-ed25519 public', 'ssh-fingerprint': 'SHA256:mark', 'ssh-key-type': 'ssh-ed25519', 'ssh-signing-capability': '署名に使えます' },
        ['ssh-private-key', 'ssh-public-key', 'ssh-fingerprint', 'ssh-key-type', 'ssh-signing-capability']],
      ['client-certificate', { 'certificate-password': secret, 'certificate-subject': 'CN=試験', 'certificate-issuer': 'CN=試験局', 'certificate-expiry': '2027-12-05', 'certificate-fingerprint': 'AA BB' },
        ['certificate-password', 'certificate-subject', 'certificate-issuer', 'certificate-expiry', 'certificate-fingerprint']],
      ['passkey', { 'passkey-rp-id': 'login.example.test', 'passkey-username': '利用者', 'passkey-user-handle': 'dXNlcg',
        'passkey-credential-id': 'Y3JlZA', 'passkey-private-key': secret, 'passkey-sign-count': '0' },
      ['passkey-rp-id', 'passkey-username', 'passkey-user-handle', 'passkey-credential-id', 'passkey-private-key', 'passkey-sign-count']],
    ]
    for (const [kind, values, purposes] of cases) {
      expect(itemFieldsFor(kind, values ?? {}, []).map(field => field.purpose)).toEqual(purposes)
      const saved = draftToEntry(draft(kind, values))
      expect(itemValuesFromEntry(saved)).toMatchObject(values ?? {})
      expect(saved.fields.every(field => field.autofill === false)).toBe(true)
    }
  })
})

describe('card number checks', () => {
  it('accepts valid numbers with spaces or hyphens and rejects a mistyped digit', () => {
    expect(luhnValid(VISA)).toBe(true)
    expect(luhnValid(`${VISA.slice(0, 4)} ${VISA.slice(4, 8)}-${VISA.slice(8)}`)).toBe(true)
    expect(luhnValid(VISA.slice(0, -1) + '2')).toBe(false)
    expect(luhnValid('')).toBe(false)
    expect(luhnValid('4111')).toBe(false)
  })

  it('names the brand from the number', () => {
    expect([VISA, MASTERCARD, AMEX, JCB, DINERS].map(cardBrand)).toEqual(['VISA', 'Mastercard', 'AMEX', 'JCB', 'Diners'])
    expect(cardBrand('2221' + '0'.repeat(12))).toBe('Mastercard')
    expect(cardBrand('9' + '0'.repeat(15))).toBeNull()
    expect(cardBrand('')).toBeNull()
  })

  it('reads the card expiry in the forms printed on cards', () => {
    expect(normalizeCardExpiry('3/27')).toBe('03/2027')
    expect(normalizeCardExpiry('03/2027')).toBe('03/2027')
    expect(normalizeCardExpiry('2027-03')).toBe('03/2027')
    expect(normalizeCardExpiry('0327')).toBe('03/2027')
    expect(normalizeCardExpiry('13/27')).toBeNull()
    expect(normalizeCardExpiry('')).toBeNull()
  })
})

describe('expiry notice', () => {
  const card = (expiry: string, notice?: string): VaultEntry => draftToEntry(draft('card', {
    'card-holder': 'TARO YAMADA', 'card-number': VISA, 'card-expiry': expiry, ...(notice ? { 'expiry-notice-days': notice } : {}),
  }))
  const identity = (expiry: string, notice?: string): VaultEntry => draftToEntry(draft('identity', {
    'id-type': '介護福祉士', 'id-name': '山田 太郎', 'id-expiry': expiry, ...(notice ? { 'expiry-notice-days': notice } : {}),
  }))

  it('a card stays valid to the last day of its month', () => {
    expect(itemExpiry(card('03/27'), new Date(2027, 2, 15))).toMatchObject({ expiresOn: '2027-03-31', daysLeft: 16, state: 'soon' })
    expect(itemExpiry(card('03/27'), new Date(2027, 2, 31))).toMatchObject({ daysLeft: 0, state: 'soon' })
    expect(itemExpiry(card('03/27'), new Date(2027, 3, 1))).toMatchObject({ daysLeft: -1, state: 'expired' })
  })

  it('warns 90 days ahead by default, and as early as the item asks', () => {
    expect(DEFAULT_EXPIRY_NOTICE_DAYS).toBe(90)
    const now = new Date(2027, 0, 1)
    expect(itemExpiry(identity('2027-06-30'), now)).toMatchObject({ daysLeft: 180, noticeDays: 90, state: 'ok' })
    expect(itemExpiry(identity('2027-06-30', '365'), now)).toMatchObject({ daysLeft: 180, noticeDays: 365, state: 'soon' })
    expect(itemExpiry(identity('2027-03-31'), now)).toMatchObject({ daysLeft: 89, state: 'soon' })
  })

  it('uses the existing expiry notice path for software licences', () => {
    const saved = draftToEntry(draft('license', { 'license-product': '描画ソフト', 'license-expiry': '2027-04-01' }))
    expect(itemExpiry(saved, new Date(2027, 0, 1))).toMatchObject({ expiresOn: '2027-04-01', daysLeft: 90, state: 'soon' })
  })

  it('has nothing to say without a readable date, or for logins and notes', () => {
    expect(itemExpiry(identity(''), new Date())).toBeNull()
    expect(itemExpiry(identity('いつか'), new Date())).toBeNull()
    expect(itemExpiry(draftToEntry(draft('note', { 'note-body': '本文' })), new Date())).toBeNull()
  })

  it('lists expired and soon-to-expire items for the security screen, the most urgent first', () => {
    const now = new Date(2027, 0, 1)
    const entries = [
      { ...identity('2027-06-30'), id: 'far', title: '遠い' },
      { ...identity('2027-02-01'), id: 'soon', title: '近い' },
      { ...card('12/26'), id: 'gone', title: '切れた' },
    ]
    expect(buildExpiryAudit(entries, now).map(row => [row.id, row.state, row.daysLeft])).toEqual([
      ['gone', 'expired', -1], ['soon', 'soon', 31],
    ])
  })

  it('changes how early one item warns, keeping its other fields and the notice field id', () => {
    const now = new Date(2027, 0, 1)
    const before = identity('2027-06-30')
    const early = withExpiryNotice(before, 365)
    expect(itemExpiry(early, now)).toMatchObject({ noticeDays: 365, state: 'soon' })
    expect(early.fields.filter(field => field.purpose !== 'expiry-notice-days')).toEqual(before.fields)
    const noticeId = early.fields.find(field => field.purpose === 'expiry-notice-days')?.id
    const later = withExpiryNotice(early, 30)
    expect(later.fields.filter(field => field.purpose === 'expiry-notice-days')).toEqual([
      expect.objectContaining({ id: noticeId, value: '30', sensitive: false, autofill: false }),
    ])
    expect(itemExpiry(later, now)).toMatchObject({ noticeDays: 30, state: 'ok' })
  })

  it('leaves kinds without an expiry as they are', () => {
    const note = draftToEntry(draft('note', { 'note-body': '本文' }))
    expect(withExpiryNotice(note, 30)).toBe(note)
  })
})

describe('saving an item draft', () => {
  it('keeps the optional template identity and ordered custom fields on a note', () => {
    const templateId = crypto.randomUUID()
    const fields = [
      { id: crypto.randomUUID(), label: '事業所番号', purpose: 'text' as const, value: '42', sensitive: false, autofill: false },
      { id: crypto.randomUUID(), label: '担当者の鍵', purpose: 'secret' as const, value: crypto.randomUUID(), sensitive: true, autofill: false },
    ]
    const saved = draftToEntry({ ...draft('note', {}), templateId, additionalFields: fields } as EntryDraft & { templateId?: string })

    expect((saved as VaultEntry & { templateId?: string }).templateId).toBe(templateId)
    expect(saved.fields.filter(field => field.purpose === 'text' || field.purpose === 'secret')).toEqual(fields)
  })

  it('keeps the item values as fields and drops login-only parts', () => {
    const saved = draftToEntry(draft('card', { 'card-holder': 'TARO YAMADA', 'card-number': VISA, 'card-cvc': '123', 'card-expiry': '3/27' }))
    expect(saved.kind).toBe('card')
    expect(saved.url).toBe('')
    expect(saved.fields.some(field => field.purpose === 'username' || field.purpose === 'password')).toBe(false)
    expect(saved.fields.every(field => field.autofill === false)).toBe(true)
    expect(itemFieldValue(saved, 'card-number')).toBe(VISA)
    expect(itemFieldValue(saved, 'card-expiry')).toBe('03/2027')
    expect(saved.fields.find(field => field.purpose === 'card-number')?.sensitive).toBe(true)
    expect(saved.fields.find(field => field.purpose === 'card-holder')?.sensitive).toBe(false)
  })

  it('keeps field ids across edits so another device can merge field by field', () => {
    const first = draftToEntry(draft('identity', { 'id-type': '運転免許証', 'id-number': 'A1', 'id-expiry': '2029-05-01' }))
    const edited = draftToEntry({ ...draft('identity', { 'id-type': '運転免許証', 'id-number': 'A2', 'id-expiry': '2029-05-01' }), id: first.id }, first)
    expect(edited.fields.map(field => field.id)).toEqual(first.fields.map(field => field.id))
    expect(itemFieldValue(edited, 'id-number')).toBe('A2')
  })

  it('keeps fields it does not own (an imported address, say) when the item is edited', () => {
    const first = draftToEntry({ ...draft('identity', { 'id-type': 'パスポート' }),
      additionalFields: [{ id: 'addr', label: '住所', purpose: 'text', value: '東京都', sensitive: false, autofill: false }] })
    const edited = draftToEntry({ ...draft('identity', { 'id-type': 'パスポート', 'id-number': 'X' }), id: first.id }, first)
    expect(edited.fields.find(field => field.id === 'addr')?.value).toBe('東京都')
  })

  it('search finds an item by its kind and its visible values, never by a hidden value', () => {
    const saved = draftToEntry(draft('identity', { 'id-type': '介護福祉士', 'id-issuer': '厚生労働省', 'id-number': 'SECRET-NO' }))
    const text = itemSearchText(saved)
    expect(text).toContain('介護福祉士')
    expect(text).toContain('厚生労働省')
    expect(text).toContain('身分証・資格')
    expect(text).not.toContain('SECRET-NO')
  })
})
