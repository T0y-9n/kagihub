import { describe, expect, it } from 'vitest'
import { buildDateExpiryAudit, dateExpiries } from './dateExpiry'
import { draftToEntry } from './entryDraft'
import type { EntryDraft, VaultEntry } from './types'

// Local noon so the calendar day does not shift with the time zone of the machine running the test.
const now = new Date(2026, 11, 2, 12, 0, 0)

function saved(kind: EntryDraft['kind'], title: string, itemValues?: EntryDraft['itemValues']): VaultEntry {
  return draftToEntry({ kind, title, url: '', username: '', password: '', parentId: null, description: '', environment: 'other',
    ownerLabel: '', tags: '', favorite: false, space: 'personal', itemValues })
}

const card = (expiry: string) => saved('card', 'カード', { 'card-expiry': expiry })
const identity = (expiry: string, notice?: string) => saved('identity', '免許証', { 'id-expiry': expiry, ...(notice ? { 'expiry-notice-days': notice } : {}) })
const license = (expiry: string) => saved('license', 'ライセンス', { 'license-expiry': expiry })
const certificate = (expiry: string) => saved('client-certificate', '銀行の電子証明書', { 'certificate-expiry': expiry })

describe('dateExpiries reads every form the expiry fields are stored in', () => {
  it('counts a card to the last day of its month, whatever way the month is written', () => {
    for (const written of ['12/26', '12/2026', '2026-12', '1226', '202612']) {
      expect(dateExpiries(card(written), now).readable, written).toEqual([
        { source: 'card-expiry', label: 'カードの有効期限', expiresOn: '2026-12-31', daysLeft: 29, state: 'soon' }])
    }
  })

  it('reads a full day on a card as the end of that month', () => {
    expect(dateExpiries(card('2026-11-15'), now).readable[0]).toMatchObject({ expiresOn: '2026-11-30', daysLeft: -2, state: 'expired' })
  })

  it('reads identity and license days written with dashes, slashes, dots, in Japanese, or as an imported timestamp', () => {
    expect(dateExpiries(identity('2026-12-05'), now).readable[0]).toMatchObject({ source: 'id-expiry', label: '身分証・資格の有効期限', daysLeft: 3 })
    expect(dateExpiries(identity('2026/12/05'), now).readable[0]).toMatchObject({ expiresOn: '2026-12-05' })
    expect(dateExpiries(identity('2026.12.05'), now).readable[0]).toMatchObject({ expiresOn: '2026-12-05' })
    expect(dateExpiries(identity('2026年12月5日'), now).readable[0]).toMatchObject({ expiresOn: '2026-12-05' })
    expect(dateExpiries(identity('20261205'), now).readable[0]).toMatchObject({ expiresOn: '2026-12-05' })
    // 1Password exports a date field as Unix seconds; the importer keeps that number as the value.
    expect(dateExpiries(identity(String(Date.UTC(2026, 11, 20) / 1000)), now).readable[0]).toMatchObject({ expiresOn: '2026-12-20', daysLeft: 18 })
    expect(dateExpiries(license('2026-12-10'), now).readable[0]).toMatchObject({ source: 'license-expiry', label: 'ライセンスの期限', daysLeft: 8 })
  })

  it('reads a month without a day on an identity or license as the end of that month', () => {
    expect(dateExpiries(license('2027-01'), now).readable[0]).toMatchObject({ expiresOn: '2027-01-31', daysLeft: 60 })
  })

  it('joins a client certificate expiry to the existing expiry judgement', () => {
    expect(dateExpiries(certificate('2026-12-05'), now).readable).toEqual([
      { source: 'certificate-expiry', label: '電子証明書の有効期限', expiresOn: '2026-12-05', daysLeft: 3, state: 'soon' },
    ])
  })

  it('keeps an unreadable date out of the judgement but reports it, and ignores an empty field', () => {
    for (const entry of [identity('いつか'), card('13/26'), identity('2026-02-30')]) {
      const result = dateExpiries(entry, now)
      expect(result.readable).toEqual([])
      expect(result.unreadable).toHaveLength(1)
    }
    expect(dateExpiries(identity('いつか'), now).unreadable).toEqual([{ source: 'id-expiry', label: '身分証・資格の有効期限', raw: 'いつか' }])
    expect(dateExpiries(identity(''), now)).toEqual({ readable: [], unreadable: [] })
  })

  it('starts the notice of a dated field at its chosen number of days, 90 by default', () => {
    expect(dateExpiries(identity('2027-06-30'), now).readable[0]).toMatchObject({ daysLeft: 210, state: 'ok' })
    expect(dateExpiries(identity('2027-06-30', '365'), now).readable[0]).toMatchObject({ daysLeft: 210, state: 'soon' })
  })

  it('puts the general item expiry beside the field expiries, the general one soon within 30 days', () => {
    const login = { ...saved('login', 'ログイン'), expiresAt: '2026-12-20' }
    expect(dateExpiries(login, now).readable).toEqual([
      { source: 'entry', label: '項目の有効期限', expiresOn: '2026-12-20', daysLeft: 18, state: 'soon' }])
    expect(dateExpiries({ ...login, expiresAt: '2027-02-01' }, now).readable[0]).toMatchObject({ state: 'ok' })
  })

  it('reads an expiry field kept on an entry of another kind, such as an imported login', () => {
    const login = saved('login', '取り込んだカード')
    const withField = { ...login, fields: [...login.fields,
      { id: 'imported-expiry', label: 'Expiry', purpose: 'card-expiry' as const, value: '11/26', sensitive: false, autofill: false }] }
    expect(dateExpiries(withField, now).readable).toEqual([
      { source: 'card-expiry', label: 'カードの有効期限', expiresOn: '2026-11-30', daysLeft: -2, state: 'expired' }])
  })
})

describe('buildDateExpiryAudit', () => {
  it('lists general and field expiries together, the most urgent first, with the path and the field it came from', () => {
    const expiredCard = card('2026-11')
    const soonLogin = { ...saved('login', '契約'), expiresAt: '2026-12-04' }
    const soonIdentity = identity('2026-12-10')
    const farCard = card('12/2099')
    const archived = { ...identity('2026-11-01'), archived: true }
    const audit = buildDateExpiryAudit([soonIdentity, farCard, soonLogin, expiredCard, archived], now)
    expect(audit.rows.map(row => [row.path, row.label, row.daysLeft, row.state])).toEqual([
      ['個人 / カード', 'カードの有効期限', -2, 'expired'],
      ['個人 / 契約', '項目の有効期限', 2, 'soon'],
      ['個人 / 免許証', '身分証・資格の有効期限', 8, 'soon'],
    ])
    expect(audit.rows[0]).toMatchObject({ space: 'personal', id: expiredCard.id, source: 'card-expiry', expiresOn: '2026-11-30' })
    expect(audit.unreadable).toEqual([])
  })

  it('lists unreadable dates apart, with their path, and never as expired', () => {
    const unknown = identity('来年の春')
    const audit = buildDateExpiryAudit([unknown], now)
    expect(audit.rows).toEqual([])
    expect(audit.unreadable).toEqual([
      { space: 'personal', id: unknown.id, path: '個人 / 免許証', source: 'id-expiry', label: '身分証・資格の有効期限', raw: '来年の春' }])
  })
})
