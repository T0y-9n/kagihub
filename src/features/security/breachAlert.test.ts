import { beforeAll, describe, expect, it } from 'vitest'
import type { VaultEntry } from '../vault/types'
import { breachAlertKeys, pendingBreachAlerts } from './breachAlert'
import { buildSiteBreachAudit, fetchSiteBreaches, type SiteBreach } from './siteBreaches'

// The breach list is the real public list of Have I Been Pwned; the entries are made here with made-up values.
const login = (id: string, url: string, changedAt: string): VaultEntry => ({
  id, parentId: null, kind: 'login', title: id, description: '', environment: 'cloud', ownerLabel: '', url,
  fields: [{ id: `${id}-p`, label: 'パスワード', purpose: 'password', value: `${id}-Strong-Passphrase-42!`, sensitive: true, autofill: true }],
  tags: [], favorite: false, updatedAt: '2026-11-01T00:00:00.000Z', passwordChangedAt: changedAt, space: 'personal',
})

let adobe: SiteBreach
let breaches: SiteBreach[]

beforeAll(async () => {
  breaches = (await fetchSiteBreaches()).breaches
  const found = breaches.find(breach => breach.domain === 'adobe.com')
  if (!found) throw new Error('the public list no longer names adobe.com')
  adobe = found
}, 60_000)

describe('breach alert: which breaches still need the person to be told', () => {
  it('tells every login whose password predates a breach of its site, once per entry and breach', () => {
    const entries = [login('adobe-old', 'https://account.adobe.com/', '2010-01-01T00:00:00.000Z'),
      login('adobe-new', 'https://adobe.com/', '2026-11-30T00:00:00.000Z'),
      login('elsewhere', 'https://key-vault-unlisted.test/', '2010-01-01T00:00:00.000Z')]
    const rows = buildSiteBreachAudit(entries, breaches)
    const first = pendingBreachAlerts(rows, new Set())
    expect(first.map(row => row.id)).toEqual(['adobe-old'])
    expect(first[0]!.breaches.map(breach => breach.name)).toContain(adobe.name)
    // Once told in this unlocked session, the same entry and breach are not raised again.
    expect(pendingBreachAlerts(rows, new Set(breachAlertKeys(first)))).toEqual([])
  })

  it('raises an entry again when a breach it was not told about appears', () => {
    const rows = buildSiteBreachAudit([login('adobe-old', 'https://adobe.com/', '2010-01-01T00:00:00.000Z')], [adobe])
    const told = new Set(breachAlertKeys(pendingBreachAlerts(rows, new Set())))
    const later: SiteBreach = { ...adobe, name: `${adobe.name}-again`, addedDate: '2026-12-01T00:00:00Z' }
    const next = pendingBreachAlerts(buildSiteBreachAudit([login('adobe-old', 'https://adobe.com/', '2010-01-01T00:00:00.000Z')], [adobe, later]), told)
    expect(next.map(row => row.breaches.map(breach => breach.name))).toEqual([[later.name]])
  })

  it('keeps the space in the key, so the same id in the shared and the personal space are told apart', () => {
    const personal = login('same-id', 'https://adobe.com/', '2010-01-01T00:00:00.000Z')
    const shared: VaultEntry = { ...personal, space: 'shared' }
    const rows = buildSiteBreachAudit([personal, shared], [adobe])
    const keys = breachAlertKeys(rows)
    expect(new Set(keys).size).toBe(2)
  })
})
