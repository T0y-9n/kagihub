import { describe, expect, it } from 'vitest'
import { buildEntryExpiryAudit, entryExpiry, expiryPresetDate } from './entryExpiry'
import type { VaultEntry } from './types'

function entry(id: string, expiresAt?: string): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title: `項目${id}`, description: '', environment: 'other', ownerLabel: '',
    url: '', fields: [], tags: [], favorite: false, updatedAt: '2027-01-01T00:00:00.000Z', space: 'personal',
    ...(expiresAt ? { expiresAt } : {}),
  }
}

describe('entry expiry boundaries', () => {
  const today = new Date(2027, 0, 1, 15, 30)

  it('classifies yesterday, today, seven days, and thirty days by calendar day', () => {
    expect(entryExpiry(entry('expired', '2026-12-31'), today)).toMatchObject({ state: 'expired', daysLeft: -1 })
    expect(entryExpiry(entry('today', '2027-01-01'), today)).toMatchObject({ state: 'within-7', daysLeft: 0 })
    expect(entryExpiry(entry('tomorrow', '2027-01-02'), today)).toMatchObject({ state: 'within-7', daysLeft: 1 })
    expect(entryExpiry(entry('six', '2027-01-07'), today)).toMatchObject({ state: 'within-7', daysLeft: 6 })
    expect(entryExpiry(entry('seven', '2027-01-08'), today)).toMatchObject({ state: 'within-7', daysLeft: 7 })
    expect(entryExpiry(entry('eight', '2027-01-09'), today)).toMatchObject({ state: 'within-30', daysLeft: 8 })
    expect(entryExpiry(entry('twenty-nine', '2027-01-30'), today)).toMatchObject({ state: 'within-30', daysLeft: 29 })
    expect(entryExpiry(entry('thirty', '2027-01-31'), today)).toMatchObject({ state: 'within-30', daysLeft: 30 })
    expect(entryExpiry(entry('later', '2027-02-01'), today)).toMatchObject({ state: 'later', daysLeft: 31 })
  })

  it('ignores old entries without the optional field and unreadable dates', () => {
    expect(entryExpiry(entry('old'), today)).toBeNull()
    expect(entryExpiry(entry('broken', '2027-02-30'), today)).toBeNull()
  })

  it('lists only expired and next-thirty-day entries with the most urgent first', () => {
    const rows = buildEntryExpiryAudit([
      entry('later', '2027-02-01'), entry('thirty', '2027-01-31'), entry('expired', '2026-12-31'), entry('old'), entry('seven', '2027-01-08'),
    ], today)
    expect(rows.map(({ id, state, daysLeft }) => ({ id, state, daysLeft }))).toEqual([
      { id: 'expired', state: 'expired', daysLeft: -1 },
      { id: 'seven', state: 'within-7', daysLeft: 7 },
      { id: 'thirty', state: 'within-30', daysLeft: 30 },
    ])
  })
})

describe('entry expiry presets', () => {
  it('adds thirty days, ninety days, and one calendar year', () => {
    const today = new Date(2028, 1, 29, 18, 0)
    expect(expiryPresetDate(today, '30-days')).toBe('2028-03-30')
    expect(expiryPresetDate(today, '90-days')).toBe('2028-05-29')
    expect(expiryPresetDate(today, 'one-year')).toBe('2029-02-28')
  })
})
