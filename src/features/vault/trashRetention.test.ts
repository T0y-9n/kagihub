import { describe, expect, it } from 'vitest'
import {
  DEFAULT_TRASH_RETENTION, TRASH_RETENTION_CHOICES, countPurgedByRetention, deletedEntryKept,
  trashRetentionFromSettings, trashRetentionSettings,
} from './trashRetention'

const DAY_MS = 86_400_000
const now = new Date('2026-12-02T03:00:00.000Z')
const daysAgo = (days: number) => new Date(now.getTime() - days * DAY_MS).toISOString()

describe('trash retention setting', () => {
  it('offers 7, 30, 90 and 365 days and never, with 30 days as the default', () => {
    expect(TRASH_RETENTION_CHOICES).toEqual([7, 30, 90, 365, 'never'])
    expect(DEFAULT_TRASH_RETENTION).toBe(30)
    expect(trashRetentionFromSettings(undefined)).toBe(30)
    expect(trashRetentionFromSettings({})).toBe(30)
  })

  it('reads back every choice it writes and falls back to 30 days for anything else', () => {
    for (const choice of TRASH_RETENTION_CHOICES) expect(trashRetentionFromSettings(trashRetentionSettings(choice))).toBe(choice)
    expect(trashRetentionFromSettings({ trashRetentionDays: 12 })).toBe(30)
    expect(trashRetentionFromSettings({ trashRetentionDays: '7' })).toBe(30)
  })
})

describe('which deleted items are kept', () => {
  it('keeps an item for exactly the chosen number of days', () => {
    for (const days of [7, 30, 90, 365] as const) {
      expect(deletedEntryKept(daysAgo(days), days, now)).toBe(true)
      expect(deletedEntryKept(daysAgo(days + 1), days, now)).toBe(false)
    }
  })

  it('never drops anything when set to never', () => {
    expect(deletedEntryKept(daysAgo(3650), 'never', now)).toBe(true)
  })
})

describe('how many items a shorter setting removes', () => {
  const row = (space: 'personal' | 'shared', days: number, id: string) =>
    ({ space, entryId: id, rootEntryId: id, deletedAt: daysAgo(days) })
  const rows = [row('personal', 3, 'a'), row('personal', 10, 'b'), row('personal', 40, 'c'), row('shared', 20, 'd')]

  it('counts the personal items older than the new setting', () => {
    expect(countPurgedByRetention(rows, 7, now)).toBe(2)
    expect(countPurgedByRetention(rows, 30, now)).toBe(1)
  })

  it('counts nothing when the setting gets longer or never', () => {
    expect(countPurgedByRetention(rows, 365, now)).toBe(0)
    expect(countPurgedByRetention(rows, 'never', now)).toBe(0)
  })

  it('does not count the shared trash, which keeps its own 30 days', () => {
    expect(countPurgedByRetention([row('shared', 20, 'd')], 7, now)).toBe(0)
  })

  it('counts a deleted folder once, not each item inside it', () => {
    const child = { space: 'personal' as const, entryId: 'child', rootEntryId: 'b', deletedAt: daysAgo(10) }
    expect(countPurgedByRetention([...rows, child], 7, now)).toBe(2)
  })
})
