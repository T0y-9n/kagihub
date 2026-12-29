import { afterEach, describe, expect, it } from 'vitest'
import { mergeSettings } from '../../core'
import {
  ACTIVITY_LOG_LIMIT, activityLogFromSettings, appendActivityLog, clearActivityLogSettings, copiedFieldKind,
  filterActivityLog, noteActivity, noteVaultLocked, pendingActivity, settleActivity, type ActivityRecord,
} from './activityLog'

function row(index: number, kind: ActivityRecord['kind'] = 'copy'): ActivityRecord {
  const at = new Date(Date.UTC(2026, 11, 1, 0, 0, index)).toISOString()
  return { id: `row-${index}`, at, kind, space: 'personal', entryId: `entry-${index}`, entryTitle: `項目${index}`, ...(kind === 'copy' ? { field: 'password' as const } : {}) }
}

afterEach(() => { settleActivity(pendingActivity().map(item => item.id)) })

describe('activity log in the personal settings', () => {
  it('keeps only the known keys of a row, so a value placed in a record never comes back out', () => {
    const secret = crypto.randomUUID()
    const settings = { activityLog: [{ ...row(1), value: secret, password: secret, note: secret }] }
    const read = activityLogFromSettings(settings)
    expect(read).toHaveLength(1)
    expect(JSON.stringify(read)).not.toContain(secret)
    expect(read[0]).toEqual(row(1))
  })

  it('drops the oldest rows past the limit and reads newest first', () => {
    const many = Array.from({ length: ACTIVITY_LOG_LIMIT + 5 }, (_, index) => row(index))
    const patch = appendActivityLog({}, many)
    const read = activityLogFromSettings(patch)
    expect(ACTIVITY_LOG_LIMIT).toBe(2000)
    expect(read).toHaveLength(ACTIVITY_LOG_LIMIT)
    expect(read[0]!.id).toBe(`row-${ACTIVITY_LOG_LIMIT + 4}`)
    expect(read.some(item => item.id === 'row-0')).toBe(false)
  })

  it('appends to what is already stored and ignores a repeated id', () => {
    const first = appendActivityLog({}, [row(1)])
    const second = appendActivityLog(first, [row(1), row(2)])
    expect(activityLogFromSettings(second).map(item => item.id)).toEqual(['row-2', 'row-1'])
  })

  it('hides every row at or before the clearing instant, even when another device still holds them', () => {
    const local = { ...appendActivityLog({}, [row(1)]), ...clearActivityLogSettings(new Date(Date.UTC(2026, 11, 1, 0, 0, 2)).toISOString()) }
    const remote = appendActivityLog({}, [row(1), row(3)])
    expect(activityLogFromSettings(local)).toEqual([])
    const merged = mergeSettings(remote, local)
    expect(activityLogFromSettings(merged).map(item => item.id)).toEqual(['row-3'])
    const mergedOtherWay = mergeSettings(local, remote)
    expect(activityLogFromSettings(mergedOtherWay).map(item => item.id)).toEqual(['row-3'])
  })

  it('keeps the rows of both devices when two devices record at the same time', () => {
    const merged = mergeSettings(appendActivityLog({}, [row(1)]), appendActivityLog({}, [row(2)]))
    expect(activityLogFromSettings(merged).map(item => item.id)).toEqual(['row-2', 'row-1'])
  })
})

describe('filtering', () => {
  const list = [row(1, 'copy'), row(2, 'delete'), { ...row(3, 'unlock'), at: '2026-12-03T10:00:00.000Z' }]
  it('narrows by local calendar day and by kind', () => {
    expect(filterActivityLog(list, { kinds: ['delete'] }).map(item => item.id)).toEqual(['row-2'])
    expect(filterActivityLog(list, { from: '2026-12-03' }).map(item => item.id)).toEqual(['row-3'])
    expect(filterActivityLog(list, { to: '2026-12-02' }).map(item => item.id)).toEqual(['row-1', 'row-2'])
    expect(filterActivityLog(list, {}).length).toBe(3)
  })
})

describe('the copied field kind', () => {
  it('names the field kind, never its value', () => {
    expect(copiedFieldKind('password', true)).toBe('password')
    expect(copiedFieldKind('wifi-password', true)).toBe('password')
    expect(copiedFieldKind('username', false)).toBe('username')
    expect(copiedFieldKind('email', false)).toBe('username')
    expect(copiedFieldKind('otp-secret', true)).toBe('totp')
    expect(copiedFieldKind('note-body', false)).toBe('note')
    expect(copiedFieldKind('secret', true)).toBe('secret')
    expect(copiedFieldKind('text', false)).toBe('text')
  })
})

describe('the pending queue', () => {
  it('holds a noted action until a save settles it, without any value the caller passed by mistake', () => {
    const secret = crypto.randomUUID()
    noteActivity({ kind: 'copy', space: 'shared', entryId: 'entry-x', entryTitle: '共有の項目', field: 'password', value: secret } as never)
    const pending = pendingActivity()
    expect(pending).toHaveLength(1)
    expect(pending[0]!.kind).toBe('copy')
    expect(JSON.stringify(pending)).not.toContain(secret)
    settleActivity(pending.map(item => item.id))
    expect(pendingActivity()).toEqual([])
  })

  it('on lock drops the item rows not yet saved and keeps one lock row that names no item', () => {
    noteActivity({ kind: 'copy', space: 'personal', entryId: 'entry-y', entryTitle: '個人の項目', field: 'username' })
    noteVaultLocked('2026-12-02T03:00:00.000Z')
    const pending = pendingActivity()
    expect(pending).toEqual([{ id: pending[0]!.id, at: '2026-12-02T03:00:00.000Z', kind: 'lock' }])
  })
})
