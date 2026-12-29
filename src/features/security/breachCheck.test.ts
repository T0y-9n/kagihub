import { describe, expect, it } from 'vitest'
import type { SpaceKind, VaultEntry } from '../vault/types'
import { checkPasswordBreaches, parseRangeResponse, passwordHashParts } from './breachCheck'

// These tests ask the real Have I Been Pwned range API. "password" is the textbook leaked password and
// is public; every other value is generated here, so no real secret leaves this machine.
function login(space: SpaceKind, id: string, title: string, password: string): VaultEntry {
  return { space, id, title, kind: 'login', parentId: null, description: '', environment: 'local', ownerLabel: '',
    url: '', tags: [], favorite: false, updatedAt: '', fields: [
      { id: 'pw', label: 'パスワード', purpose: 'password', value: password, sensitive: true, autofill: true },
    ] }
}

describe('password breach check against the real range API', () => {
  it('does not send an archived login to the range check until restored', async () => {
    const value = crypto.randomUUID() + 'Aa!'
    const archived = login('personal', 'archived', '保管済み', value)
    expect((await checkPasswordBreaches([{ ...archived, archived: true }])).checked).toBe(0)
    expect((await checkPasswordBreaches([{ ...archived, archived: false }])).checked).toBe(1)
  }, 30_000)

  it('splits the SHA-1 of a password into a 5-character prefix and the rest', async () => {
    expect(await passwordHashParts('password')).toEqual({ prefix: '5BAA6', suffix: '1E4C9B93F3F0682250B6CF8331B7EE68FD8' })
  })

  it('reads the range lines and drops the zero-count padding lines', () => {
    const counts = parseRangeResponse('1E4C9B93F3F0682250B6CF8331B7EE68FD8:52256179\r\n0000000000000000000000000000000000A:0\r\n')
    expect([...counts]).toEqual([['1E4C9B93F3F0682250B6CF8331B7EE68FD8', 52256179]])
  })

  it('names every entry that uses a leaked password, counts the checked ones, and keeps the values out', async () => {
    const fresh = crypto.randomUUID() + 'Aa!'
    const report = await checkPasswordBreaches([
      login('personal', 'a', '漏えいA', 'password'),
      login('shared', 'b', '漏えいB', 'password'),
      login('personal', 'c', '新しい値', fresh),
      login('personal', 'd', '空欄', ''),
    ])
    expect(report.checked).toBe(3)
    expect(report.failed).toBe(0)
    expect(report.breached.map(row => ({ space: row.space, id: row.id, path: row.path }))).toEqual([
      { space: 'personal', id: 'a', path: '個人 / 漏えいA' },
      { space: 'shared', id: 'b', path: '共有 / 漏えいB' },
    ])
    expect(report.breached.every(row => row.count > 1000)).toBe(true)
    expect(Number.isNaN(Date.parse(report.checkedAt))).toBe(false)
    expect(JSON.stringify(report)).not.toContain(fresh)
    expect(JSON.stringify(report)).not.toContain('"password"')
  }, 30_000)
})
