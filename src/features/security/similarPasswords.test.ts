import { describe, expect, it } from 'vitest'
import type { AuditKind, SpaceKind, VaultEntry } from '../vault/types'
import { areSimilarPasswords, findSimilarPasswordGroups } from './similarPasswords'
import { findEntrySecurityIssues } from './passwordSecurity'

// Obvious sample values live in arrays (never as a named constant holding one value).
const seasonal = ['Summer2024!', 'Summer2025!', 'summer!!', '2023Summer']
const oneTypo = ['correct-horse-battery', 'correct-horse-battary']

function login(space: SpaceKind, id: string, title: string, password: string, ignore: AuditKind[] = []): VaultEntry {
  return { space, id, title, kind: 'login', parentId: null, description: '', environment: 'local', ownerLabel: '',
    url: '', tags: [], favorite: false, updatedAt: '',
    ...(ignore.length ? { auditIgnore: { kinds: ignore, at: '2026-12-02T00:00:00.000Z' } } : {}),
    fields: [{ id: 'pw', label: 'パスワード', purpose: 'password', value: password, sensitive: true, autofill: true }] }
}

describe('areSimilarPasswords', () => {
  it('大文字小文字と、先頭・末尾の数字や記号だけが違う組を似ているとする', () => {
    expect(areSimilarPasswords(seasonal[0], seasonal[1])).toBe(true)
    expect(areSimilarPasswords(seasonal[0], seasonal[2])).toBe(true)
    expect(areSimilarPasswords(seasonal[0], seasonal[3])).toBe(true)
  })

  it('編集距離が短い方の長さの 2 割以下 (最大 3) の組を似ているとする', () => {
    expect(areSimilarPasswords(oneTypo[0], oneTypo[1])).toBe(true)
    const base = crypto.randomUUID()
    // 36 characters: 20% is 7, capped at 3.
    const three = 'xyz' + base.slice(3)
    const four = 'wxyz' + base.slice(4)
    expect(areSimilarPasswords(base, three)).toBe(true)
    expect(areSimilarPasswords(base, four)).toBe(false)
  })

  it('短い値では 2 割の線を越えた違いを似ているとしない', () => {
    // 8 characters allow one edit only.
    const word = ['Kq7#mZ2p', 'Kq7#mZ2x', 'Kq7#mA2x']
    expect(areSimilarPasswords(word[0], word[1])).toBe(true)
    expect(areSimilarPasswords(word[0], word[2])).toBe(false)
  })

  it('完全に同じ組は使い回しなので似ているに入れない', () => {
    expect(areSimilarPasswords(seasonal[0], seasonal[0])).toBe(false)
  })

  it('関係の無い値は似ていない', () => {
    expect(areSimilarPasswords(crypto.randomUUID(), crypto.randomUUID())).toBe(false)
    expect(areSimilarPasswords('', '')).toBe(false)
  })
})

describe('findSimilarPasswordGroups', () => {
  it('似た値を持つ項目を群れにまとめ、名前と道だけを返して値を出さない', () => {
    const unrelated = crypto.randomUUID()
    const entries = [
      login('personal', 'a', '通販', seasonal[0]),
      login('shared', 'b', '銀行', seasonal[1]),
      login('personal', 'c', '図書館', unrelated),
    ]
    const groups = findSimilarPasswordGroups(entries)
    expect(groups).toEqual([{ entries: [
      { space: 'shared', id: 'b', title: '銀行', path: '共有 / 銀行' },
      { space: 'personal', id: 'a', title: '通販', path: '個人 / 通販' },
    ] }])
    const text = JSON.stringify(groups)
    for (const value of [...seasonal, unrelated]) expect(text).not.toContain(value)
  })

  it('完全に同じ値だけの組は群れにしない (使い回しの点検が拾う)', () => {
    const same = crypto.randomUUID()
    expect(findSimilarPasswordGroups([login('personal', 'a', 'A', same), login('personal', 'b', 'B', same)])).toEqual([])
  })

  it('似た値と同じ値が混ざると、同じ値の項目も同じ群れに入る', () => {
    const groups = findSimilarPasswordGroups([login('personal', 'a', 'A', seasonal[0]), login('personal', 'b', 'B', seasonal[0]),
      login('personal', 'c', 'C', seasonal[1])])
    expect(groups.map(group => group.entries.map(entry => entry.id))).toEqual([['a', 'b', 'c']])
  })

  it('似たパスワードの点検から外した項目は比べる前に除く', () => {
    const groups = findSimilarPasswordGroups([login('personal', 'a', 'A', seasonal[0]), login('personal', 'b', 'B', seasonal[1], ['similar'])])
    expect(groups).toEqual([])
  })

  it('別の点検から外した印では除かない', () => {
    const groups = findSimilarPasswordGroups([login('personal', 'a', 'A', seasonal[0]), login('personal', 'b', 'B', seasonal[1], ['reused'])])
    expect(groups).toHaveLength(1)
  })

  it('アーカイブ・ログイン以外・別のサービスで入る項目・空欄は比べない', () => {
    const archived = { ...login('personal', 'b', 'B', seasonal[1]), archived: true }
    const note = { ...login('personal', 'c', 'C', seasonal[1]), kind: 'note' as const }
    const viaOther = { ...login('personal', 'd', 'D', seasonal[1]), signInWith: { provider: 'google' as const } }
    expect(findSimilarPasswordGroups([login('personal', 'a', 'A', seasonal[0]), archived, note, viaOther,
      login('personal', 'e', 'E', ''), login('personal', 'f', 'F', '')])).toEqual([])
  })

  it('2000 件を 1 秒以内に比べ終える', () => {
    const entries: VaultEntry[] = []
    for (let i = 0; i < 1990; i += 1) entries.push(login('personal', `r${i}`, `項目${i}`, crypto.randomUUID().replace(/-/gu, '').slice(0, 16)))
    for (let i = 0; i < 10; i += 1) entries.push(login('shared', `s${i}`, `季節${i}`, `Autumn${2000 + i}!`))
    const started = performance.now()
    const groups = findSimilarPasswordGroups(entries)
    const elapsed = performance.now() - started
    expect(elapsed).toBeLessThan(1000)
    expect(groups.some(group => group.entries.filter(entry => entry.space === 'shared').length === 10)).toBe(true)
  })
})

describe('詳細の画面の似たパスワードの警告', () => {
  const similarOf = (entry: VaultEntry, entries: VaultEntry[]) => findEntrySecurityIssues(entry, entries).find(f => f.code === 'similar-password')

  it('似たパスワードのほかの項目を、パスワードを出さずに道だけで並べる', () => {
    const entries = [login('personal', 'a', 'メール', seasonal[0]), login('personal', 'b', '銀行', seasonal[1]),
      login('shared', 'c', '共有のサイト', oneTypo[0])]
    const finding = similarOf(entries[0], entries)
    expect(finding?.level).toBe('warning')
    expect(finding?.relatedPaths).toEqual([expect.stringContaining('銀行')])
    expect(JSON.stringify(finding)).not.toContain(seasonal[1])
  })

  it('同じパスワードは使い回しの警告に任せ、似たには入れない', () => {
    const entries = [login('personal', 'a', 'メール', seasonal[0]), login('personal', 'b', '銀行', seasonal[0])]
    expect(similarOf(entries[0], entries)).toBeUndefined()
    expect(findEntrySecurityIssues(entries[0], entries).some(f => f.code === 'reused-password')).toBe(true)
  })

  it('似たの点検から外した項目は、警告を出さず、相手の一覧にも入らない', () => {
    const ignored = [login('personal', 'a', 'メール', seasonal[0], ['similar']), login('personal', 'b', '銀行', seasonal[1])]
    expect(similarOf(ignored[0], ignored)).toBeUndefined()
    expect(similarOf(ignored[1], ignored)).toBeUndefined()
  })

  it('似ていない値どうしでは何も出さない', () => {
    const entries = [login('personal', 'a', 'メール', crypto.randomUUID()), login('personal', 'b', '銀行', crypto.randomUUID())]
    expect(similarOf(entries[0], entries)).toBeUndefined()
  })
})
