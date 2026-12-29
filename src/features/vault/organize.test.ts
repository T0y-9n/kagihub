import { describe, expect, it } from 'vitest'
import { applyChanges, buildOutline, parseProposal, ProposalError, reviewChanges } from './organize'
import { environmentLabel } from './itemKinds'
import type { VaultEntry } from './types'

function entry(partial: Partial<VaultEntry> & { id: string }): VaultEntry {
  return {
    parentId: null, kind: 'login', title: partial.id, description: '', environment: 'other', ownerLabel: '',
    url: '', fields: [], tags: [], favorite: false, updatedAt: '2026-01-01T00:00:00.000Z', space: 'shared',
    ...partial,
  } as VaultEntry
}

const NOW = '2026-08-24T03:00:00.000Z'

describe('buildOutline', () => {
  it('exports only whether a memo exists, never the memo text', () => {
    const memo = 'memo-secret-fixture-9917'
    const outline = buildOutline([entry({ id: 'memo', description: memo })], 'shared', NOW)
    const json = JSON.stringify(outline)
    expect(outline.entries[0]?.hasDescription).toBe(true)
    expect(outline.entries[0]).not.toHaveProperty('description')
    expect(json.split(memo)).toHaveLength(1)
  })

  it('exports the tree, and nothing that could unlock anything', () => {
    const outline = buildOutline([
      entry({
        id: 'mail', title: 'うれしぃ蔵', url: 'https://mail.google.com/', tags: ['個人'], parentId: 'group',
        environment: 'cloud', description: '共用の受信箱。解約は総務経由',
        fields: [{ id: 'f1', label: 'ID', purpose: 'username', value: 'person@mail.example.test', sensitive: false, autofill: true },
          { id: 'f2', label: 'パスワード', purpose: 'password', value: 'not-a-real-secret', sensitive: true, autofill: true }],
      }),
    ], 'shared', NOW)

    expect(outline.entries).toEqual([
      {
        id: 'mail', parentId: 'group', kind: 'login', title: 'うれしぃ蔵', url: 'https://mail.google.com/', tags: ['個人'],
        environment: 'cloud', hasDescription: true,
        hasAutoType: false,
      },
    ])
    // The whole point of the module: the export cannot carry a value out of the vault.
    const text = JSON.stringify(outline)
    expect(text).not.toContain('not-a-real-secret')
    expect(text).not.toContain('person@mail.example.test')
    expect(text).not.toContain('password')
  })

  it('exports only memo presence and still refuses to carry a field value', () => {
    const outline = buildOutline([
      entry({
        id: 'nas', title: 'NAS', environment: 'lan', description: 'memo-secret-fixture-8821',
        fields: [{ id: 'f1', label: 'パスワード', purpose: 'password', value: 'still-not-a-secret', sensitive: true, autofill: true }],
      }),
    ], 'shared', NOW)
    expect(outline.entries[0]?.hasDescription).toBe(true)
    const json = JSON.stringify(outline)
    expect(json).not.toContain('memo-secret-fixture-8821')
    expect(json).not.toContain('still-not-a-secret')
  })

  it('exports one space at a time, so the personal vault is not handed over with the shared one', () => {
    const outline = buildOutline([entry({ id: 'a', space: 'shared' }), entry({ id: 'b', space: 'personal' })], 'shared', NOW)
    expect(outline.entries.map((item) => item.id)).toEqual(['a'])
  })
})

describe('parseProposal', () => {
  const wrap = (changes: unknown[]) => JSON.stringify({ version: 1, space: 'shared', changes })

  it('accepts the four supported operations', () => {
    const proposal = parseProposal(wrap([
      { op: 'set-url', id: 'a', url: 'https://example.test/login', reason: '301で移転' },
      { op: 'set-tags', id: 'b', tags: [' メール ', 'メール', ''], reason: '分類' },
      { op: 'move', id: 'c', parentId: null, reason: '最上位へ' },
      { op: 'note', id: 'd', reason: '到達不能' },
    ]))
    expect(proposal.changes).toHaveLength(4)
    // Tags are trimmed, de-duplicated and emptied out.
    expect(proposal.changes[1]).toEqual({ op: 'set-tags', id: 'b', tags: ['メール'], reason: '分類' })
  })

  it('refuses an operation it does not know rather than ignoring it', () => {
    expect(() => parseProposal(wrap([{ op: 'delete', id: 'a', reason: '不要' }]))).toThrow(ProposalError)
  })

  it('refuses a URL that is not http(s)', () => {
    expect(() => parseProposal(wrap([{ op: 'set-url', id: 'a', url: 'javascript:alert(1)', reason: 'x' }]))).toThrow(ProposalError)
    expect(() => parseProposal(wrap([{ op: 'set-url', id: 'a', url: 'data:text/html,<b>', reason: 'x' }]))).toThrow(ProposalError)
  })

  it('requires a reason for every change, because a person has to judge it', () => {
    expect(() => parseProposal(wrap([{ op: 'set-url', id: 'a', url: 'https://example.test', reason: '  ' }]))).toThrow(ProposalError)
  })

  it('refuses a file that is not a proposal at all', () => {
    expect(() => parseProposal('nonsense')).toThrow(ProposalError)
    expect(() => parseProposal(JSON.stringify({ version: 9, space: 'shared', changes: [] }))).toThrow(ProposalError)
  })
})

describe('reviewChanges', () => {
  const entries = [
    entry({ id: 'group', kind: 'group', title: 'メール' }),
    entry({ id: 'child', kind: 'group', title: '社内', parentId: 'group' }),
    entry({ id: 'mail', title: 'Gmail', url: 'https://old.example.test', parentId: 'group' }),
  ]

  it('shows before and after so the person is not asked to trust a summary', () => {
    const [item] = reviewChanges(entries, { version: 1, space: 'shared', changes: [{ op: 'set-url', id: 'mail', url: 'https://new.example.test/', reason: '移転' }] })
    expect(item.title).toBe('Gmail')
    expect(item.before).toBe('https://old.example.test')
    expect(item.after).toBe('https://new.example.test/')
    expect(item.problem).toBeNull()
  })

  it('marks a change that names an entry the vault no longer has', () => {
    const [item] = reviewChanges(entries, { version: 1, space: 'shared', changes: [{ op: 'note', id: 'gone', reason: '?' }] })
    expect(item.problem).toBe('この項目は金庫にありません')
  })

  it('refuses a move that would cut a branch loose', () => {
    const [intoItself] = reviewChanges(entries, { version: 1, space: 'shared', changes: [{ op: 'move', id: 'group', parentId: 'group', reason: 'x' }] })
    expect(intoItself.problem).toBe('自分自身の中には入れられません')
    const [intoOwnChild] = reviewChanges(entries, { version: 1, space: 'shared', changes: [{ op: 'move', id: 'group', parentId: 'child', reason: 'x' }] })
    expect(intoOwnChild.problem).toBe('自分の下の階層へは移動できません')
  })

  it('refuses a move into something that is not a folder', () => {
    const [item] = reviewChanges(entries, { version: 1, space: 'shared', changes: [{ op: 'move', id: 'child', parentId: 'mail', reason: 'x' }] })
    expect(item.problem).toBe('移動先がグループではありません')
  })
})

describe('applyChanges', () => {
  const entries = [
    entry({ id: 'group', kind: 'group', title: 'メール' }),
    entry({ id: 'mail', title: 'Gmail', url: 'https://old.example.test' }),
    entry({ id: 'other', title: 'その他', url: 'https://other.example.test' }),
  ]
  const proposal = {
    version: 1 as const, space: 'shared' as const, changes: [
      { op: 'set-url' as const, id: 'mail', url: 'https://new.example.test/', reason: '移転' },
      { op: 'set-tags' as const, id: 'mail', tags: ['メール'], reason: '分類' },
      { op: 'set-url' as const, id: 'other', url: 'https://rejected.example.test/', reason: '移転' },
    ],
  }

  it('writes only what was accepted', () => {
    const items = reviewChanges(entries, proposal)
    const accepted = new Set(items.filter((item) => item.change.id === 'mail').map((item) => item.key))
    const result = applyChanges(entries, items, accepted, NOW)

    const mail = result.entries.find((item) => item.id === 'mail')
    expect(mail?.url).toBe('https://new.example.test/')
    expect(mail?.tags).toEqual(['メール'])
    expect(mail?.updatedAt).toBe(NOW)
    // Not accepted: untouched, timestamp included.
    const other = result.entries.find((item) => item.id === 'other')
    expect(other?.url).toBe('https://other.example.test')
    expect(other?.updatedAt).toBe('2026-01-01T00:00:00.000Z')
    expect(result.applied).toBe(1)
  })

  it('never writes a change that has a problem, even if it was accepted', () => {
    const items = reviewChanges(entries, { version: 1, space: 'shared', changes: [{ op: 'move', id: 'group', parentId: 'group', reason: 'x' }] })
    const result = applyChanges(entries, items, new Set(items.map((item) => item.key)), NOW)
    expect(result.applied).toBe(0)
    expect(result.entries).toBe(entries)
  })

  it('leaves the vault alone when nothing is accepted', () => {
    const items = reviewChanges(entries, proposal)
    expect(applyChanges(entries, items, new Set(), NOW).entries).toBe(entries)
  })

  it('applies a note as no change at all', () => {
    const items = reviewChanges(entries, { version: 1, space: 'shared', changes: [{ op: 'note', id: 'mail', reason: '到達不能' }] })
    expect(applyChanges(entries, items, new Set(items.map((item) => item.key)), NOW).applied).toBe(0)
  })

  it('creates a folder and moves a card into it in one accepted pass', () => {
    const changes = [
      { op: 'create-group' as const, id: 'new:bank', parentId: null, title: '銀行', reason: 'カードと分ける' },
      { op: 'move' as const, id: 'mail', parentId: 'new:bank', reason: '銀行のもの' },
    ]
    const items = reviewChanges(entries, { version: 1, space: 'shared', changes })
    expect(items.every((item) => item.problem === null)).toBe(true)
    const result = applyChanges(entries, items, new Set(items.map((item) => item.key)), NOW)
    const born = result.entries.find((item) => item.title === '銀行')
    expect(born?.kind).toBe('group')
    expect(result.entries.find((item) => item.id === 'mail')?.parentId).toBe(born?.id)
  })

  it('drops a move whose new folder was declined, rather than pointing it at nothing', () => {
    const changes = [
      { op: 'create-group' as const, id: 'new:bank', parentId: null, title: '銀行', reason: 'カードと分ける' },
      { op: 'move' as const, id: 'mail', parentId: 'new:bank', reason: '銀行のもの' },
    ]
    const items = reviewChanges(entries, { version: 1, space: 'shared', changes })
    // The person accepted only the move, not the folder it needs.
    const onlyMove = new Set(items.filter((item) => item.change.op === 'move').map((item) => item.key))
    const result = applyChanges(entries, items, onlyMove, NOW)
    expect(result.entries.find((item) => item.id === 'mail')?.parentId).toBe(null)
    expect(result.entries.some((item) => item.title === '銀行')).toBe(false)
  })

  it('renames, and records where a thing lives and what to remember about it', () => {
    const changes = [
      { op: 'rename' as const, id: 'mail', title: 'Google アカウント', reason: '正式表記' },
      { op: 'set-environment' as const, id: 'mail', environment: 'cloud' as const, reason: 'クラウド' },
      { op: 'set-description' as const, id: 'mail', description: '解約は総務経由', reason: '手順を残す' },
    ]
    const items = reviewChanges(entries, { version: 1, space: 'shared', changes })
    const result = applyChanges(entries, items, new Set(items.map((item) => item.key)), NOW)
    const card = result.entries.find((item) => item.id === 'mail')
    expect(card?.title).toBe('Google アカウント')
    expect(card?.environment).toBe('cloud')
    expect(card?.description).toBe('解約は総務経由')
  })

  it('refuses an invented id outside the new: namespace, and an unknown environment', () => {
    expect(() => parseProposal(JSON.stringify({
      version: 1, space: 'shared',
      changes: [{ op: 'create-group', id: 'mail', parentId: null, title: '銀行', reason: '奪う' }],
    }))).toThrow(ProposalError)
    expect(() => parseProposal(JSON.stringify({
      version: 1, space: 'shared',
      changes: [{ op: 'set-environment', id: 'mail', environment: 'server', reason: '不明な値' }],
    }))).toThrow(ProposalError)
  })
})

describe('names of the places', () => {
  it('uses the same names as the item details', () => {
    const items = reviewChanges([entry({ id: 'a', environment: 'local' })], { version: 1, space: 'shared', changes: [
      { op: 'set-environment', id: 'a', environment: 'customer', reason: '' }, { op: 'set-environment', id: 'a', environment: 'lan', reason: '' }] })
    expect(items.map((item) => [item.before, item.after])).toEqual([
      [environmentLabel('local'), environmentLabel('customer')], [environmentLabel('local'), environmentLabel('lan')]])
  })
})

describe('folders a proposal creates', () => {
  const review = (entries: VaultEntry[], changes: unknown[]) => reviewChanges(entries, parseProposal(JSON.stringify({ version: 1, space: 'shared', changes })))
  const applyAll = (entries: VaultEntry[], changes: unknown[]) => {
    const items = review(entries, changes)
    return applyChanges(entries, items, new Set(items.map((item) => item.key)), NOW)
  }
  const create = (id: string, parentId: string | null) => ({ op: 'create-group', id, parentId, title: id, reason: '整理' })
  const move = (id: string, parentId: string | null) => ({ op: 'move', id, parentId, reason: '整理' })

  it('are plain folders that take nothing from the first item of the vault', () => {
    const first = entry({ id: 'first', archived: true, icon: 'cloud', color: 'red', reprompt: true, fillOnly: true, ownerLabel: '担当',
      createdAt: '2020-01-01T00:00:00.000Z', expiresAt: '2020-01-01', attachments: [{ id: 'a', name: 'a', type: '', size: 1, sha256: 'a'.repeat(64), addedAt: NOW }] })
    const born = applyAll([first], [create('new:a', null)]).entries[1]!
    expect(born).toEqual({ id: born.id, parentId: null, kind: 'group', title: 'new:a', description: '', environment: 'other', ownerLabel: '', url: '',
      fields: [], tags: [], favorite: false, createdAt: NOW, updatedAt: NOW, space: 'shared' })
  })

  it('refuses a move that would close a loop through a new folder', () => {
    const entries = [entry({ id: 'g', kind: 'group' }), entry({ id: 'inside', parentId: 'g' })]
    const items = review(entries, [create('new:a', 'g'), move('g', 'new:a')])
    expect(items.map((item) => item.problem)).toEqual([null, '自分の下の階層へは移動できません'])
    expect(applyAll(entries, [create('new:a', 'g'), move('g', 'new:a')]).entries.find((item) => item.id === 'g')?.parentId).toBeNull()
  })

  it('refuses two moves that are fine alone and form a loop together', () => {
    const entries = [entry({ id: 'a', kind: 'group' }), entry({ id: 'b', kind: 'group' })]
    expect(() => applyAll(entries, [move('a', 'b'), move('b', 'a')])).toThrow('階層が循環しています')
  })

  it('refuses a parent that is not a folder or belongs to the other space', () => {
    const entries = [entry({ id: 'login' }), entry({ id: 'private', kind: 'group', space: 'personal' })]
    expect(review(entries, [create('new:a', 'login'), create('new:b', 'private')]).map((item) => item.problem))
      .toEqual(['移動先がグループではありません', '移動先が別の金庫です'])
  })

  it('finds a parent that the same proposal creates later', () => {
    const { entries } = applyAll([], [create('new:child', 'new:parent'), create('new:parent', null)])
    const parent = entries.find((item) => item.title === 'new:parent')!
    expect(entries.find((item) => item.title === 'new:child')?.parentId).toBe(parent.id)
  })

  it('leaves out a folder whose own parent was declined, and refuses new folders that contain each other', () => {
    const items = review([], [create('new:child', 'new:parent'), create('new:parent', null)])
    expect(applyChanges([], items, new Set([items[0]!.key]), NOW)).toEqual({ entries: [], applied: 0 })
    expect(review([], [create('new:x', 'new:y'), create('new:y', 'new:x')]).every((item) => item.problem === '階層が循環しています')).toBe(true)
  })
})
