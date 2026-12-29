import { describe, expect, it } from 'vitest'
import { planEntrySave } from './entryDraft'
import * as relatedItems from './relatedItems'
import { relatedItemCandidates, relatedItemsFor } from './relatedItems'
import type { EntryDraft, VaultEntry } from './types'

const PASSWORD_KEY = 'password' as const

function entry(id: string, title: string, space: VaultEntry['space'], url = ''): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title, url, description: '', environment: 'other', ownerLabel: '',
    fields: [], tags: [], favorite: false, updatedAt: '2026-12-02T01:00:00.000Z', space,
  }
}

function editDraft(source: VaultEntry, relatedIds: string[]): EntryDraft {
  return {
    id: source.id, parentId: source.parentId, kind: source.kind, title: source.title, url: source.url,
    username: '', [PASSWORD_KEY]: '', description: source.description, environment: source.environment,
    ownerLabel: source.ownerLabel, tags: source.tags.join(','), favorite: source.favorite, space: source.space,
    relatedIds,
  }
}

describe('related item saves', () => {
  it('adds and removes a same-space related item through the real entry save planner', () => {
    const source = entry('server', '運用サーバー', 'personal')
    const target = entry('admin', '管理画面', 'personal', 'https://admin.example.test')

    const linked = planEntrySave([source, target], editDraft(source, [target.id]), source.space)
    expect(linked.status).toBe('ready')
    if (linked.status !== 'ready') return
    expect(linked.saved.relatedIds).toEqual([target.id])

    const unlinked = planEntrySave(linked.entries, editDraft(linked.saved, []), source.space)
    expect(unlinked.status).toBe('ready')
    if (unlinked.status !== 'ready') return
    expect(unlinked.saved.relatedIds).toEqual([])
  })

  it('rejects self, another space, a missing id and duplicate ids', () => {
    const source = entry('server', '運用サーバー', 'personal')
    const sameSpace = entry('admin', '管理画面', 'personal')
    const incoming = { ...entry('runbook', '運用手順', 'personal'), relatedIds: [source.id] }
    const otherSpace = entry('shared-admin', '共有の管理画面', 'shared')
    const result = planEntrySave([source, sameSpace, incoming, otherSpace],
      editDraft(source, [source.id, otherSpace.id, 'missing', incoming.id, sameSpace.id, sameSpace.id]), source.space)

    expect(result.status).toBe('ready')
    if (result.status !== 'ready') return
    expect(result.saved.relatedIds).toEqual([sameSpace.id])
  })

  it('drops a previously stored cross-space id when an authorized editor saves', () => {
    const otherSpace = entry('shared-admin', '共有の管理画面', 'shared')
    const source = { ...entry('server', '運用サーバー', 'personal'), relatedIds: [otherSpace.id] }
    const result = planEntrySave([source, otherSpace], editDraft(source, [otherSpace.id]), source.space)

    expect(result.status).toBe('ready')
    if (result.status !== 'ready') return
    expect(result.saved.relatedIds).toEqual([])
  })

  it('preserves the stored links when a shared member is not allowed to change them', () => {
    const target = entry('admin', '管理画面', 'shared')
    const source = { ...entry('server', '運用サーバー', 'shared'), relatedIds: [target.id] }
    const result = planEntrySave([source, target], editDraft(source, []), source.space, false)

    expect(result.status).toBe('ready')
    if (result.status !== 'ready') return
    expect(result.saved.relatedIds).toEqual([target.id])
  })

  it('does not carry links into another space when link editing is not allowed', () => {
    const target = entry('admin', '管理画面', 'personal')
    const source = { ...entry('server', '運用サーバー', 'personal'), relatedIds: [target.id] }
    const moved = { ...editDraft(source, [target.id]), space: 'shared' as const }
    const result = planEntrySave([source, target], moved, source.space, false)

    expect(result.status).toBe('ready')
    if (result.status !== 'ready') return
    expect(result.saved.relatedIds).toEqual([])
  })
})

it('searches related candidates by title and URL while excluding unavailable choices', () => {
  const candidates = relatedItemCandidates([
    entry('server', '運用サーバー', 'personal'),
    entry('admin', '管理画面', 'personal', 'https://admin.example.test'),
    entry('docs', '手順書', 'personal', 'https://docs.example.test'),
    { ...entry('runbook', '運用手順', 'personal', 'https://admin.example.test/help'), relatedIds: ['server'] },
    entry('shared-admin', '共有管理', 'shared', 'https://admin.shared.example.test'),
  ], { id: 'server', space: 'personal', relatedIds: ['docs'] }, 'ADMIN.EXAMPLE')
  expect(candidates.map((item) => item.id)).toEqual(['admin'])
})

describe('relatedItemsFor archive state', () => {
  it('marks a related item moved to the archive list as archived, so the detail does not show it as a live item', () => {
    const archived = { ...entry('old-admin', '旧管理画面', 'personal'), archived: true }
    const source = { ...entry('server', '運用サーバー', 'personal'), relatedIds: [archived.id] }
    const incoming = { ...entry('runbook', '手順書', 'personal'), archived: true, relatedIds: [source.id] }
    const groups = relatedItemsFor([source, archived, incoming], source)
    expect(groups.outgoing.map(item => item.state)).toEqual(['archived'])
    expect(groups.incoming.map(item => item.state)).toEqual(['archived'])
  })
})

describe('relatedItemOpenView', () => {
  type OpenView = (entries: readonly VaultEntry[], space: string, id: string) => { archiveView: boolean } | null
  const openView = () => (relatedItems as Record<string, unknown>).relatedItemOpenView as OpenView

  it('switches to the archive list when the related item is archived, so pressing it is not silently ignored', () => {
    const archived = { ...entry('old-admin', '旧管理画面', 'personal'), archived: true }
    const live = entry('server', '運用サーバー', 'personal')
    expect(openView()([live, archived], 'personal', archived.id)).toEqual({ archiveView: true })
    expect(openView()([live, archived], 'personal', live.id)).toEqual({ archiveView: false })
  })

  it('does not open an item that is missing or in another space', () => {
    const other = entry('team', '共有の項目', 'shared')
    expect(openView()([other], 'personal', other.id)).toBeNull()
    expect(openView()([other], 'personal', 'gone')).toBeNull()
  })
})
