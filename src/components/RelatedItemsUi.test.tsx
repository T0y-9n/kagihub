import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import type { VaultEntry } from '../features/vault/types'
import { DetailPane } from './DetailPane'
import { EntryDialog } from './EntryDialog'

function entry(id: string, title: string, space: VaultEntry['space'], url = ''): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title, url, description: '', environment: 'other', ownerLabel: '',
    fields: [], tags: [], favorite: false, updatedAt: '2026-12-02T01:00:00.000Z', space,
  }
}

function accessibleName(element: string): string {
  const label = element.match(/aria-label="([^"]+)"/u)?.[1]
  return label ?? element.replace(/<[^>]+>/gu, '').replace(/\s+/gu, ' ').trim()
}

function getByRole(markup: string, role: 'button' | 'textbox', name: string): string {
  const tag = role === 'button' ? 'button' : 'input'
  const pattern = role === 'button' ? /<button\b[^>]*>[\s\S]*?<\/button>/gu : /<input\b[^>]*>/gu
  const found = [...markup.matchAll(pattern)].map((match) => match[0]!).find((element) =>
    element.startsWith(`<${tag}`) && accessibleName(element) === name)
  if (!found) throw new Error(`${role}「${name}」がありません。`)
  return found
}

function refuseUnexpectedAction(): never {
  throw new Error('描画中に操作が実行されました。')
}

describe('related items editor', () => {
  it('names the title-and-URL search and every selected-item remove button by role', () => {
    const target = entry('admin', '管理画面', 'personal', 'https://admin.example.test')
    const source = { ...entry('server', '運用サーバー', 'personal'), relatedIds: [target.id] }
    const markup = renderToStaticMarkup(<EntryDialog entry={source} parentId={null} allEntries={[source, target]}
      currentSpace="personal" mode="simple" canEditRelated onSave={refuseUnexpectedAction} onClose={refuseUnexpectedAction} />)

    expect(getByRole(markup, 'textbox', '関連する項目を名前またはURLで検索')).toContain('type="search"')
    expect(getByRole(markup, 'button', '管理画面を関連する項目から外す（選択済み1件目）')).toBeTruthy()
    expect(markup).toContain('https://admin.example.test')
  })

  it('shows shared links as read-only when the existing shared permission check refuses editing', () => {
    const target = entry('admin', '管理画面', 'shared')
    const source = { ...entry('server', '運用サーバー', 'shared'), relatedIds: [target.id] }
    const markup = renderToStaticMarkup(<EntryDialog entry={source} parentId={null} allEntries={[source, target]}
      currentSpace="shared" mode="simple" canEditRelated={false} onSave={refuseUnexpectedAction} onClose={refuseUnexpectedAction} />)

    expect(markup).toContain('共有の項目を編集できる人だけ変更できます')
    expect(markup).not.toContain('aria-label="関連する項目を名前またはURLで検索"')
  })
})

describe('related items detail', () => {
  it('shows outgoing, incoming, archived and deleted targets without exposing ids in accessible names', () => {
    const active = entry('admin', '管理画面', 'personal', 'https://admin.example.test')
    const archived = { ...entry('old-admin', '旧管理画面', 'personal'), archived: true }
    const source = { ...entry('server', '運用サーバー', 'personal'), relatedIds: [active.id, archived.id, 'deleted-target'] }
    const incoming = { ...entry('runbook', '運用手順', 'personal'), relatedIds: [source.id] }
    const markup = renderToStaticMarkup(<DetailPane entry={source} allEntries={[source, active, archived, incoming]} mode="simple"
      onOpenRelated={refuseUnexpectedAction} onRemoveRelated={refuseUnexpectedAction}
      onEdit={refuseUnexpectedAction} onDelete={refuseUnexpectedAction} />)

    expect(getByRole(markup, 'button', '管理画面を開く（関連する項目1件目）')).toBeTruthy()
    expect(getByRole(markup, 'button', '旧管理画面を開く（関連する項目2件目）')).toBeTruthy()
    expect(markup).toContain('アーカイブ')
    expect(markup).toContain('削除された項目')
    expect(getByRole(markup, 'button', '削除された項目を関連から外す（関連する項目3件目）')).toBeTruthy()
    expect(markup).toContain('この項目から参照されています')
    expect(getByRole(markup, 'button', '運用手順を開く（参照元1件目）')).toBeTruthy()
    expect(markup).not.toContain('aria-label="admin"')
    expect(markup).not.toContain('aria-label="deleted-target"')
  })

  it('shows an archived related item as archived when the pane gets only live items for its other checks', () => {
    // App passes live items (archive excluded) to the pane for security checks and paths;
    // the related list must still see archived items, or they read as deleted.
    const archived = { ...entry('old-admin', '旧管理画面', 'personal'), archived: true }
    const source = { ...entry('server', '運用サーバー', 'personal'), relatedIds: [archived.id] }
    const markup = renderToStaticMarkup(<DetailPane entry={source} allEntries={[source]} relatedEntries={[source, archived]} mode="simple"
      onOpenRelated={refuseUnexpectedAction} onRemoveRelated={refuseUnexpectedAction}
      onEdit={refuseUnexpectedAction} onDelete={refuseUnexpectedAction} />)

    expect(getByRole(markup, 'button', '旧管理画面を開く（関連する項目1件目）')).toBeTruthy()
    expect(markup).not.toContain('削除された項目')
  })
})
