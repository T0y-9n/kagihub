import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { BulkQuickActions } from './BulkQuickActions'

function getByRole(markup: string, role: 'button' | 'status', name: string): string {
  const pattern = role === 'button'
    ? /<button\b[^>]*>[\s\S]*?<\/button>/g
    : /<[^>]+role="status"[^>]*>[\s\S]*?<\/[^>]+>/g
  const matches = [...markup.matchAll(pattern)].map(match => match[0]!).filter(element => {
    const label = element.match(/aria-label="([^"]+)"/)?.[1]
    const text = element.replace(/<[^>]+>/g, '')
    return (label ?? text).includes(name)
  })
  if (matches.length !== 1) throw new Error(`${role}「${name}」は ${matches.length} 件です`)
  return matches[0]!
}

it('shows the selected-entry operations in the visible quick actions with unique accessible names', () => {
  const markup = renderToStaticMarkup(<BulkQuickActions count={2} groups={[{ id: 'group', title: '移動先' }]} tags={['確認中']}
    onMove={async () => undefined} onAddTag={async () => undefined} onRemoveTag={async () => undefined}
    onFavorite={async () => undefined} onArchive={async () => undefined} onDelete={async () => undefined} onClear={() => undefined} />)

  expect(getByRole(markup, 'status', '2件を選択中')).toBeTruthy()
  for (const name of ['2件をグループへ移す', '2件にタグを追加', '2件からタグを外す', '2件をお気に入りにする', '2件をお気に入りから外す', '2件を削除']) {
    expect(getByRole(markup, 'button', name)).toBeTruthy()
  }
})

it('offers archiving in the live list and restoring in the archive list', () => {
  const props = {
    count: 2, groups: [], tags: [], onMove: async () => undefined, onAddTag: async () => undefined, onRemoveTag: async () => undefined,
    onFavorite: async () => undefined, onArchive: async () => undefined, onDelete: async () => undefined, onClear: () => undefined,
  }
  expect(getByRole(renderToStaticMarkup(<BulkQuickActions {...props} archiveView={false} />), 'button', '2件をアーカイブへ移す')).toBeTruthy()
  expect(getByRole(renderToStaticMarkup(<BulkQuickActions {...props} archiveView />), 'button', '2件をアーカイブから戻す')).toBeTruthy()
})
