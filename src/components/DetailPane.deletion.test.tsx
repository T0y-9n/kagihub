import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { DetailPane } from './DetailPane'
import { beginSiteRotation } from '../features/vault/siteRotation'
import type { VaultEntry } from '../features/vault/types'

function row(kind: VaultEntry['kind'], parentId: string | null): VaultEntry {
  return { id: crypto.randomUUID(), kind, parentId, title: '試験項目', url: 'https://rotation.test',
    description: '', ownerLabel: '', environment: 'local', space: 'personal', tags: [], favorite: false,
    updatedAt: new Date().toISOString(), fields: kind === 'group' ? [] : [{ id: 'pw', label: 'パスワード',
      purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true }] }
}
const root = row('group', null), folder = row('group', root.id)
const item = beginSiteRotation(row('login', folder.id), 'password')
const separate = row('group', null)
const rows = [root, folder, item, separate]
it('項目だけにアーカイブと復元の操作を出す', () => {
  const active = row('login', null)
  const archived = renderToStaticMarkup(<DetailPane entry={{ ...active, archived: true }} allEntries={[active]} mode="simple"
    onEdit={() => {}} onDelete={() => {}} onArchive={() => {}} />)
  const current = renderToStaticMarkup(<DetailPane entry={active} allEntries={[active]} mode="simple"
    onEdit={() => {}} onDelete={() => {}} onArchive={() => {}} />)
  const group = renderToStaticMarkup(<DetailPane entry={row('group', null)} allEntries={[]} mode="simple"
    onEdit={() => {}} onDelete={() => {}} onArchive={() => {}} />)
  expect(archived).toContain('アーカイブから戻す')
  expect(current).toContain('アーカイブする')
  expect(group).not.toContain('アーカイブする')
})

for (const [name, target, expected] of [['保留した本人', item, true], ['親', folder, true], ['祖先', root, true], ['別のグループ', separate, false]] as const) {
  it(name + 'の削除ボタンに削除可否を反映する', () => {
    const rendered = renderToStaticMarkup(<DetailPane entry={target} allEntries={rows} mode="simple"
      onEdit={() => {}} onDelete={() => {}} />)
    const button = rendered.match(/<button[^>]+class="danger-quiet"[^>]*>/u)?.[0]
    expect(button).toBeDefined()
    expect(button!.includes('disabled')).toBe(expected)
  })
}

it('フォルダーにも履歴と復元の操作を出す', () => {
  const folder = row('group', null)
  const rendered = renderToStaticMarkup(<DetailPane entry={folder} allEntries={[folder]} mode="simple"
    onEdit={() => {}} onDelete={() => {}} onHistory={() => {}} />)
  expect(rendered).toContain('履歴・復元')
})
