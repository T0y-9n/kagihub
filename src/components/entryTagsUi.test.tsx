import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, test } from 'vitest'
import { draftToEntry } from '../features/vault/entryDraft'
import type { EntryDraft, VaultEntry } from '../features/vault/types'
import { DetailPane } from './DetailPane'
import { EntryList } from './EntryList'

function entry(): VaultEntry {
  const draft: EntryDraft = {
    parentId: null,
    kind: 'login',
    title: '業務用',
    url: '',
    username: crypto.randomUUID(),
    password: crypto.randomUUID(),
    description: '',
    environment: 'other',
    ownerLabel: '',
    tags: ' 仕事, 重要 ',
    favorite: false,
    space: 'personal',
  }
  return draftToEntry(draft)
}

describe('tag controls', () => {
  test('shows the tag list with counts beside the entry sorting control', () => {
    const saved = entry()
    let selectedTag: string | null = null
    let managerOpened = false
    const html = renderToStaticMarkup(<EntryList entries={[saved]} allEntries={[saved]} selectedId={null}
      search="" heading="一番上" sort="title" tags={[{ label: '仕事', count: 2 }, { label: '重要', count: 1 }]}
      selectedTag={selectedTag} onTagChange={(tag) => { selectedTag = tag }} onManageTags={() => { managerOpened = true }} onSortChange={() => undefined}
      onSelect={() => undefined} onCreate={() => undefined} />)

    expect(html).toContain('>タグ：<')
    expect(html).toContain('<option value="" selected="">すべて</option>')
    expect(html).toContain('<option value="仕事">仕事（2）</option>')
    expect(html).toContain('<option value="重要">重要（1）</option>')
    expect(html).toContain('タグを整理…')
    expect(managerOpened).toBe(false)
  })

  test('shows each detail tag as a button that selects that tag', () => {
    const saved = entry()
    const html = renderToStaticMarkup(<DetailPane entry={saved} allEntries={[saved]} mode="advanced"
      onTagSelect={() => undefined} onEdit={() => undefined} onDelete={() => undefined} />)

    expect(html).toContain('<button type="button" class="detail-tag" aria-label="タグ「仕事」で一覧を絞り込む">仕事</button>')
    expect(html).toContain('<button type="button" class="detail-tag" aria-label="タグ「重要」で一覧を絞り込む">重要</button>')
  })

  test('hides the tag control while the space has no tags', () => {
    const saved = entry()
    const html = renderToStaticMarkup(<EntryList entries={[saved]} allEntries={[saved]} selectedId={null}
      search="" heading="一番上" sort="title" tags={[]} selectedTag={null} onTagChange={() => undefined}
      onSortChange={() => undefined} onSelect={() => undefined} onCreate={() => undefined} />)

    expect(html).not.toContain('タグで絞り込む')
    expect(html).toContain('並べ替え')
  })
})
