import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { ENTRY_COLORS } from '../features/vault/entryColor'
import { buildTagTree } from '../features/vault/tagTree'
import type { VaultEntry } from '../features/vault/types'
import { DetailPane } from './DetailPane'
import { EntryList } from './EntryList'
import { TagManagerDialog } from './TagManagerDialog'
import { TreePane } from './TreePane'

const at = '2026-12-02T06:00:00.000Z'

function item(id: string, tags: string[]): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title: id, url: '', urlRules: [], fields: [], tags, favorite: false,
    description: '', environment: 'other', ownerLabel: '', createdAt: at, updatedAt: at, space: 'personal',
  }
}

const entries = [item('a', ['仕事/顧客', '仕事/社内']), item('b', ['仕事/顧客/A社']), item('c', ['個人'])]
const tagTree = buildTagTree(entries)
const hexOf = (tag: string) => tag === '仕事' ? '#E5484D' : undefined

async function refuseUnexpectedChange(): Promise<void> {
  throw new Error('描画中にタグを変更してはいけません。')
}

function refuseUnexpected(): void {
  throw new Error('描画中に操作してはいけません。')
}

function tag(markup: string, label: string): string {
  const found = [...markup.matchAll(/<(button|select)\b[^>]*>/g)].map(match => match[0]).find(open => open.includes(`aria-label="${label}"`))
  if (!found) throw new Error(`${label} was not found`)
  return found
}

describe('tag tree in the sidebar', () => {
  it('lists the top tags under the service tree with counts and a small color mark, children folded', () => {
    const html = renderToStaticMarkup(<TreePane tree={[]} selectedId={null} space="personal" onSelect={refuseUnexpected}
      onCreate={refuseUnexpected} tagTree={tagTree} selectedTag={null} tagColor={hexOf} onTagSelect={refuseUnexpected} />)

    expect(html).toContain('aria-label="タグ"')
    expect(tag(html, 'タグ「仕事」で絞り込む')).toContain('aria-pressed="false"')
    expect(tag(html, 'タグ「仕事」の下を開く')).toContain('aria-expanded="false"')
    expect(html).toContain('class="tag-color-dot" aria-hidden="true" style="background:#E5484D"')
    expect(html).toContain('>2<')
    expect(html).not.toContain('タグ「仕事/顧客」で絞り込む')
    expect(html).not.toContain('タグ「個人」の下を開く')
  })

  it('opens the parents of the chosen tag so the chosen child is visible and marked', () => {
    const html = renderToStaticMarkup(<TreePane tree={[]} selectedId={null} space="personal" onSelect={refuseUnexpected}
      onCreate={refuseUnexpected} tagTree={tagTree} selectedTag="仕事/顧客/A社" tagColor={hexOf} onTagSelect={refuseUnexpected} />)

    expect(tag(html, 'タグ「仕事」の下を閉じる')).toContain('aria-expanded="true"')
    expect(tag(html, 'タグ「仕事/顧客/A社」で絞り込む')).toContain('aria-pressed="true"')
    expect(html).toContain('タグ「仕事/社内」で絞り込む')
  })

  it('shows no tag section while the space has no tags', () => {
    const html = renderToStaticMarkup(<TreePane tree={[]} selectedId={null} space="personal" onSelect={refuseUnexpected}
      onCreate={refuseUnexpected} tagTree={[]} selectedTag={null} onTagSelect={refuseUnexpected} />)
    expect(html).not.toContain('aria-label="タグ"')
  })
})

describe('nested tags in the list filter and the detail', () => {
  it('offers a parent that exists only as a prefix in the list filter, with the count of everything under it', () => {
    const html = renderToStaticMarkup(<EntryList entries={entries} allEntries={entries} selectedId={null} search="" heading="一番上"
      sort="title" tags={[]} tagTree={tagTree} selectedTag="仕事" onTagChange={refuseUnexpected} onSortChange={refuseUnexpected}
      onSelect={refuseUnexpected} />)

    expect(html).toContain('<option value="仕事" selected="">仕事（2）</option>')
    expect(html).toContain('<option value="仕事/顧客">仕事/顧客（2）</option>')
  })

  it('puts the tag color as a small mark on the detail tag button', () => {
    const html = renderToStaticMarkup(<DetailPane entry={item('d', ['仕事', '個人'])} allEntries={[]} mode="advanced"
      tagColor={hexOf} onTagSelect={refuseUnexpected} onEdit={refuseUnexpected} onDelete={refuseUnexpected} />)

    expect(html).toContain('aria-label="タグ「仕事」で一覧を絞り込む"><span class="tag-color-dot" aria-hidden="true" style="background:#E5484D"></span>仕事</button>')
    expect(html).toContain('aria-label="タグ「個人」で一覧を絞り込む">個人</button>')
  })
})

describe('tag colors and nesting in the tag manager', () => {
  const tags = [{ label: '仕事/顧客', count: 2 }, { label: '仕事/社内', count: 1 }, { label: '個人', count: 1 }]

  it('offers the item color palette for each tag, including a parent known only by its children', () => {
    const html = renderToStaticMarkup(<TagManagerDialog tags={tags} canEdit tagColor={(label) => label === '仕事/顧客' ? 'green' : undefined}
      onColor={refuseUnexpectedChange} onRename={refuseUnexpectedChange} onRemove={refuseUnexpectedChange} onClose={refuseUnexpected} />)

    const select = html.match(/<select[^>]*aria-label="タグ「仕事\/顧客」の色"[^>]*>[\s\S]*?<\/select>/)?.[0]
    expect(select).toBeDefined()
    expect(select).toContain('<option value="">色なし</option>')
    for (const color of ENTRY_COLORS) expect(select).toContain(`>${color.label}</option>`)
    expect(select).toContain('<option value="green" selected="">緑</option>')
    expect(tag(html, 'タグ「仕事」の色')).toBeDefined()
    expect(html).toContain('下のタグ 2個')
    expect(tag(html, 'タグ「仕事」を外す')).toContain('disabled=""')
    expect(tag(html, 'タグ「仕事」の名前を変える')).not.toContain('disabled=""')
  })

  it('lets a member without write permission still choose colors, which are their own', () => {
    const html = renderToStaticMarkup(<TagManagerDialog tags={tags} canEdit={false} tagColor={() => undefined}
      onColor={refuseUnexpectedChange} onRename={refuseUnexpectedChange} onRemove={refuseUnexpectedChange} onClose={refuseUnexpected} />)

    expect(tag(html, 'タグ「個人」の色')).not.toContain('disabled')
    expect(tag(html, 'タグ「個人」の名前を変える')).toContain('disabled=""')
  })
})
