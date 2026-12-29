import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { SAVED_SEARCH_LIMIT, type SavedSearch } from '../features/vault/savedSearches'
import { SavedSearchMenu, SavedSearchPanel } from './SavedSearchMenu'

const noop = () => undefined

function list(count: number): SavedSearch[] {
  return Array.from({ length: count }, (_, index) => ({ id: `s-${index}`, name: `検索${index}`, query: `tag:t${index}` }))
}

function panel(searches: SavedSearch[], query: string, organizing = false): string {
  return renderToStaticMarkup(<SavedSearchPanel searches={searches} query={query} organizing={organizing}
    onApply={noop} onSave={noop} onRename={noop} onRemove={noop} onMove={noop} onToggleOrganize={noop} />)
}

function button(markup: string, label: string): string {
  const found = [...markup.matchAll(/<button\b[^>]*>[\s\S]*?<\/button>/g)].map(match => match[0])
    .find(tag => tag.includes(`aria-label="${label}"`) || tag.replace(/<[^>]+>/g, '').trim() === label)
  if (!found) throw new Error(`button ${label} was not found`)
  return found
}

describe('saved search menu', () => {
  it('is one small closed button beside the search box until opened', () => {
    const markup = renderToStaticMarkup(<SavedSearchMenu query="tag:銀行" onApply={noop}
      store={{ read: async () => [], save: async next => next }} />)
    const toggle = button(markup, '保存した検索')

    expect(toggle).toContain('aria-expanded="false"')
    expect(toggle).toContain('aria-haspopup="dialog"')
    expect(markup).not.toContain('今の検索を保存')
  })

  it('lists each saved search as one button that applies it and offers saving the current query', () => {
    const markup = panel([{ id: 'a', name: '弱い銀行', query: 'tag:銀行 -color:赤 is:weak' }], 'is:favorite')

    expect(button(markup, '保存した検索「弱い銀行」を使う')).toContain('title="tag:銀行 -color:赤 is:weak"')
    expect(button(markup, '今の検索を保存')).not.toContain('disabled')
    expect(markup).toContain('aria-label="保存する名前"')
    expect(markup).not.toContain('上へ')
  })

  it('cannot save an empty query or a twenty-first search', () => {
    expect(button(panel([], '  '), '今の検索を保存')).toContain('disabled')
    const full = panel(list(SAVED_SEARCH_LIMIT), 'tag:new')
    expect(button(full, '今の検索を保存')).toContain('disabled')
    expect(full).toContain('20 件まで')
  })

  it('organizes with rename, delete and up/down where the ends cannot move further', () => {
    const markup = panel(list(3), 'tag:x', true)

    expect(markup).toContain('aria-label="「検索1」の名前"')
    expect(button(markup, '「検索0」を上へ')).toContain('disabled')
    expect(button(markup, '「検索0」を下へ')).not.toContain('disabled')
    expect(button(markup, '「検索2」を下へ')).toContain('disabled')
    expect(button(markup, '「検索1」を削除')).toBeTruthy()
  })

  it('is placed inside the top search box and stores the list in the personal document', () => {
    const app = readFileSync(join(process.cwd(), 'src/App.tsx'), 'utf8')
    const searchBox = app.slice(app.indexOf('<div className="global-search">'), app.indexOf('<div className="topbar-actions">'))

    expect(searchBox).toContain('<SavedSearchMenu')
    expect(app).toMatch(/readLocalSavedSearches\(/)
    expect(app).toMatch(/saveLocalSavedSearches\(/)
  })

  // The bookmark and help buttons are 44px touch targets around a 16px icon; without centring the icon
  // sat in the target's top-left corner and floated above the search text.
  it('centres the icon inside every button of the top search box', () => {
    const css = readFileSync(join(process.cwd(), 'src/App.css'), 'utf8')
    const rules = [...css.matchAll(/\.global-search button\s*\{([^}]*)\}/gu)].map(match => match[1])

    expect(rules.some(rule => /place-items:\s*center/u.test(rule))).toBe(true)
  })

  // The last 44px target ends at the box edge, so the help icon sits as far from the right edge (22px)
  // as the search icon does from the left (padding + half its width, about 21px).
  it('lets the last button reach the right edge of the top search box', () => {
    const css = readFileSync(join(process.cwd(), 'src/App.css'), 'utf8')
    const rules = [...css.matchAll(/\.global-search\s*\{([^}]*)\}/gu)].map(match => match[1])

    expect(rules.some(rule => /padding-inline-end:\s*0\s*;/u.test(rule))).toBe(true)
  })
})
