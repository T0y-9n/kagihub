import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { draftToEntry } from '../features/vault/entryDraft'
import { entryColorDefinition } from '../features/vault/entryColor'
import { DetailPane } from './DetailPane'
import { EntryDialog } from './EntryDialog'
import { EntryList } from './EntryList'

const common = { description: '', environment: 'other' as const, ownerLabel: '', tags: '', favorite: false, space: 'personal' as const, password: '' }
const red = draftToEntry({ ...common, kind: 'login', title: '赤い項目', url: 'https://red.test/', username: 'red-user', parentId: null, color: 'red' })
const plain = draftToEntry({ ...common, kind: 'login', title: '色なしの項目', url: 'https://plain.test/', username: 'plain-user', parentId: null })

function rowOf(markup: string, title: string): string {
  const rows = [...markup.matchAll(/<button\b[^>]*class="entry-card[^"]*"[^>]*>[\s\S]*?<\/button>/g)].map(match => match[0])
  const found = rows.filter(row => row.includes(`>${title}<`))
  if (found.length !== 1) throw new Error(`「${title}」の行は ${found.length} 件です`)
  return found[0]!
}

it('draws a thin color bar on a colored row only, without painting the row', () => {
  const markup = renderToStaticMarkup(<EntryList entries={[red, plain]} allEntries={[red, plain]} selectedId={null}
    search="" heading="個人" sort="title" tags={[]} selectedTag={null} onTagChange={() => undefined} onSortChange={() => undefined}
    onSelect={() => undefined} onCreate={() => undefined} onClearSelection={() => undefined} />)

  const redRow = rowOf(markup, '赤い項目')
  expect(redRow).toMatch(/<span class="entry-color-bar" aria-hidden="true" style="background(?:-color)?:\s*#E5484D"/iu)
  expect(redRow).toMatch(/^<button\b[^>]*class="entry-card ?"/u)
  expect(redRow.match(/^<button\b[^>]*>/u)![0]).not.toContain('style=')
  expect(rowOf(markup, '色なしの項目')).not.toContain('entry-color-bar')
})

it('offers the palette and "none" in the edit dialog with the saved color chosen', () => {
  const html = renderToStaticMarkup(<EntryDialog entry={red} parentId={null} allEntries={[red]}
    currentSpace="personal" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
  const picker = html.match(/<fieldset\b[^>]*aria-label="項目の色"[^>]*>[\s\S]*?<\/fieldset>/u)?.[0]
  expect(picker).toBeDefined()
  expect(picker!.match(/type="radio"/gu)).toHaveLength(9)
  // React writes `checked` before or after `value` depending on the version: look at each input on its own.
  const inputs = [...picker!.matchAll(/<input\b[^>]*name="entry-color"[^>]*\/?>/gu)].map(match => match[0])
  expect(inputs.filter(input => input.includes('checked=""')).map(input => input.match(/value="([^"]*)"/u)?.[1])).toEqual(['red'])
  expect(picker).toMatch(/aria-label="色なし"/u)
  expect(picker).toMatch(/aria-label="赤"/u)

  const folder = renderToStaticMarkup(<EntryDialog entry={{ ...red, kind: 'group' }} parentId={null} allEntries={[red]}
    currentSpace="personal" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
  expect(folder).not.toContain('aria-label="項目の色"')
})

it('shows the color name small in the detail pane', () => {
  const html = renderToStaticMarkup(<DetailPane entry={red} allEntries={[red]} mode="simple" onEdit={() => {}} onDelete={() => {}} />)
  expect(html).toMatch(new RegExp(`class="entry-color-chip"[^>]*>[\\s\\S]*?${entryColorDefinition('red')!.label}`, 'u'))
  const none = renderToStaticMarkup(<DetailPane entry={plain} allEntries={[plain]} mode="simple" onEdit={() => {}} onDelete={() => {}} />)
  expect(none).not.toContain('entry-color-chip')
})
