import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { draftToEntry } from '../features/vault/entryDraft'
import { EntryList } from './EntryList'

function getByRole(markup: string, role: 'button' | 'toolbar' | 'status', name: string): string {
  const pattern = role === 'button'
    ? /<button\b[^>]*>[\s\S]*?<\/button>/g
    : new RegExp(`<[^>]+role="${role}"[^>]*>[\\s\\S]*?<\\/[^>]+>`, 'g')
  const matches = [...markup.matchAll(pattern)].map(match => match[0]!).filter(element => {
    const label = element.match(/aria-label="([^"]+)"/)?.[1]
    const text = element.replace(/<[^>]+>/g, '')
    return (label ?? text).includes(name)
  })
  if (matches.length !== 1) throw new Error(`${role}「${name}」は ${matches.length} 件です`)
  return matches[0]!
}

const password = ''
const common = { description: '', environment: 'other' as const, ownerLabel: '', tags: '', favorite: false, space: 'personal' as const }
const first = draftToEntry({ ...common, kind: 'login', title: '第一項目', url: 'https://first.test/', username: '利用者一', password, parentId: null })
const second = draftToEntry({ ...common, kind: 'login', title: '第二項目', url: 'https://second.test/', username: '利用者二', password, parentId: null })

it('names rows with only the title and URL and exposes the temporary bulk toolbar by role', () => {
  const markup = renderToStaticMarkup(<EntryList entries={[first, second]} allEntries={[first, second]} selectedId={first.id}
    selectedIds={new Set([first.id, second.id])} search="" heading="個人" sort="title" tags={[]} selectedTag={null} onTagChange={() => undefined} onSortChange={() => undefined}
    onSelect={() => undefined} onCreate={() => undefined} onClearSelection={() => undefined} />)

  expect(getByRole(markup, 'toolbar', '2件の選択操作')).toBeTruthy()
  expect(getByRole(markup, 'status', '2件を選択中')).toBeTruthy()
  expect(() => getByRole(markup, 'button', 'まとめて操作')).toThrow()
  expect(getByRole(markup, 'button', '選択を外す')).toBeTruthy()
  const row = getByRole(markup, 'button', '第一項目 https://first.test/')
  expect(row).toContain('aria-pressed="true"')
  expect(row).not.toContain('aria-label="利用者一"')
})

it('describes the most urgent expiry of a row, and still no login ID', () => {
  const expired = { ...first, expiresAt: '2020-01-31' }
  const markup = renderToStaticMarkup(<EntryList entries={[expired, second]} allEntries={[expired, second]} selectedId={null}
    search="" heading="個人" sort="title" tags={[]} selectedTag={null} onTagChange={() => undefined} onSortChange={() => undefined}
    onSelect={() => undefined} onCreate={() => undefined} />)
  const description = getByRole(markup, 'button', '第一項目 https://first.test/').match(/aria-description="([^"]*)"/)?.[1]
  expect(description).toContain('期限切れ')
  expect(description).not.toContain('利用者一')
  expect(getByRole(markup, 'button', '第二項目 https://second.test/')).not.toContain('aria-description')
})
