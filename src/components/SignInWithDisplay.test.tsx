import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { draftToEntry } from '../features/vault/entryDraft'
import { DetailPane } from './DetailPane'
import { EntryList } from './EntryList'

const common = { description: '', environment: 'other' as const, ownerLabel: '', tags: '', favorite: false, space: 'personal' as const, parentId: null }
const account = draftToEntry({ ...common, kind: 'login', title: '会社の Google', url: 'https://accounts.google.com', username: 'staff', password: crypto.randomUUID() })
const sso = draftToEntry({ ...common, kind: 'login', title: '会議のサービス', url: 'https://meeting.example.test', username: '', password: '',
  signInWith: { provider: 'google', accountEntryId: account.id } })
const entries = [account, sso]

it('shows how a sign-in-with item is entered instead of a missing login ID in the list', () => {
  const markup = renderToStaticMarkup(<EntryList entries={entries} allEntries={entries} selectedId={sso.id}
    selectedIds={new Set()} search="" heading="個人" sort="title" tags={[]} selectedTag={null} onTagChange={() => undefined}
    onSortChange={() => undefined} onSelect={() => undefined} onCreate={() => undefined} onClearSelection={() => undefined} />)

  expect(markup).toContain('Google でログイン')
  expect(markup).not.toContain('ID未登録')
})

it('leaves out the empty login ID and password rows and the password check for a sign-in-with item', () => {
  const markup = renderToStaticMarkup(<DetailPane entry={sso} allEntries={entries} mode="simple"
    onEdit={() => {}} onDelete={() => {}} />)

  expect(markup).toContain('Google でログイン')
  expect(markup).not.toContain('未登録')
  expect(markup).not.toContain('問題は見つかりません')
  expect(markup).toContain('パスワードを持たない入り方のため')
})
