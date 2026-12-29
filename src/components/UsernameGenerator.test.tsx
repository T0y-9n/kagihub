import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { draftToEntry } from '../features/vault/entryDraft'
import { EntryDialog } from './EntryDialog'
import { UsernameGenerator } from './UsernameGenerator'

it('offers word usernames and email aliases and shows a word candidate first', () => {
  const markup = renderToStaticMarkup(<UsernameGenerator currentUsername="" onUse={encodeURIComponent} onClose={console.clear} />)

  expect(markup).toContain('aria-label="ユーザー名を作る"')
  expect(markup).toContain('単語のつなぎ')
  expect(markup).toContain('メールの別名')
  const candidate = markup.match(/<code>([^<]*)<\/code>/)?.[1]
  expect(candidate).toMatch(/^[a-z]+_[a-z]+$/)
})

it('puts a username generator button beside the login ID field of the item dialog', () => {
  const html = renderToStaticMarkup(<EntryDialog parentId={null} allEntries={[]} currentSpace="personal" mode="simple"
    onSave={draftToEntry} onClose={crypto.randomUUID} />)

  expect(html).toContain('aria-label="ログインIDを作る"')
})
