import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { draftToEntry } from '../features/vault/entryDraft'
import { DetailPane } from './DetailPane'
import { EntryDialog } from './EntryDialog'
import { RepromptDialog } from './RepromptDialog'

const common = { description: '', environment: 'other' as const, ownerLabel: '', tags: '', favorite: false, space: 'personal' as const, parentId: null }
const secret = `pw-${crypto.randomUUID()}`
const marked = draftToEntry({ ...common, kind: 'login', title: '見る前に確かめる項目', url: 'https://reprompt.example.test/', username: 'reprompt-user',
  password: secret, totp: 'otpauth://totp/reprompt.example.test?secret=ABCDEFGH', reprompt: true })
const note = draftToEntry({ ...common, kind: 'note', title: '確かめるメモ', url: '', username: '', password: '', itemValues: { 'note-body': secret }, reprompt: true })

it('shows neither the values nor the show, large and copy buttons of a marked item before the check', () => {
  const html = renderToStaticMarkup(<DetailPane entry={marked} allEntries={[marked]} mode="simple" onEdit={() => {}} onDelete={() => {}}
    repromptLocked onReprompt={() => {}} />)
  expect(html).not.toContain(secret)
  expect(html).not.toContain('aria-label="パスワードを表示"')
  expect(html).not.toContain('aria-label="パスワードをコピー"')
  expect(html).not.toContain('aria-label="パスワードを大きく表示"')
  expect(html).not.toContain('totp-detail')
  expect(html).toMatch(/<button[^>]*aria-label="見る前に確かめる項目の値を確かめて表示"/u)

  const noteHtml = renderToStaticMarkup(<DetailPane entry={note} allEntries={[note]} mode="simple" onEdit={() => {}} onDelete={() => {}}
    repromptLocked onReprompt={() => {}} />)
  expect(noteHtml).not.toContain(secret)
  expect(noteHtml).not.toContain('をコピー"')
})

it('shows the usual fields again once the check has passed', () => {
  const html = renderToStaticMarkup(<DetailPane entry={marked} allEntries={[marked]} mode="simple" onEdit={() => {}} onDelete={() => {}}
    repromptLocked={false} onReprompt={() => {}} />)
  expect(html).toContain('aria-label="パスワードを表示"')
  expect(html).toContain('aria-label="パスワードをコピー"')
  expect(html).not.toContain('の値を確かめて表示')
})

it('offers the mark in the edit dialog, checked for a marked item, and not for a folder', () => {
  const html = renderToStaticMarkup(<EntryDialog entry={marked} parentId={null} allEntries={[marked]}
    currentSpace="personal" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
  const box = html.match(/<input\b[^>]*name="entry-reprompt"[^>]*\/?>/u)?.[0]
  expect(box).toBeDefined()
  expect(box).toContain('checked=""')
  const plain = renderToStaticMarkup(<EntryDialog entry={{ ...marked, reprompt: undefined }} parentId={null} allEntries={[marked]}
    currentSpace="personal" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
  expect(plain.match(/<input\b[^>]*name="entry-reprompt"[^>]*\/?>/u)?.[0]).not.toContain('checked=""')
  const folder = renderToStaticMarkup(<EntryDialog entry={{ ...marked, kind: 'group' }} parentId={null} allEntries={[marked]}
    currentSpace="personal" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
  expect(folder).not.toContain('name="entry-reprompt"')
})

it('asks for the vault passphrase and offers Windows Hello only when this device has it', () => {
  const html = renderToStaticMarkup(<RepromptDialog title="見る前に確かめる項目" onPassphrase={async () => false} onClose={() => {}} />)
  expect(html).toContain('見る前に確かめる項目')
  expect(html).toMatch(/<input[^>]*type="password"[^>]*aria-label="再確認の金庫パスフレーズ"/u)
  expect(html).not.toContain('Windows Hello')
  const hello = renderToStaticMarkup(<RepromptDialog title="見る前に確かめる項目" onPassphrase={async () => false} onWindowsHello={async () => false} onClose={() => {}} />)
  expect(hello).toContain('Windows Hello で確かめる')
})

it('explains a passkey check in its own words, not as a marked item', () => {
  const html = renderToStaticMarkup(<RepromptDialog title="login.example.test" label="本人確認" hint="このサイトは本人確認を求めています。"
    onPassphrase={async () => false} onClose={() => undefined} />)
  expect(html).toContain('このサイトは本人確認を求めています。')
  expect(html).toContain('aria-label="本人確認"')
  expect(html).not.toContain('5 分間')
})
