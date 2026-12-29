import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import type { VaultEntry } from '../features/vault/types'
import { DetailPane } from './DetailPane'
import { EntryDialog } from './EntryDialog'

const at = '2026-12-02T03:00:00.000Z'

function login(id: string, title: string): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title, description: '', environment: 'cloud', ownerLabel: '',
    url: 'https://docs.example.test/login', fields: [], tags: [], favorite: false, updatedAt: at, space: 'personal',
  }
}

describe('sign-in method editor', () => {
  it('shows provider and account controls while hiding the password control', () => {
    const account = login('account', '会社のアカウント')
    const site = { ...login('site', '文書サービス'), signInWith: { provider: 'google', accountEntryId: account.id } as const }
    const html = renderToStaticMarkup(<EntryDialog entry={site} parentId={null} allEntries={[site, account]}
      currentSpace="personal" mode="simple" onSave={() => undefined} onClose={() => undefined} />)
    expect(html).toContain('ログインの方法')
    expect(html).toMatch(/名前（必須）<input[^>]*required=""/u)
    expect(html).toContain('Google でログイン')
    expect(html).toContain('どのアカウントで入りますか')
    expect(html).toContain('会社のアカウント')
    expect(html).not.toContain('type="password"')
    expect(html).not.toContain('強いパスワードを作る')
  })
})

describe('sign-in method details', () => {
  const handlers = {
    onEdit: () => undefined, onDelete: () => undefined,
    onAttach: async () => undefined, onSaveAttachment: async () => undefined, onRemoveAttachment: async () => undefined,
  }

  it('shows a linked account as a navigation button and counts sites on the account', () => {
    const account = login('account', '会社のアカウント')
    const site = { ...login('site', '文書サービス'), signInWith: { provider: 'microsoft', accountEntryId: account.id } as const }
    const siteHtml = renderToStaticMarkup(<DetailPane entry={site} allEntries={[site, account]} mode="simple"
      onOpenRelated={() => undefined} {...handlers} />)
    expect(siteHtml).toContain('Microsoft でログイン')
    expect(siteHtml).toMatch(/<button[^>]*>会社のアカウント<\/button>/)

    const accountHtml = renderToStaticMarkup(<DetailPane entry={account} allEntries={[site, account]} mode="simple"
      onOpenRelated={() => undefined} {...handlers} />)
    expect(accountHtml).toContain('このアカウントで入るサイト 1件')
  })

  it('shows a deleted linked account without creating a navigation button', () => {
    const site = { ...login('site', '文書サービス'), signInWith: { provider: 'github', accountEntryId: 'gone' } as const }
    const html = renderToStaticMarkup(<DetailPane entry={site} allEntries={[site]} mode="simple"
      onOpenRelated={() => undefined} {...handlers} />)
    expect(html).toContain('GitHub でログイン')
    expect(html).toContain('削除された項目')
    expect(html).not.toMatch(/<button[^>]*>削除された項目<\/button>/)
  })
})
