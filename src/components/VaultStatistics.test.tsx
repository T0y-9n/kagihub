import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'
import { VaultStatisticsTable } from './VaultStatistics'

function login(space: SpaceKind, id: string, extra: Partial<VaultEntry> = {}): VaultEntry {
  return { space, id, parentId: null, kind: 'login', title: `項目${id}`, description: '', environment: 'local', ownerLabel: '',
    url: '', tags: [], favorite: false, updatedAt: new Date().toISOString(), fields: [
      { id: `pw-${id}`, label: 'パスワード', purpose: 'password', value: crypto.randomUUID() + 'Aa!', sensitive: true, autofill: true },
    ], ...extra }
}

const entries = [login('personal', 'a'), login('personal', 'b', { kind: 'note', fields: [] }), login('shared', 'c')]

it('puts one folded statistics heading in the security window and counts nothing until it is opened', () => {
  const html = renderToStaticMarkup(<SecuritySettingsDialog entries={entries} value={15} onOpenEntry={() => undefined}
    onChange={() => undefined} onClose={() => undefined} onSearch={() => undefined} />)
  expect(html.match(/<summary[^>]*>金庫の統計<\/summary>/gu)).toHaveLength(1)
  expect(html).not.toContain('vault-statistics-table')
})

it('makes only the counts a search can show pressable, and never shows the totals as pressable', () => {
  const html = renderToStaticMarkup(<VaultStatisticsTable entries={entries} deleted={{ personal: 2, shared: 0 }}
    onSearch={() => undefined} />)
  expect(html).toContain('vault-statistics-table')
  // Kinds and has: counts become buttons that name the search they run.
  expect(html).toContain('aria-label="個人のログイン情報 1件を検索で開く"')
  expect(html).toContain('aria-label="個人の秘密のメモ 1件を検索で開く"')
  expect(html).toContain('aria-label="共有のログイン情報 1件を検索で開く"')
  // Weak, reused, expired, http, archive and trash have no search word: plain numbers only.
  expect(html).not.toMatch(/aria-label="[^"]*(弱い|使い回し|期限|http|アーカイブ|ごみ箱)[^"]*を検索で開く"/u)
  expect(html).not.toMatch(/aria-label="合計[^"]*"/u)
  expect(html).toContain('ごみ箱')
})
