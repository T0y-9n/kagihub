import { readFileSync } from 'node:fs'
import { jsxAttribute } from '../../test/sourceJsx'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { DetailPane } from './DetailPane'
import type { VaultEntry } from '../features/vault/types'

function login(): VaultEntry {
  return { id: crypto.randomUUID(), kind: 'login', parentId: null, title: '試験項目', url: 'https://recent.test',
    description: '', ownerLabel: '', environment: 'local', space: 'personal', tags: [], favorite: false,
    updatedAt: new Date().toISOString(), fields: [{ id: 'pw', label: 'パスワード',
      purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true }] }
}

const source = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8')

describe('last use in the detail pane', () => {
  it('shows how many days ago the item was last used', () => {
    const entry = login()
    const threeDaysAgo = new Date(Date.now() - 3 * 86_400_000 - 60_000).toISOString()
    const html = renderToStaticMarkup(<DetailPane entry={entry} allEntries={[entry]} mode="simple"
      lastUsedAt={threeDaysAgo} onEdit={() => {}} onDelete={() => {}} />)
    expect(html).toContain('最後に使った: 3日前')
  })

  it('says nothing when the item has never been used', () => {
    const entry = login()
    const html = renderToStaticMarkup(<DetailPane entry={entry} allEntries={[entry]} mode="simple"
      onEdit={() => {}} onDelete={() => {}} />)
    expect(html).not.toContain('最後に使った')
  })
})

describe('recording a use', () => {
  const app = source('../App.tsx')
  const detail = source('./DetailPane.tsx')
  const totp = source('./TotpPreview.tsx')
  const quick = source('./QuickAccessDialog.tsx')

  it('keeps the map in the personal document, not in localStorage', () => {
    expect(app).toMatch(/readLocalRecentUse\(/)
    expect(app).toMatch(/recordLocalEntryUses\(/)
    expect(app).not.toMatch(/localStorage[^\n]*recentUse/)
  })

  it('feeds the map to the existing sort and the detail pane', () => {
    expect(app).toMatch(/sortEntries\([^\n]*entrySort, recentUse\)/)
    expect(jsxAttribute(app, 'DetailPane', 'lastUsedAt')).toBe('{detail ? entryLastUsedAt(detail, recentUse) : undefined}')
  })

  it('records a use when a secret is copied from the detail pane, the TOTP code or the keyboard', () => {
    expect(jsxAttribute(app, 'DetailPane', 'onUsed')).toBe('{detail ? () => noteEntryUse(detail.id) : undefined}')
    expect(detail).toMatch(/if \(!await runCopy\([^\n]*copySecret\(value\)[^\n]*\) return\s*\n\s*if \(sensitive\) onUsed\?\.\(\)/)
    expect(totp).toMatch(/useContext\(EntryUseContext\)/)
    expect(app).toMatch(/copySecret\(value\)\.then\(\(\) => \{ noteEntryUse\(detail\.id\)/)
    expect(app).toMatch(/copySecret\(code\)\)\.then\(\(\) => \{ noteEntryUse\(detail\.id\)/)
  })

  it('records a use from Quick Access copies and desktop Auto-Type', () => {
    expect(app).toMatch(/<QuickAccessHost locked=\{false\}[^\n]*onUsed=/)
    expect(quick).toMatch(/await runAction\([^\n]*\)\s*\n\s*if \(action !== 'site'\) onUsed\?\.\(entry\)/)
    expect(quick).toMatch(/clearPendingDesktopAutoTypeTarget\(\)\s*\n\s*onUsedRef\.current\?\.\(entry\)/)
  })
})
