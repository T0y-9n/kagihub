import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { buildItemPrintSheets, PRINT_MASK } from '../features/print/itemPrint'
import type { VaultEntry } from '../features/vault/types'
import { BulkQuickActions } from './BulkQuickActions'
import { ItemPrintSheet, PrintItemsDialog } from './PrintItemsDialog'

function login(title: string, password: string, description = ''): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'login', title, description, environment: 'other', ownerLabel: '', url: '',
    fields: [
      { id: crypto.randomUUID(), label: 'ログインID', purpose: 'username', value: 'staff-02', sensitive: false, autofill: true },
      { id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: password, sensitive: true, autofill: true },
    ],
    tags: [], favorite: false, updatedAt: '2026-12-02T00:00:00.000Z', space: 'shared',
  }
}

describe('item print sheet', () => {
  it('prints every chosen item with the masked password and the note lines', () => {
    const secret = crypto.randomUUID()
    const items = [login('勤怠', secret, '連絡先は事務所\n二行目'), login('給与', crypto.randomUUID())]
    const html = renderToStaticMarkup(<ItemPrintSheet items={buildItemPrintSheets(items, items, { revealSecrets: false })} />)
    expect(html).toContain('勤怠')
    expect(html).toContain('給与')
    expect(html).toContain('staff-02')
    expect(html).toContain(PRINT_MASK)
    expect(html).not.toContain(secret)
    expect(html).toContain('連絡先は事務所<br/>二行目')
    expect(html.match(/<section class="item-print-entry"/gu)).toHaveLength(2)
  })
})

describe('print items dialog', () => {
  it('asks for the vault passphrase and leaves the passwords hidden by default', () => {
    const secret = crypto.randomUUID()
    const items = [login('勤怠', secret), login('給与', crypto.randomUUID())]
    const html = renderToStaticMarkup(<PrintItemsDialog entries={items} allEntries={items} onClose={() => undefined} />)
    expect(html).toContain('aria-label="項目を印刷"')
    expect(html).toContain('2件を印刷')
    expect(html).toMatch(/<input[^>]*type="password"[^>]*aria-label="印刷前の金庫パスフレーズ"/u)
    expect(html).toMatch(/<input[^>]*type="checkbox"[^>]*aria-label="パスワードも印刷する"/u)
    expect(html).not.toMatch(/aria-label="パスワードも印刷する"[^>]*checked/u)
    expect(html).not.toContain(secret)
    // The print copy only exists after the passphrase is checked.
    expect(html).not.toContain('item-print-entry')
  })
})

describe('bulk print entry', () => {
  it('adds one print action to the multi-select actions', () => {
    const noop = async () => undefined
    const html = renderToStaticMarkup(<BulkQuickActions count={3} groups={[]} tags={[]} onMove={noop} onAddTag={noop} onRemoveTag={noop}
      onFavorite={noop} onArchive={noop} onDelete={noop} onClear={() => undefined} onPrint={() => undefined} />)
    expect(html).toContain('aria-label="3件を印刷"')
  })
})
