import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { OrganizeDialog } from './OrganizeDialog'
import type { VaultEntry } from '../features/vault/types'

function entry(id: string, title: string, url = ''): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title, description: '', environment: 'other', ownerLabel: '', url,
    fields: [{ id: 'f', label: 'ID', purpose: 'username', value: 'someone@example.test', sensitive: false, autofill: true }],
    tags: [], favorite: false, updatedAt: '2026-01-01T00:00:00.000Z', space: 'shared',
  } as VaultEntry
}

describe('OrganizeDialog', () => {
  const entries = [entry('a', 'Gmail', 'https://mail.google.com/'), entry('b', 'クックパッド')]

  it('states the boundary on the screen the person decides from', () => {
    const html = renderToStaticMarkup(<OrganizeDialog entries={entries} space="shared" onApply={() => {}} onClose={() => {}} />)
    expect(html).toContain('渡すのは項目名・URL・階層だけ')
    expect(html).toContain('提案はそのままでは反映されません')
    expect(html).toContain('2件')
  })

  it('cannot apply anything until a proposal has been read and ticked', () => {
    const html = renderToStaticMarkup(<OrganizeDialog entries={entries} space="shared" onApply={() => {}} onClose={() => {}} />)
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*class="primary"|<button[^>]*class="primary"[^>]*disabled=""/)
    expect(html).toContain('選んだ0件を適用')
  })
})
