import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { DetailPane } from './DetailPane'
import { EntryDialog } from './EntryDialog'
import type { VaultEntry } from '../features/vault/types'
import { draftToEntry } from '../features/vault/entryDraft'

function login(browserFill?: VaultEntry['browserFill']): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'login', title: '管理画面', description: '', environment: 'cloud', ownerLabel: '',
    url: 'https://vault.example.test/login', fields: [], tags: [], favorite: false, updatedAt: '2026-12-02T00:00:00.000Z',
    space: 'personal', ...(browserFill ? { browserFill } : {}),
  }
}

describe('per-item browser treatment UI', () => {
  it('keeps saved non-web destinations as text and links ordinary web addresses', () => {
    const render = (url: string) => {
      const entry = { ...login(), url }
      return renderToStaticMarkup(<DetailPane entry={entry} allEntries={[entry]}
        mode="simple" onEdit={crypto.randomUUID} onDelete={crypto.randomUUID} />)
    }
    const nonWeb = 'tel:+12025550123'
    expect(render(nonWeb)).toContain(nonWeb)
    expect(render(nonWeb)).not.toContain(`href="${nonWeb}"`)
    const website = 'https://example.test/account'
    expect(render(website)).toContain(`href="${website}"`)
  })

  it('lets an edited login return to the default browser treatment', () => {
    const previous = login({ mode: 'exactHost' })
    const blankSecret = ''

    const reset = draftToEntry({
      id: previous.id, parentId: previous.parentId, kind: previous.kind, title: previous.title, url: previous.url,
      username: '', password: blankSecret, browserFill: undefined, description: previous.description,
      environment: previous.environment, ownerLabel: previous.ownerLabel, tags: '', favorite: previous.favorite, space: previous.space,
    }, previous)

    expect(reset).not.toHaveProperty('browserFill')
  })

  it('shows controls only in the advanced login editor', () => {
    const current = login({ mode: 'exactHost' })
    const advanced = renderToStaticMarkup(<EntryDialog entry={current} parentId={null} allEntries={[current]}
      currentSpace="personal" mode="advanced" onSave={draftToEntry} onClose={crypto.randomUUID} />)
    const simple = renderToStaticMarkup(<EntryDialog entry={current} parentId={null} allEntries={[current]}
      currentSpace="personal" mode="simple" onSave={draftToEntry} onClose={crypto.randomUUID} />)

    expect(advanced).toContain('ブラウザでの扱い')
    expect(advanced).toContain('同じホスト名だけ')
    expect(advanced).not.toContain('入力後に送信')
    expect(simple).not.toContain('ブラウザでの扱い')
  })

  it('summarizes the saved treatment in the advanced details', () => {
    const exact = login({ mode: 'exactHost' })
    const hidden = login({ mode: 'never' })
    const normal = login()
    const render = (entry: VaultEntry) => renderToStaticMarkup(<DetailPane entry={entry} allEntries={[entry]}
      mode="advanced" onEdit={crypto.randomUUID} onDelete={crypto.randomUUID} />)

    expect(render(exact)).toContain('同じホスト名だけ')
    expect(render(hidden)).toContain('候補に出さない')
    expect(render(normal)).toContain('URLの設定に従う')
    for (const entry of [exact, hidden, normal]) expect(render(entry)).not.toContain('送信')
  })
})
