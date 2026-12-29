import { readFileSync } from 'node:fs'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import type { VaultEntry } from '../features/vault/types'
import { fetchHibpTransport } from '../features/security/emailBreaches'
import { EmailBreachWatch } from './EmailBreachWatch'

const address = (local: string) => [local, 'hibp-integration-tests.com'].join('@')
const login = (id: string, username: string): VaultEntry => ({
  id, parentId: null, kind: 'login', title: id, description: '', environment: 'cloud', ownerLabel: '', url: '',
  fields: [{ id: `${id}-u`, label: 'ユーザー名', purpose: 'username', value: username, sensitive: false, autofill: true }],
  tags: [], favorite: false, updatedAt: '2026-11-01T00:00:00.000Z', space: 'personal',
})
const entries = [login('試験サイト', address('account-exists')), login('別のサイト', address('opt-out'))]
const key = '0'.repeat(32)
const noKey = String()

describe('the e-mail breach watch in the security window', () => {
  it('is off by default and says the address itself is sent before it can be turned on', () => {
    const html = renderToStaticMarkup(<EmailBreachWatch entries={entries} watch={{ enabled: false, apiKey: noKey, excluded: [] }}
      transport={fetchHibpTransport} onWatchChange={() => undefined} onOpenEntry={() => undefined} />)
    expect(html).toContain('メールアドレスの漏えい')
    expect(html).toMatch(/<input type="checkbox"(?![^>]*checked)[^>]*aria-label="メールアドレスの漏えいを調べる"/u)
    expect(html).toContain('メールアドレスそのもの')
    expect(html).not.toContain('漏えいを調べる</button>')
  })

  it('shows the saved key only hidden, lists the addresses with a box to leave each out, and offers the check', () => {
    const html = renderToStaticMarkup(<EmailBreachWatch entries={entries} watch={{ enabled: true, apiKey: key, excluded: [address('opt-out')] }}
      transport={fetchHibpTransport} onWatchChange={() => undefined} onOpenEntry={() => undefined} />)
    expect(html).not.toContain(key)
    expect(html).toContain('••••••••0000')
    expect(html).toContain(address('account-exists'))
    expect(html).toContain(address('opt-out'))
    expect(html.match(/type="checkbox"[^>]*checked/gu)?.length).toBe(2)
    expect(html).toContain('漏えいを調べる</button>')
    expect(html).toContain('1件を調べます')
  })

  it('tells the browser version why it cannot ask HIBP instead of failing quietly', () => {
    const html = renderToStaticMarkup(<EmailBreachWatch entries={entries} watch={{ enabled: true, apiKey: key, excluded: [] }}
      onWatchChange={() => undefined} onOpenEntry={() => undefined} />)
    expect(html).toContain('デスクトップ版')
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*>漏えいを調べる<\/button>/u)
  })

  it('sits inside the security window and adds no button to the toolbar or the bottom bar', () => {
    const dialog = readFileSync(new URL('./SecuritySettingsDialog.tsx', import.meta.url), 'utf8')
    expect(dialog).toContain('<EmailBreachWatch')
    const app = readFileSync(new URL('../App.tsx', import.meta.url), 'utf8')
    expect(app.match(/EmailBreachWatch|emailBreach/gu)?.every(Boolean)).toBe(true)
    expect(app).not.toMatch(/<button[^>]*>[^<]*メールアドレスの漏えい/u)
  })
})

describe('メールアドレスの漏えいの節の見た目', () => {
  it('切り替えの見出しと説明を縦に並べ、キーの欄・宛先・結果も幅に収める', () => {
    const css = readFileSync(new URL('../App.css', import.meta.url), 'utf8')
    expect(css).toMatch(/\.email-breach-watch > label[^{]*\{[^}]*display:\s*flex/u)
    expect(css).toMatch(/\.email-breach-watch > label span[^{]*\{[^}]*display:\s*grid/u)
    expect(css).toMatch(/\.email-breach-key\s*\{[^}]*flex-wrap:\s*wrap/u)
    expect(css).toMatch(/\.email-breach-accounts label[^{]*\{[^}]*display:\s*flex/u)
    expect(css).toMatch(/\.email-breach-results[^{]*\{[^}]*list-style:\s*none/u)
  })
})
