import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import type { AuditKind, SpaceKind, VaultEntry } from '../features/vault/types'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'

// Obvious sample values live in an array (never as a named constant holding one value).
const seasonal = ['Summer2024!Long', 'Summer2025!Long']

function login(space: SpaceKind, id: string, title: string, password: string, ignore: AuditKind[] = []): VaultEntry {
  return { space, id, title, kind: 'login', parentId: null, description: '', environment: 'local', ownerLabel: '',
    url: '', tags: [], favorite: false, updatedAt: '',
    ...(ignore.length ? { auditIgnore: { kinds: ignore, at: '2026-12-02T00:00:00.000Z' } } : {}),
    fields: [{ id: 'pw', label: 'パスワード', purpose: 'password', value: password, sensitive: true, autofill: true }] }
}

const render = (entries: VaultEntry[]) => renderToStaticMarkup(<SecuritySettingsDialog entries={entries} value={5} onChange={() => {}}
  onAuditIgnore={async () => {}} onOpenEntry={() => {}} onClose={() => {}} />)

function section(html: string): string {
  const found = html.match(/<section class="similar-passwords"[\s\S]*?<\/section>/u)?.[0]
  if (!found) throw new Error('似たパスワードの段が画面にありません')
  return found
}

it('似たパスワードの段に、群れの項目を名前だけで並べ、押して開く口と外す口を付ける', () => {
  const html = render([login('personal', 'a', '通販', seasonal[0]), login('shared', 'b', '銀行', seasonal[1])])
  const similar = section(html)
  expect(similar).toContain('似たパスワード')
  expect(similar).toContain('似たパスワードのログインが2件あります')
  expect(similar).toContain('個人 / 通販')
  expect(similar).toContain('共有 / 銀行')
  expect(similar).toContain('銀行と似ています')
  expect(similar).toContain('security-audit-open')
  expect(similar).toContain('aria-label="通販をこの点検から外す"')
  for (const value of seasonal) expect(html).not.toContain(value)
})

it('似たパスワードが無ければ、無いことだけを出す', () => {
  const similar = section(render([login('personal', 'a', '通販', crypto.randomUUID()), login('shared', 'b', '銀行', crypto.randomUUID())]))
  expect(similar).toContain('似たパスワードのログインはありません')
  expect(similar).not.toContain('security-audit-row')
})

it('外した項目は似たパスワードの段から消え、外した項目の一覧に「似たパスワード」として出る', () => {
  const html = render([login('personal', 'a', '通販', seasonal[0]), login('shared', 'b', '銀行', seasonal[1], ['similar'])])
  expect(section(html)).toContain('似たパスワードのログインはありません')
  expect(html).toMatch(/<details class="ignored-audit-entries">[\s\S]*銀行[\s\S]*似たパスワード/u)
})
