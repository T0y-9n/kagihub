import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { DetailPane } from './DetailPane'
import type { VaultEntry } from '../features/vault/types'

// Obvious sample values live in an array (never as a named constant holding one value).
const values = ['Autumn-River-2024!', 'Autumn-River-2025!']

function login(title: string, password: string): VaultEntry {
  return { id: crypto.randomUUID(), kind: 'login', parentId: null, title, url: 'https://similar.test', description: '', ownerLabel: '',
    environment: 'local', space: 'personal', tags: [], favorite: false, updatedAt: new Date().toISOString(),
    fields: [{ id: 'pw', label: 'パスワード', purpose: 'password', value: password, sensitive: true, autofill: true }] }
}

it('詳細の画面の安全性に、似たパスワードの相手を道で出し、パスワードは出さない', () => {
  const mine = login('メール', values[0]), other = login('銀行', values[1])
  const rendered = renderToStaticMarkup(<DetailPane entry={mine} allEntries={[mine, other]} mode="simple" onEdit={() => {}} onDelete={() => {}} />)
  const finding = rendered.match(/<div class="security-finding warning">.*?<\/div><\/div>/u)?.[0] ?? ''
  expect(finding).toContain('似たパスワード')
  expect(finding).toContain('銀行')
  expect(rendered).not.toContain(values[1])
})
