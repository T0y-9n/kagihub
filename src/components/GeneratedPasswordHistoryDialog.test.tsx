import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { GeneratedPasswordHistoryDialog } from './GeneratedPasswordHistoryDialog'
import { PasswordGenerator } from './PasswordGenerator'

function accessibleName(markup: string): string {
  const aria = markup.match(/aria-label="([^"]+)"/i)?.[1]
  if (aria) return aria
  return markup.replace(/<[^>]+>/g, '').replace(/&[^;]+;/g, ' ').replace(/\s+/g, ' ').trim()
}

function getByRole(markup: string, role: 'button' | 'dialog' | 'list', name: RegExp): string {
  const tag = role === 'button' ? 'button' : role === 'dialog' ? 'section' : 'ul'
  const matches = [...markup.matchAll(new RegExp(`<${tag}\\b[^>]*?(?:role="${role}")?[^>]*>[\\s\\S]*?<\\/${tag}>`, 'gi'))]
    .map((match) => match[0]).filter((match) => role === 'button' || match.includes(`role="${role}"`))
  const found = matches.find((match) => name.test(accessibleName(match)))
  if (!found) throw new Error(`role=${role} name=${name} was not found`)
  return found
}

it('exposes the history dialog and every row action by role and a unique readable name without exposing values', () => {
  const value = 'Alpha!7-short'
  const markup = renderToStaticMarkup(<GeneratedPasswordHistoryDialog items={[
    { id: 'generated-a', value, generatedAt: '2026-12-02T03:00:00.000Z', entryTitle: '管理画面', entryUrl: 'https://vault.example.test' },
  ]} onDelete={async () => {}} onClear={async () => {}} onClose={() => {}} />)

  expect(getByRole(markup, 'dialog', /生成の履歴/)).toBeTruthy()
  expect(getByRole(markup, 'list', /生成した値/)).toBeTruthy()
  expect(getByRole(markup, 'button', /1件目の値を表示/)).toBeTruthy()
  expect(getByRole(markup, 'button', /1件目の値をコピー/)).toBeTruthy()
  expect(getByRole(markup, 'button', /1件目を削除/)).toBeTruthy()
  expect(getByRole(markup, 'button', /履歴をすべて削除/)).toBeTruthy()
  expect(markup).not.toContain(value)
})

it('explains the encrypted personal storage and the empty state', () => {
  const markup = renderToStaticMarkup(<GeneratedPasswordHistoryDialog items={[]} onDelete={async () => {}} onClear={async () => {}} onClose={() => {}} />)

  expect(markup).toContain('個人の暗号化金庫')
  expect(markup).toContain('生成の履歴はありません')
})

it('offers copy and history actions inside the existing generator flow', () => {
  const markup = renderToStaticMarkup(<PasswordGenerator currentPassword="" onUse={() => {}} onClose={() => {}} />)

  expect(getByRole(markup, 'button', /この候補をコピー/)).toBeTruthy()
  expect(getByRole(markup, 'button', /生成の履歴を開く/)).toBeTruthy()
})

it('keeps the generator as short as before by putting the side actions in one row', () => {
  const markup = renderToStaticMarkup(<PasswordGenerator currentPassword="" onUse={() => {}} onClose={() => {}} />)
  const row = markup.match(/<div class="generator-tools" role="group" aria-label="候補の操作">(.*?)<\/div>/)?.[1] ?? ''

  // One row of three; only the main action stays full width under it.
  expect(row).toContain('もう一度作る')
  expect(row).toContain('この候補をコピー')
  expect(row).toContain('生成の履歴を開く')
  expect(markup.match(/class="[^"]*\bwide\b[^"]*"/g)).toHaveLength(1)
})
