import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import type { VaultEntryVersion } from '../core'
import { activeDiffSecretIds, toggleDiffSecretDeadline } from '../features/vault/entryHistorySecretReveal'
import type { VaultEntry } from '../features/vault/types'
import { EntryHistoryDialog } from './EntryHistoryDialog'

const savedSecret = crypto.randomUUID()
const version: VaultEntryVersion = {
  id: 'version-a', entryId: 'entry-a', revision: 3, updatedAt: '2026-11-20T10:00:00.000Z', updatedByDeviceId: 'device-a',
  snapshot: {
    id: 'entry-a', parentId: null, kind: 'login', title: '試験サイト', description: '', environment: 'other', ownerLabel: '',
    urls: [{ id: 'url-a', url: 'https://vault.local/login', mode: 'exact' }],
    fields: [
      { id: 'user', label: 'ログインID', purpose: 'username', value: 'operator', sensitive: false, autofill: true },
      { id: 'password', label: 'パスワード', purpose: 'password', value: savedSecret, sensitive: false, autofill: true },
    ],
    tags: [], favorite: false, createdAt: '2026-11-19T10:00:00.000Z', updatedAt: '2026-11-20T10:00:00.000Z',
    updatedByDeviceId: 'device-a', revision: 3,
  },
}

const current: VaultEntry = {
  ...version.snapshot, description: version.snapshot.description ?? '', environment: version.snapshot.environment ?? 'other',
  ownerLabel: version.snapshot.ownerLabel ?? '', url: version.snapshot.urls[0]?.url ?? '', urlRules: version.snapshot.urls,
  space: 'personal', updatedAt: '2026-11-21T10:00:00.000Z',
}

it('shows previous entry content with secret values masked by default', () => {
  const markup = renderToStaticMarkup(<EntryHistoryDialog title="試験サイト" current={current} versions={[version]} onRestore={async () => {}} onClose={() => {}} />)
  expect(markup).toContain('版 3')
  expect(markup).toContain('operator')
  expect(markup).toContain('••••••••••••••')
  expect(markup).not.toContain(savedSecret)
  expect(markup).toContain('今と比べる')
  expect(markup).toContain('現在の内容は履歴に残ります')
})

it('explains when no earlier version exists', () => {
  const markup = renderToStaticMarkup(<EntryHistoryDialog title="試験サイト" current={current} versions={[]} onRestore={async () => {}} onClose={() => {}} />)
  expect(markup).toContain('以前の版はありません')
  expect(markup).not.toContain('この版の内容に戻す')
})

it('explains and disables restore while a site password change is pending', () => {
  const reason = 'サイトのパスワード変更を確定または取り消してから、履歴を復元してください。'
  const markup = renderToStaticMarkup(<EntryHistoryDialog title="試験サイト" current={current} versions={[version]} onRestore={async () => {}}
    onClose={() => {}} restoreBlockedReason={reason} />)
  expect(markup).toContain(reason)
  expect(markup).toMatch(/<button[^>]*disabled=""[^>]*>[^<]*<svg/)
})

it('blocks turning a folder that holds items back into a login, and says what to do', () => {
  const folder: VaultEntry = { ...current, kind: 'group', fields: [], url: '', urlRules: [] }
  const dialog = (holdsItems: boolean) => renderToStaticMarkup(<EntryHistoryDialog title="試験サイト" current={folder} versions={[version]}
    onRestore={async () => {}} onClose={() => {}} holdsItems={holdsItems} />)
  const restoreButton = (markup: string) => markup.match(/<button[^>]*class="primary"[^>]*>/u)![0]
  expect(dialog(true)).toContain('中の項目を別の場所へ移してから')
  expect(restoreButton(dialog(true))).toContain('disabled')
  expect(restoreButton(dialog(false))).not.toContain('disabled')
})

it('keeps staggered secret reveals on separate real 15-second deadlines', async () => {
  let deadlines = toggleDiffSecretDeadline(new Map(), 'secret-a')
  await new Promise<void>((resolve) => setTimeout(resolve, 4_000))
  deadlines = toggleDiffSecretDeadline(deadlines, 'secret-b')
  await new Promise<void>((resolve) => setTimeout(resolve, 13_000))

  expect(activeDiffSecretIds(deadlines)).toEqual(new Set(['secret-b']))

  await new Promise<void>((resolve) => setTimeout(resolve, 3_000))
  expect(activeDiffSecretIds(deadlines)).toEqual(new Set())
}, 30_000)
