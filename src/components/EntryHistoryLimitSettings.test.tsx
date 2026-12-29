import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { entryHistoryTrimConfirmText } from '../features/vault/entryHistoryLimitText'
import { EntryHistoryLimitSettings } from './EntryHistoryLimitSettings'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'

const noop = async () => 0

it('shows a limit per space with the default marked and the shared one locked for a reader', () => {
  const html = renderToStaticMarkup(<EntryHistoryLimitSettings control={{
    spaces: [{ space: 'personal', limit: 20, canWrite: true }, { space: 'shared', limit: null, canWrite: false }],
    onChange: async () => undefined, onCountOverLimit: noop, onTrim: noop,
  }} />)
  expect(html).toContain('項目の履歴')
  const personal = html.match(/<select[^>]*aria-label="個人の項目ごとに残す履歴の件数"[^>]*>[\s\S]*?<\/select>/u)?.[0] ?? ''
  expect(personal).not.toBe('')
  expect(personal).not.toContain('disabled')
  for (const label of ['5件', '10件', '20件（既定）', '30件', '100件', '無制限']) expect(personal).toContain(label)
  expect(personal).toMatch(/<option value="20" selected="">20件（既定）<\/option>/u)
  const shared = html.match(/<select[^>]*aria-label="共有の項目ごとに残す履歴の件数"[^>]*>/u)?.[0] ?? ''
  expect(shared).toContain('disabled')
  const buttons = html.match(/<button[^>]*>[\s\S]*?<\/button>/gu) ?? []
  const trim = buttons.filter((button) => button.includes('古い履歴を今すぐ整理する'))
  expect(trim).toHaveLength(2)
  expect(trim.find((button) => button.includes('共有'))).toContain('disabled')
})

it('names the space and the number of versions in the confirmation without any value', () => {
  expect(entryHistoryTrimConfirmText('personal', 7, 5)).toBe('個人の項目で、残す件数（5件）を超えた古い版 7 件を消します。消した版は戻せません。')
  expect(entryHistoryTrimConfirmText('shared', 1, 10)).toContain('共有の項目')
})

it('puts the history section inside the settings dialog body when a control is given', () => {
  const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={() => undefined} onOpenEntry={() => undefined} onClose={() => undefined}
    entryHistory={{ spaces: [{ space: 'personal', limit: 5, canWrite: true }], onChange: async () => undefined, onCountOverLimit: noop, onTrim: noop }} />)
  expect(html).toContain('個人の項目ごとに残す履歴の件数')
  const actions = html.match(/<div class="modal-actions">[\s\S]*?<\/div>/u)?.[0] ?? ''
  expect(actions).toContain('閉じる')
  expect(actions).not.toContain('古い履歴')
})
