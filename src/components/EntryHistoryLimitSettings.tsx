import { confirmAction } from '../core/confirmAction'
import { Eraser } from 'lucide-react'
import { useState } from 'react'
import { DEFAULT_ENTRY_HISTORY_LIMIT, ENTRY_HISTORY_LIMIT_CHOICES, type EntryHistoryLimit } from '../core/entryHistoryLimit'
import { entryHistoryLimitText, entryHistoryTrimConfirmText, historySpaceLabel as spaceLabel } from '../features/vault/entryHistoryLimitText'
import type { SpaceKind } from '../features/vault/types'
import { t } from '../i18n'

export interface EntryHistoryLimitControl {
  /** One row per space the person can see; `canWrite` is false for a member looking at the shared space. */
  spaces: Array<{ space: SpaceKind; limit: EntryHistoryLimit; canWrite: boolean }>
  onChange: (space: SpaceKind, limit: EntryHistoryLimit) => Promise<void>
  /** Number of versions over the limit; the content of the versions never reaches this screen. */
  onCountOverLimit: (space: SpaceKind) => Promise<number>
  /** Drops the versions over the limit and returns how many went. */
  onTrim: (space: SpaceKind) => Promise<number>
}

const limitLabel = (limit: EntryHistoryLimit) => limit !== null && limit === DEFAULT_ENTRY_HISTORY_LIMIT
  ? t('{limit}件（既定）', { limit }) : entryHistoryLimitText(limit)
const limitValue = (limit: EntryHistoryLimit) => limit === null ? 'unlimited' : String(limit)

export function EntryHistoryLimitSettings({ control }: { control: EntryHistoryLimitControl }) {
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')

  const change = async (space: SpaceKind, value: string) => {
    const limit = value === 'unlimited' ? null : Number(value)
    setBusy(true); setMessage('')
    try {
      await control.onChange(space, limit)
      setMessage(t('{space}の履歴の件数を{limit}にしました。各項目を次に保存した時から効きます。', { space: spaceLabel(space), limit: entryHistoryLimitText(limit) }))
    } catch { setMessage(t('履歴の件数を保存できませんでした。')) }
    finally { setBusy(false) }
  }

  const trim = async (space: SpaceKind, limit: EntryHistoryLimit) => {
    setBusy(true); setMessage('')
    try {
      const count = await control.onCountOverLimit(space)
      if (count === 0) { setMessage(t('{space}に、件数を超えた古い版はありません。', { space: spaceLabel(space) })); return }
      if (!await confirmAction(entryHistoryTrimConfirmText(space, count, limit))) return
      const removed = await control.onTrim(space)
      setMessage(t('{space}の古い版を {removed} 件消しました。', { space: spaceLabel(space), removed }))
    } catch { setMessage(t('古い履歴を整理できませんでした。')) }
    finally { setBusy(false) }
  }

  return <section className="entry-history-limit" aria-labelledby="entry-history-limit-title" aria-live="polite">
    <h3 id="entry-history-limit-title">{t('項目の履歴')}</h3>
    <p>{t('項目を保存するたびに前の版を残します。件数を超えると、その項目を保存した時に古い版から消します（アーカイブの項目も同じ）。金庫の中に暗号化して持ち、同期で他の端末にも合わせます。')}</p>
    {control.spaces.map(({ space, limit, canWrite }) => <div key={space} className="entry-history-limit-row">
      <label><span>{spaceLabel(space)}</span>
        <select aria-label={t('{space}の項目ごとに残す履歴の件数', { space: spaceLabel(space) })} value={limitValue(limit)} disabled={busy || !canWrite}
          onChange={(event) => void change(space, event.target.value)}>
          {ENTRY_HISTORY_LIMIT_CHOICES.map((choice) => <option key={limitValue(choice)} value={limitValue(choice)}>{limitLabel(choice)}</option>)}
        </select>
      </label>
      <button type="button" className="secondary" disabled={busy || !canWrite} aria-label={t('{space}の古い履歴を今すぐ整理する', { space: spaceLabel(space) })}
        onClick={() => void trim(space, limit)}><Eraser size={16} />{t('古い履歴を今すぐ整理する')}</button>
      {!canWrite && <small>{t('共有の設定は、共有を書ける人だけが変えられます。')}</small>}
    </div>)}
    {message && <p role="status">{message}</p>}
  </section>
}
