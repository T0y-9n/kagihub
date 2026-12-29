import { History, Trash2, X } from 'lucide-react'
import { useMemo, useState } from 'react'
import {
  ACTIVITY_KIND_LABELS, COPIED_FIELD_LABELS, filterActivityLog, type ActivityKind, type ActivityRecord,
} from '../features/vault/activityLog'
import type { SpaceKind } from '../features/vault/types'
import { getFormatLocale, t } from '../i18n'
import type { VaultSyncConfig } from '../sync/vaultSync'

/** The kinds offered in the filter, in the order a person thinks of them. */
const FILTER_KINDS: ActivityKind[] = [
  'create', 'update', 'move', 'delete', 'restore', 'archive', 'unarchive', 'copy', 'autofill', 'export', 'print', 'import', 'unlock', 'lock',
]

/** What a row says it did, in Japanese (a copy names the field kind, never the value). */
export function activityLabel(row: ActivityRecord): string {
  if (row.kind === 'copy') return row.field ? t('{value}をコピー', { value: t(COPIED_FIELD_LABELS[row.field]) }) : t('コピー')
  if ((row.kind === 'import' || row.kind === 'export') && row.count !== undefined) return t('{value}（{count}件）', { value: t(ACTIVITY_KIND_LABELS[row.kind]), count: row.count })
  return t(ACTIVITY_KIND_LABELS[row.kind])
}

/** The question asked before the log is emptied; the rows cannot come back. */
export function ActivityClearConfirm({ count, onConfirm, onCancel }: { count: number; onConfirm: () => void; onCancel: () => void }) {
  return <div className="safety-callout danger-callout" role="alertdialog" aria-labelledby="activity-clear-title">
    <p><strong id="activity-clear-title">{t('記録の{count}件を消します', { count })}</strong>
      {t('この端末と同期している端末から、今までの操作の記録がすべて消えます。元に戻せません。')}</p>
    <div className="deleted-row-actions">
      <button type="button" className="danger-quiet" onClick={onConfirm}><Trash2 size={16} />{t('消す')}</button>
      <button type="button" className="secondary" onClick={onCancel} autoFocus>{t('やめる')}</button>
    </div>
  </div>
}

export function ActivityLogDialog({ rows, initialTrust, canOpen, onOpenEntry, onClear, onClose }: {
  /** Newest first, from the personal document. */
  rows: ActivityRecord[]
  initialTrust?: VaultSyncConfig['initialTrust']
  /** Whether the item still exists (and can be shown) so the row may jump to it. */
  canOpen: (space: SpaceKind, entryId: string) => boolean
  onOpenEntry: (space: SpaceKind, entryId: string) => void
  onClear: () => void
  onClose: () => void
}) {
  const [from, setFrom] = useState('')
  const [to, setTo] = useState('')
  const [kind, setKind] = useState<ActivityKind | ''>('')
  const [confirming, setConfirming] = useState(false)
  const shown = useMemo(() => filterActivityLog(rows, { from: from || undefined, to: to || undefined, kinds: kind ? [kind] : undefined }), [rows, from, to, kind])
  const trustRecords = (['shared', 'personal'] as const).flatMap(space => {
    const record = initialTrust?.[space]
    return record && Number.isSafeInteger(record.revision) && record.revision >= 0 && Number.isFinite(Date.parse(record.recordedAt))
      ? [{ space, revision: record.revision, recordedAt: record.recordedAt }] : []
  })
  return <div className="modal-backdrop" role="presentation"
    onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}
    onKeyDown={(event) => { if (event.key === 'Escape') { if (confirming) setConfirming(false); else onClose() } }}>
    <section className="modal activity-log-dialog" role="dialog" aria-modal="true" aria-labelledby="activity-log-title">
      <div className="modal-header">
        <div><span className="eyebrow">{t('安全')}</span><h2 id="activity-log-title">{t('操作の記録')}</h2></div>
        <button type="button" className="icon-button" onClick={onClose} aria-label={t('閉じる')} autoFocus><X /></button>
      </div>
      <p className="dialog-lead">{t('いつ・どの項目に・何をしたかの記録です。パスワードや欄の値は記録しません。項目の名前は操作した時点のものです。新しい順に最大2000件を残します。')}</p>
      <div className="form-grid activity-log-filters">
        <label><span>{t('この日から')}</span><input type="date" aria-label={t('この日から')} value={from} max={to || undefined} onChange={event => setFrom(event.target.value)} /></label>
        <label><span>{t('この日まで')}</span><input type="date" aria-label={t('この日まで')} value={to} min={from || undefined} onChange={event => setTo(event.target.value)} /></label>
        <label><span>{t('操作')}</span><select aria-label={t('操作の種類')} value={kind} onChange={event => setKind(event.target.value as ActivityKind | '')}>
          <option value="">{t('すべての操作')}</option>
          {FILTER_KINDS.map(item => <option key={item} value={item}>{t(ACTIVITY_KIND_LABELS[item])}</option>)}
        </select></label>
        <span className="activity-log-count">{t('{count}件', { count: shown.length })}</span>
      </div>
      {rows.length === 0 ? <div className="empty-state"><History size={24} /><p>{t('操作の記録はまだありません')}</p></div>
        : shown.length === 0 ? <div className="empty-state"><History size={24} /><p>{t('条件に合う記録はありません')}</p></div>
        : <ul className="activity-log-list" aria-label={t('操作の記録')}>{shown.map(row => {
          const title = row.entryTitle || t('（名前なし）')
          const openable = row.space && row.entryId && canOpen(row.space, row.entryId)
          return <li key={row.id} className="activity-log-row">
            <time dateTime={row.at}>{new Date(row.at).toLocaleString(getFormatLocale())}</time>
            <div className="activity-log-row-text">
              <strong>{activityLabel(row)}</strong>
              {row.space && <small>{row.space === 'shared' ? t('共有') : t('個人')}</small>}
              {row.entryId && (openable
                ? <button type="button" className="activity-log-open" aria-label={t('「{title}」を開く', { title })} onClick={() => onOpenEntry(row.space!, row.entryId!)}>{title}</button>
                : <span>{title}</span>)}
            </div>
          </li>
        })}</ul>}
      {trustRecords.length > 0 && <details className="bootstrap-safety" open>
        <summary>{t('同期の監査記録')}</summary>
        <ul className="activity-log-list">{trustRecords.map(({ space, revision, recordedAt }) =>
          <li className="activity-log-row" key={space}>
            <time dateTime={recordedAt}>{new Date(recordedAt).toLocaleString(getFormatLocale())}</time>
            <span>{t('{space}の金庫を初めて同期しました。サーバーの版（{revision}）を基準として覚えています。', {
              space: space === 'shared' ? t('共有') : t('個人'), revision,
            })}</span>
          </li>
        )}</ul>
      </details>}
      {confirming && <ActivityClearConfirm count={rows.length} onConfirm={() => { setConfirming(false); onClear() }} onCancel={() => setConfirming(false)} />}
      <div className="modal-actions">
        <button type="button" className="danger-quiet" disabled={rows.length === 0 || confirming} onClick={() => setConfirming(true)}><Trash2 size={16} />{t('操作の記録を消す')}</button>
        <button type="button" className="primary" onClick={onClose}>{t('閉じる')}</button>
      </div>
    </section>
  </div>
}
