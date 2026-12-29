import { RotateCcw, Trash2, X } from 'lucide-react'
import { useRef, useState } from 'react'
import type { DeletedVaultEntry } from '../core/types'
import { getFormatLocale, t } from '../i18n'
import type { SpaceKind } from '../features/vault/types'
import {
  DEFAULT_TRASH_RETENTION, SHARED_TRASH_RETENTION, TRASH_RETENTION_CHOICES, countPurgedByRetention,
  trashRetentionLabel, type TrashRetention,
} from '../features/vault/trashRetention'

export type RecentlyDeletedRow = DeletedVaultEntry & { space: SpaceKind }

/** The question asked before a shorter retention removes items for good. */
export function RetentionShortenConfirm({ count, retention, onConfirm, onCancel }: {
  count: number
  retention: TrashRetention
  onConfirm: () => void
  onCancel: () => void
}) {
  return <div className="safety-callout danger-callout" role="alertdialog" aria-labelledby="retention-shorten-title">
    <p><strong id="retention-shorten-title">{t('{count}件が消えます', { count })}</strong>
      {t('個人のごみ箱にある{count}件は{value}より前に削除したものです。変えるとすぐに完全に消え、元に戻せません。', { count, value: trashRetentionLabel(retention) })}</p>
    <div className="deleted-row-actions">
      <button type="button" className="danger-quiet" onClick={onConfirm}><Trash2 size={16} />{t('{value}に変えて消す', { value: trashRetentionLabel(retention) })}</button>
      <button type="button" className="secondary" onClick={onCancel} autoFocus>{t('やめる')}</button>
    </div>
  </div>
}

function retentionLead(retention: TrashRetention): string {
  const personal = retention === 'never' ? t('個人の項目は自動では消えません。')
    : t('個人の項目は削除後{value}間、暗号化した金庫の中に残り、過ぎると自動で消えます。', { value: trashRetentionLabel(retention) })
  return t('{personal}共有の項目は{value}間です。', { personal, value: trashRetentionLabel(SHARED_TRASH_RETENTION) })
}

export function RecentlyDeletedDialog({ rows, retention = DEFAULT_TRASH_RETENTION, onRetentionChange, onRestore, onPurge, onClose }: {
  rows: RecentlyDeletedRow[]
  /** The personal trash retention; the shared trash always keeps 30 days. */
  retention?: TrashRetention
  onRetentionChange?: (retention: TrashRetention) => void
  onRestore: (space: SpaceKind, entryId: string) => void
  onPurge: (space: SpaceKind, entryId: string) => void
  onClose: () => void
}) {
  const [pending, setPending] = useState<{ retention: TrashRetention; count: number } | null>(null)
  const [purging, setPurging] = useState<RecentlyDeletedRow | null>(null)
  const purgeTrigger = useRef<HTMLButtonElement | null>(null)
  const closeButton = useRef<HTMLButtonElement | null>(null)
  const cancelPurge = () => {
    setPurging(null)
    window.requestAnimationFrame(() => purgeTrigger.current?.focus())
  }
  const choose = (next: TrashRetention) => {
    if (!onRetentionChange || next === retention) return
    const count = countPurgedByRetention(rows, next, new Date())
    // Nothing would be removed: change at once. Otherwise ask first, since removed items cannot come back.
    if (count === 0) onRetentionChange(next)
    else setPending({ retention: next, count })
  }
  return <div className="modal-backdrop" role="presentation"
    onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}
    onKeyDown={(event) => { if (event.key === 'Escape') { if (purging) cancelPurge(); else onClose() } }}>
    <section className="modal" role="dialog" aria-modal="true" aria-labelledby="recently-deleted-title">
      <div className="modal-header">
        <div><span className="eyebrow">{t('ごみ箱')}</span><h2 id="recently-deleted-title">{t('最近削除した項目')}</h2></div>
        <button ref={closeButton} type="button" className="icon-button" onClick={onClose} aria-label={t('閉じる')} autoFocus><X /></button>
      </div>
      <p className="dialog-lead">{retentionLead(retention)}</p>
      {onRetentionChange && <label className="trash-retention">
        <span>{t('個人のごみ箱に残す日数')}</span>
        <select value={String(pending?.retention ?? retention)} disabled={pending !== null || purging !== null}
          onChange={(event) => choose(TRASH_RETENTION_CHOICES.find(choice => String(choice) === event.target.value) ?? retention)}>
          {TRASH_RETENTION_CHOICES.map(choice => <option key={choice} value={String(choice)}>{trashRetentionLabel(choice)}</option>)}
        </select>
      </label>}
      {pending && <RetentionShortenConfirm count={pending.count} retention={pending.retention}
        onConfirm={() => { onRetentionChange?.(pending.retention); setPending(null) }} onCancel={() => setPending(null)} />}
      {purging && <div className="safety-callout danger-callout" role="alertdialog" aria-labelledby="trash-purge-title">
        <p><strong id="trash-purge-title">{t('「{title}」を完全に削除しますか？', { title: purging.snapshot.title })}</strong>
          {t('この操作は元に戻せません。')}</p>
        <div className="deleted-row-actions">
          <button type="button" className="danger-quiet" onClick={() => {
            onPurge(purging.space, purging.entryId)
            setPurging(null)
            closeButton.current?.focus()
          }}>{t('完全に削除する')}</button>
          <button type="button" className="secondary" onClick={cancelPurge} autoFocus>{t('やめる')}</button>
        </div>
      </div>}
      {rows.length === 0 ? <div className="empty-state"><Trash2 size={24} /><p>{t('最近削除した項目はありません')}</p></div>
        : <ul className="deleted-list" aria-label={t('削除した項目')}>{rows.map((row) =>
          <li key={`${row.space}/${row.entryId}`} className="deleted-row">
            <div className="deleted-row-text">
              <strong>{row.snapshot.title}</strong>
              <small>{row.space === 'shared' ? t('共有') : t('個人')} / {row.originalPath}</small>
              <small>{t('削除：{count}', { count: new Date(row.deletedAt).toLocaleString(getFormatLocale()) })}</small>
            </div>
            <div className="deleted-row-actions">
              <button type="button" className="secondary" disabled={!!purging || !!pending} aria-label={t('「{title}」を元に戻す', { title: row.snapshot.title })} onClick={() => onRestore(row.space, row.entryId)}><RotateCcw size={16} />{t('元に戻す')}</button>
              <button type="button" className="danger-quiet" disabled={!!purging || !!pending} aria-label={t('「{title}」をすぐに完全に消す', { title: row.snapshot.title })} onClick={event => {
                purgeTrigger.current = event.currentTarget
                setPurging(row)
              }}><Trash2 size={16} />{t('すぐに完全に消す')}</button>
            </div>
          </li>)}</ul>}
    </section>
  </div>
}
