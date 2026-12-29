import { failureText } from '../i18n/failureText'
import { AlertTriangle, Cloud, Laptop, LoaderCircle, X } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import type { VaultSyncConflictChoice, VaultSyncConflictDescriptor } from '../sync/vaultSync'
import { formatSyncChangedField, formatSyncConflictReason, hasAllSyncConflictChoices } from './syncConflictPresentation'
import { t } from '../i18n/index.ts'

interface SyncConflictDialogProps {
  conflicts: VaultSyncConflictDescriptor[]
  onResolve: (choices: Record<string, VaultSyncConflictChoice>) => Promise<string | void>
  onClose: () => void
}

export function SyncConflictDialog({ conflicts, onResolve, onClose }: SyncConflictDialogProps) {
  const [choices, setChoices] = useState<Record<string, VaultSyncConflictChoice>>({})
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const signature = useMemo(() => conflicts.map((conflict) => `${conflict.space}:${conflict.entryId}:${conflict.reason}:${conflict.changedFields.join(',')}`).join('|'), [conflicts])
  useEffect(() => { setChoices({}); setMessage('') }, [signature])
  const complete = hasAllSyncConflictChoices(conflicts, choices)
  const selectedCount = conflicts.filter((conflict) => choices[conflict.entryId]).length
  const wholeSpace = conflicts.some((conflict) => conflict.entryId === '*')

  const resolve = async () => {
    if (!complete || busy) return
    setBusy(true); setMessage('')
    try {
      const nextMessage = await onResolve(choices)
      if (nextMessage) setMessage(nextMessage)
    } catch (error) {
      setMessage(failureText(error, t('競合を解決できませんでした。')))
    } finally { setBusy(false) }
  }

  return <div className="modal-backdrop"><section className="modal sync-conflict-dialog" role="dialog" aria-modal="true" aria-label={t('同期の競合を解決')}>
    <div className="modal-header"><div><span className="eyebrow">SYNC CONFLICT</span><h2>{t('どちらの変更を残しますか？')}</h2></div><button type="button" className="icon-button" data-escape-closes onClick={onClose} disabled={busy} aria-label={t('閉じる')}><X /></button></div>
    <div className="sync-conflict-lead"><AlertTriangle size={21} /><p><strong>{wholeSpace ? t('安全な基準版がないため、自動統合できません。') : t('{count}件で変更が重なりました。', { count: conflicts.length })}</strong><br />{wholeSpace ? t('この端末またはクラウドの、領域全体のどちらを残すか選んでください。') : t('項目ごとに残す側を選んでください。重なっていない変更は自動で両方残します。')}</p></div>
    <div className="sync-conflict-list">
      {conflicts.map((conflict) => <article className="sync-conflict-item" key={`${conflict.space}:${conflict.entryId}`}>
        <div className="sync-conflict-heading"><span className={`space-badge ${conflict.space}`}>{conflict.space === 'shared' ? t('共有') : t('個人')}</span><strong>{conflict.fullPath}</strong></div>
        <p className="sync-conflict-reason">{formatSyncConflictReason(conflict.reason)}</p>
        <div className="sync-conflict-fields"><span>{t('重なった変更')}</span>{conflict.changedFields.map((field) => <code key={field}>{formatSyncChangedField(field)}</code>)}</div>
        <fieldset className="sync-conflict-choices"><legend>{t('残す変更')}</legend>
          <label className={choices[conflict.entryId] === 'local' ? 'selected' : ''}><input type="radio" name={`conflict-${conflict.entryId}`} checked={choices[conflict.entryId] === 'local'} disabled={busy} onChange={() => setChoices((current) => ({ ...current, [conflict.entryId]: 'local' }))} /><Laptop size={18} /><span><strong>{t('この端末の内容')}</strong><small>{t('いま使っている端末の変更')}</small></span></label>
          <label className={choices[conflict.entryId] === 'remote' ? 'selected' : ''}><input type="radio" name={`conflict-${conflict.entryId}`} checked={choices[conflict.entryId] === 'remote'} disabled={busy} onChange={() => setChoices((current) => ({ ...current, [conflict.entryId]: 'remote' }))} /><Cloud size={18} /><span><strong>{t('相手側')}</strong><small>{t('クラウドに届いている変更')}</small></span></label>
        </fieldset>
      </article>)}
    </div>
    {message && <p className="form-error sync-conflict-message" role="alert">{message}</p>}
    <div className="sync-conflict-footer"><span>{t('{selectedCount} / {count}件を選択', { selectedCount, count: conflicts.length })}</span><div><button type="button" className="secondary" onClick={onClose} disabled={busy}>{t('あとで解決')}</button><button type="button" className="primary" onClick={() => void resolve()} disabled={!complete || busy}>{busy && <LoaderCircle className="spin" size={17} />}{busy ? t('同期しています…') : t('選んだ内容で同期')}</button></div></div>
  </section></div>
}
