import { Eye, EyeOff, History, RotateCcw, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import type { VaultEntryVersion } from '../core'
import { entryHistoryDiff, entryHistoryFieldIsSecret, type EntryHistoryChange } from '../features/vault/entryHistoryDiff'
import { activeDiffSecretIds, toggleDiffSecretDeadline } from '../features/vault/entryHistorySecretReveal'
import type { VaultEntry } from '../features/vault/types'
import { getFormatLocale, t, tKey } from '../i18n/index.ts'

const CHANGE_LABEL: Record<EntryHistoryChange['kind'], string> = {
  added: tKey('足した'), removed: tKey('消した'), changed: tKey('変えた'), reordered: tKey('並びを変えた'),
}
export function EntryHistoryDialog({ title, current, versions, onRestore, onClose, restoreBlockedReason, holdsItems = false }: {
  title: string
  current: VaultEntry
  versions: VaultEntryVersion[]
  onRestore: (versionId: string) => Promise<void>
  onClose: () => void
  restoreBlockedReason?: string
  /** The item is a folder with items in it: turning it back into a login would leave them without a folder. */
  holdsItems?: boolean
}) {
  const [selectedId, setSelectedId] = useState(versions[0]?.id ?? '')
  const [compareId, setCompareId] = useState<string | null>(null)
  const [showSecrets, setShowSecrets] = useState(false)
  const [revealedDiffDeadlines, setRevealedDiffDeadlines] = useState<Map<string, number>>(new Map())
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const selected = versions.find((version) => version.id === selectedId)
  const blockedReason = restoreBlockedReason ?? (holdsItems && selected && selected.snapshot.kind !== 'group'
    ? t('中に項目があるフォルダーです。中の項目を別の場所へ移してから、この版に戻してください。') : undefined)
  const comparing = selected?.id === compareId
  const revealedDiffIds = activeDiffSecretIds(revealedDiffDeadlines)
  const changes = selected && comparing ? entryHistoryDiff(selected, current, { revealSecretIds: revealedDiffIds }) : []
  useEffect(() => {
    if (!showSecrets) return
    const timer = window.setTimeout(() => setShowSecrets(false), 15_000)
    return () => window.clearTimeout(timer)
  }, [showSecrets, selectedId])
  useEffect(() => {
    if (revealedDiffDeadlines.size === 0) return
    const expiresAt = Math.min(...revealedDiffDeadlines.values())
    const timer = window.setTimeout(() => setRevealedDiffDeadlines((deadlines) => {
      const now = Date.now()
      return new Map([...deadlines].filter(([, deadline]) => deadline > now))
    }), Math.max(0, expiresAt - Date.now()) + 1)
    return () => window.clearTimeout(timer)
  }, [revealedDiffDeadlines, selectedId])

  const toggleDiffSecret = (id: string) => setRevealedDiffDeadlines((deadlines) => toggleDiffSecretDeadline(deadlines, id))

  const restore = async () => {
    if (!selected || busy || blockedReason) return
    setBusy(true); setError('')
    try { await onRestore(selected.id); onClose() }
    catch { setError(t('復元できませんでした。金庫と項目を開き直してからお試しください。')) }
    finally { setBusy(false) }
  }

  return <div className="modal-backdrop" role="presentation">
    <section className="modal entry-history-dialog" role="dialog" aria-modal="true" aria-labelledby="entry-history-title">
      <div className="modal-header">
        <div><span className="eyebrow">{t('項目の履歴')}</span><h2 id="entry-history-title">{t('{title}の以前の版', { title })}</h2></div>
        <button type="button" className="icon-button" data-escape-closes onClick={onClose} aria-label={t('閉じる')}><X /></button>
      </div>
      <p className="dialog-lead">{t('以前の内容は暗号化金庫内に保存されています。復元すると今の内容も履歴に残り、新しい版として保存されます。')}</p>
      {blockedReason && <p role="status" className="dialog-notice">{blockedReason}</p>}
      {versions.length === 0 ? <div className="empty-state"><History size={24} /><p>{t('以前の版はありません')}</p></div> : <>
        <div className="entry-history-layout">
          <ul className="entry-history-list" aria-label={t('以前の版')}>
            {versions.map((version) => <li key={version.id} className={compareId === version.id ? 'comparing' : ''}>
              <button type="button" className={`entry-history-version-button ${selectedId === version.id ? 'active' : ''}`}
                aria-pressed={selectedId === version.id && compareId !== version.id}
                onClick={() => { setSelectedId(version.id); setCompareId(null); setShowSecrets(false); setRevealedDiffDeadlines(new Map()); setError('') }}>
                <strong>{t('版 {revision}', { revision: version.revision })}</strong><span>{new Date(version.updatedAt).toLocaleString(getFormatLocale())}</span>
              </button>
              <button type="button" className="entry-history-compare" aria-pressed={compareId === version.id}
                onClick={() => { setSelectedId(version.id); setCompareId(version.id); setShowSecrets(false); setRevealedDiffDeadlines(new Map()); setError('') }}>
                {t('今と比べる')}
              </button>
            </li>)}
          </ul>
          {selected && <section className="entry-history-preview" aria-label={t('版 {revision} の内容', { revision: selected.revision })}>
            {comparing ? <>
              <h3>{t('版 {revision} と今の差', { revision: selected.revision })}</h3>
              <p>{t('以前の版から今までに変わった欄です。')}</p>
              {changes.length === 0 ? <div className="empty-state"><p>{t('内容の違いはありません')}</p></div>
                : <ul className="entry-history-diff-list">{changes.map((change) => {
                  const revealed = change.secret && revealedDiffIds.has(change.id)
                  return <li key={change.id} className={change.kind}>
                    <div className="entry-history-diff-heading"><strong>{t(change.label)}</strong><span>{t(CHANGE_LABEL[change.kind])}</span></div>
                    {change.secret && !revealed ? <div className="entry-history-diff-secret">
                      <span>{t('秘密の値が変わりました')}</span>
                      <button type="button" className="secondary" onClick={() => toggleDiffSecret(change.id)} aria-label={t('{label}の前と今の値を表示', { label: t(change.label) })}>
                        <Eye size={15} />{t('表示')}
                      </button>
                    </div> : <div className="entry-history-diff-values">
                      {change.before !== undefined && <span><small>{t('前')}</small>{change.before}</span>}
                      {change.after !== undefined && <span><small>{t('今')}</small>{change.after}</span>}
                      {revealed && <button type="button" className="icon-button" onClick={() => toggleDiffSecret(change.id)} aria-label={t('{label}の前と今の値を隠す', { label: t(change.label) })}><EyeOff size={15} /></button>}
                    </div>}
                  </li>
                })}</ul>}
            </> : <>
              <h3>{selected.snapshot.title}</h3>
              <p>{selected.snapshot.urls[0]?.url ?? t('サイト未設定')}</p>
              {selected.snapshot.description && <p className="description">{selected.snapshot.description}</p>}
              <div className="entry-history-fields">
                {selected.snapshot.fields.map((field) => {
                  const secret = entryHistoryFieldIsSecret(field)
                  return <div className="entry-history-field" key={field.id}>
                    <span>{t(field.label)}</span>
                    <span className={secret && !showSecrets ? 'masked' : ''}>
                      {secret && !showSecrets ? '••••••••••••••' : field.value || t('未登録')}
                    </span>
                  </div>
                })}
              </div>
              {selected.snapshot.fields.some(entryHistoryFieldIsSecret) &&
                <button type="button" className="secondary" onClick={() => setShowSecrets((visible) => !visible)}>
                  {showSecrets ? <EyeOff size={16} /> : <Eye size={16} />}{showSecrets ? t('秘密値を隠す') : t('秘密値を表示')}
                </button>}
            </>}
            <div className="entry-history-restore">
              <p>{t('この版を復元しても、現在の内容は履歴に残ります。')}</p>
              <button type="button" className="primary" disabled={busy || Boolean(blockedReason)} onClick={() => void restore()}>
                <RotateCcw size={16} />{busy ? t('復元中…') : t('この版の内容に戻す')}
              </button>
            </div>
          </section>}
        </div>
        {error && <p role="alert" className="form-error">{error}</p>}
      </>}
      <div className="modal-actions"><button type="button" className="secondary" onClick={onClose}>{t('閉じる')}</button></div>
    </section>
  </div>
}
