import { failureText } from '../i18n/failureText'
import { LoaderCircle, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import type { VaultSession } from '../storage/vaultPersistence'
import { visibleReceivedUseOnly } from '../sync/useOnlyReceived'
import { listReceivedUseOnly, type ReceivedUseOnlyRow } from '../sync/useOnlySync'
import { UseOnlyRecipientPane } from './UseOnlyRecipientPane'
import { t } from '../i18n/index.ts'

/** Entries shared to this person for autofill only: titles and sites, never the values. */
export function UseOnlyReceivedDialog({ session, onOpenSite, onClose }: {
  session: VaultSession
  onOpenSite: (origin: string) => void
  onClose: () => void
}) {
  const [rows, setRows] = useState<ReceivedUseOnlyRow[] | null>(null)
  const [selected, setSelected] = useState('')
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    void listReceivedUseOnly(session).then((items) => {
      if (!active) return
      const visible = visibleReceivedUseOnly(items)
      setRows(visible); setSelected(visible[0]?.catalog.entry_ref ?? '')
    }).catch((caught) => { if (active) { setRows([]); setError(failureText(caught, t('共有された項目を取得できませんでした。'))) } })
    return () => { active = false }
  }, [session])

  const current = rows?.find((row) => row.catalog.entry_ref === selected)
  return <div className="modal-backdrop"><section className="modal use-only-received-dialog" role="dialog" aria-modal="true" aria-label={t('自分に共有された自動入力専用の項目')}>
    <div className="modal-header"><div><span className="eyebrow">{t('利用専用')}</span><h2>{t('共有された項目')}</h2></div><button type="button" className="icon-button" data-escape-closes onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
    {rows === null ? <div className="dialog-loading"><LoaderCircle className="spin" />{t('共有された項目を確認しています…')}</div> : <>
      {rows.length === 0 && !error && <p className="dialog-lead">{t('自動入力専用で共有された項目はまだありません。')}</p>}
      {rows.length > 0 && <label>{t('項目')}<select value={selected} onChange={(event) => setSelected(event.target.value)}>
        {rows.map((row) => <option key={row.catalog.entry_ref} value={row.catalog.entry_ref}>{row.catalog.display_title}</option>)}
      </select></label>}
      {current && <UseOnlyRecipientPane entry={current.catalog} onOpenSite={onOpenSite} />}
    </>}
    {error && <p className="form-error" role="alert">{error}</p>}
  </section></div>
}
