import { failureText } from '../i18n/failureText'
import { LoaderCircle } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { UseOnlyLedgerRecord } from '../core/useOnlySharing'
import type { VaultEntry } from '../features/vault/types'
import type { VaultSession } from '../storage/vaultPersistence'
import { listOwnerManagedUsers } from '../sync/ownerRecovery'
import { resealUseOnlyShare, retryUseOnlyShare, revokeOwnedUseOnlyShare, shareUseOnly, useOnlyRecipients, type UseOnlyShareRequest } from '../sync/useOnlyShareFlow'
import { readOwnedUseOnlyLedger } from '../sync/useOnlySync'
import { UseOnlyShareDialog, type UseOnlyShareRecipient } from './UseOnlyShareDialog'
import { t } from '../i18n/index.ts'

/** Loads who can receive and what is already shared, then lets the Owner share, resend or stop a use_only share. */
export function UseOnlyShareContainer({ session, entries, sourceEntries, onSaved, onOpenSync, onClose }: {
  session: VaultSession
  entries: VaultEntry[]
  sourceEntries: VaultEntry[]
  onSaved: (session: VaultSession, message: string) => void
  onOpenSync?: () => void
  onClose: () => void
}) {
  const [recipients, setRecipients] = useState<UseOnlyShareRecipient[] | null>(null)
  const [owned, setOwned] = useState<UseOnlyLedgerRecord[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (onOpenSync) return
    let active = true
    void Promise.all([listOwnerManagedUsers(session), readOwnedUseOnlyLedger(session)]).then(([users, ledger]) => {
      if (!active) return
      setRecipients(useOnlyRecipients(users, session.identity.userId)); setOwned(ledger)
    }).catch((caught) => {
      if (!active) return
      setRecipients([]); setError(failureText(caught, t('共有先と共有中の一覧を取得できませんでした。')))
    })
    return () => { active = false }
    // The session object changes after every save made here; the lists only need loading once per opening.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const running = useRef(false)
  const run = async <T extends { session: VaultSession; records: UseOnlyLedgerRecord[] }>(task: () => Promise<T>, message: string | ((result: T) => string), failure: string) => {
    if (running.current) return
    running.current = true
    setBusy(true); setError('')
    try {
      const result = await task()
      setOwned(result.records); onSaved(result.session, typeof message === 'string' ? message : message(result))
    } catch (caught) {
      setError(failureText(caught, failure))
      // A share saved before its publish failed is in the ledger as "Waiting to send"; show it so it can be resent.
      await readOwnedUseOnlyLedger(session).then(setOwned).catch(() => undefined)
    } finally { running.current = false; setBusy(false) }
  }

  if (!onOpenSync && recipients === null) {
    return <div className="modal-backdrop"><section className="modal" role="dialog" aria-modal="true" aria-label={t('自動入力専用で共有')}><div className="dialog-loading"><LoaderCircle className="spin" />{t('共有先を確認しています…')}</div></section></div>
  }
  return <UseOnlyShareDialog
    recipients={recipients ?? []}
    entries={sourceEntries}
    busy={busy}
    error={error}
    onOpenSync={onOpenSync}
    owned={owned}
    onShare={(request: UseOnlyShareRequest) => void run(() => shareUseOnly({ session, entries, sourceEntries, request }),
      t('自動入力専用で共有しました。相手は値を見られず、許可したサイトでの自動入力だけに使えます。'), t('共有できませんでした。'))}
    onRetry={(record) => void run(() => retryUseOnlyShare({ session, entries, sourceEntries, record }), t('共有を再送しました。'), t('再送できませんでした。'))}
    onReseal={(record) => void run(() => resealUseOnlyShare({ session, entries, sourceEntries, record }), (result) => result.changed ? t('受け手の端末へ送り直しました。') : t('受け手の端末も項目も前と同じなので、送り直す物はありませんでした。'), t('送り直せませんでした。'))}
    onRevoke={(record) => void run(() => revokeOwnedUseOnlyShare({ session, entries, record }), t('共有を解除しました。'), t('共有を解除できませんでした。'))}
    onClose={onClose}
  />
}
