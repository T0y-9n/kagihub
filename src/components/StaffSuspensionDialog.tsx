import { failureText } from '../i18n/failureText'
import { LoaderCircle, ShieldAlert, UserCheck, UserX, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import type { VaultSession } from '../storage/vaultPersistence'
import { reactivateStaffUser, suspendStaffUser, type ReactivatedStaffResult, type SuspendedStaffResult } from '../sync/ownerAdministration'
import { listOwnerManagedUsers, type OwnerManagedUser } from '../sync/ownerRecovery'
import type { StaffKeyRotationResult } from '../sync/vaultSync'
import { t } from '../i18n'
import { DevicePairingDialog } from './DevicePairingDialog'
import { StaffRotationPending } from './StaffRotationPending'
import { keptStaffSelection } from './staffSelection'

export function StaffSuspensionDialog({ session, onRotate, onReviewPersonal, confirmRecoveryWithHello, onClose }: {
  session: VaultSession
  /** Finishes a waiting key change. `leaveOut` names the devices the owner chose to go on without. */
  onRotate: (leaveOut?: readonly string[]) => Promise<StaffKeyRotationResult>
  onReviewPersonal: (userId: string) => void
  confirmRecoveryWithHello?: (check: (userKek: Uint8Array) => Promise<boolean>) => Promise<boolean>
  onClose: () => void
}) {
  const [users, setUsers] = useState<OwnerManagedUser[]>([])
  const [selectedUserId, setSelectedUserId] = useState('')
  // Remembers who was confirmed, so a tick given for one person never carries over to another.
  const [confirmedFor, setConfirmedFor] = useState('')
  const [result, setResult] = useState<SuspendedStaffResult | null>(null)
  const [rotation, setRotation] = useState<StaffKeyRotationResult>()
  const [reactivated, setReactivated] = useState<ReactivatedStaffResult | null>(null)
  const [busy, setBusy] = useState(true)
  const [members, setMembers] = useState<OwnerManagedUser[]>([])
  const [recovering, setRecovering] = useState(false)
  const [error, setError] = useState('')
  const selected = users.find((user) => user.id === selectedUserId)
  const confirmationKey = selected ? `${selected.status}:${selected.id}` : ''
  const confirmed = confirmationKey !== '' && confirmedFor === confirmationKey

  useEffect(() => {
    if (result) return
    let active = true
    void listOwnerManagedUsers(session).then(async (items) => {
      if (!active) return
      setMembers(items)
      const staff = items.filter((user) => user.id !== session.identity.userId && user.role !== 'owner')
      setUsers(staff); setSelectedUserId((current) => keptStaffSelection(staff, current))
      // An earlier suspension can still be waiting for a device, and this is where the owner deals with it.
      const waiting = await onRotate().catch(() => undefined)
      if (active) setRotation(waiting?.pending === 'recipients' ? waiting : undefined)
    }).catch((caught) => { if (active) setError(failureText(caught, t('スタッフ一覧を取得できませんでした。'))) })
      .finally(() => { if (active) setBusy(false) })
    return () => { active = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- onRotate is a new function on every render of the app.
  }, [session, result])

  const suspend = async () => {
    if (!selected || !confirmed || selected.status !== 'active') return
    setBusy(true); setError('')
    try {
      const next = await suspendStaffUser(session, selected.id)
      setResult(next); setUsers((current) => current.map((user) => user.id === next.userId ? { ...user, status: 'suspended' } : user))
      if (next.removedMembershipCount > 0) {
        setRotation(await onRotate().catch((): StaffKeyRotationResult => ({ rotated: 0, pending: 'retry' })))
      }
    } catch (caught) { setError(failureText(caught, t('スタッフを停止できませんでした。'))) }
    finally { setBusy(false) }
  }

  const leaveOut = async (deviceIds: string[]) => {
    setBusy(true); setError('')
    try { setRotation(await onRotate(deviceIds)) }
    catch (caught) { setError(failureText(caught, t('共有の鍵を切り替えられませんでした。'))) }
    finally { setBusy(false) }
  }

  const reactivate = async () => {
    if (!selected || !confirmed || selected.status !== 'suspended') return
    setBusy(true); setError('')
    try {
      const next = await reactivateStaffUser(session, selected.id)
      setReactivated(next); setUsers((current) => current.map((user) => user.id === next.userId ? { ...user, status: 'active' } : user))
    } catch (caught) { setError(failureText(caught, t('スタッフを再有効化できませんでした。'))) }
    finally { setBusy(false) }
  }

  const pendingRecipientIds = rotation?.pendingRecipientUserIds ?? []
  const pendingNames = pendingRecipientIds.flatMap((id) => {
    const user = users.find((candidate) => candidate.id === id)
    return user ? [t('{name}さん', { name: user.displayName })] : []
  })
  const pendingRecipientLabel = pendingNames.length > 0 && pendingNames.length === pendingRecipientIds.length
    ? pendingNames.join(t('、'))
    : rotation?.pending === 'unverified' ? t('確認できない端末の利用者') : t('受取鍵が未登録の利用者')
  const pendingNotice = rotation?.pending === 'recipients'
    ? t('{recipients}が端末を解錠して受取鍵を登録した後、確認済みの管理者端末の解錠で共有の鍵が切り替わります。', { recipients: pendingRecipientLabel })
    : rotation?.pending === 'unverified'
      ? t('{recipients}に確認できない端末があるため、共有の鍵を切り替えていません。心当たりのない端末は失効し、使う端末は追加し直してください。', { recipients: pendingRecipientLabel })
      : t('確認済みの管理者端末が次に解錠すると、共有の鍵の切り替えを試みます。')

  const pendingPanel = rotation && (rotation.pending || rotation.rotated === 0)
    ? <StaffRotationPending notice={pendingNotice} devices={rotation.pending === 'recipients' ? rotation.pendingRecipientDevices ?? [] : []}
        nameOf={(id) => members.find((user) => user.id === id)?.displayName} busy={busy} onLeaveOut={(ids) => void leaveOut(ids)} />
    : null

  if (recovering && selected?.status === 'active' && selected.role !== 'owner') {
    return <DevicePairingDialog session={session} recoveryStaff={{ ...selected, role: selected.role }}
      confirmRecoveryWithHello={confirmRecoveryWithHello} onClose={() => setRecovering(false)} onCurrentDeviceRevoked={onClose} />
  }

  return <div className="modal-backdrop"><section className="modal staff-suspension-dialog" role="dialog" aria-modal="true" aria-label={t('退職スタッフを停止')}>
    <div className="modal-header"><div><span className="eyebrow">Owner</span><h2>{t('退職・利用停止')}</h2></div><button type="button" className="icon-button" data-escape-closes onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
    {result ? <div aria-live="polite">
      <div className="suspension-result"><ShieldAlert /><div>
        <strong>{t('停止しました')}</strong>
        <span>{t('{revokedDeviceCount}台の端末を失効しました。個人金庫は保持しています。', { revokedDeviceCount: result.revokedDeviceCount })}</span>
        {rotation && rotation.rotated > 0 && <p>{t('共有の鍵を切り替えました（{count} 件の共有）', { count: rotation.rotated })}</p>}
      </div></div>
      {result.removedMembershipCount > 0 && busy && !rotation && <div className="staff-rotation-progress">{t('共有の鍵を切り替えています。')}</div>}
      {pendingPanel}
    </div> : busy && users.length === 0 ? <div className="dialog-loading"><LoaderCircle className="spin" />{t('スタッフを確認しています…')}</div> : <>
      {pendingPanel}
      {rotation && rotation.rotated > 0 && <p role="status">{t('共有の鍵を切り替えました（{count} 件の共有）', { count: rotation.rotated })}</p>}
      <label>{t('対象スタッフ')}<select value={selectedUserId} onChange={(event) => { setSelectedUserId(event.target.value); setConfirmedFor(''); setReactivated(null); setError('') }}><option value="">{t('選択してください')}</option>{users.map((user) => <option key={user.id} value={user.id}>{t('{displayName}（{value}）', { displayName: user.displayName, value: user.status === 'active' ? t('利用中') : user.status === 'suspended' ? t('停止済み') : t('招待中') })}</option>)}</select></label>
      {selected && <div className="suspension-impact"><div className="selected-user"><UserX /><div><strong>{selected.displayName}</strong><span>{selected.email}</span></div></div>
        {selected.status === 'active' && !reactivated && <>
          <div className="safety-callout danger-callout"><ShieldAlert /><p><strong>{t('停止すると変わること')}</strong>{t('このスタッフのすべての通常端末を失効し、共有金庫へ接続できなくします。個人金庫は削除せず、管理者の引継ぎ確認用に保持します。')}</p></div>
          <button type="button" className="secondary wide" onClick={() => onReviewPersonal(selected.id)}>{t('停止前に個人金庫を読み取り確認')}</button>
          <label className="confirmation-check"><input type="checkbox" checked={confirmed} onChange={(event) => setConfirmedFor(event.target.checked ? confirmationKey : '')} />{t('対象者と影響を確認し、このスタッフを停止します')}</label>
          <button type="button" className="danger-action wide" disabled={!confirmed || busy} onClick={() => void suspend()}>{busy ? <LoaderCircle className="spin" /> : <UserX size={17} />}{t('スタッフを停止して全端末を失効')}</button>
        </>}
        {selected.status === 'suspended' && !reactivated && <>
          <div className="safety-callout"><UserCheck /><p><strong>{t('再有効化でできること')}</strong>{t('共有金庫への参加を停止前の状態へ戻します。失効した端末は戻らないため、再有効化後に「iPhone・PCを追加」でこのスタッフの端末を接続してください。操作は監査履歴に残ります。')}</p></div>
          <label className="confirmation-check"><input type="checkbox" checked={confirmed} onChange={(event) => setConfirmedFor(event.target.checked ? confirmationKey : '')} />{t('対象者を確認し、このスタッフを再有効化します')}</label>
          <button type="button" className="primary wide" disabled={!confirmed || busy} onClick={() => void reactivate()}>{busy ? <LoaderCircle className="spin" /> : <UserCheck size={17} />}{t('スタッフを再有効化します')}</button>
        </>}
        {reactivated && <div className="suspension-result"><UserCheck /><div><strong>{t('再有効化しました')}</strong><span>{t('共有金庫の参加 {restoredMembershipCount}件を戻しました。端末は改めて接続が必要です。', { restoredMembershipCount: reactivated.restoredMembershipCount })}</span></div></div>}
        {selected.status === 'active' && <button type="button" className="secondary wide" disabled={busy} onClick={() => setRecovering(true)}>{t('スタッフの端末を復旧')}</button>}
      </div>}
    </>}
    {error && <p className="form-error" role="alert">{error}</p>}
  </section></div>
}
