import { failureText } from '../i18n/failureText'
import { hasSyncStatus } from '../sync/syncStatusError'
import { CheckCircle2, Download, KeyRound, LoaderCircle, RefreshCw, UserPlus, X } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { encodeQr, qrToSvg, validateKeyFile, type KeyFileV1 } from '../core'
import { toCrockfordBase32 } from '../core/encoding'
import type { VaultSession } from '../storage/vaultPersistence'
import {
  approveStaffProvisioning, clearStaffProvisioningSecrets, finalizeStaffProvisioning, getStaffProvisioningStatus,
  prepareOwnerStaffProvisioning, startStaffProvisioning,
  type PreparedOwnerStaffProvisioning, type StaffProvisioningInvitation, type StaffProvisioningInvitationPackage,
  type StaffProvisioningStatus,
} from '../sync/staffProvisioning'
import { getFormatLocale, t } from '../i18n/index.ts'

const KEY_FILE_MAX_BYTES = 1024 * 1024

interface ActiveInvitation extends StaffProvisioningInvitation {
  displayName: string
  email: string
}

function downloadInvitation(invitation: StaffProvisioningInvitationPackage): void {
  const blob = new Blob([JSON.stringify(invitation, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = 'kagihub-staff-invitation.json'
  anchor.click()
  URL.revokeObjectURL(url)
}

function clientLabel(value: NonNullable<StaffProvisioningStatus['newDevice']>['clientType']): string {
  return { iphone: 'iPhone', ipad: 'iPad', android: 'Android', desktop: 'PC', browser: t('ブラウザ') }[value]
}

export function StaffProvisioningDialog({ session, onClose }: { session: VaultSession; onClose: () => void }) {
  const [displayName, setDisplayName] = useState('')
  const [email, setEmail] = useState('')
  const [role, setRole] = useState<'member' | 'manager'>('member')
  const [active, setActive] = useState<ActiveInvitation | null>(null)
  const [status, setStatus] = useState<StaffProvisioningStatus | null>(null)
  const [prepared, setPrepared] = useState<PreparedOwnerStaffProvisioning | null>(null)
  const [approved, setApproved] = useState(false)
  const [passphrase, setPassphrase] = useState('')
  const [keyFile, setKeyFile] = useState<KeyFileV1 | null>(null)
  const [confirmed, setConfirmed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [ended, setEnded] = useState(false)
  const mounted = useRef(false)
  const expiresLabel = useMemo(() => active
    ? new Date(active.invitation.expiresAt).toLocaleString(getFormatLocale(), {
      year: 'numeric', month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit',
    }) : '', [active])

  const refresh = useCallback(async (manual = false) => {
    if (!active || ended || status?.state === 'activated') return
    if (Date.parse(active.invitation.expiresAt) <= Date.now()) {
      setError(t('スタッフ招待の有効期限が切れました。閉じて新しい招待を発行してください。'))
      clearStaffProvisioningSecrets(active)
      setEnded(true)
      return
    }
    try { setStatus(await getStaffProvisioningStatus(session, active.invitationId)); setError('') }
    catch (caught) {
      const message = failureText(caught, t('スタッフ端末の状態を確認できませんでした。'))
      if (hasSyncStatus(caught, 'claimed-elsewhere')) {
        clearStaffProvisioningSecrets(active)
        setEnded(true)
        setError(message)
      } else if (manual) setError(message)
    }
  }, [active, ended, session, status?.state])

  useEffect(() => {
    if (!active || status?.state === 'activated') return
    const timer = window.setInterval(() => void refresh(false), 2500)
    void refresh(false)
    return () => window.clearInterval(timer)
  }, [active, refresh, status?.state])

  useEffect(() => () => { if (active) clearStaffProvisioningSecrets(active) }, [active])
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  const start = async () => {
    if (!displayName.trim() || !email.trim()) return
    setBusy(true); setError('')
    try {
      const result = await startStaffProvisioning(session, { displayName: displayName.trim(), email: email.trim(), role })
      if (!mounted.current) { clearStaffProvisioningSecrets(result); return }
      setActive({ ...result, displayName: displayName.trim(), email: email.trim() })
    } catch (caught) { setError(failureText(caught, t('スタッフ招待を発行できませんでした。'))) }
    finally { setBusy(false) }
  }

  const loadKeyFile = async (file?: File) => {
    if (!file) return
    if (file.size > KEY_FILE_MAX_BYTES) { setError(t('key ファイルが大きすぎます。')); return }
    try { setKeyFile(await validateKeyFile(JSON.parse(await file.text()) as unknown)); setError('') }
    catch { setKeyFile(null); setError(t('管理者本人の key ファイルを選んでください。')) }
  }

  const prepare = async () => {
    if (!active || ended) return
    setBusy(true); setError('')
    try { setPrepared(await prepareOwnerStaffProvisioning(session, active)); setConfirmed(false) }
    catch (caught) { setError(failureText(caught, t('スタッフ用の暗号化準備ができませんでした。'))) }
    finally { setBusy(false) }
  }

  const approve = async () => {
    if (!active || !prepared || !confirmed || !keyFile || passphrase.length < 12 || ended) return
    setBusy(true); setError('')
    try {
      await approveStaffProvisioning(prepared, session, active, true, passphrase, keyFile)
      setApproved(true); setPassphrase(''); setKeyFile(null); setConfirmed(false)
      await refresh(true)
    } catch (caught) { setError(failureText(caught, t('暗号化準備を承認できませんでした。'))) }
    finally { setBusy(false) }
  }

  const finalize = async () => {
    if (!active || status?.state !== 'staff-wrapped') return
    setBusy(true); setError('')
    try { await finalizeStaffProvisioning(session, active.invitationId); await refresh(true) }
    catch (caught) { setError(failureText(caught, t('スタッフ登録を確定できませんでした。共有金庫を同期してから再試行してください。'))) }
    finally { setBusy(false) }
  }

  const close = () => {
    if (active) clearStaffProvisioningSecrets(active)
    setPrepared(null); setApproved(false); setPassphrase(''); setKeyFile(null); setConfirmed(false); setActive(null); setStatus(null); onClose()
  }
  const waitingForClaim = active && !status
  const keyReady = status?.state === 'key-ready'
  const ownerProvisioned = status?.state === 'owner-provisioned'
  const staffWrapped = status?.state === 'staff-wrapped'
  const activated = status?.state === 'activated'
  const invitationCode = waitingForClaim && !ended && active.keyPair ? toCrockfordBase32(active.inviteSecret) : ''
  const invitationQr = invitationCode ? qrToSvg(encodeQr(JSON.stringify({
    invitation: active?.invitation, secret: invitationCode,
  }), { errorCorrection: 'M' }), { moduleSize: 4, quietZone: 4, title: t('スタッフ招待QR') }) : ''

  return <div className="modal-backdrop"><section className="modal staff-provisioning-dialog" role="dialog" aria-modal="true" aria-label={t('スタッフを招待')}>
    <div className="modal-header"><div><span className="eyebrow">Owner</span><h2>{t('スタッフの初回登録')}</h2></div><button type="button" className="icon-button" onClick={close} aria-label={t('閉じる')}><X /></button></div>
    {!active && <div className="staff-invite-form"><p className="dialog-lead">{t('スタッフ本人が自分の金庫パスフレーズと key ファイルを作り、管理者は中身を受け取らずに共有・個人金庫を用意します。')}</p><div className="form-grid"><label>{t('スタッフ名')}<input value={displayName} maxLength={128} onChange={(event) => setDisplayName(event.target.value)} autoComplete="off" /></label><label>{t('メールアドレス')}<input type="email" value={email} maxLength={320} onChange={(event) => setEmail(event.target.value)} autoComplete="off" /></label><label className="span-2">{t('権限')}<select value={role} onChange={(event) => setRole(event.target.value as typeof role)}><option value="member">{t('スタッフ')}</option><option value="manager">{t('共有金庫の編集担当')}</option></select></label></div><button type="button" className="primary wide" disabled={busy || !displayName.trim() || !email.trim()} onClick={() => void start()}>{busy ? <LoaderCircle className="spin" /> : <UserPlus size={17} />}{t('一回限りの招待を発行')}</button></div>}
    {active && <div className="staff-provisioning-stage">
      <div className="selected-user"><UserPlus /><div><strong>{active.displayName}</strong><span>{active.email}</span></div></div>
      <div className="provisioning-progress" aria-label={t('初回登録の進行状況')}><span className="done">{t('招待発行')}</span><span className={status ? 'done' : 'current'}>{t('本人準備')}</span><span className={ownerProvisioned || staffWrapped || activated ? 'done' : keyReady ? 'current' : ''}>{t('暗号準備')}</span><span className={staffWrapped || activated ? 'done' : ownerProvisioned ? 'current' : ''}>{t('本人確認')}</span><span className={activated ? 'done' : staffWrapped ? 'current' : ''}>{t('有効化')}</span></div>
      {waitingForClaim && !ended && <><h3>{t('1. スタッフ本人に招待を渡す')}</h3><p>{t('期限は {expiresLabel} です。本人の端末でこのQRを読み取ってください。', { expiresLabel })}</p>
        <div className="pairing-qr" aria-label={t('スタッフ招待QR')} dangerouslySetInnerHTML={{ __html: invitationQr }} />
        <p>{t('QRが使えない場合は招待JSONを渡し、招待コードを本人に直接伝えてください。')}</p>
        <button type="button" className="secondary wide" onClick={() => downloadInvitation(active.invitation)}><Download size={17} />{t('スタッフ招待JSONを保存')}</button>
        <div className="fingerprint"><span>{t('招待コード')}</span><strong>{invitationCode}</strong></div>
        <div className="pairing-wait"><LoaderCircle className="spin" /><span>{t('スタッフ端末の準備を待っています')}</span><button type="button" className="text-button" onClick={() => void refresh(true)}><RefreshCw size={14} />{t('今すぐ確認')}</button></div></>}
      {keyReady && !prepared && !ended && <><h3>{t('2. スタッフ端末を確認する')}</h3>{status.newDevice && <dl className="pairing-device"><div><dt>{t('端末')}</dt><dd>{status.newDevice.deviceName}</dd></div><div><dt>{t('種類')}</dt><dd>{clientLabel(status.newDevice.clientType)}</dd></div></dl>}
        <button type="button" className="primary wide" disabled={busy} onClick={() => void prepare()}>{busy ? <LoaderCircle className="spin" /> : <KeyRound size={17} />}{t('照合番号を表示')}</button></>}
      {prepared && !approved && !ended && <><h3>{t('3. スタッフ端末と照合')}</h3><div className="fingerprint"><span>{t('{recipientDeviceName} の照合番号', { recipientDeviceName: prepared.transcript.recipientDeviceName })}</span><strong>{prepared.confirmationCode}</strong></div>
        <label className="confirmation-check"><input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />{t('両端末の名前と6桁の照合番号が一致しました')}</label>
        <label>{t('管理者の金庫パスフレーズ')}<input type="password" value={passphrase} onChange={(event) => setPassphrase(event.target.value)} autoComplete="current-password" /></label>{passphrase.length > 0 && passphrase.length < 12 && <p className="setup-stage-status" aria-live="polite">{t('金庫パスフレーズは12文字以上です。あと{count}文字', { count: 12 - passphrase.length })}</p>}
        <label className={`keyfile-drop ${keyFile ? 'has-file' : ''}`}><KeyRound /><strong>{keyFile ? t('管理者 key ファイルを確認しました') : t('管理者の.kvkeyを選ぶ')}</strong><input type="file" accept=".kvkey,application/json" onChange={(event) => void loadKeyFile(event.target.files?.[0])} /></label>
        <button type="button" className="primary wide" disabled={!confirmed || !keyFile || passphrase.length < 12 || busy} onClick={() => void approve()}>{busy ? <LoaderCircle className="spin" /> : <CheckCircle2 size={17} />}{t('鍵の引き渡しを承認')}</button></>}
      {ownerProvisioned && <div className="pairing-complete"><LoaderCircle className="spin" /><h3>{t('スタッフ本人の二重鍵処理待ち')}</h3><button type="button" className="text-button" onClick={() => void refresh(true)}><RefreshCw size={14} />{t('今すぐ確認')}</button></div>}
      {staffWrapped && <div className="provisioning-finalize"><CheckCircle2 /><div><h3>{t('スタッフ側の準備が完了しました')}</h3><p>{t('共有金庫が途中で更新されていないことを確認し、登録を原子的に確定します。')}</p></div><button type="button" className="primary wide" disabled={busy} onClick={() => void finalize()}>{busy ? <LoaderCircle className="spin" /> : <CheckCircle2 size={17} />}{t('スタッフを有効化')}</button></div>}
      {activated && <div className="pairing-complete"><CheckCircle2 /><h3>{t('スタッフを有効化しました')}</h3><p>{t('スタッフ端末は本人の金庫パスフレーズと key ファイルで初めて開けます。')}</p><button type="button" className="primary" onClick={close}>{t('閉じる')}</button></div>}
    </div>}
    {error && <p className="form-error" role="alert">{error}</p>}
    <p className="local-note">{t('スタッフの金庫パスフレーズ、key ファイル、保存項目のID・パスワード、復号鍵は管理者画面や招待JSONへ出ません。')}</p>
  </section></div>
}
