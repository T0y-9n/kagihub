import { failureText } from '../i18n/failureText'
import { hasSyncStatus } from '../sync/syncStatusError'
import { CheckCircle2, KeyRound, LoaderCircle, QrCode, RefreshCw, ShieldAlert, UserCheck, X } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { encodeQr, qrToSvg, validateKeyFile, type KeyFileV1 } from '../core'
import { fromCrockfordBase32, toBase64Url, toCrockfordBase32 } from '../core/encoding'
import { QrScanner } from './QrScanner'
import type { VaultSession } from '../storage/vaultPersistence'
import { listOwnerManagedUsers, type OwnerManagedUser } from '../sync/ownerRecovery'
import { SyncHttpError } from '../sync/syncClient'
import {
  activateTransferredOwnership, approveOwnerTransfer, finalizeOwnerTransfer, getOwnerTransferStatus,
  clearOwnerTransferSecrets, joinOwnerTransfer, parseOwnerTransferPackage, prepareOwnerTransfer, receiveOwnerTransfer,
  returnOwnerManagementWrap, startOwnerTransfer,
  type ActiveOwnerTransfer, type AwaitingOwnerTransferActivation, type OwnerTransferPackageV2, type OwnerTransferStatus,
  type PendingOwnerTransfer, type PreparedOwnerTransfer, type ReceivedOwnerTransfer,
} from '../sync/ownerTransfer'
import { getFormatLocale, t } from '../i18n/index.ts'

const FILE_MAX_BYTES = 1024 * 1024

function useTransferSecret(state: ActiveOwnerTransfer | null) {
  useEffect(() => {
    if (!state) return
    const timer = window.setTimeout(() => clearOwnerTransferSecrets(state), Math.max(0, Date.parse(state.transfer.expiresAt) - Date.now()))
    return () => { window.clearTimeout(timer); clearOwnerTransferSecrets(state) }
  }, [state])
}

async function readKeyFile(file: File): Promise<KeyFileV1> {
  if (file.size > FILE_MAX_BYTES) throw new Error(t('key ファイルが大きすぎます。'))
  return validateKeyFile(JSON.parse(await file.text()) as unknown)
}

export function OwnerTransferDialog({ session, onTransferred, onClose }: {
  session: VaultSession
  onTransferred: () => void
  onClose: () => void
}) {
  const [users, setUsers] = useState<OwnerManagedUser[]>([])
  const [targetUserId, setTargetUserId] = useState('')
  const [active, setActive] = useState<ActiveOwnerTransfer | null>(null)
  const transfer = active?.transfer
  useTransferSecret(active)
  const [status, setStatus] = useState<OwnerTransferStatus | null>(null)
  const [prepared, setPrepared] = useState<PreparedOwnerTransfer | null>(null)
  const [approved, setApproved] = useState(false)
  const [passphrase, setPassphrase] = useState('')
  const [keyFile, setKeyFile] = useState<KeyFileV1 | null>(null)
  const [startConfirmed, setStartConfirmed] = useState(false)
  const [confirmedDigest, setConfirmedDigest] = useState<string>()
  const candidate = status?.rotationCandidate
  const finalConfirmed = Boolean(candidate && candidate.rotationDigest === confirmedDigest)
  useEffect(() => {
    setConfirmedDigest(previous => previous === candidate?.rotationDigest ? previous : undefined)
  }, [candidate?.rotationDigest])
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const inviteCode = active?.keyPair && (!status || status.state === 'pending') && Date.parse(active.transfer.expiresAt) > Date.now()
    ? toCrockfordBase32(active.secret) : ''
  const inviteQr = inviteCode ? qrToSvg(encodeQr(JSON.stringify({
    invitation: transfer, secret: inviteCode,
  }), { errorCorrection: 'M' }), { moduleSize: 4, quietZone: 4, title: t('管理者移譲の招待QR') }) : ''
  const target = users.find((user) => user.id === targetUserId)

  useEffect(() => {
    let active = true
    void listOwnerManagedUsers(session).then((items) => {
      if (!active) return
      const eligible = items.filter((user) => user.id !== session.identity.userId && user.status === 'active' && user.role !== 'owner')
      setUsers(eligible); setTargetUserId(eligible[0]?.id ?? '')
    }).catch((caught) => { if (active) setError(failureText(caught, t('移譲先を取得できませんでした。'))) })
      .finally(() => { if (active) setBusy(false) })
    return () => { active = false }
  }, [session])

  const refresh = useCallback(async (manual = false) => {
    if (!transfer || status?.state === 'completed') return
    if (Date.parse(transfer.expiresAt) <= Date.now()) { setError(t('管理者移譲の有効期限が切れました。閉じてやり直してください。')); return }
    try {
      const latest = await getOwnerTransferStatus(session, transfer.transferId)
      setStatus(latest)
      if (latest.state === 'cancelled' || latest.state === 'expired') {
        if (active) clearOwnerTransferSecrets(active)
        setPrepared(null)
      }
    }
    catch (caught) { if (manual) setError(failureText(caught, t('移譲先の状態を確認できませんでした。'))) }
  }, [active, session, status?.state, transfer])
  useEffect(() => {
    if (!transfer || status?.state === 'completed') return
    const timer = window.setInterval(() => void refresh(false), 2500); void refresh(false)
    return () => window.clearInterval(timer)
  }, [refresh, status?.state, transfer])

  const start = async () => {
    if (!target || !startConfirmed) return
    setBusy(true); setError('')
    try { setActive(await startOwnerTransfer(session, target.id)) }
    catch (caught) { setError(failureText(caught, t('管理者移譲を開始できませんでした。'))) }
    finally { setBusy(false) }
  }
  const loadKey = async (file?: File) => {
    if (!file) return
    try { setKeyFile(await readKeyFile(file)); setError('') }
    catch (caught) { setKeyFile(null); setError(failureText(caught, t('管理者の key ファイルを読めませんでした。'))) }
  }
  const prepare = async () => {
    if (!active) return
    setBusy(true); setError('')
    try { setPrepared(await prepareOwnerTransfer(session, active)) }
    catch (caught) { setError(failureText(caught, t('移譲用の暗号化準備ができませんでした。'))) }
    finally { setBusy(false) }
  }
  const approve = async () => {
    if (!prepared || !keyFile || passphrase.length < 12) return
    setBusy(true); setError('')
    try { await approveOwnerTransfer(prepared, session, true, passphrase, keyFile); setApproved(true); setPassphrase(''); setKeyFile(null); await refresh(true) }
    catch (caught) { setError(failureText(caught, t('移譲先へ暗号化準備を送れませんでした。'))) }
    finally { setBusy(false) }
  }
  const finalize = async () => {
    if (!prepared || !candidate || status?.state !== 'target-wrapped' || !finalConfirmed) return
    setBusy(true); setError('')
    try { await finalizeOwnerTransfer(session, prepared, candidate); onTransferred() }
    catch (caught) {
      setConfirmedDigest(undefined)
      if (caught instanceof SyncHttpError && caught.status === 401) { onTransferred(); return }
      setError(caught instanceof SyncHttpError && caught.status === 409
        ? t('更新候補を確定できませんでした。移譲先で候補を作り直してから、もう一度確認してください。')
        : failureText(caught, t('管理者移譲を確定できませんでした。')))
      await refresh(false)
    }
    finally { setBusy(false) }
  }
  const close = () => { setPrepared(null); setPassphrase(''); setKeyFile(null); setActive(null); setStatus(null); onClose() }

  return <div className="modal-backdrop"><section className="modal owner-transfer-dialog" role="dialog" aria-modal="true" aria-label={t('管理者を移譲')}>
    <div className="modal-header"><div><span className="eyebrow">{t('単独管理者')}</span><h2>{t('会社の管理者を移譲')}</h2></div><button type="button" className="icon-button" onClick={close} aria-label={t('閉じる')}><X /></button></div>
    {!transfer && <div className="owner-transfer-stage"><label>{t('新しい管理者')}<select value={targetUserId} onChange={(event) => { setTargetUserId(event.target.value); setStartConfirmed(false) }}><option value="">{t('選択してください')}</option>{users.map((user) => <option key={user.id} value={user.id}>{t('{displayName}（{email}）', { displayName: user.displayName, email: user.email })}</option>)}</select></label>{target && <><div className="safety-callout danger-callout"><ShieldAlert /><p><strong>{t('移譲は管理者の追加ではありません')}</strong>{t('確定と同時に現在の管理者は一般スタッフになります。現在の管理者が持つ通常端末と写しの機器用の接続キーはすべて失効します。')}</p></div><ul className="impact-list"><li>{t('新管理者は自分の金庫パスフレーズと key ファイルで会社管理鍵を保護します。')}</li><li>{t('金庫の写しを置く機器を使っている場合は、新しい管理者が接続キーを作り直して、つなぎ直してください。')}</li><li>{t('現在の管理者端末は確定直後にロックします。')}</li></ul><label className="confirmation-check"><input type="checkbox" checked={startConfirmed} onChange={(event) => setStartConfirmed(event.target.checked)} />{t('移譲先と影響を確認しました')}</label><button type="button" className="danger-action wide" disabled={!startConfirmed || busy} onClick={() => void start()}>{busy ? <LoaderCircle className="spin" /> : <UserCheck size={17} />}{t('一回限りの移譲を開始')}</button></>}</div>}
    {transfer && <div className="owner-transfer-stage">
      {inviteCode && <><h3>{t('1. 移譲先へ招待を渡す')}</h3><p>{t('対面か、本人だけが読める確認済みの経路で渡します。有効期限は{value}です。', { value: new Date(transfer.expiresAt).toLocaleTimeString(getFormatLocale(), { hour: '2-digit', minute: '2-digit' }) })}</p><div className="pairing-qr" aria-label={t('管理者移譲の招待QR')} dangerouslySetInnerHTML={{ __html: inviteQr }} />
        <p>{t('QRが使えない場合は招待情報と26文字のコードを本人に直接伝えてください。')}</p>
        <label>{t('招待情報')}<textarea readOnly value={JSON.stringify(transfer)} spellCheck={false} /></label>
        <div className="fingerprint"><span>{t('招待コード')}</span><strong>{inviteCode}</strong></div><div className="pairing-wait"><LoaderCircle className="spin" />{t('移譲先端末を待っています')}<button type="button" className="text-button" onClick={() => void refresh(true)}><RefreshCw size={14} />{t('確認')}</button></div></>}
      {status?.state === 'target-ready' && !prepared && <button type="button" className="primary wide" disabled={busy} onClick={() => void prepare()}>{t('移譲先端末を確認')}</button>}
      {prepared && !approved && status?.state !== 'cancelled' && status?.state !== 'expired' && <>
        <h3>{t('2. 移譲先端末と照合')}</h3>
        <div className="fingerprint"><span>{prepared.transcript.recipientDeviceName}</span><strong>{prepared.comparisonCode}</strong></div>
        <p>{t('移譲先の画面と端末名・6桁の番号を見比べてください。')}</p>
        <label>{t('管理者の金庫パスフレーズ')}<input type="password" value={passphrase} onChange={(event) => setPassphrase(event.target.value)} autoComplete="current-password" /></label>
        {passphrase.length > 0 && passphrase.length < 12 && <p className="setup-stage-status" aria-live="polite">{t('金庫パスフレーズは12文字以上です。あと{count}文字', { count: 12 - passphrase.length })}</p>}
        <label className={`keyfile-drop ${keyFile ? 'has-file' : ''}`}><KeyRound /><strong>{keyFile ? t('管理者 key ファイルを確認しました') : t('管理者の.kvkeyを選ぶ')}</strong><input type="file" accept=".kvkey,application/json" onChange={(event) => void loadKey(event.target.files?.[0])} /></label>
        <button type="button" className="primary wide" disabled={!keyFile || passphrase.length < 12 || busy} onClick={() => void approve()}>{t('一致したので会社管理鍵を送る')}</button>
      </>}
      {status?.state === 'owner-provisioned' && <div className="pairing-complete"><LoaderCircle className="spin" /><h3>{t('移譲先の二重鍵処理待ち')}</h3><button type="button" className="text-button" onClick={() => void refresh(true)}>{t('今すぐ確認')}</button></div>}
      {status?.state === 'target-wrapped' && candidate && <><div className="safety-callout danger-callout"><ShieldAlert /><p><strong>{t('最後の確認')}</strong>{t('確定後、この端末を含む旧管理者の通常端末と写しの機器用の接続キーが失効し、操作は取り消せません。写しの機器は、新しい管理者がつなぎ直してください。')}</p></div><label className="confirmation-check"><input type="checkbox" checked={finalConfirmed} onChange={(event) => setConfirmedDigest(event.target.checked ? candidate.rotationDigest : undefined)} />{t('現在の管理者権限を手放し、全端末を失効します')}</label><button type="button" className="danger-action wide" disabled={!finalConfirmed || busy} onClick={() => void finalize()}>{busy ? <LoaderCircle className="spin" /> : <CheckCircle2 size={17} />}{t('管理者移譲を確定してロック')}</button></>}
      {(status?.state === 'expired' || status?.state === 'cancelled') && <div className="safety-callout danger-callout"><ShieldAlert /><p><strong>{t('この移譲は利用できません')}</strong>{t('{value}画面を閉じ、新しい招待を発行してください。', { value: status.state === 'expired' ? t('有効期限が切れました。') : t('異なる受取申請が届いた可能性があります。') })}</p></div>}
    </div>}
    {error && <p className="form-error" role="alert">{error}</p>}
  </section></div>
}

export function ReceiveOwnerTransferDialog({ session, onActivated, onClose }: {
  session: VaultSession
  onActivated: () => void
  onClose: () => void
}) {
  const [invitationText, setInvitationText] = useState('')
  const [inviteCode, setInviteCode] = useState('')
  const [scanning, setScanning] = useState(false)
  const [pending, setPending] = useState<PendingOwnerTransfer | null>(null)
  useTransferSecret(pending)
  const [received, setReceived] = useState<ReceivedOwnerTransfer | null>(null)
  const [awaiting, setAwaiting] = useState<AwaitingOwnerTransferActivation | null>(null)
  const [passphrase, setPassphrase] = useState('')
  const [keyFile, setKeyFile] = useState<KeyFileV1 | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const join = async (invitation: unknown, code: string) => {
    setBusy(true); setError('')
    let secret: Uint8Array | undefined
    try {
      if (!invitation || typeof invitation !== 'object' || code.replace(/[\s-]/gu, '').length !== 26) {
        throw new Error(t('招待情報と26文字の招待コードを確認してください。'))
      }
      secret = fromCrockfordBase32(code, 16)
      const transfer: OwnerTransferPackageV2 = parseOwnerTransferPackage({ ...invitation, inviteSecret: toBase64Url(secret) })
      setPending(await joinOwnerTransfer(transfer, session))
      setInvitationText(''); setInviteCode('')
    } catch (caught) {
      setError(failureText(caught, t('管理者移譲へ参加できませんでした。')))
    } finally { secret?.fill(0); setBusy(false) }
  }
  const joinManually = () => {
    try { void join(JSON.parse(invitationText) as unknown, inviteCode) }
    catch { setError(t('招待情報を読み取れませんでした。')) }
  }
  const joinFromQr = (value: string) => {
    const packet = JSON.parse(value) as { invitation?: unknown; secret?: unknown }
    if (typeof packet?.secret !== 'string') throw new Error(t('管理者移譲の招待QRを読み取ってください。'))
    setScanning(false)
    void join(packet.invitation, packet.secret)
  }
  const refresh = useCallback(async (manual = false) => {
    if (!pending || received || awaiting) return
    if (Date.parse(pending.transfer.expiresAt) <= Date.now()) { setError(t('管理者移譲の有効期限が切れました。新しい招待を受け取ってください。')); return }
    try { setReceived(await receiveOwnerTransfer(pending, session)); setError('') }
    catch (caught) { if (!hasSyncStatus(caught, 'waiting')) {
      if (hasSyncStatus(caught, 'claimed-elsewhere')) { clearOwnerTransferSecrets(pending); setPending(null) }
      if (manual || !(caught instanceof TypeError)) setError(failureText(caught, t('現管理者の準備を確認できませんでした。')))
    } }
  }, [awaiting, pending, received, session])
  useEffect(() => {
    if (!pending || received || awaiting) return
    const timer = window.setInterval(() => void refresh(false), 2500); void refresh(false)
    return () => window.clearInterval(timer)
  }, [awaiting, pending, received, refresh])
  const loadKey = async (file?: File) => {
    if (!file) return
    try { setKeyFile(await readKeyFile(file)); setError('') }
    catch (caught) { setKeyFile(null); setError(failureText(caught, t('自分の key ファイルを読めませんでした。'))) }
  }
  const wrap = async (rebuild = false) => {
    if (!received || !keyFile || passphrase.length < 12) return
    setBusy(true); setError('')
    try { setAwaiting(await returnOwnerManagementWrap(received, session, passphrase, keyFile, true, rebuild)); setPassphrase(''); setKeyFile(null) }
    catch (caught) { setError(failureText(caught, t('自分の二重鍵で会社管理鍵を保護できませんでした。'))) }
    finally { setBusy(false) }
  }
  const activate = useCallback(async (manual = false) => {
    if (!awaiting) return
    try { await activateTransferredOwnership(awaiting, session); onActivated() }
    catch (caught) { if (manual && !hasSyncStatus(caught, 'waiting')) setError(failureText(caught, t('管理者移譲の確定を確認できませんでした。'))) }
  }, [awaiting, onActivated, session])
  useEffect(() => {
    if (!awaiting) return
    const timer = window.setInterval(() => void activate(false), 2500); void activate(false)
    return () => window.clearInterval(timer)
  }, [activate, awaiting])
  const close = () => { setPending(null); setReceived(null); setAwaiting(null); setPassphrase(''); setKeyFile(null); onClose() }

  return <div className="modal-backdrop"><section className="modal owner-transfer-dialog" role="dialog" aria-modal="true" aria-label={t('管理者移譲を受ける')}><div className="modal-header"><div><span className="eyebrow">{t('移譲先本人')}</span><h2>{t('管理者移譲を受ける')}</h2></div><button type="button" className="icon-button" onClick={close} aria-label={t('閉じる')}><X /></button></div>
    {!pending && !awaiting && <div className="owner-transfer-stage">
      <button type="button" className="secondary wide" onClick={() => setScanning(true)} disabled={busy}><QrCode size={17} />{t('現管理者の招待QRを読み取る')}</button>
      {scanning && <QrScanner title={t('管理者移譲の招待QRを読み取る')} hint={t('現管理者の端末に表示されたQRを読み取ります。')} onResult={joinFromQr} onClose={() => setScanning(false)} />}
      <label>{t('現管理者から直接受け取った招待情報')}<textarea value={invitationText} maxLength={4096} autoComplete="off" spellCheck={false} onChange={(event) => setInvitationText(event.target.value)} /></label>
      <label>{t('招待コード')}<input value={inviteCode} maxLength={40} autoComplete="off" spellCheck={false} onChange={(event) => setInviteCode(event.target.value)} /></label>
      <button type="button" className="primary wide" disabled={!invitationText.trim() || !inviteCode.trim() || busy} onClick={joinManually}>{busy ? <LoaderCircle className="spin" /> : <UserCheck size={17} />}{t('移譲準備を開始')}</button>
    </div>}
    {pending && <div className="owner-transfer-stage">
      <h3>{t('現管理者の画面と照合')}</h3>
      <div className="fingerprint"><span>{pending.transcript.recipientDeviceName}</span><strong>{pending.comparisonCode}</strong></div>
      {!received && <button type="button" className="text-button" onClick={() => void refresh(true)}>{t('送信の状況を確認')}</button>}
      {received && <>
        <label>{t('自分の金庫パスフレーズ')}<input type="password" value={passphrase} onChange={(event) => setPassphrase(event.target.value)} autoComplete="current-password" /></label>
        {passphrase.length > 0 && passphrase.length < 12 && <p className="setup-stage-status" aria-live="polite">{t('金庫パスフレーズは12文字以上です。あと{count}文字', { count: 12 - passphrase.length })}</p>}
        <label className={`keyfile-drop ${keyFile ? 'has-file' : ''}`}><KeyRound /><strong>{keyFile ? t('自分の key ファイルを確認しました') : t('自分の.kvkeyを選ぶ')}</strong><input type="file" accept=".kvkey,application/json" onChange={(event) => void loadKey(event.target.files?.[0])} /></label>
        <button type="button" className="primary wide" disabled={!keyFile || passphrase.length < 12 || busy} onClick={() => void wrap(Boolean(awaiting))}>{awaiting ? t('鍵更新候補を作り直す') : t('鍵更新候補を提出')}</button>
      </>}
    </div>}
    {awaiting && <div className="pairing-complete"><LoaderCircle className="spin" /><h3>{t('現管理者の最終確定待ち')}</h3><p>{t('完了後、この端末を再解錠すると、管理者の機能が使えるようになります。')}</p><button type="button" className="text-button" onClick={() => void activate(true)}>{t('今すぐ確認')}</button></div>}
    {error && <p className="form-error" role="alert">{error}</p>}<p className="local-note">{t('会社管理鍵の平文、金庫パスフレーズ、key ファイルはサーバーへ送りません。')}</p>
  </section></div>
}
