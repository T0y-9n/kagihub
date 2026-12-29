import { failureText } from '../i18n/failureText'
import { hasSyncStatus } from '../sync/syncStatusError'
import { confirmAction } from '../core/confirmAction'
import { getFormatLocale, t } from '../i18n'
import { CheckCircle2, Download, LoaderCircle, RefreshCw, Smartphone, Trash2, X } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { base32Encode, encodeQr, qrToSvg, validateKeyFile } from '../core'
import { loadRememberedKeyFile, type RememberedKeyFile } from '../features/keyfile/rememberedKeyFile'
import type { VaultSession } from '../storage/vaultPersistence'
import { approveCurrentUserPairing, prepareCurrentUserPairingApproval, type PendingPairingApproval } from '../sync/pairingOnboarding'
import { cancelDevicePairingInvitation, clearDevicePairingSecrets, startDevicePairingInvitation, type ActiveDevicePairing, type DevicePairingInvitationPackage } from '../sync/pairingInvitation'
import { listOwnDevices, revokeOwnDevice, type OwnDevice } from '../sync/ownerAdministration'
import { SyncHttpError } from '../sync/syncClient'
import type { DevicePairingMode } from '../sync/syncClient'
import { UseOnlyDeviceEnrollment } from './UseOnlyDeviceEnrollment'
import { DeviceRecoveryComparison } from './DeviceRecoveryComparison'

function downloadInvitation(invitation: DevicePairingInvitationPackage): void {
  const blob = new Blob([JSON.stringify(invitation, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url; anchor.download = 'kagihub-device-pairing.json'; anchor.click()
  URL.revokeObjectURL(url)
}

function clientLabel(value: PendingPairingApproval['newDevice']['clientType']): string {
  return { iphone: 'iPhone', ipad: 'iPad', android: 'Android', desktop: 'PC', browser: t('ブラウザ') }[value]
}

export function DevicePairingDialog({ session, recoveryStaff, confirmRecoveryWithHello, onClose, onCurrentDeviceRevoked }: {
  session: VaultSession
  recoveryStaff?: { id: string; role: 'manager' | 'member'; displayName: string }
  confirmRecoveryWithHello?: (check: (userKek: Uint8Array) => Promise<boolean>) => Promise<boolean>
  onClose: () => void
  onCurrentDeviceRevoked: () => void
}) {
  const [active, setActive] = useState<ActiveDevicePairing | null>(null)
  const [prepared, setPrepared] = useState<PendingPairingApproval | null>(null)
  const [approved, setApproved] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [devices, setDevices] = useState<OwnDevice[]>([])
  // The key file can ride inside the encrypted transfer so the new device opens with the vault password alone.
  const [sendKeyFile, setSendKeyFile] = useState(false)
  const [keyFileToSend, setKeyFileToSend] = useState<RememberedKeyFile | null>(null)
  const [sentKeyFile, setSentKeyFile] = useState(false)
  const mounted = useRef(false)
  const [ended, setEnded] = useState(false)
  const inviteCode = active?.keyPair && !ended ? base32Encode(active.secret) : ''
  const invitationQr = useMemo(() => active && inviteCode ? qrToSvg(encodeQr(JSON.stringify({ invitation: active.invitation, inviteCode }), { errorCorrection: 'M' }), { moduleSize: 4, quietZone: 4, title: t('追加端末QR') }) : '', [active, inviteCode])
  const expiresLabel = useMemo(() => active ? new Date(active.expiresAt).toLocaleTimeString(getFormatLocale(), { hour: '2-digit', minute: '2-digit' }) : '', [active])

  const refreshDevices = useCallback(async () => {
    try { setDevices(await listOwnDevices(session)) }
    catch (caught) { setError(failureText(caught, t('端末一覧を取得できませんでした。'))) }
  }, [session])
  useEffect(() => { if (!recoveryStaff) void refreshDevices() }, [refreshDevices, recoveryStaff])
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])
  useEffect(() => {
    if (!active) return
    const timer = window.setTimeout(() => {
      if (!active.keyPair) return
      clearDevicePairingSecrets(active)
      setEnded(true); setPrepared(null)
      setError(t('端末追加の有効期限が切れました。招待を発行し直してください。'))
    }, Math.max(0, Date.parse(active.expiresAt) - Date.now()))
    return () => { window.clearTimeout(timer); clearDevicePairingSecrets(active) }
  }, [active])
  useEffect(() => {
    let mounted = true
    if (!recoveryStaff) void loadRememberedKeyFile()
      .then((remembered) => { if (mounted && remembered) { setKeyFileToSend(remembered); setSendKeyFile(true) } })
      .catch(() => undefined)
    return () => { mounted = false }
  }, [recoveryStaff])
  const pickKeyFileToSend = async (file?: File) => {
    if (!file) return
    try { setKeyFileToSend({ name: file.name, value: await validateKeyFile(JSON.parse(await file.text()) as unknown) }); setError('') }
    catch { setKeyFileToSend(null); setError(t('元の key ファイルを選んでください。')) }
  }

  const checkJoined = useCallback(async () => {
    if (!active?.keyPair || prepared || approved || ended) return
    try {
      const next = await prepareCurrentUserPairingApproval(session, active)
      if (mounted.current && active.keyPair) { setPrepared((previous) => previous ?? next); setError('') }
    }
    catch (caught) {
      if (!mounted.current || !active.keyPair) return
      if (hasSyncStatus(caught, 'cancelled')) {
        clearDevicePairingSecrets(active)
        setEnded(true); setPrepared(null); setError(failureText(caught, t('新端末を確認できませんでした。')))
        return
      }
      if (Date.parse(active.expiresAt) <= Date.now()) setError(t('端末追加の有効期限が切れました。閉じてやり直してください。'))
      else if (!hasSyncStatus(caught, 'waiting')) setError(failureText(caught, t('新端末を確認できませんでした。')))
    }
  }, [active, approved, ended, prepared, session])

  useEffect(() => {
    if (!active || prepared || approved || ended) return
    const timer = window.setInterval(() => void checkJoined(), 2500)
    void checkJoined()
    return () => window.clearInterval(timer)
  }, [active, prepared, approved, ended, checkJoined])

  const start = async (mode: DevicePairingMode) => {
    setBusy(true); setError('')
    try {
      const next = await startDevicePairingInvitation(session, mode, recoveryStaff)
      if (mounted.current) { setActive(next); setEnded(false) }
      else {
        clearDevicePairingSecrets(next)
        void cancelDevicePairingInvitation(session, next.invitation.pairingId).catch(() => undefined)
      }
    }
    catch (caught) { setError(failureText(caught, t('端末追加を開始できませんでした。'))) }
    finally { setBusy(false) }
  }
  const [approving, setApproving] = useState(false)
  const approve = async () => {
    if (!prepared || busy) return
    const keyFile = !recoveryStaff && sendKeyFile ? keyFileToSend?.value : undefined
    if (!recoveryStaff && sendKeyFile && !keyFile) return
    setBusy(true); setApproving(true); setError('')
    try {
      await approveCurrentUserPairing(prepared, session, true, keyFile, confirmRecoveryWithHello)
      clearDevicePairingSecrets(prepared.active)
      setSentKeyFile(Boolean(keyFile)); setApproved(true); setPrepared(null)
    }
    catch (caught) { setError(failureText(caught, t('新端末を承認できませんでした。'))) }
    finally { setBusy(false); setApproving(false) }
  }
  const reissue = async () => {
    if (!active) return
    setBusy(true); setError('')
    try {
      try { await cancelDevicePairingInvitation(session, active.invitation.pairingId) }
      catch (caught) {
        if (!(caught instanceof SyncHttpError) || caught.status !== 404) throw caught
      }
      clearDevicePairingSecrets(active)
      setEnded(true); setPrepared(null); setApproved(false)
      await start(active.invitation.mode)
    } catch (caught) { setError(failureText(caught, t('接続用JSONを再発行できませんでした。'))) }
    finally { setBusy(false) }
  }
  const close = () => {
    if (active && !approved) void cancelDevicePairingInvitation(session, active.invitation.pairingId).catch(() => undefined)
    mounted.current = false
    if (active) clearDevicePairingSecrets(active)
    setActive(null); setPrepared(null); onClose()
  }
  const revoke = async (device: OwnDevice) => {
    const activeDevices = devices.filter((item) => !item.revokedAt)
    const impact = device.current ? t('この端末を失効すると、直ちにロックして再接続できなくなります。') : activeDevices.length <= 1 ? t('最後の有効端末です。失効すると追加端末から同期できなくなります。') : t('この端末は以後、同期できなくなります。')
    if (!await confirmAction(t('「{name}」を失効しますか？\n\n{impact}', { name: device.name, impact }))) return
    setBusy(true); setError('')
    try {
      await revokeOwnDevice(session, device.id)
      if (device.current) { onCurrentDeviceRevoked(); return }
      await refreshDevices()
    } catch (caught) { setError(failureText(caught, t('端末を失効できませんでした。'))) }
    finally { setBusy(false) }
  }

  return <div className="modal-backdrop"><section className="modal pairing-dialog" role="dialog" aria-modal="true" aria-label={t('端末を接続・再接続')}>
    <div className="modal-header"><div><span className="eyebrow">{t('信頼済み端末から発行')}</span><h2>{recoveryStaff ? t('スタッフの端末を復旧') : t('端末を接続・再接続')}</h2></div><button type="button" className="icon-button" disabled={approving} onClick={close} aria-label={t('閉じる')}><X /></button></div>
    {recoveryStaff && <p>{t('対象スタッフ')} <strong>{recoveryStaff.displayName}</strong></p>}
    {recoveryStaff && !active && <div className="pairing-intro">
      {confirmRecoveryWithHello ? <button type="button" className="primary wide" disabled={busy} onClick={() => void start('new-device')}>{t('復旧用の招待を発行')}</button>
        : <p role="status">{t('この端末で Windows Hello を有効にしてから復旧してください。')}</p>}
    </div>}
    {!recoveryStaff && !active && <div className="pairing-intro"><span className="pairing-hero"><Smartphone /></span><p>{t('このPCの登録をデスクトップ版へ引き継ぐ場合は「再接続」を選びます。別のPCやスマートフォンを増やす場合だけ「新しい端末」を選びます。')}</p><button type="button" className="primary wide" disabled={busy} onClick={() => void start('reconnect-current')}>{busy ? <LoaderCircle className="spin" /> : <RefreshCw size={17} />}{t('この端末をデスクトップ版へ再接続')}</button><button type="button" className="secondary wide" disabled={busy} onClick={() => void start('new-device')}><Smartphone size={17} />{t('別の新しい端末を追加')}</button></div>}
    {!active && devices.length > 0 && <div className="own-devices"><div><h3>{t('自分の端末')}</h3><span>{t('紛失した端末はここで失効できます')}</span></div>{devices.map((device) => <article key={device.id} className={device.revokedAt ? 'revoked' : ''}><div><strong>{device.name}{device.current ? t('（この端末）') : ''}</strong><span>{t('{value} · 登録 {value2}{value3}{value4}', { value: clientLabel(device.clientType), value2: new Date(device.createdAt).toLocaleDateString(getFormatLocale()), value3: device.recovered ? ' · ' + t('復旧で追加') : '', value4: device.revokedAt ? t(' · 失効済み') : '' })}</span></div>{!device.revokedAt && <button type="button" className="danger-quiet" disabled={busy} onClick={() => void revoke(device)}><Trash2 size={15} />{t('失効')}</button>}</article>)}</div>}
    {!active && devices.some((device) => device.current && !device.revokedAt) && <UseOnlyDeviceEnrollment session={session} />}
    {active && ended && !approved && <button type="button" className="secondary wide" disabled={busy} onClick={() => void reissue()}>{t('招待を発行し直す')}</button>}
    {active && !ended && !prepared && !approved && <div className="pairing-stage">
      <h3>1. {active.invitation.mode === 'reconnect-current' ? t('この端末の再接続パッケージを渡す') : t('新端末へ接続パッケージを渡す')}</h3><p>{t('有効期限は{expiresLabel}です。', { expiresLabel })}</p>
      <div className="pairing-qr" aria-label={t('追加端末QR')} dangerouslySetInnerHTML={{ __html: invitationQr }} />
      <p className="pairing-qr-hint">{t('接続先アプリの「接続用JSON・QRでこの端末を再接続」から読み取ります。')}</p>
      <details><summary>{t('QRを使えない場合')}</summary>
        <p>{t('接続用JSONを渡し、相手を確認できる方法で26文字コードを伝えてください。')}</p>
        <code>{inviteCode}</code>
        <button type="button" className="secondary wide" onClick={() => downloadInvitation(active.invitation)}><Download size={17} />{t('JSONを保存')}</button>
      </details>
      <button type="button" className="text-button" disabled={busy} onClick={() => void reissue()}><RefreshCw size={14} />{t('接続用JSONを再発行')}</button>
      <div className="pairing-wait"><LoaderCircle className="spin" /><span>{t('新端末からの接続を待っています')}</span><button type="button" className="text-button" onClick={() => void checkJoined()}><RefreshCw size={14} />{t('今すぐ確認')}</button></div>
    </div>}
    {prepared && <div className={recoveryStaff ? "pairing-stage device-recovery-stage" : "pairing-stage"}>
      <h3>{t('2. 接続先で6桁の照合番号を確認する')}</h3>
      {recoveryStaff
        ? <DeviceRecoveryComparison deviceName={prepared.newDevice.deviceName} code={prepared.comparisonCode} />
        : <>
          <dl className="pairing-device"><div><dt>{t('端末')}</dt><dd>{prepared.newDevice.deviceName}</dd></div><div><dt>{t('種類')}</dt><dd>{clientLabel(prepared.newDevice.clientType)}</dd></div></dl>
          <div className="fingerprint"><span>{t('この接続の照合番号')}</span><strong>{prepared.comparisonCode}</strong></div>
        </>}
      <p>{t('接続先に出ている端末名と番号を見比べてください。')}</p>
      {!recoveryStaff && <label className="confirmation-check"><input type="checkbox" checked={sendKeyFile} onChange={(event) => setSendKeyFile(event.target.checked)} />{t('key ファイルも暗号化して送る（新しい端末では金庫パスフレーズだけで開けます）')}</label>}
      {!recoveryStaff && sendKeyFile && (keyFileToSend
        ? <p className="pairing-keyfile-note">{t('送る key ファイル: {name} (Key ID {value})', { name: keyFileToSend.name, value: keyFileToSend.value.keyId.slice(0, 8) })}</p>
        : <label className="keyfile-drop"><Download size={20} /><strong>{t('送る.kvkeyを選ぶ')}</strong><input type="file" accept=".kvkey,application/json" onChange={(event) => void pickKeyFileToSend(event.target.files?.[0])} /></label>)}
      <button type="button" className="primary wide" disabled={busy || (recoveryStaff ? !confirmRecoveryWithHello : sendKeyFile && !keyFileToSend)} onClick={() => void approve()}>{busy ? <LoaderCircle className="spin" /> : <CheckCircle2 size={17} />}{recoveryStaff ? t('番号が一致したので Windows Hello で承認') : t('一致したので鍵を渡す')}</button>
      <button type="button" className="text-button" disabled={busy} onClick={() => void reissue()}><RefreshCw size={14} />{t('接続用JSONを再発行してやり直す')}</button>
    </div>}
    {approved && <div className="pairing-complete"><CheckCircle2 /><h3>{t('接続先アプリの完了待ちです')}</h3><p>{t('{value}失敗または期限切れなら、ここから新しいJSONを再発行できます。', { value: sentKeyFile ? t('接続先で元の金庫パスフレーズで開いてください。key ファイルは暗号化して一緒に送りました。') : t('接続先で元の金庫パスフレーズと key ファイルで開いてください。') })}</p><button type="button" className="secondary wide" disabled={busy} onClick={() => void reissue()}><RefreshCw size={14} />{t('接続用JSONを再発行')}</button><button type="button" className="primary" onClick={close}>{t('閉じる')}</button></div>}
    {error && <p className="form-error" role="alert">{error}</p>}
    <p className="local-note">{t('金庫パスフレーズ、鍵ファイル、金庫データの暗号化に使う鍵、端末の接続情報は、この画面や書き出すファイルに出しません。')}</p>
  </section></div>
}
