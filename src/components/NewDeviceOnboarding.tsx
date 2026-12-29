import { confirmAction } from '../core/confirmAction'
import { downloadKeyFile } from '../features/keyfile/keyFile'
import { failureText } from '../i18n/failureText'
import { CheckCircle2, Download, LoaderCircle, QrCode, Smartphone } from 'lucide-react'
import { isTauri } from '@tauri-apps/api/core'
import { useEffect, useRef, useState } from 'react'
import { DevicePairingCryptoError, validateKeyFile, type KeyFileV1 } from '../core'
import type { VaultSession } from '../storage/vaultPersistence'
import { activateReceivedDeviceTransfer, clearPendingNewDevicePairing, joinNewDevicePairing, receiveNewDeviceTransfer, type PendingNewDevicePairing, type ReceivedNewDeviceTransfer } from '../sync/pairingOnboarding'
import { decodeDevicePairingInviteCode, parseDevicePairingInvitation, parseDevicePairingQr, type DevicePairingInvitationPackage } from '../sync/pairingInvitation'
import { SyncHttpError } from '../sync/syncClient'
import type { VaultEntry } from '../features/vault/types'
import { QrScanner } from './QrScanner'
import { DeviceRecoveryComparison } from './DeviceRecoveryComparison'
import { envComputerName } from '../features/vault/osEnvironment'
import { t } from '../i18n'
import { rememberKeyFileOnDevice } from '../features/keyfile/rememberedKeyFile'

const PACKAGE_MAX_BYTES = 64 * 1024
const KEY_FILE_MAX_BYTES = 1024 * 1024

function defaultClientType(): 'iphone' | 'ipad' | 'android' | 'desktop' | 'browser' {
  if (isTauri()) return 'desktop'
  const agent = navigator.userAgent.toLowerCase()
  if (agent.includes('iphone')) return 'iphone'
  if (agent.includes('ipad')) return 'ipad'
  if (agent.includes('android')) return 'android'
  return 'browser'
}

export function NewDeviceOnboarding({ onComplete, onBack }: {
  onComplete: (result: { session: VaultSession; entries: VaultEntry[] }) => void
  onBack: () => void
}) {
  const [invitation, setInvitation] = useState<DevicePairingInvitationPackage | null>(null)
  const [pending, setPending] = useState<PendingNewDevicePairing | null>(null)
  const [received, setReceived] = useState<ReceivedNewDeviceTransfer | null>(null)
  const [deviceName, setDeviceName] = useState(defaultClientType() === 'iphone' ? t('このiPhone') : t('この端末'))
  const [clientType, setClientType] = useState(defaultClientType())
  const [recoveryDeviceName, setRecoveryDeviceName] = useState('')
  useEffect(() => {
    if (!invitation?.recovery || !isTauri()) return
    let active = true
    void envComputerName().then(name => {
      if (active) setRecoveryDeviceName(current => current || name.trim().slice(0, 100))
    }).catch(() => { /* The recipient can enter the name on the invitation form. */ })
    return () => { active = false }
  }, [invitation?.recovery])
  const registeredDeviceName = invitation?.recovery ? recoveryDeviceName : deviceName
  const [passphrase, setPassphrase] = useState('')
  const [keyFile, setKeyFile] = useState<KeyFileV1 | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [scanning, setScanning] = useState(false)
  const [rememberKeyFile, setRememberKeyFile] = useState(true)
  const [scannedSecret, setScannedSecret] = useState<Uint8Array | null>(null)
  const [manualCode, setManualCode] = useState('')
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])
  useEffect(() => () => { scannedSecret?.fill(0) }, [scannedSecret])
  useEffect(() => {
    if (!invitation) return
    const timer = window.setTimeout(() => {
      scannedSecret?.fill(0)
      setScannedSecret(null); setManualCode(''); setInvitation(null)
      setError(t('端末追加の有効期限が切れました。新しい招待を読み取ってください。'))
    }, Math.max(0, Date.parse(invitation.expiresAt) - Date.now()))
    return () => window.clearTimeout(timer)
  }, [invitation, scannedSecret])
  useEffect(() => () => { if (pending) clearPendingNewDevicePairing(pending) }, [pending])

  const applyScannedInvitation = async (text: string) => {
    const scanned = parseDevicePairingQr(text)
    setInvitation(scanned.invitation); setScannedSecret(scanned.secret)
    setManualCode(''); setScanning(false); setError('')
  }
  const loadInvitation = async (file?: File) => {
    if (!file) return
    if (file.size > PACKAGE_MAX_BYTES) { setError(t('追加端末パッケージが大きすぎます。')); return }
    try {
      const loaded = parseDevicePairingInvitation(JSON.parse(await file.text()) as unknown)
      setInvitation(loaded); setScannedSecret(null); setManualCode(''); setError('')
    }
    catch (caught) { setInvitation(null); setError(failureText(caught, t('追加端末パッケージを読めませんでした。'))) }
  }
  const join = async () => {
    if (!invitation || !registeredDeviceName.trim() || busy) return
    setBusy(true); setError('')
    let secret: Uint8Array | undefined
    try {
      secret = scannedSecret?.slice() ?? decodeDevicePairingInviteCode(manualCode)
      const joined = await joinNewDevicePairing({
        invitation, secret, deviceName: registeredDeviceName.trim(), clientType,
      })
      if (mounted.current) {
        setPending(joined); setScannedSecret(null); setManualCode(''); setInvitation(null)
      } else {
        clearPendingNewDevicePairing(joined)
      }
    } catch (caught) { setError(failureText(caught, t('既存端末へ接続できませんでした。'))) }
    finally { secret?.fill(0); setBusy(false) }
  }
  useEffect(() => {
    if (!pending || received) return
    let active = true
    let checking = false
    const check = async () => {
      if (checking || !pending.keyPair) return
      if (Date.now() >= Date.parse(pending.expiresAt)) {
        clearPendingNewDevicePairing(pending)
        // Back to the first step, where a new package can be entered.
        if (active) setPending(null)
        if (active) setError(t('端末追加の有効期限が切れました。既存端末から新しい接続パッケージを発行してください。'))
        return
      }
      checking = true
      try {
        const next = await receiveNewDeviceTransfer(pending)
        if (active) { setReceived(next); setError('') }
      } catch (caught) {
        const cancelled = caught instanceof SyncHttpError && caught.status === 409
        if (active && (cancelled || caught instanceof DevicePairingCryptoError)) {
          clearPendingNewDevicePairing(pending)
          setPending(null)
          setError(cancelled ? t('端末追加が取り消されました。新しい招待を読み取ってください。')
            : t('送信元の照合情報が一致しません。新しい招待を読み取ってください。'))
        }
      } finally { checking = false }
    }
    void check()
    const timer = window.setInterval(() => {
      void check()
      if (Date.now() >= Date.parse(pending.expiresAt)) window.clearInterval(timer)
    }, 2500)
    return () => { active = false; window.clearInterval(timer) }
  }, [pending, received])
  const loadKeyFile = async (file?: File) => {
    if (!file) return
    if (file.size > KEY_FILE_MAX_BYTES) { setError(t('key ファイルが大きすぎます。')); return }
    try { setKeyFile(await validateKeyFile(JSON.parse(await file.text()) as unknown)); setError('') }
    catch { setKeyFile(null); setError(t('元の key ファイルを選んでください。')) }
  }
  // A key file chosen here wins over the one the approving device sent along.
  const usableKeyFile = keyFile ?? received?.transfer.keyFile ?? null
  const activate = async () => {
    if (!received || !usableKeyFile || passphrase.length < 12) return
    setBusy(true); setError('')
    try {
      const opened = await activateReceivedDeviceTransfer(received, passphrase, usableKeyFile, true)
      if (rememberKeyFile) {
        try { await rememberKeyFileOnDevice(usableKeyFile) }
        catch {
          downloadKeyFile(usableKeyFile)
          await confirmAction(t('この端末で key ファイルを覚えられませんでした。代わりに key ファイルを保存しました。次に開く時に選ぶので、なくさない場所へ移してください。'))
        }
      }
      onComplete(opened)
    }
    catch (caught) { setError(failureText(caught, t('この端末で金庫を開けませんでした。'))) }
    finally { setBusy(false) }
  }

  const staffRecovery = invitation?.recovery === true || pending?.transcript.staffRecovery === true
  return <section className="setup-card new-device-card">
    <div className="setup-heading"><span className="unlock-icon"><Smartphone /></span><div>
      {staffRecovery ? <h1>{t('この端末を復旧用に追加')}</h1>
        : <><span className="eyebrow">{t('既存端末から追加')}</span><h1>{t('この端末を接続')}</h1><p>{t('既存端末が発行した一回限りのJSONかQRを読み込みます。')}</p></>}
    </div></div>
    {!pending && <>
      <button type="button" className="secondary wide" disabled={busy} onClick={() => setScanning(true)}><QrCode size={17} />{t('元の端末に表示されたQRを読み取る')}</button>
      {!scannedSecret && <details><summary>{t('QRを使えない場合')}</summary>
        <label className="keyfile-drop"><Download size={20} /><strong>{invitation ? t('接続用JSONを確認しました') : t('接続用JSONを選ぶ')}</strong><input type="file" disabled={busy} accept="application/json,.json" onChange={(event) => void loadInvitation(event.target.files?.[0])} /></label>
        {invitation && <label>{t('接続用の26文字コード')}<input type="password" value={manualCode} maxLength={26} autoComplete="off" disabled={busy} onChange={(event) => setManualCode(event.target.value)} /></label>}
      </details>}
      {scanning && <QrScanner title={t('追加端末QRを読み取る')} hint={t('元の端末の「iPhone・PCを追加」画面に表示されたQRにカメラを向けるか、画像を選びます。')} onResult={applyScannedInvitation} onClose={() => setScanning(false)} />}
      {invitation && <div className="setup-fields pairing-join-fields"><label>{t('この端末の名前')}<input value={registeredDeviceName} maxLength={100} onChange={(event) => invitation.recovery ? setRecoveryDeviceName(event.target.value) : setDeviceName(event.target.value)} /></label><label>{t('端末の種類')}<select value={clientType} onChange={(event) => setClientType(event.target.value as typeof clientType)}><option value="iphone">iPhone</option><option value="ipad">iPad</option><option value="android">Android</option><option value="desktop">PC</option><option value="browser">{t('ブラウザ')}</option></select></label></div>}
      <button type="button" className="primary wide" disabled={!invitation || busy || !registeredDeviceName.trim() || (!scannedSecret && manualCode.trim().length !== 26)} onClick={() => void join()}>{busy ? <LoaderCircle className="spin" /> : <Smartphone size={17} />}{staffRecovery ? t('復旧の承認を依頼') : t('既存端末へ接続')}</button></>}
    {pending && !received && pending.transcript.staffRecovery && <div className="pairing-complete device-recovery-waiting">
      <LoaderCircle className="spin" />
      <h3>{t('管理者の承認待ち')}</h3>
      <p>{t('管理者の画面と6桁の番号を見比べてください。')}</p>
      <DeviceRecoveryComparison deviceName={pending.transcript.recipientDeviceName} code={pending.comparisonCode} />
    </div>}
    {pending && !received && !pending.transcript.staffRecovery && <div className="pairing-complete"><LoaderCircle className="spin" /><div><h3>{t('既存端末の承認待ち')}</h3><p>{t('既存端末で、ここに出た端末名と6桁の番号を確認してください。')}</p><dl><div><dt>{t('端末名')}</dt><dd>{pending.transcript.recipientDeviceName}</dd></div><div><dt>{t('照合番号')}</dt><dd>{pending.comparisonCode}</dd></div></dl></div></div>}
    {received && <div className="pairing-activate"><h2>{t('この端末で金庫を開く')}</h2>
      {received.pending.transcript.staffRecovery && <div className="safety-callout" role="status">
        <p>{t('管理者の承認で、この端末を復旧用に追加します')}</p>
        <DeviceRecoveryComparison deviceName={received.pending.transcript.recipientDeviceName} code={received.pending.comparisonCode} />
      </div>}
      <div className="setup-fields"><label>{t('金庫パスフレーズ')}<input type="password" value={passphrase} onChange={(event) => setPassphrase(event.target.value)} autoComplete="current-password" /></label></div>{passphrase.length > 0 && passphrase.length < 12 && <p className="setup-stage-status" aria-live="polite">{t('金庫パスフレーズは12文字以上です。あと{count}文字', { count: 12 - passphrase.length })}</p>}
      <label className={`keyfile-drop ${usableKeyFile ? 'has-file' : ''}`}><Download size={20} /><strong>{keyFile ? t('key ファイルを確認しました (Key ID {value})', { value: keyFile.keyId.slice(0, 8) }) : usableKeyFile ? t('元の端末から key ファイルを受け取りました (Key ID {value})', { value: usableKeyFile.keyId.slice(0, 8) }) : t('元の.kvkeyを選ぶ')}</strong><input type="file" accept=".kvkey,application/json" onChange={(event) => void loadKeyFile(event.target.files?.[0])} /></label>
      {usableKeyFile && <label className="confirmation-check"><input type="checkbox" checked={rememberKeyFile} onChange={(event) => setRememberKeyFile(event.target.checked)} />{t('この端末で key ファイルを覚える（次からは金庫パスフレーズだけで開けます）')}</label>}
      <button type="button" className="primary wide" disabled={!usableKeyFile || passphrase.length < 12 || busy} onClick={() => void activate()}>{busy ? <LoaderCircle className="spin" /> : <CheckCircle2 size={17} />}{t('二重鍵でこの端末を有効化')}</button></div>}
    {error && <p className="form-error" role="alert">{error}</p>}
    <button type="button" className="text-button setup-back" onClick={onBack}>{t('戻る')}</button>
    <p className="local-note">{t('パスワード、鍵ファイル、端末の接続情報、金庫データの暗号化に使う鍵は、JSONや画面に出しません。')}</p>
  </section>
}
