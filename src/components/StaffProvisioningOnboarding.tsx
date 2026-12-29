import { isTauri } from '@tauri-apps/api/core'
import { confirmAction } from '../core/confirmAction'
import { failureText } from '../i18n/failureText'
import { hasSyncStatus } from '../sync/syncStatusError'
import { Download, KeyRound, LoaderCircle, MousePointer2, QrCode, RefreshCw, UserRound } from 'lucide-react'
import { useCallback, useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react'
import { canonicalPassphrase, generateKeyFile, validateKeyFile, type KeyFileV1 } from '../core'
import { fromCrockfordBase32 } from '../core/encoding'
import { downloadKeyFile } from '../features/keyfile/keyFile'
import type { VaultEntry } from '../features/vault/types'
import type { VaultSession } from '../storage/vaultPersistence'
import {
  activateStaffProvisioning, claimStaffProvisioning, clearStaffProvisioningSecrets, createStaffClaimAttempt, inspectStaffProvisioningInvitation,
  receiveStaffProvisioning, returnStaffWrappedProvisioning,
  type AwaitingStaffActivation, type PendingStaffProvisioning, type ReceivedStaffProvisioning,
  type StaffClaimAttempt,
} from '../sync/staffProvisioning'
import { QrScanner } from './QrScanner'
import { t } from '../i18n'

const PACKAGE_MAX_BYTES = 64 * 1024
const KEY_FILE_MAX_BYTES = 1024 * 1024

function defaultClientType(): 'iphone' | 'ipad' | 'android' | 'desktop' | 'browser' {
  const agent = navigator.userAgent.toLowerCase()
  if (agent.includes('iphone')) return 'iphone'
  if (agent.includes('ipad')) return 'ipad'
  if (agent.includes('android')) return 'android'
  return isTauri() ? 'desktop' : 'browser'
}

export function StaffProvisioningOnboarding({ onComplete, onBack }: {
  onComplete: (result: { session: VaultSession; entries: VaultEntry[] }) => void
  onBack: () => void
}) {
  const initialClientType = defaultClientType()
  const [preview, setPreview] = useState<ReturnType<typeof inspectStaffProvisioningInvitation> | null>(null)
  const invitation = preview?.invitation
  const [readingInvitation, setReadingInvitation] = useState(false)
  const invitationRead = useRef(0)
  const [inviteCode, setInviteCode] = useState('')
  const [scanning, setScanning] = useState(false)
  const scannedSecret = useRef<Uint8Array | null>(null)
  const [hasScannedSecret, setHasScannedSecret] = useState(false)
  const claimAttempt = useRef<StaffClaimAttempt | null>(null)
  const mounted = useRef(false)
  const [pending, setPending] = useState<PendingStaffProvisioning | null>(null)
  const [received, setReceived] = useState<ReceivedStaffProvisioning | null>(null)
  const [awaiting, setAwaiting] = useState<AwaitingStaffActivation | null>(null)
  const [deviceName, setDeviceName] = useState(initialClientType === 'iphone' ? t('このiPhone') : t('この端末'))
  const [clientType, setClientType] = useState(initialClientType)
  const [passphrase, setPassphrase] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [samples, setSamples] = useState<number[]>([])
  const [generated, setGenerated] = useState<KeyFileV1 | null>(null)
  const [verified, setVerified] = useState<KeyFileV1 | null>(null)
  const [drawing, setDrawing] = useState(false)
  const [confirmed, setConfirmed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const canvas = useRef<HTMLCanvasElement>(null)

  const expiryError = useCallback(() => {
    if (pending) clearStaffProvisioningSecrets(pending)
    scannedSecret.current?.fill(0)
    scannedSecret.current = null
    claimAttempt.current = null
    setHasScannedSecret(false)
    setInviteCode('')
    setError(t('スタッフ招待の有効期限が切れました。管理者から新しい招待を受け取ってください。'))
  }, [pending])

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      scannedSecret.current?.fill(0)
      claimAttempt.current = null
    }
  }, [])
  useEffect(() => () => { if (pending) clearStaffProvisioningSecrets(pending) }, [pending])
  useEffect(() => {
    if (!invitation || awaiting) return
    const delay = Date.parse(invitation.expiresAt) - Date.now()
    const timer = window.setTimeout(expiryError, Math.max(0, delay))
    return () => window.clearTimeout(timer)
  }, [invitation, awaiting, expiryError])

  function decodeInviteCode(code: string): Uint8Array {
    if (code.replace(/[\s-]/gu, '').length !== 26) throw new Error(t('招待コードは26文字です。'))
    return fromCrockfordBase32(code, 16)
  }

  const scanInvitation = (value: string) => {
    const packet = JSON.parse(value) as { invitation?: unknown; secret?: unknown }
    const next = inspectStaffProvisioningInvitation(packet.invitation)
    const parsed = next.invitation
    if (typeof packet.secret !== 'string') throw new Error(t('スタッフ招待QRを読み取ってください。'))
    if (Date.parse(parsed.expiresAt) <= Date.now()) throw new Error(t('スタッフ招待の有効期限が切れました。'))
    const secret = decodeInviteCode(packet.secret)
    if (JSON.stringify(invitation) !== JSON.stringify(parsed)) claimAttempt.current = null
    invitationRead.current += 1
    setReadingInvitation(false)
    scannedSecret.current?.fill(0)
    scannedSecret.current = secret
    setHasScannedSecret(true)
    setInviteCode('')
    setPreview(next)
    setScanning(false)
    setError('')
  }

  const loadInvitation = async (file?: File) => {
    if (!file || busy) return
    const read = ++invitationRead.current
    setPreview(null)
    scannedSecret.current?.fill(0)
    scannedSecret.current = null
    setHasScannedSecret(false)
    setInviteCode('')
    if (file.size > PACKAGE_MAX_BYTES) {
      claimAttempt.current = null
      setReadingInvitation(false)
      setError(t('スタッフ招待ファイルが大きすぎます。'))
      return
    }
    setReadingInvitation(true)
    try {
      const contents = await file.text()
      if (!mounted.current || invitationRead.current !== read) return
      const next = inspectStaffProvisioningInvitation(JSON.parse(contents) as unknown)
      if (Date.parse(next.invitation.expiresAt) <= Date.now()) { expiryError(); return }
      if (JSON.stringify(invitation) !== JSON.stringify(next.invitation)) claimAttempt.current = null
      setPreview(next)
      setError('')
    } catch (caught) {
      if (!mounted.current || invitationRead.current !== read) return
      claimAttempt.current = null
      setError(failureText(caught, t('スタッフ招待ファイルを読めませんでした。')))
    } finally {
      if (mounted.current && invitationRead.current === read) setReadingInvitation(false)
    }
  }

  const claim = async () => {
    if (!invitation || preview.insecure || readingInvitation || busy || !deviceName.trim()) return
    setBusy(true); setError('')
    let secret: Uint8Array | undefined
    let accepted = false
    try {
      secret = scannedSecret.current?.slice() ?? decodeInviteCode(inviteCode)
      const attempt = claimAttempt.current ?? await createStaffClaimAttempt()
      if (!mounted.current) return
      claimAttempt.current = attempt
      const result = await claimStaffProvisioning(invitation, secret, { deviceName: deviceName.trim(), clientType }, attempt)
      if (!mounted.current || Date.parse(invitation.expiresAt) <= Date.now()) {
        clearStaffProvisioningSecrets(result)
        return
      }
      setPending(result)
      accepted = true
      claimAttempt.current = null
      scannedSecret.current?.fill(0)
      scannedSecret.current = null
      setHasScannedSecret(false)
      setInviteCode('')
    }
    catch (caught) { setError(failureText(caught, t('管理者の招待へ接続できませんでした。'))) }
    finally { if (!accepted) secret?.fill(0); setBusy(false) }
  }

  const trace = (event: ReactPointerEvent<HTMLCanvasElement>) => {
    if (!drawing) return
    const bounds = event.currentTarget.getBoundingClientRect()
    const x = Math.round(event.clientX - bounds.left); const y = Math.round(event.clientY - bounds.top)
    setSamples((current) => [...current.slice(-999), x, y, Math.round(event.timeStamp * 1000)])
    const context = canvas.current?.getContext('2d')
    if (context) { context.fillStyle = getComputedStyle(event.currentTarget).getPropertyValue('--color-accent'); context.fillRect(x - 3, y - 3, 6, 6) }
  }
  const addKeyboardSamples = () => setSamples((current) => [...current.slice(-999), ...crypto.getRandomValues(new Uint32Array(32))])
  const makeKey = async () => {
    try {
      const keyFile = await generateKeyFile(new TextEncoder().encode(samples.join(',')))
      setGenerated(keyFile); setVerified(null); downloadKeyFile(keyFile); setError('')
    } catch { setError(t('key ファイルを作成できませんでした。もう一度お試しください。')) }
  }
  const verifyKey = async (file?: File) => {
    if (!file) return
    if (file.size > KEY_FILE_MAX_BYTES) { setError(t('key ファイルが大きすぎます。')); return }
    try {
      const keyFile = await validateKeyFile(JSON.parse(await file.text()) as unknown)
      if (keyFile.keyId !== generated?.keyId) throw new Error(t('別の key ファイルです'))
      setVerified(keyFile); setError('')
    } catch { setVerified(null); setError(t('今作成した key ファイルを選んでください。')) }
  }

  const refreshOwner = useCallback(async (manual = false) => {
    if (!pending || received || awaiting) return
    if (Date.parse(pending.invitation.expiresAt) <= Date.now()) { expiryError(); return }
    try { setReceived(await receiveStaffProvisioning(pending)); setError('') }
    catch (caught) {
      if (caught instanceof Error && hasSyncStatus(caught, 'claimed-elsewhere')) {
        clearStaffProvisioningSecrets(pending)
        setError(failureText(caught, t('管理者の準備を確認できませんでした。')))
      } else if (manual && !hasSyncStatus(caught, 'waiting')) {
        setError(failureText(caught, t('管理者の準備を確認できませんでした。')))
      }
    }
  }, [awaiting, expiryError, pending, received])

  useEffect(() => {
    if (!pending || received || awaiting) return
    let running = false
    const check = async () => { if (running) return; running = true; try { await refreshOwner(false) } finally { running = false } }
    void check()
    const timer = window.setInterval(() => void check(), 2500)
    return () => window.clearInterval(timer)
  }, [awaiting, pending, received, refreshOwner])

  const returnWrapped = async () => {
    if (!received || !verified || !confirmed || canonicalPassphrase(passphrase).length < 12 || canonicalPassphrase(passphrase) !== canonicalPassphrase(confirmation)) return
    setBusy(true); setError('')
    try { setAwaiting(await returnStaffWrappedProvisioning(received, passphrase, verified, true)) }
    catch (caught) { setError(failureText(caught, t('本人用の暗号化準備を返せませんでした。'))) }
    finally { setBusy(false) }
  }

  const refreshActivation = useCallback(async (manual = false) => {
    if (!awaiting || !verified) return
    if (Date.parse(awaiting.pending.invitation.expiresAt) <= Date.now()) { expiryError(); return }
    try { onComplete(await activateStaffProvisioning(awaiting, passphrase, verified)) }
    catch (caught) {
      if (manual && !hasSyncStatus(caught, 'waiting')) {
        setError(failureText(caught, t('管理者の最終確定を確認できませんでした。')))
      }
    }
  }, [awaiting, expiryError, onComplete, passphrase, verified])

  useEffect(() => {
    if (!awaiting || !verified) return
    let running = false
    const check = async () => { if (running) return; running = true; try { await refreshActivation(false) } finally { running = false } }
    void check()
    const timer = window.setInterval(() => void check(), 2500)
    return () => window.clearInterval(timer)
  }, [awaiting, refreshActivation, verified])

  // Going back drops the claimed invitation and the keys received with it.
  const leave = async () => {
    if (pending && !await confirmAction(t('戻ると、受け取った招待と作りかけの登録が消えます。新しい招待が要ることがあります。戻りますか？'))) return
    onBack()
  }

  return <section className="setup-card staff-onboarding-card">
    <div className="setup-heading"><span className="unlock-icon"><UserRound /></span><div><span className="eyebrow">{t('スタッフ初回登録')}</span><h1>{t('自分の二重鍵で始める')}</h1><p>{t('管理者本人から受け取った招待を使います。')}</p></div></div>
    {!pending && <div className="staff-onboarding-stage"><h2>{t('1. スタッフ招待を読み込む')}</h2>
      <button type="button" className="secondary wide" disabled={busy || readingInvitation} onClick={() => setScanning(true)}><QrCode size={17} />{t('管理者端末の招待QRを読み取る')}</button>
      {scanning && <QrScanner title={t('スタッフ招待QRを読み取る')} hint={t('管理者の端末に表示されたスタッフ招待QRを読み取ります。')} onResult={scanInvitation} onClose={() => setScanning(false)} />}
      <label className={`keyfile-drop ${invitation ? 'has-file' : ''}`}><Download size={20} /><strong>{invitation ? t('スタッフ招待を確認しました') : t('招待JSONを選ぶ')}</strong><input type="file" accept="application/json,.json" disabled={busy} onChange={(event) => void loadInvitation(event.target.files?.[0])} /></label>
      {invitation && <div className="setup-fields pairing-join-fields">
        {!hasScannedSecret && <label>{t('管理者から受け取った26文字の招待コード')}<input value={inviteCode} onChange={(event) => setInviteCode(event.target.value)} autoComplete="off" spellCheck={false} /></label>}
        <label>{t('この端末の名前')}<input value={deviceName} maxLength={128} disabled={busy || claimAttempt.current !== null} onChange={(event) => setDeviceName(event.target.value)} /></label><label>{t('端末の種類')}<select value={clientType} disabled={busy || claimAttempt.current !== null} onChange={(event) => setClientType(event.target.value as typeof clientType)}><option value="iphone">iPhone</option><option value="ipad">iPad</option><option value="android">Android</option><option value="desktop">PC</option><option value="browser">{t('ブラウザ')}</option></select></label></div>}
      {preview && <div className="staff-invitation-destination">
        <p>{t('同期先 ')}<bdi>{preview.invitation.syncBaseUrl}</bdi></p>
        {preview.insecure && <p className="staff-invitation-warning" role="alert">{t('この同期先は暗号化された通信（https）ではありません')}</p>}
      </div>}
      <button type="button" className="primary wide" disabled={!invitation || preview.insecure || readingInvitation || (!hasScannedSecret && !inviteCode.trim()) || !deviceName.trim() || busy} onClick={() => void claim()}>{busy ? <LoaderCircle className="spin" /> : <UserRound size={17} />}{t('本人用の初回設定を開始')}</button></div>}
    {pending && !awaiting && <div className="staff-onboarding-stage"><h2>{t('2. 自分だけの二重鍵を作る')}</h2><div className="setup-fields"><label>{t('金庫パスフレーズ（12文字以上）')}<input type="password" value={passphrase} onChange={(event) => setPassphrase(event.target.value)} autoComplete="new-password" /></label><label>{t('金庫パスフレーズをもう一度')}<input type="password" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} autoComplete="new-password" /></label></div>{canonicalPassphrase(passphrase).length > 0 && canonicalPassphrase(passphrase).length < 12 && <p className="setup-stage-status" aria-live="polite">{t('金庫パスフレーズは12文字以上です。あと{count}文字', { count: 12 - canonicalPassphrase(passphrase).length })}</p>}<p className="dialog-lead">{t('この金庫パスフレーズは管理者や同期サーバーへ送りません。')}</p><div className="entropy-wrap setup-entropy"><canvas ref={canvas} width="800" height="300" tabIndex={0} role="button" aria-label={t('key ファイル用の乱数を集める領域。ポインターでなぞるかEnterキーを押します')} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); addKeyboardSamples() } }} onPointerDown={(event) => { setDrawing(true); event.currentTarget.setPointerCapture(event.pointerId) }} onPointerUp={() => setDrawing(false)} onPointerMove={trace} /><div className="entropy-grid" aria-hidden="true" /><div className="entropy-hint"><MousePointer2 /><span>{samples.length < 30 ? t('シートをなぞる') : t('作成できます')}</span></div></div>{!generated ? <button type="button" className="secondary wide setup-key-button" disabled={samples.length < 30} onClick={() => void makeKey()}><Download size={17} />{t('自分の key ファイルを作成して保存')}</button> : <label className={`keyfile-drop setup-verify ${verified ? 'has-file' : ''}`}><KeyRound /><strong>{verified ? t('再読込を確認しました') : t('保存した key ファイルを選んで確認')}</strong><input type="file" accept=".kvkey,application/json" onChange={(event) => void verifyKey(event.target.files?.[0])} /></label>}
      {generated && <div className="setup-key-saved">
        <button type="button" className="text-button" disabled={busy} onClick={() => downloadKeyFile(generated)}>{t('もう一度保存する')}</button>
        <button type="button" className="text-button" disabled={busy} onClick={() => { setGenerated(null); setVerified(null); setSamples([]) }}>{t('key ファイルを作り直す')}</button>
      </div>}
      {!received && <div className="pairing-wait"><LoaderCircle className="spin" /><span>{t('管理者の暗号化準備を待っています')}</span><button type="button" className="text-button" onClick={() => void refreshOwner(true)}><RefreshCw size={14} />{t('今すぐ確認')}</button></div>}
      <h2>{t('3. 管理者端末と照合')}</h2><div className="fingerprint"><span>{t('{recipientDeviceName} の照合番号', { recipientDeviceName: pending.transcript.recipientDeviceName })}</span><strong>{pending.confirmationCode}</strong></div>
      <label className="confirmation-check"><input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />{t('両端末の名前と6桁の照合番号が一致しました')}</label>
      {received && <button type="button" className="primary wide" disabled={!verified || canonicalPassphrase(passphrase).length < 12 || canonicalPassphrase(passphrase) !== canonicalPassphrase(confirmation) || !confirmed || busy} onClick={() => void returnWrapped()}>{busy ? <LoaderCircle className="spin" /> : <KeyRound size={17} />}{t('自分の二重鍵で保護して返す')}</button>}
    </div>}
    {awaiting && <div className="pairing-complete"><LoaderCircle className="spin" /><h3>{t('管理者の最終確定待ち')}</h3><p>{t('共有金庫の更新を安全に確定しています。金庫パスフレーズや key ファイルは送信していません。')}</p><button type="button" className="text-button" onClick={() => void refreshActivation(true)}><RefreshCw size={14} />{t('今すぐ確認')}</button></div>}
    {error && <p className="form-error" role="alert">{error}</p>}
    <button type="button" className="text-button setup-back" onClick={() => void leave()}>{t('戻る')}</button>
    <p className="local-note">{t('招待JSONにログインID・パスワードや復号鍵は入りません。作成した key ファイルは紛失しない場所へ保存してください。')}</p>
  </section>
}
