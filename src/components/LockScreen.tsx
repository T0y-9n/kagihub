import { failureText } from '../i18n/failureText'
import { unlockFailureText } from './unlockFailure'
import { Download, FileKey2, IdCard, KeyRound, Printer, QrCode, ScanFace, ShieldCheck, Usb } from 'lucide-react'
import { PasswordInput } from './password_input'
import { useEffect, useId, useState } from 'react'
import { decodeKeyFileRecovery, validateKeyFile, type KeyFileV1 } from '../core'
import { downloadKeyFile } from '../features/keyfile/keyFile'
import { loadRememberedKeyFile, pickAndRememberKeyFile, type RememberedKeyFile } from '../features/keyfile/rememberedKeyFile'
import { buildRecoverySheet, openRecoverySheet } from '../features/keyfile/recoverySheet'
import { QrScanner } from './QrScanner'
import { isTauri } from '@tauri-apps/api/core'
import { CodeWorksSettingsDialog } from './CodeWorksSettingsDialog'
import { CodeWorksShortcut } from './CodeWorksShortcut'
import { MyNumberCardErrorMessage } from './MyNumberCardReaderHelp'
import { MyNumberCardReaderError, myNumberCardDeviceUnavailableMessage } from '../features/security/myNumberCardUnlock'
import { PhoneCardQr, phoneCardQrImage } from './PhoneCardQr'
import { getFormatLocale, t, useLocale } from '../i18n'

function localTime(value: string): string {
  const parts = new Intl.DateTimeFormat('en-GB', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(value))
  const part = (type: Intl.DateTimeFormatPartTypes) => parts.find((item) => item.type === type)?.value ?? ''
  return `${part('month')}-${part('day')} ${part('hour')}:${part('minute')}`
}

export interface PendingRequest { request_id: string; seat_name: string; reason: string; created_at: string; expires_at: string }

const KEY_FILE_MAX_BYTES = 1024 * 1024

export async function readKeyFile(file: File): Promise<unknown> {
  if (file.size > KEY_FILE_MAX_BYTES) throw new Error(t('key ファイルが大きすぎます。'))
  return JSON.parse(await file.text()) as unknown
}

export function LockScreen({ onUnlock, requests, windowsHello, emergencyAccess, securityKey, myNumberCard: registeredCard, certificateCleanupWarning, signing }: {
  onUnlock: (passphrase: string, keyFile: unknown) => Promise<unknown>
  requests: PendingRequest[]
  signing?: { endsAt: number; waiting: number; stop: () => void }
  certificateCleanupWarning?: string
  windowsHello?: { enabled: boolean; onUnlock?: () => Promise<void> }
  /** Present only while this device holds an emergency access code for the vault. */
  emergencyAccess?: { onUnlock: (code: string) => Promise<void> }
  /** Present only while this device holds a registered security key (YubiKey) for the vault. */
  securityKey?: { onUnlock: () => Promise<void> }
  /** Present only while this device holds a registered My Number card for the vault. */
  myNumberCard?: { protectionReady: boolean; onUnlock: (pin: string) => Promise<void>; onPhoneUnlock?: (onQr: (text: string) => void, signal: AbortSignal) => Promise<void> }
}) {
  // The card exists only in Japan, so only the Japanese screen offers it. Its registration is kept.
  const myNumberCard = useLocale() === 'ja' ? registeredCard : undefined
  const [passphrase, setPassphrase] = useState('')
  const [keyFile, setKeyFile] = useState<File | null>(null)
  const [rememberedKeyFile, setRememberedKeyFile] = useState<RememberedKeyFile | null>(null)
  const [recovered, setRecovered] = useState<KeyFileV1 | null>(null)
  const [recoveryCode, setRecoveryCode] = useState('')
  const [scanning, setScanning] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [opening, setOpening] = useState(false)
  const [helloOpening, setHelloOpening] = useState(false)
  const [keyTouching, setKeyTouching] = useState(false)
  const [cardPin, setCardPin] = useState('')
  const [cardReading, setCardReading] = useState(false)
  const [phoneQr, setPhoneQr] = useState<{ image: string; stop: AbortController } | null>(null)
  // The last card error as thrown, so a missing reader can show where to get one and its driver.
  const [cardError, setCardError] = useState<unknown>(null)
  const cardPinLastAttempt = cardError instanceof MyNumberCardReaderError && cardError.code === 'PIN_LAST_ATTEMPT'
  const [emergencyCode, setEmergencyCode] = useState('')
  const [codeOpening, setCodeOpening] = useState(false)
  const [selectingKeyFile, setSelectingKeyFile] = useState(false)
  const [loadingRememberedKeyFile, setLoadingRememberedKeyFile] = useState(true)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const desktop = isTauri()
  const printHintId = useId()
  const canPrintRecoverySheet = Boolean(keyFile || rememberedKeyFile || recovered)

  // Desktop: the remembered .kvkey path. Any device: a key file received when it was paired (see rememberedKeyFile.ts).
  useEffect(() => {
    let active = true
    void loadRememberedKeyFile()
      .then((remembered) => { if (active && remembered) setRememberedKeyFile(remembered) })
      .catch(() => { if (active) setNotice(t('前回の key ファイルを読み込めません。選び直してください。')) })
      .finally(() => { if (active) setLoadingRememberedKeyFile(false) })
    return () => { active = false }
  }, [desktop])

  const currentKeyFile = async (): Promise<unknown> => {
    if (recovered) return recovered
    if (rememberedKeyFile) return rememberedKeyFile.value
    if (keyFile) return readKeyFile(keyFile)
    return null
  }
  const chooseDesktopKeyFile = async () => {
    setSelectingKeyFile(true); setError('')
    try {
      const remembered = await pickAndRememberKeyFile()
      if (remembered) {
        setRememberedKeyFile(remembered); setKeyFile(null); setRecovered(null)
        setNotice(t('この key ファイルを次回から自動で選びます。'))
      }
    } catch { setError(t('key ファイルを読み込めませんでした。')) }
    finally { setSelectingKeyFile(false) }
  }
  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    if (opening || helloOpening || selectingKeyFile || loadingRememberedKeyFile) return
    let key: unknown
    try { key = await currentKeyFile() }
    catch (caught) { setError(failureText(caught, t('選んだファイルは key ファイルではありません。選び直してください。'))); return }
    if (!passphrase || !key) { setError(t('金庫パスフレーズと key ファイルの両方が必要です。')); return }
    setOpening(true); setError('')
    try { await onUnlock(passphrase, key) }
    catch (caught) { setError(unlockFailureText(caught)) }
    finally { setOpening(false) }
  }
  const unlockWithSecurityKey = async () => {
    if (!securityKey || opening || helloOpening || keyTouching) return
    setKeyTouching(true); setError(''); setNotice('')
    try { await securityKey.onUnlock() }
    catch (caught) {
      setError(caught instanceof DOMException && caught.name === 'NotAllowedError'
        ? t('セキュリティキーの確認が取り消されたか、時間切れになりました。')
        : failureText(caught, t('セキュリティキーで開けませんでした。パスフレーズと key ファイルで開いてください。')))
    } finally { setKeyTouching(false) }
  }
  const unlockWithMyNumberCard = async () => {
    if (!myNumberCard?.protectionReady || cardPinLastAttempt || opening || helloOpening || keyTouching || cardReading) return
    if (!/^\s*[0-9０-９]{4}\s*$/u.test(cardPin)) { setError(t('カードの利用者証明用の暗証番号（数字 4 桁）を入れてください。')); return }
    setCardReading(true); setError(''); setNotice(''); setCardError(null)
    try { await myNumberCard.onUnlock(cardPin); setCardPin('') }
    catch (caught) { setCardPin(''); setCardError(caught); setError(failureText(caught, t('マイナンバーカードで開けませんでした。パスフレーズと key ファイルで開いてください。'))) }
    finally { setCardReading(false) }
  }
  // The card is on an iPhone: show the QR until the phone answers, or the user stops.
  const unlockWithPhoneCard = async () => {
    if (!myNumberCard?.protectionReady || !myNumberCard.onPhoneUnlock || cardPinLastAttempt || opening || helloOpening || keyTouching || cardReading) return
    const stop = new AbortController()
    setCardReading(true); setError(''); setNotice(''); setCardError(null)
    try { await myNumberCard.onPhoneUnlock(text => setPhoneQr({ image: phoneCardQrImage(text), stop }), stop.signal) }
    catch (caught) {
      if (!stop.signal.aborted) { setCardError(caught); setError(failureText(caught, t('マイナンバーカードで開けませんでした。パスフレーズと key ファイルで開いてください。'))) }
    } finally { setPhoneQr(null); setCardReading(false) }
  }
  const unlockWithWindowsHello = async () => {
    if (!windowsHello?.onUnlock || opening || helloOpening) return
    setHelloOpening(true); setError(''); setNotice('')
    try { await windowsHello.onUnlock() }
    catch (caught) { setError(failureText(caught, t('Windows Hello で開けませんでした。パスフレーズと key ファイルで開いてください。'))) }
    finally { setHelloOpening(false) }
  }
  const unlockWithEmergencyCode = async () => {
    if (!emergencyAccess || opening || helloOpening || codeOpening) return
    if (!emergencyCode.trim()) { setError(t('緊急用アクセスコードを入力してください。')); return }
    setCodeOpening(true); setError(''); setNotice('')
    try { await emergencyAccess.onUnlock(emergencyCode); setEmergencyCode('') }
    catch (caught) { setError(failureText(caught, t('緊急用アクセスコードで開けませんでした。'))) }
    finally { setCodeOpening(false) }
  }
  const applyRecovery = async (text: string) => {
    const decoded = await decodeKeyFileRecovery(text)
    setRecovered(decoded); setKeyFile(null); setScanning(false); setError('')
    setNotice(t('回復シート (Key ID {slice}) から key ファイルを復元しました。', { slice: decoded.keyId.slice(0, 8) }))
  }
  const applyTypedCode = async () => {
    try { await applyRecovery(recoveryCode) }
    catch (caught) { setError(caught instanceof Error && /check failed/u.test(caught.message) ? t('回復コードの検査に失敗しました。文字を見直してください。') : t('回復コードを読めませんでした。')) }
  }
  const printSheet = async () => {
    try {
      const key = await currentKeyFile()
      if (!key) { setError(t('先に key ファイルを選んでください。')); return }
      const sheet = await buildRecoverySheet(await validateKeyFile(key))
      if (!openRecoverySheet(sheet)) setError(t('印刷ウィンドウを開けませんでした。ポップアップを許可してください。'))
      else setNotice(t('回復シートを別ウィンドウで開きました。印刷後はパスフレーズと別の場所に保管してください。'))
    } catch { setError(t('この key ファイルからは回復シートを作れません。')) }
  }

  return <main className="lock-screen">
    <div className="brand lock-brand"><span className="brand-mark"><KeyRound /></span><span>{t('鍵ハブ')}</span></div>
    <form className="unlock-card" onSubmit={(event) => void submit(event)}>
      <span className="unlock-icon"><ShieldCheck size={28} /></span>
      <h1>{t('金庫を開く')}</h1><p>{t('二つの鍵をそろえて、安全に資格情報を開きます。')}</p>
      {certificateCleanupWarning && <div className="breach-result warning" role="alert">{certificateCleanupWarning}</div>}
      {windowsHello?.enabled && <button type="button" className="primary wide windows-hello-unlock" disabled={helloOpening || opening || !windowsHello.onUnlock} onClick={() => void unlockWithWindowsHello()}>
        <ScanFace size={19} aria-hidden="true" />{helloOpening ? t('Windows Hello を確認しています…') : t('Windows Hello で開く')}
      </button>}
      {securityKey && <button type="button" className="primary wide security-key-unlock" disabled={keyTouching || opening || helloOpening} onClick={() => void unlockWithSecurityKey()}>
        <Usb size={19} aria-hidden="true" />{keyTouching ? t('鍵に触れて、PIN を入れてください…') : t('セキュリティキーで開く')}
      </button>}
      {myNumberCard && !myNumberCard.protectionReady && <div className="my-number-card-unlock">
        <button type="button" className="primary" disabled><IdCard size={19} aria-hidden="true" />{t('マイナンバーカードで開く')}</button>
        <div className="breach-result warning" role="status">
          <span>{myNumberCardDeviceUnavailableMessage()}</span>
          <span>{t('パスフレーズと key ファイルで開けます')}</span>
        </div>
      </div>}
      {myNumberCard?.protectionReady && <div className="my-number-card-unlock">
        <label>{t('マイナンバーカードの暗証番号（数字 4 桁）')}<input type="password" inputMode="numeric" maxLength={4} value={cardPin} autoComplete="off" disabled={cardPinLastAttempt}
          onChange={(event) => setCardPin(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter') { event.preventDefault(); void unlockWithMyNumberCard() } }} /></label>
        <button type="button" className="primary" disabled={cardPinLastAttempt || cardReading || opening || helloOpening || keyTouching} onClick={() => void unlockWithMyNumberCard()}>
          <IdCard size={19} aria-hidden="true" />{cardReading ? t('カードを読んでいます。読み取り機から離さないでください…') : t('マイナンバーカードで開く')}
        </button>
        {cardPinLastAttempt ? <MyNumberCardErrorMessage message={cardError.message} error={cardError} />
          : <small>{t('利用者証明用の暗証番号です。3 回まちがえるとカードが止まり、役所での解除が要ります。')}</small>}
        {myNumberCard.onPhoneUnlock && !phoneQr && <button type="button" className="secondary" disabled={cardPinLastAttempt || cardReading || opening || helloOpening || keyTouching} onClick={() => void unlockWithPhoneCard()}>
          {t('読み取り機が無い時は iPhone でカードを読む')}</button>}
        {phoneQr && <PhoneCardQr image={phoneQr.image} onCancel={() => phoneQr.stop.abort()} />}
      </div>}
      <label>{t('金庫パスフレーズ')}<PasswordInput label={t('金庫パスフレーズ')} value={passphrase} onChange={(event) => setPassphrase(event.target.value)} autoComplete="current-password" autoFocus /></label>
      {desktop
        ? <button type="button" className={`keyfile-drop keyfile-drop-button ${rememberedKeyFile || recovered ? 'has-file' : ''}`} disabled={selectingKeyFile || loadingRememberedKeyFile} onClick={() => void chooseDesktopKeyFile()}><FileKey2 size={23} /><span>{recovered ? t('回復シートから復元 ({slice})', { slice: recovered.keyId.slice(0, 8) }) : rememberedKeyFile?.name ?? (loadingRememberedKeyFile ? t('記憶済み key ファイルを確認中…') : selectingKeyFile ? t('key ファイルを選択中…') : t('key ファイルを選ぶ'))}</span><small>{rememberedKeyFile && !recovered ? t('記憶済み · クリックして選び直す') : t('.kvkey ファイル')}</small></button>
        : <label className={`keyfile-drop ${keyFile || rememberedKeyFile || recovered ? 'has-file' : ''}`}><FileKey2 size={23} /><span>{recovered ? t('回復シートから復元 ({slice})', { slice: recovered.keyId.slice(0, 8) }) : keyFile?.name ?? (rememberedKeyFile ? t('この端末に覚えた key ファイル') : loadingRememberedKeyFile ? t('記憶済み key ファイルを確認中…') : t('key ファイルを選ぶ'))}</span><small>{rememberedKeyFile && !keyFile && !recovered ? t('記憶済み · 押して別のファイルを選ぶ') : t('.kvkey ファイル')}</small><input type="file" accept=".kvkey,application/json" onChange={(event) => { setKeyFile(event.target.files?.[0] ?? null); setRememberedKeyFile(null); setRecovered(null); setNotice('') }} /></label>}
      {notice && <p className="form-notice" role="status">{notice}</p>}
      {!(cardPinLastAttempt && error === cardError.message) && <MyNumberCardErrorMessage message={error} error={cardError} />}
      <button className="primary wide" type="submit" disabled={opening || helloOpening || keyTouching || cardReading || selectingKeyFile || loadingRememberedKeyFile}>{opening ? t('二つの鍵を確認中…') : selectingKeyFile ? t('key ファイルを選択中…') : loadingRememberedKeyFile ? t('記憶済み key ファイルを確認中…') : t('二つの鍵で開く')}</button>
      <p className="local-note">{t('鍵とパスフレーズはこの端末内でのみ処理されます。')}</p>
      <div className="recovery-tools">
        <button type="button" className="text-button" onClick={() => setScanning(true)}><QrCode size={15} />{t('回復シートのQRを読み取る')}</button>
          <div className="recovery-print-option">
          <button type="button" className="text-button" disabled={!canPrintRecoverySheet} aria-describedby={canPrintRecoverySheet ? undefined : printHintId}
            onClick={() => void printSheet()}><Printer size={15} />{t('回復シートを印刷')}</button>
          {!canPrintRecoverySheet && <small className="recovery-print-hint" id={printHintId}>{t('key ファイルを選ぶと印刷できます。')}</small>}
        </div>
        {recovered && <button type="button" className="text-button" onClick={() => downloadKeyFile(recovered)}><Download size={15} />{t('key ファイルとして保存')}</button>}
      </div>
      <details className="recovery-typed"><summary>{t('回復コードを手入力する')}</summary><label>{t('回復シートの23組の文字')}<textarea value={recoveryCode} rows={3} spellCheck={false} autoComplete="off" onChange={(event) => setRecoveryCode(event.target.value)} /></label><button type="button" className="secondary" disabled={recoveryCode.trim().length < 92} onClick={() => void applyTypedCode()}>{t('回復コードを確認')}</button></details>
      {emergencyAccess && <details className="recovery-typed emergency-access-unlock"><summary>{t('緊急用アクセスコードで開く')}</summary>
        <p>{t('持ち主から預かった紙の 32 文字を入れます。key ファイルは要りません。開いたことは持ち主に分かります。')}</p>
        <label>{t('緊急用アクセスコード')}<input value={emergencyCode} spellCheck={false} autoComplete="off" autoCapitalize="characters" aria-label={t('緊急用アクセスコード')}
          onChange={(event) => setEmergencyCode(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter') { event.preventDefault(); void unlockWithEmergencyCode() } }} /></label>
        <button type="button" className="secondary" disabled={codeOpening || opening || helloOpening} onClick={() => void unlockWithEmergencyCode()}>{codeOpening ? t('コードを確認中…') : t('コードで開く')}</button></details>}
      <CodeWorksShortcut className="text-button" onOpen={() => setSettingsOpen(true)} />
    </form>
    {signing && <section aria-label={t('アプリの署名')}>
      <p>{t('アプリの署名は {time} まで続きます', { time: new Intl.DateTimeFormat(getFormatLocale(), { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(signing.endsAt) })}</p>
      <p role="status">{signing.waiting > 0 && t('承認待ち {count} 件', { count: signing.waiting })}</p>
      <button type="button" className="secondary" onClick={signing.stop}>{t('今すぐ署名も止める')}</button>
    </section>}
    {requests.length > 0 && <section aria-label={t('開ける頼み')}><h2>{t('開ける頼み')}</h2><ul>{requests.map((request) => <li key={request.request_id}>{request.seat_name} — {request.reason} — <time dateTime={request.created_at}>{localTime(request.created_at)}</time></li>)}</ul></section>}
    {scanning && <QrScanner title={t('回復シートを読み取る')} hint={t('印刷した回復シートのQRにカメラを向けるか、撮影した画像を選びます。')} onResult={applyRecovery} onClose={() => setScanning(false)} />}
    {settingsOpen && <CodeWorksSettingsDialog onClose={() => setSettingsOpen(false)} />}
  </main>
}
