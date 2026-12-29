import { failureText } from '../i18n/failureText'
import { ArchiveRestore, Check, Download, KeyRound, MousePointer2, Printer, ShieldCheck, Smartphone, UserRound } from 'lucide-react'
import { PasswordInput } from './password_input'
import { useRef, useState } from 'react'
import { assessPassword } from '../features/security/passwordSecurity'
import { canonicalPassphrase, generateKeyFile, validateKeyFile, type KeyFileV1 } from '../core'
import { downloadKeyFile } from '../features/keyfile/keyFile'
import { buildRecoverySheet, openRecoverySheet } from '../features/keyfile/recoverySheet'
import type { VaultEntry } from '../features/vault/types'
import type { VaultSession } from '../storage/vaultPersistence'
import { NewDeviceOnboarding } from './NewDeviceOnboarding'
import { StaffProvisioningOnboarding } from './StaffProvisioningOnboarding'
import { t } from '../i18n'

type SetupMode = 'choose' | 'create' | 'company' | 'restore' | 'device' | 'staff'

function SetupStage({ title, number, complete, waiting = false }: {
  title: string; number: number; complete: boolean; waiting?: boolean
}) {
  return <h2 className={`setup-stage-title${waiting ? ' setup-stage-waiting' : ''}`}>
    <span>{number}. {title}</span>
    {complete && <span className="setup-stage-complete"><Check size={16} aria-hidden="true" />{t('完了')}</span>}
  </h2>
}

/** A passphrase long enough to be accepted but easy to guess gets a caution; it does not stop the setup. */
export function passphraseCaution(passphrase: string): string | null {
  const value = canonicalPassphrase(passphrase)
  if (value.length < 12 || assessPassword(value).strength !== 'weak') return null
  return t('推測されやすいパスフレーズです。関係のない単語をいくつか並べるか、長くすると安全になります。')
}

export function SetupScreen({ onCreate, onRestore, onPaired }: {
  onCreate: (passphrase: string, keyFile: KeyFileV1) => Promise<void>
  onRestore: (file: File) => Promise<void>
  onPaired: (result: { session: VaultSession; entries: VaultEntry[] }) => void
}) {
  const [mode, setMode] = useState<SetupMode>('choose')
  const [passphrase, setPassphrase] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [samples, setSamples] = useState<number[]>([])
  const [generated, setGenerated] = useState<KeyFileV1 | null>(null)
  const [verified, setVerified] = useState<KeyFileV1 | null>(null)
  const [drawing, setDrawing] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [restoring, setRestoring] = useState(false)
  const [generating, setGenerating] = useState(false)
  const missingCharacters = Math.max(0, 12 - canonicalPassphrase(passphrase).length)
  const passphraseReady = missingCharacters === 0 && canonicalPassphrase(passphrase) === canonicalPassphrase(confirmation)
  const createReason = missingCharacters ? t('金庫パスフレーズを12文字以上にしてください。')
    : canonicalPassphrase(passphrase) !== canonicalPassphrase(confirmation) ? t('確認用パスフレーズが一致しません。')
    : !verified ? t('key ファイルの確認がまだです。') : ''
  const canvas = useRef<HTMLCanvasElement>(null)
  const selectMode = (next: SetupMode) => {
    setError('')
    setMode(next)
  }
  const trace = (event: React.PointerEvent<HTMLCanvasElement>) => {
    if (!drawing) return
    const bounds = event.currentTarget.getBoundingClientRect(); const x = Math.round(event.clientX - bounds.left); const y = Math.round(event.clientY - bounds.top)
    setSamples((current) => [...current.slice(-999), x, y, Math.round(event.timeStamp * 1000)])
    const context = canvas.current?.getContext('2d'); if (context) { context.fillStyle = getComputedStyle(event.currentTarget).getPropertyValue('--color-accent'); context.fillRect(x - 3, y - 3, 6, 6) }
  }
  const addKeyboardSamples = () => setSamples((current) => [...current.slice(-999), ...crypto.getRandomValues(new Uint32Array(32))])
  const makeKey = async () => {
    setGenerating(true)
    try {
      const keyFile = await generateKeyFile(new TextEncoder().encode(samples.join(',')))
      downloadKeyFile(keyFile)
      setGenerated(keyFile)
      setError('')
    } catch {
      setError(t('key ファイルを作成できませんでした。もう一度お試しください。'))
    } finally { setGenerating(false) }
  }
  const printSheet = async () => {
    if (!generated) return
    try {
      if (!openRecoverySheet(await buildRecoverySheet(generated))) setError(t('印刷ウィンドウを開けませんでした。ポップアップを許可してください。'))
    } catch { setError(t('回復シートを作れませんでした。')) }
  }
  const verify = async (file?: File) => {
    if (!file) return
    try {
      const keyFile = await validateKeyFile(JSON.parse(await file.text()) as unknown)
      if (keyFile.keyId !== generated?.keyId) throw new Error(t('別の key ファイルです'))
      setVerified(keyFile); setError('')
    } catch { setVerified(null); setError(t('今作成した key ファイルを選んでください。')) }
  }
  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    if (canonicalPassphrase(passphrase).length < 12) { setError(t('金庫パスフレーズは12文字以上にしてください。')); return }
    if (canonicalPassphrase(passphrase) !== canonicalPassphrase(confirmation)) { setError(t('確認用パスフレーズが一致しません。')); return }
    if (!verified) { setError(t('保存した key ファイルの再読込確認が必要です。')); return }
    setBusy(true); setError('')
    try { await onCreate(passphrase, verified) }
    catch (caught) { setError(failureText(caught, t('金庫を作成できませんでした。もう一度お試しください。'))) }
    finally { setBusy(false) }
  }
  const restore = async (file?: File) => {
    if (!file) return
    setRestoring(true); setError('')
    try { await onRestore(file) }
    catch (caught) { setError(failureText(caught, t('暗号化バックアップを復元できませんでした。ファイルを確認してください。'))) }
    finally { setRestoring(false) }
  }
  const caution = passphraseCaution(passphrase)
  return <main className="setup-screen"><div className="brand setup-brand"><span className="brand-mark"><KeyRound /></span><span>{t('鍵ハブ')}</span></div>
    {mode === 'device' && <NewDeviceOnboarding onComplete={onPaired} onBack={() => selectMode('company')} />}
    {mode === 'staff' && <StaffProvisioningOnboarding onComplete={onPaired} onBack={() => selectMode('company')} />}
    {mode === 'choose' && <section className="setup-card setup-start-card">
      <h1>{t('鍵ハブを使い始める')}</h1>
      <div className="setup-entry-choices">
        <button type="button" className="secondary wide setup-choice" onClick={() => selectMode('create')}>
          <ShieldCheck size={20} aria-hidden="true" />
          <span><strong>{t('新しく金庫を作る')}</strong><span className="setup-choice-description">{t('会社で初めて使う管理者や、個人で使い始める方')}</span></span>
        </button>
        <button type="button" className="secondary wide setup-choice" onClick={() => selectMode('company')}>
          <UserRound size={20} aria-hidden="true" />
          <span><strong>{t('会社の金庫に入る')}</strong><span className="setup-choice-description">{t('招待を受けた職員や、別の端末を追加する方')}</span></span>
        </button>
        <button type="button" className="secondary wide setup-choice" onClick={() => selectMode('restore')}>
          <ArchiveRestore size={20} aria-hidden="true" />
          <span><strong>{t('バックアップから戻す')}</strong><span className="setup-choice-description">{t('端末を替えた方や、金庫が消えた方')}</span></span>
        </button>
      </div>
    </section>}
    {mode === 'company' && <section className="setup-card setup-start-card">
      <h1>{t('会社の金庫に入る')}</h1>
      <div className="setup-entry-choices">
        <button type="button" className="secondary wide" onClick={() => selectMode('staff')}><UserRound size={17} />{t('スタッフとして初めて登録')}</button>
        <button type="button" className="secondary wide" onClick={() => selectMode('device')}><Smartphone size={17} />{t('信頼済み端末の接続用JSON・QRで接続')}</button>
      </div>
      <p>{t('スタッフ招待JSONと端末接続JSONは別のものです。')}</p>
      <button type="button" className="text-button" onClick={() => selectMode('choose')}>{t('戻る')}</button>
    </section>}
    {mode === 'restore' && <section className="setup-card setup-start-card">
      <h1>{t('バックアップから戻す')}</h1>
      <p>{t('復元後、元の金庫パスフレーズと key ファイルで開きます。')}</p>
      <label className="setup-restore-picker">{restoring ? t('復元中…') : t('.kvault から復元')}
        <input type="file" accept=".kvault,application/json" disabled={restoring} onChange={(event) => void restore(event.target.files?.[0])} />
      </label>
      {error && <p className="form-error" role="alert">{error}</p>}
      <button type="button" className="text-button" disabled={restoring} onClick={() => selectMode('choose')}>{t('戻る')}</button>
    </section>}
    {mode === 'create' && <form className="setup-card setup-create-card" onSubmit={(event) => void submit(event)}>
    <button type="button" className="text-button setup-choice-back" disabled={busy} onClick={() => selectMode('choose')}><span aria-hidden="true">←</span> {t('最初の選択へ')}</button>
    <div className="setup-heading"><span className="unlock-icon"><ShieldCheck /></span><div><span className="eyebrow">{t('最初の一度だけ')}</span><h1>{t('新しい金庫を作る')}</h1><p>{t('金庫パスフレーズと key ファイルの二重鍵で保護します。')}</p></div></div>
    <SetupStage number={1} title={t('金庫パスフレーズを決める')} complete={passphraseReady} />
    <div className="setup-fields"><label>{t('金庫パスフレーズ（12文字以上）')}<PasswordInput label={t('金庫パスフレーズ')} value={passphrase} onChange={(event) => setPassphrase(event.target.value)} autoComplete="new-password" /></label><label>{t('金庫パスフレーズをもう一度')}<PasswordInput label={t('確認用の金庫パスフレーズ')} value={confirmation} onChange={(event) => setConfirmation(event.target.value)} autoComplete="new-password" /></label></div>
    {missingCharacters > 0 && <p className="setup-stage-status" aria-live="polite">{t('あと{count}文字', { count: missingCharacters })}</p>}
    {caution && <p className="setup-stage-status" role="status">{caution}</p>}
    <SetupStage number={2} title={t('key ファイルを作って保存する')} complete={Boolean(generated)} />
    {!generated && <><p className="dialog-lead">{t('シートを自由になぞってから作成してください。キーボードではEnterキーを押します。端末の安全な乱数が主材料です。')}</p>
    <div className="entropy-wrap setup-entropy"><canvas ref={canvas} width="800" height="300" tabIndex={0} role="button" aria-label={t('key ファイル用の乱数を集める領域。ポインターでなぞるかEnterキーを押します')} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); addKeyboardSamples() } }} onPointerDown={(event) => { setDrawing(true); event.currentTarget.setPointerCapture(event.pointerId) }} onPointerUp={() => setDrawing(false)} onPointerMove={trace} /><div className="entropy-grid" aria-hidden="true" /><div className="entropy-hint"><MousePointer2 /><span>{samples.length < 30 ? t('シートをなぞる') : t('作成できます')}</span></div></div>
    <button type="button" className="secondary wide setup-key-button" disabled={generating || samples.length < 30} onClick={() => void makeKey()}><Download size={17} />{t('key ファイルを作成して保存')}</button></>}
    {generated && <div className="setup-key-saved">
      <p className="setup-stage-status">{t('key ファイルを作成しました。保存先（ふつうは「ダウンロード」フォルダー）を確認し、下でそのファイルを選んでください。')}</p>
      <button type="button" className="secondary setup-recovery-print" onClick={() => void printSheet()}><Printer size={17} />{t('紛失に備えて回復シートを印刷')}</button>
      <button type="button" className="text-button" onClick={() => downloadKeyFile(generated)}>{t('もう一度保存する')}</button>
      <button type="button" className="text-button" onClick={() => { setGenerated(null); setVerified(null); setSamples([]) }}>{t('key ファイルを作り直す')}</button>
    </div>}
    <SetupStage number={3} title={t('保存した key ファイルを確かめる')} complete={Boolean(verified)} waiting={!generated} />
    {generated ? <label className={`keyfile-drop setup-verify ${verified ? 'has-file' : ''}`}><Download size={20} /><strong>{verified ? t('再読込を確認しました') : t('保存した key ファイルを選んで確認')}</strong><input type="file" accept=".kvkey,application/json" onChange={(event) => void verify(event.target.files?.[0])} /></label>
      : <p className="setup-stage-status">{t('手順2を終えるとファイルを選べます。')}</p>}
    <SetupStage number={4} title={t('金庫を作成する')} complete={false} waiting={Boolean(createReason)} />
    {!verified && <p className="setup-stage-status">{t('手順3を終えると金庫を作成できます。')}</p>}
    {error && <p className="form-error" role="alert">{error}</p>}
    <button type="submit" className="primary wide" disabled={busy || Boolean(createReason)} aria-describedby={createReason ? 'setup-create-reason' : undefined}>{busy ? t('暗号化金庫を作成中…') : t('二重鍵で金庫を作成')}</button>
    {createReason && <p id="setup-create-reason" className="setup-stage-status">{createReason}</p>}
    <button type="button" className="text-button" disabled={busy} onClick={() => selectMode('choose')}>{t('戻る')}</button>
  </form>}
  </main>
}
