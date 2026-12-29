import { failureText } from '../i18n/failureText'
import { CheckCircle2, Download, KeyRound, LoaderCircle, MousePointer2, Printer, ShieldAlert, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { canonicalPassphrase, constantTimeEqual, fromBase64Url, validateKeyFile, type KeyFileV1 } from '../core'
import { createKeyFile, downloadKeyFile } from '../features/keyfile/keyFile'
import { buildRecoverySheet, openRecoverySheet } from '../features/keyfile/recoverySheet'
import type { ChangeUnlockKeyInput, ChangeUnlockKeyResult } from '../features/security/changeUnlockKey'
import { clearVaultSession, unlockLocalVault } from '../storage/vaultPersistence'
import { t } from '../i18n/index.ts'

export function ChangeUnlockKeyDialog({ onChange, onClose }: {
  onChange: (input: ChangeUnlockKeyInput) => Promise<ChangeUnlockKeyResult>
  onClose: () => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const canvas = useRef<HTMLCanvasElement>(null)
  const stageRoot = useRef<HTMLElement>(null)
  const [stage, setStage] = useState<1 | 2 | 3>(1)
  const [currentPassphrase, setCurrentPassphrase] = useState('')
  const [currentKeyFile, setCurrentKeyFile] = useState<KeyFileV1 | null>(null)
  const [newPassphrase, setNewPassphrase] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [keyMode, setKeyMode] = useState<'keep' | 'replace'>('keep')
  const [samples, setSamples] = useState<number[]>([])
  const [drawing, setDrawing] = useState(false)
  const [generated, setGenerated] = useState<KeyFileV1 | null>(null)
  const [verified, setVerified] = useState<KeyFileV1 | null>(null)
  const [understood, setUnderstood] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<ChangeUnlockKeyResult | null>(null)
  useEffect(() => { if (dialog.current && !dialog.current.open) dialog.current.showModal() }, [])
  useEffect(() => {
    const frame = requestAnimationFrame(() => stageRoot.current?.querySelector<HTMLElement>('input, button')?.focus())
    return () => cancelAnimationFrame(frame)
  }, [stage, result])

  const readKeyFile = async (file?: File): Promise<KeyFileV1 | null> => {
    if (!file) return null
    return validateKeyFile(JSON.parse(await file.text()) as unknown)
  }
  const loadCurrentKey = async (file?: File) => {
    try { setCurrentKeyFile(await readKeyFile(file)); setError('') }
    catch { setCurrentKeyFile(null); setError(t('key ファイルを読み取れませんでした。')) }
  }
  const verifyCurrent = async () => {
    if (!currentPassphrase || !currentKeyFile) { setError(t('今の金庫パスフレーズと key ファイルを入れてください。')); return }
    setBusy(true); setError('')
    try {
      const opened = await unlockLocalVault(currentPassphrase, currentKeyFile)
      clearVaultSession(opened.session)
      setStage(2)
    } catch { setError(t('今の金庫パスフレーズまたは key ファイルが違います。')) }
    finally { setBusy(false) }
  }
  const trace = (event: React.PointerEvent<HTMLCanvasElement>) => {
    if (!drawing) return
    const bounds = event.currentTarget.getBoundingClientRect()
    const x = Math.round(event.clientX - bounds.left); const y = Math.round(event.clientY - bounds.top)
    setSamples((current) => [...current.slice(-999), x, y, Math.round(event.timeStamp * 1000)])
    const context = canvas.current?.getContext('2d')
    if (context) { context.fillStyle = getComputedStyle(event.currentTarget).getPropertyValue('--color-accent'); context.fillRect(x - 3, y - 3, 6, 6) }
  }
  const addKeyboardSamples = () => setSamples((current) => [...current.slice(-999), ...crypto.getRandomValues(new Uint32Array(32))])
  const makeKeyFile = async () => {
    const keyFile = await createKeyFile(samples)
    setGenerated(keyFile); setVerified(null); downloadKeyFile(keyFile)
  }
  const printRecoverySheet = async () => {
    if (!generated) return
    if (!openRecoverySheet(await buildRecoverySheet(generated))) setError(t('印刷ウィンドウを開けませんでした。ポップアップを許可してください。'))
  }
  const verifySavedKey = async (file?: File) => {
    try {
      const keyFile = await readKeyFile(file)
      if (!keyFile || !generated || keyFile.keyId !== generated.keyId || keyFile.createdAt !== generated.createdAt ||
          keyFile.checksum !== generated.checksum) throw new Error('Different key file')
      const readSecret = fromBase64Url(keyFile.keyData)
      const generatedSecret = fromBase64Url(generated.keyData)
      try {
        if (!constantTimeEqual(readSecret, generatedSecret)) throw new Error('Different key file')
      } finally { readSecret.fill(0); generatedSecret.fill(0) }
      setVerified(keyFile); setError('')
    } catch { setVerified(null); setError(t('今作成して保存した key ファイルを選んでください。')) }
  }
  const continueToReview = () => {
    // A leaked key file can be replaced on its own, so the same passphrase is refused only with the same key file.
    if (newPassphrase === currentPassphrase && keyMode !== 'replace') { setError(t('今と同じ金庫パスフレーズには変更できません。')); return }
    if (canonicalPassphrase(newPassphrase).length < 12) { setError(t('金庫パスフレーズは12文字以上にしてください。')); return }
    if (canonicalPassphrase(newPassphrase) !== canonicalPassphrase(confirmation)) { setError(t('確認用パスフレーズが一致しません。')); return }
    if (keyMode === 'replace' && !verified) { setError(t('保存した key ファイルの再読込確認が必要です。')); return }
    setError(''); setStage(3)
  }
  // Old and new keys leave the dialog's state on every exit: success, failure and close.
  const forgetKeys = () => {
    setCurrentPassphrase(''); setNewPassphrase(''); setConfirmation('')
    setCurrentKeyFile(null); setGenerated(null); setVerified(null); setSamples([]); setUnderstood(false)
  }
  const close = () => { forgetKeys(); onClose() }
  const apply = async () => {
    const nextKeyFile = keyMode === 'replace' ? verified : currentKeyFile
    if (!currentKeyFile || !nextKeyFile || !understood) return
    setBusy(true); setError('')
    try {
      const changed = await onChange({ currentPassphrase, currentKeyFile, newPassphrase, newKeyFile: nextKeyFile })
      setResult(changed)
      forgetKeys()
    } catch (caught) {
      // A failed change starts over from the current key, so no key stays typed in the dialog.
      forgetKeys(); setKeyMode('keep'); setStage(1)
      setError(failureText(caught, t('解錠の鍵を変更できませんでした。')))
    }
    finally { setBusy(false) }
  }

  return <dialog ref={dialog} className="modal change-unlock-key-dialog" role="dialog" aria-modal="true" aria-labelledby="change-unlock-key-title"
    onCancel={event => { event.preventDefault(); if (!busy) close() }}>
    <div className="modal-header"><div><span className="eyebrow">{stage} / 3</span><h2 id="change-unlock-key-title">{t('金庫パスフレーズと key ファイルを変える')}</h2></div><button type="button" className="icon-button" onClick={close} disabled={busy} aria-label={t('閉じる')}><X /></button></div>
    {stage === 1 && <section ref={stageRoot} className="unlock-key-stage" aria-live="polite"><h3>{t('1. 今の鍵を入れる')}</h3><p>{t('今の二重鍵で、この利用者が持つ個人・共有の金庫を開けることを確かめます。')}</p>
      <label>{t('今の金庫パスフレーズ')}<input type="password" autoComplete="current-password" value={currentPassphrase} onChange={event => setCurrentPassphrase(event.target.value)} /></label>
      <label className={`keyfile-drop ${currentKeyFile ? 'has-file' : ''}`}><KeyRound /><strong>{currentKeyFile ? t('今の key ファイルを確認しました') : t('今の.kvkeyを選ぶ')}</strong><input type="file" accept=".kvkey,application/json" onChange={event => void loadCurrentKey(event.target.files?.[0])} /></label>
      <button type="button" className="primary wide" disabled={busy || !currentPassphrase || !currentKeyFile} onClick={() => void verifyCurrent()}>{busy ? <LoaderCircle className="spin" /> : <KeyRound />}{t('今の鍵を確かめる')}</button>
    </section>}
    {stage === 2 && <section ref={stageRoot} className="unlock-key-stage" aria-live="polite"><h3>{t('2. 新しい鍵を決める')}</h3>
      <div className="setup-fields"><label>{t('新しい金庫パスフレーズ（12文字以上）')}<input type="password" maxLength={1024} autoComplete="new-password" value={newPassphrase} onChange={event => setNewPassphrase(event.target.value)} /></label><label>{t('新しい金庫パスフレーズをもう一度')}<input type="password" maxLength={1024} autoComplete="new-password" value={confirmation} onChange={event => setConfirmation(event.target.value)} /></label></div>
      <fieldset className="unlock-key-choice"><legend>{t('key ファイル')}</legend><label><input type="radio" name="key-mode" checked={keyMode === 'keep'} onChange={() => setKeyMode('keep')} />{t('今の key ファイルを使う')}</label><label><input type="radio" name="key-mode" checked={keyMode === 'replace'} onChange={() => setKeyMode('replace')} />{t('新しい key ファイルを作る')}</label></fieldset>
      {keyMode === 'replace' && <div className="unlock-key-file-create"><p>{t('端末の安全な乱数に、なぞった動きを加えて作ります。')}</p><div className="entropy-wrap change-key-entropy"><canvas ref={canvas} width="800" height="180" tabIndex={0} role="button" aria-label={t('新しい key ファイル用の乱数を集める領域')} onKeyDown={event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); addKeyboardSamples() } }} onPointerDown={event => { setDrawing(true); event.currentTarget.setPointerCapture(event.pointerId) }} onPointerUp={() => setDrawing(false)} onPointerMove={trace} /><div className="entropy-grid" aria-hidden="true" /><div className="entropy-hint"><MousePointer2 /><span>{samples.length < 30 ? t('シートをなぞる') : t('作成できます')}</span></div></div>
        {!generated ? <button type="button" className="secondary wide" disabled={samples.length < 30} onClick={() => void makeKeyFile()}><Download />{t('key ファイルを作成して保存')}</button> : <><label className={`keyfile-drop ${verified ? 'has-file' : ''}`}><Download /><strong>{verified ? t('再読込を確認しました') : t('保存した key ファイルを選んで確認')}</strong><input type="file" accept=".kvkey,application/json" onChange={event => void verifySavedKey(event.target.files?.[0])} /></label><button type="button" className="text-button" onClick={() => void printRecoverySheet()}><Printer />{t('回復シートを印刷')}</button></>}
      </div>}
      <button type="button" className="primary wide" onClick={continueToReview}>{t('保存の確認へ')}</button>
    </section>}
    {stage === 3 && <section ref={stageRoot} className="unlock-key-stage" aria-live="polite"><h3>{t('3. 保存して確かめる')}</h3>{result ? <div className="unlock-key-result" role="status"><CheckCircle2 /><div><strong>{t('解錠の鍵を切り替えました')}</strong><p>{t('次に開く時は新しい金庫パスフレーズ{value}が必要です。同期しているほかの端末でも新しい鍵を使ってください。この端末のPIN・Windows Helloなど、前の鍵を使う解錠は解除しました。ほかの端末のものは、その端末で解除してください。', { value: keyMode === 'replace' ? t('と新しい key ファイル') : '' })}</p><small>{t('解除した端末解錠の記録：{invalidatedDeviceUnlocks}件', { invalidatedDeviceUnlocks: result.invalidatedDeviceUnlocks })}</small>{result.deviceUnlockInvalidationFailures ? <p className="form-error">{t('この端末の解錠の記録を{deviceUnlockInvalidationFailures}件消せませんでした。この端末のPIN・Windows Helloを設定画面から解除してください。', { deviceUnlockInvalidationFailures: result.deviceUnlockInvalidationFailures })}</p> : null}</div></div> : <><div className="safety-callout"><ShieldAlert /><p><strong>{t('個人・共有の金庫を更新します')}</strong>{t('同期を設定していない金庫は、金庫鍵を作り直して中身を暗号化し直します。同期を設定している金庫は、今の金庫鍵を新しい二重鍵で包み直します。更新前の控えは、作成時の鍵で開きます。')}</p></div><dl className="unlock-key-summary"><div><dt>{t('金庫パスフレーズ')}</dt><dd>{newPassphrase === currentPassphrase ? t('今のまま') : t('新しい値へ変更')}</dd></div><div><dt>{t('key ファイル')}</dt><dd>{keyMode === 'replace' ? t('新しく作成・再読込確認済み') : t('今のまま')}</dd></div></dl><label className="confirmation-check"><input type="checkbox" checked={understood} onChange={event => setUnderstood(event.target.checked)} />{t('次の解錠から新しい鍵が必要になることを確認しました')}</label><button type="button" className="primary wide" disabled={!understood || busy} onClick={() => void apply()}>{busy ? <LoaderCircle className="spin" /> : <CheckCircle2 />}{t('解錠の鍵を変える')}</button></>}
    </section>}
    <p>{t('前の解錠鍵が漏れた疑いがある場合は、金庫鍵の作り直しが必要です。')}</p>
    {error && <p className="form-error" role="alert">{error}</p>}
  </dialog>
}
