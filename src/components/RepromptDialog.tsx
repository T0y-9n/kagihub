import { isTauri } from '@tauri-apps/api/core'
import { FileKey2, Fingerprint, LockKeyhole, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { loadRememberedKeyFile, pickAndRememberKeyFile, type RememberedKeyFile } from '../features/keyfile/rememberedKeyFile'
import { t } from '../i18n'
import { failureText } from '../i18n/failureText'

/**
 * Asks who is at the keyboard before a re-prompt item shows, copies or types its values. The check is the
 * one the export uses (vault passphrase with the key file), or Windows Hello when this device has it.
 * The passphrase field is cleared on every attempt and when the dialog closes.
 */
export function RepromptDialog({ title, label = t('見る前に確かめる'), hint = t('この項目は見る前に確かめる印が付いています。確かめると、この項目は 5 分間、聞き直さずに表示・写し・入力できます。施錠すると忘れます。'), onPassphrase, onWindowsHello, onClose }: {
  title: string
  /** Replace the marked-item wording when the check is for something else, such as a passkey request. */
  label?: string
  hint?: string
  /** True when the passphrase and the key file open this vault; the caller then gives the five-minute pass. */
  onPassphrase: (passphrase: string, keyFile: unknown) => Promise<boolean>
  /** Present only when Windows Hello is set up on this device. */
  onWindowsHello?: () => Promise<boolean>
  onClose: () => void
}) {
  const desktop = isTauri()
  const [browserKeyFile, setBrowserKeyFile] = useState<File | null>(null)
  const [rememberedKeyFile, setRememberedKeyFile] = useState<RememberedKeyFile | null>(null)
  const [loadingKeyFile, setLoadingKeyFile] = useState(desktop)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const passphrase = useRef<HTMLInputElement>(null)
  const active = useRef(true)
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose

  const clear = () => { if (passphrase.current) passphrase.current.value = '' }
  const close = () => { clear(); onCloseRef.current() }

  useEffect(() => {
    active.current = true
    passphrase.current?.focus()
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') close() }
    window.addEventListener('keydown', onKey)
    return () => { active.current = false; clear(); window.removeEventListener('keydown', onKey) }
  }, [])

  useEffect(() => {
    if (!desktop) return
    let mounted = true
    void loadRememberedKeyFile()
      .then((value) => { if (mounted && value) setRememberedKeyFile(value) })
      .catch(() => { if (mounted) setError(t('記憶済み key ファイルを読み込めません。選び直してください。')) })
      .finally(() => { if (mounted) setLoadingKeyFile(false) })
    return () => { mounted = false }
  }, [desktop])

  const chooseDesktopKeyFile = async () => {
    setError('')
    try {
      const selected = await pickAndRememberKeyFile()
      if (selected) setRememberedKeyFile(selected)
    } catch { setError(t('key ファイルを読み込めませんでした。')) }
  }

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    if (busy) return
    setError('')
    const value = passphrase.current?.value ?? ''
    if (!value) { setError(t('金庫パスフレーズを入力してください。')); return }
    setBusy(true)
    try {
      let keyFile: unknown = null
      try { keyFile = rememberedKeyFile ? rememberedKeyFile.value : browserKeyFile ? JSON.parse(await browserKeyFile.text()) as unknown : null }
      catch { if (active.current) setError(t('key ファイルを読み込めませんでした。')); return }
      if (!keyFile) { if (active.current) setError(t('解錠に使う key ファイルを選んでください。')); return }
      clear()
      if (!await onPassphrase(value, keyFile) && active.current) setError(t('金庫パスフレーズまたは key ファイルが正しくありません。'))
    } catch (error) { if (active.current) setError(failureText(error, t('確かめられませんでした。もう一度お試しください。'))) }
    finally { if (active.current) setBusy(false) }
  }

  const hello = async () => {
    if (!onWindowsHello || busy) return
    setError(''); setBusy(true)
    try { if (!await onWindowsHello() && active.current) setError(t('Windows Hello で確かめられませんでした。')) }
    catch { if (active.current) setError(t('Windows Hello で確かめられませんでした。')) }
    finally { if (active.current) setBusy(false) }
  }

  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) close() }}>
    <section className="modal backup-dialog" role="dialog" aria-modal="true" aria-label={label}>
      <div className="modal-header"><div><span className="eyebrow">{t('本人の確認')}</span><h2>{title}</h2></div>
        <button type="button" className="icon-button" onClick={close} aria-label={t('閉じる')}><X /></button></div>
      <p className="field-hint">{hint}</p>
      <form onSubmit={(event) => void submit(event)}>
        <div className="form-grid">
          <label className="span-2">{t('金庫パスフレーズ')}<input ref={passphrase} type="password" autoComplete="current-password" aria-label={t('再確認の金庫パスフレーズ')} /></label>
          {desktop
            ? <button type="button" className="secondary span-2" disabled={loadingKeyFile || busy} onClick={() => void chooseDesktopKeyFile()}><FileKey2 size={17} />{rememberedKeyFile?.name ?? (loadingKeyFile ? t('記憶済み key ファイルを確認中…') : t('解錠に使う key ファイルを選ぶ'))}</button>
            : <label className="span-2">{t('解錠に使う key ファイル')}<input type="file" accept=".kvkey,application/json" onChange={(event) => setBrowserKeyFile(event.target.files?.[0] ?? null)} /></label>}
        </div>
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="modal-actions">
          {onWindowsHello && <button type="button" className="secondary" disabled={busy} onClick={() => void hello()}><Fingerprint size={17} />{t('Windows Hello で確かめる')}</button>}
          <button type="button" className="secondary" onClick={close}>{t('閉じる')}</button>
          <button type="submit" className="primary" disabled={busy || loadingKeyFile}><LockKeyhole size={17} />{busy ? t('確かめています…') : t('確かめる')}</button>
        </div>
      </form>
    </section>
  </div>
}
