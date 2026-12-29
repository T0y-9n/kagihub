import { confirmAction } from '../core/confirmAction'
import { isTauri } from '@tauri-apps/api/core'
import { FileKey2, KeySquare, Printer, ShieldAlert, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { loadRememberedKeyFile, pickAndRememberKeyFile, type RememberedKeyFile } from '../features/keyfile/rememberedKeyFile'
import { getFormatLocale, t } from '../i18n/index.ts'

/**
 * The paper for the trusted person. It carries the code and how to use it, never the passphrase.
 * It reuses the emergency kit's sheet look and the `.emergency-kit-print` print rule.
 */
export function EmergencyAccessCodeSheet({ code, createdOn }: { code: string; createdOn: string }) {
  return <article className="emergency-kit-sheet emergency-access-sheet" aria-label={t('緊急用アクセスコード')}>
    <header className="emergency-kit-head"><h1>{t('鍵ハブ緊急用アクセスコード')}</h1><span>{t('作成日 {createdOn}', { createdOn })}</span></header>
    <p className="emergency-kit-warn"><strong>{t('このコードだけで、持ち主の金庫が開きます。')}</strong>
      {t('鍵の掛かる場所に保管し、緊急の時まで使わないでください。使うと、持ち主に分かります。')}</p>
    <p className="emergency-access-code" aria-label={t('緊急用アクセスコード')}>{code}</p>
    <section className="emergency-kit-steps">
      <h2>{t('使い方')}</h2>
      <ol>
        <li>{t('持ち主の鍵ハブを入れた')}<strong>{t('この端末')}</strong>{t('で、鍵ハブを起動します（コードはこの端末でだけ使えます）。')}</li>
        <li>{t('解錠の画面で「緊急用アクセスコードで開く」を押し、上の 32 文字を入れます。区切りの「-」と大文字・小文字は気にしなくて構いません。')}</li>
        <li>{t('開いている間は、画面の上に「緊急用アクセスコードで開いています」と出ます。')}</li>
      </ol>
      <p>{t('持ち主がコードを作り直す・取り消す・金庫パスフレーズを変えると、このコードは使えなくなります。')}</p>
    </section>
  </article>
}

/** Shown at the top of the vault for as long as it was opened with the emergency access code. */
export function EmergencyAccessBanner() {
  return <p className="emergency-access-banner" role="alert"><ShieldAlert size={16} aria-hidden="true" />
    <strong>{t('緊急用アクセスコードで開いています。')}</strong>
    <span>{t('持ち主に知らせてください。持ち主は設定でコードを作り直す・取り消すことができます。')}</span></p>
}

function localDay(date: Date): string {
  return new Intl.DateTimeFormat(getFormatLocale(), { year: 'numeric', month: 'long', day: 'numeric' }).format(date)
}

/**
 * Makes (or makes again) the emergency access code after the main passphrase and key file are checked.
 * The code is shown once here; printing the paper asks for the passphrase again.
 */
export function EmergencyAccessCodeDialog({ replacing = false, onCreate, onVerifyPassphrase, onClose }: {
  replacing?: boolean
  onCreate: (passphrase: string, keyFile: unknown) => Promise<string>
  onVerifyPassphrase: (passphrase: string, keyFile: unknown) => Promise<void>
  onClose: () => void
}) {
  const desktop = isTauri()
  const [browserKeyFile, setBrowserKeyFile] = useState<File | null>(null)
  const [rememberedKeyFile, setRememberedKeyFile] = useState<RememberedKeyFile | null>(null)
  const [loadingKeyFile, setLoadingKeyFile] = useState(desktop)
  const [keyFile, setKeyFile] = useState<unknown>(null)
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [printing, setPrinting] = useState(false)
  const [error, setError] = useState('')
  const passphrase = useRef<HTMLInputElement>(null)
  const printPassphrase = useRef<HTMLInputElement>(null)
  const active = useRef(true)
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose
  const createdOn = localDay(new Date())

  const clearFields = () => {
    if (passphrase.current) passphrase.current.value = ''
    if (printPassphrase.current) printPassphrase.current.value = ''
  }
  // The key handler lives as long as the dialog, so it reads the current state from here.
  const held = useRef({ busy, code })
  held.current = { busy, code }
  const asking = useRef(false)
  // Closing drops the code from memory; it cannot be shown again. While a code is being made the old one is
  // already being replaced, so closing then would lose the new one unseen.
  const close = async () => {
    if (held.current.busy || asking.current) return
    if (held.current.code) {
      asking.current = true
      const noted = await confirmAction(t('閉じると、この内容は二度と表示できません。控えましたか？'))
      asking.current = false
      if (!noted || !active.current) return
    }
    clearFields(); setCode(''); onCloseRef.current()
  }

  useEffect(() => {
    active.current = true
    passphrase.current?.focus()
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') void close() }
    window.addEventListener('keydown', onKey)
    return () => { active.current = false; clearFields(); window.removeEventListener('keydown', onKey) }
  }, [])

  useEffect(() => {
    if (!desktop) return
    let mounted = true
    void loadRememberedKeyFile()
      .then(value => { if (mounted && value) setRememberedKeyFile(value) })
      .catch(() => { if (mounted) setError(t('記憶済み key ファイルを読み込めません。選び直してください。')) })
      .finally(() => { if (mounted) setLoadingKeyFile(false) })
    return () => { mounted = false }
  }, [desktop])

  useEffect(() => {
    if (!printing) return
    // The print copy is in the page only while printing, then removed again.
    const done = () => { if (active.current) setPrinting(false) }
    window.addEventListener('afterprint', done, { once: true })
    window.print()
    return () => window.removeEventListener('afterprint', done)
  }, [printing])

  const chooseDesktopKeyFile = async () => {
    setError('')
    try { const selected = await pickAndRememberKeyFile(); if (selected) setRememberedKeyFile(selected) }
    catch { setError(t('key ファイルを読み込めませんでした。')) }
  }

  const create = async (event: React.FormEvent) => {
    event.preventDefault()
    if (busy) return
    setError('')
    const value = passphrase.current?.value ?? ''
    if (!value) { setError(t('金庫パスフレーズを入力してください。')); return }
    clearFields()
    setBusy(true)
    try {
      let chosen: unknown
      try { chosen = rememberedKeyFile ? rememberedKeyFile.value : browserKeyFile ? JSON.parse(await browserKeyFile.text()) as unknown : null }
      catch { if (active.current) setError(t('key ファイルを読み込めませんでした。')); return }
      if (!chosen) { setError(t('解錠に使う key ファイルを選んでください。')); return }
      const made = await onCreate(value, chosen)
      if (active.current) { setKeyFile(chosen); setCode(made) }
    } catch {
      if (active.current) setError(t('金庫パスフレーズまたは key ファイルが正しくありません。コードは作っていません。'))
    } finally { clearFields(); if (active.current) setBusy(false) }
  }

  const print = async (event: React.FormEvent) => {
    event.preventDefault()
    if (busy) return
    setError('')
    const value = printPassphrase.current?.value ?? ''
    if (!value) { setError(t('印刷の前に金庫パスフレーズを入力してください。')); return }
    clearFields()
    setBusy(true)
    try {
      await onVerifyPassphrase(value, keyFile)
      if (active.current) setPrinting(true)
    } catch {
      if (active.current) setError(t('金庫パスフレーズが正しくありません。印刷していません。'))
    } finally { clearFields(); if (active.current) setBusy(false) }
  }

  return <div className="modal-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget && !code) void close() }}>
    <section className="modal backup-dialog emergency-access-dialog" role="dialog" aria-modal="true" aria-label={t('緊急用アクセスコード')}>
      <div className="modal-header"><div><span className="eyebrow">EMERGENCY ACCESS</span><h2>{t('緊急用アクセスコード')}</h2></div><button type="button" className="icon-button" disabled={busy} onClick={() => void close()} aria-label={t('閉じる')}><X /></button></div>
      <div className="backup-boundary"><KeySquare /><div>
        <strong>{t('信頼する人に預ける、この端末の金庫の合鍵です')}</strong>
        <span>{t('コードだけで金庫が開きます（key ファイルは要りません）。コードはこの端末にだけ登録し、同期で他の端末へは広げません。{value}金庫パスフレーズを変えると、コードも使えなくなります。', { value: replacing ? t('作り直すと、前のコードはすぐに使えなくなります。') : '' })}</span>
      </div></div>
      {!code ? <form onSubmit={event => void create(event)}>
        <div className="form-grid">
          <label className="span-2">{t('金庫パスフレーズ')}<input ref={passphrase} type="password" autoComplete="current-password" aria-label={t('緊急用アクセスコードの前の金庫パスフレーズ')} /></label>
          {desktop
            ? <button type="button" className="secondary span-2" disabled={loadingKeyFile || busy} onClick={() => void chooseDesktopKeyFile()}><FileKey2 size={17} />{rememberedKeyFile?.name ?? (loadingKeyFile ? t('記憶済み key ファイルを確認中…') : t('解錠に使う key ファイルを選ぶ'))}</button>
            : <label className="span-2">{t('解錠に使う key ファイル')}<input type="file" accept=".kvkey,application/json" onChange={event => setBrowserKeyFile(event.target.files?.[0] ?? null)} /></label>}
        </div>
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="modal-actions"><button type="button" className="secondary" disabled={busy} onClick={() => void close()}>{t('閉じる')}</button>
          <button type="submit" className="primary" disabled={busy || loadingKeyFile}><KeySquare size={17} />{busy ? t('確認中…') : replacing ? t('コードを作り直す') : t('コードを作る')}</button></div>
      </form> : <>
        <p className="emergency-access-once" role="status"><strong>{t('このコードは今だけ表示します。')}</strong>{t('この窓を閉じると、二度と見られません。紙に印刷するか書き写して、信頼する人に渡してください。')}</p>
        <p className="emergency-access-code" aria-label={t('作った緊急用アクセスコード')}>{code}</p>
        <form onSubmit={event => void print(event)}>
          <div className="form-grid">
            <label className="span-2">{t('印刷の前に金庫パスフレーズをもう一度')}<input ref={printPassphrase} type="password" autoComplete="current-password" aria-label={t('印刷の前の金庫パスフレーズ')} /></label>
          </div>
          {error && <p className="form-error" role="alert">{error}</p>}
          <div className="modal-actions"><button type="button" className="secondary" disabled={busy} onClick={() => void close()}>{t('閉じる')}</button>
            <button type="submit" className="primary" disabled={busy}><Printer size={17} />{busy ? t('確認中…') : t('渡す紙を印刷')}</button></div>
        </form>
      </>}
    </section>
    {printing && code && createPortal(<div className="emergency-kit-print"><EmergencyAccessCodeSheet code={code} createdOn={createdOn} /></div>, document.body)}
  </div>
}
