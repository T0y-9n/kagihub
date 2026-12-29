import { isTauri } from '@tauri-apps/api/core'
import { FileKey2, Printer, ShieldAlert, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { VaultExportAuthenticationError, verifyVaultExportCredential } from '../features/export/vaultExport'
import { loadRememberedKeyFile, pickAndRememberKeyFile, type RememberedKeyFile } from '../features/keyfile/rememberedKeyFile'
import { buildItemPrintSheets, type PrintedItem } from '../features/print/itemPrint'
import { exportableForMember, parseShareState } from '../features/sharing/itemShares'
import type { FieldReferenceOptions } from '../features/vault/fieldReferences'
import type { VaultEntry } from '../features/vault/types'
import type { VaultSession } from '../storage/vaultPersistence'
import { getFormatLocale, t } from '../i18n/index.ts'

/** The A4 paper copy: one block per item. Hidden values arrive already masked from buildItemPrintSheets. */
export function ItemPrintSheet({ items }: { items: readonly PrintedItem[] }) {
  return <article className="item-print-sheet" aria-label={t('項目の印刷')}>
    <header className="item-print-head"><h1>{t('鍵ハブ項目')}</h1><span>{t('印刷 {value}・{count}件', { value: new Date().toLocaleDateString(getFormatLocale()), count: items.length })}</span></header>
    <p className="item-print-warn">{t('この紙には金庫の中身が載っています。用が済んだら細かく裁断してください。')}</p>
    {items.map(item => <section className="item-print-entry" key={item.id}>
      <h2>{item.title}<small>{item.kindLabel}</small></h2>
      <dl>
        <div><dt>{t('場所')}</dt><dd>{item.path}</dd></div>
        {item.url && <div><dt>URL</dt><dd>{item.url}</dd></div>}
        {item.rows.map((row, index) => <div key={`${row.label}-${index}`}><dt>{t(row.label)}</dt>
          <dd className={row.masked ? 'item-print-masked' : 'item-print-value'}>{row.value}</dd></div>)}
        {item.tags.length > 0 && <div><dt>{t('タグ')}</dt><dd>{item.tags.join(t('・'))}</dd></div>}
        <div><dt>{t('更新')}</dt><dd>{new Date(item.updatedAt).toLocaleString(getFormatLocale())}</dd></div>
      </dl>
      {item.noteLines.length > 0 && <div className="item-print-note"><h3>{t('メモ')}</h3><p>{item.noteLines.flatMap((line, index) =>
        index === 0 ? [line] : [<br key={index} />, line])}</p></div>}
    </section>)}
  </article>
}

/**
 * Prints the chosen items. Like the export, it asks for the vault passphrase and the key file again
 * before anything reaches paper. The print copy lives in the DOM only until the print window closes.
 */
export function PrintItemsDialog({ entries, allEntries, session, canUseReference, onClose }: {
  entries: VaultEntry[]
  allEntries: VaultEntry[]
  session?: VaultSession
  canUseReference?: FieldReferenceOptions['canUse']
  onClose: () => void
}) {
  const desktop = isTauri()
  const [revealSecrets, setRevealSecrets] = useState(false)
  const [browserKeyFile, setBrowserKeyFile] = useState<File | null>(null)
  const [rememberedKeyFile, setRememberedKeyFile] = useState<RememberedKeyFile | null>(null)
  const [loadingKeyFile, setLoadingKeyFile] = useState(desktop)
  const [selectingKeyFile, setSelectingKeyFile] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [sheets, setSheets] = useState<PrintedItem[] | null>(null)
  const vaultPassphrase = useRef<HTMLInputElement>(null)
  const active = useRef(true)
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose
  const items = entries.filter(entry => entry.kind !== 'group')

  const clearPassphrase = () => { if (vaultPassphrase.current) vaultPassphrase.current.value = '' }
  const close = () => { clearPassphrase(); setSheets(null); onCloseRef.current() }

  useEffect(() => {
    active.current = true
    vaultPassphrase.current?.focus()
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') close() }
    window.addEventListener('keydown', onKey)
    return () => { active.current = false; clearPassphrase(); window.removeEventListener('keydown', onKey) }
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

  useEffect(() => {
    if (!sheets) return
    // The copy is in the DOM now; take it out again as soon as the print window closes.
    const removeCopy = () => setSheets(null)
    window.addEventListener('afterprint', removeCopy)
    window.print()
    return () => window.removeEventListener('afterprint', removeCopy)
  }, [sheets])

  const chooseDesktopKeyFile = async () => {
    setSelectingKeyFile(true); setError('')
    try {
      const selected = await pickAndRememberKeyFile()
      if (selected) setRememberedKeyFile(selected)
    } catch { setError(t('key ファイルを読み込めませんでした。')) }
    finally { setSelectingKeyFile(false) }
  }

  const keyFileValue = async (): Promise<unknown> => {
    if (rememberedKeyFile) return rememberedKeyFile.value
    if (browserKeyFile) return JSON.parse(await browserKeyFile.text()) as unknown
    return null
  }

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    if (busy) return
    setError(''); setMessage('')
    if (!session) { setError(t('金庫が開いていません。')); return }
    const passphrase = vaultPassphrase.current?.value ?? ''
    if (!passphrase) { setError(t('金庫パスフレーズを入力してください。')); return }
    setBusy(true)
    try {
      let keyFile: unknown
      try { keyFile = await keyFileValue() }
      catch { if (active.current) setError(t('key ファイルを読み込めませんでした。')); return }
      if (!keyFile) { setError(t('解錠に使う key ファイルを選んでください。')); return }
      clearPassphrase()
      const vaultDocument = await verifyVaultExportCredential(passphrase, keyFile, session.shared.envelope, session.identity.userId)
      if (!active.current) return
      // Items shared to this member for auto-fill only are not exportable, so they are not printable either.
      const allowed = new Set(exportableForMember(items, parseShareState(vaultDocument.settings), session.identity.userId).map(entry => entry.id))
      const printable = items.filter(entry => allowed.has(entry.id))
      if (printable.length === 0) { setError(t('印刷できる項目がありません（自動入力専用で共有された項目は印刷できません）。')); return }
      setMessage(printable.length < items.length ? t('{value}件は自動入力専用のため印刷しません。', { value: items.length - printable.length }) : '')
      setSheets(buildItemPrintSheets(printable, allEntries, { revealSecrets, canUse: canUseReference }))
    } catch (reason) {
      if (active.current) setError(reason instanceof VaultExportAuthenticationError
        ? t('金庫パスフレーズまたは key ファイルが正しくありません。印刷していません。')
        : t('印刷の用意ができませんでした。印刷していません。'))
    } finally { clearPassphrase(); if (active.current) setBusy(false) }
  }

  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) close() }}>
    <section className="modal backup-dialog print-items-dialog" role="dialog" aria-modal="true" aria-label={t('項目を印刷')}>
      <div className="modal-header"><div><h2>{t('項目を印刷')}</h2></div>
        <button type="button" className="icon-button" onClick={close} aria-label={t('閉じる')}><X /></button></div>
      <div className="backup-boundary"><ShieldAlert /><div><strong>{t('紙は暗号化されません')}</strong>
        <span>{t('書き出しと同じく、印刷の前に金庫パスフレーズと key ファイルを確かめます。パスワード・秘密の欄・TOTP の種は、下で選ばない限り「●●●」で伏せます。SSH とパスキーの秘密鍵は印刷しません。')}</span></div></div>
      <form onSubmit={(event) => void submit(event)}>
        <label className="confirmation-check"><input type="checkbox" checked={revealSecrets} onChange={(event) => setRevealSecrets(event.target.checked)} aria-label={t('パスワードも印刷する')} />
          <span>{t('パスワード・秘密の欄・TOTP の種も印刷する')}</span></label>
        <div className="form-grid">
          <label className="span-2">{t('金庫パスフレーズ')}<input ref={vaultPassphrase} type="password" autoComplete="current-password" aria-label={t('印刷前の金庫パスフレーズ')} /></label>
          {desktop
            ? <button type="button" className="secondary span-2" disabled={selectingKeyFile || loadingKeyFile} onClick={() => void chooseDesktopKeyFile()}><FileKey2 size={17} />{rememberedKeyFile?.name ?? (loadingKeyFile ? t('記憶済み key ファイルを確認中…') : t('解錠に使う key ファイルを選ぶ'))}</button>
            : <label className="span-2">{t('解錠に使う key ファイル')}<input type="file" accept=".kvkey,application/json" onChange={(event) => setBrowserKeyFile(event.target.files?.[0] ?? null)} /></label>}
        </div>
        {error && <p className="form-error" role="alert">{error}</p>}
        {message && <p className="form-success" role="status">{message}</p>}
        <div className="modal-actions"><button type="button" className="secondary" onClick={close}>{t('閉じる')}</button>
          <button type="submit" className="primary" disabled={busy || loadingKeyFile || selectingKeyFile || items.length === 0}><Printer size={17} />{busy ? t('確認中…') : t('{count}件を印刷', { count: items.length })}</button></div>
      </form>
    </section>
    {sheets && createPortal(<div className="item-print"><ItemPrintSheet items={sheets} /></div>, document.body)}
  </div>
}
