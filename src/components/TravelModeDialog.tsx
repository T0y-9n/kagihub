import { isTauri } from '@tauri-apps/api/core'
import { FileKey2, Plane, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { VaultExportAuthenticationError } from '../features/export/vaultExport'
import { loadRememberedKeyFile, pickAndRememberKeyFile, type RememberedKeyFile } from '../features/keyfile/rememberedKeyFile'
import { saveTravelMode } from '../features/vault/travelMode'
import { confirmTravelModeChange } from '../features/vault/travelModeConfirm'
import type { VaultSession } from '../storage/vaultPersistence'
import { t } from '../i18n/index.ts'

/**
 * Turns travel mode on or off for this device after the vault password and key file are checked again,
 * with the same check the export uses. Only the device setting changes; the encrypted vault is untouched.
 */
export function TravelModeDialog({ on, session, onChanged, onClose }: {
  on: boolean
  session?: VaultSession
  onChanged: (next: boolean) => void
  onClose: () => void
}) {
  const desktop = isTauri()
  const next = !on
  const action = next ? t('旅行モードを入にする') : t('旅行モードを切にする')
  const [browserKeyFile, setBrowserKeyFile] = useState<File | null>(null)
  const [rememberedKeyFile, setRememberedKeyFile] = useState<RememberedKeyFile | null>(null)
  const [loadingKeyFile, setLoadingKeyFile] = useState(desktop)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const passphrase = useRef<HTMLInputElement>(null)
  const active = useRef(true)
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose

  const clearPassphrase = () => { if (passphrase.current) passphrase.current.value = '' }
  const close = () => { clearPassphrase(); onCloseRef.current() }

  useEffect(() => {
    active.current = true
    passphrase.current?.focus()
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') close() }
    window.addEventListener('keydown', onKey)
    return () => { active.current = false; clearPassphrase(); window.removeEventListener('keydown', onKey) }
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

  const chooseDesktopKeyFile = async () => {
    setError('')
    try { const selected = await pickAndRememberKeyFile(); if (selected) setRememberedKeyFile(selected) }
    catch { setError(t('key ファイルを読み込めませんでした。')) }
  }

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    if (busy) return
    setError('')
    const value = passphrase.current?.value ?? ''
    if (!session) { setError(t('金庫が施錠されました。開き直してください。')); return }
    if (!value) { setError(t('金庫パスフレーズを入力してください。')); return }
    clearPassphrase()
    setBusy(true)
    try {
      let keyFile: unknown
      try { keyFile = rememberedKeyFile ? rememberedKeyFile.value : browserKeyFile ? JSON.parse(await browserKeyFile.text()) as unknown : null }
      catch { if (active.current) setError(t('key ファイルを読み込めませんでした。')); return }
      if (!keyFile) { setError(t('解錠に使う key ファイルを選んでください。')); return }
      const changed = await confirmTravelModeChange({
        passphrase: value, keyFile, envelope: session.shared.envelope, userId: session.identity.userId, next, save: saveTravelMode,
      })
      if (active.current) onChanged(changed)
    } catch (reason) {
      if (active.current) setError(reason instanceof VaultExportAuthenticationError
        ? t('金庫パスフレーズまたは key ファイルが正しくありません。旅行モードは変えていません。')
        : t('旅行モードを保存できませんでした。'))
    } finally { clearPassphrase(); if (active.current) setBusy(false) }
  }

  return <div className="modal-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget) close() }}>
    <section className="modal backup-dialog" role="dialog" aria-modal="true" aria-label={action}>
      <div className="modal-header"><div><h2>{action}</h2></div><button type="button" className="icon-button" onClick={close} aria-label={t('閉じる')}><X /></button></div>
      <div className="backup-boundary"><Plane /><div>
        <strong>{next ? t('「旅行に持っていく」印のフォルダーだけを出します') : t('すべてのフォルダーを元どおりに出します')}</strong>
        <span>{t('印の無いフォルダーの項目は、一覧・検索・小窓・自動入力・ブラウザ拡張・安全の点検に出なくなります。金庫の中身は消えず、切にすれば戻ります。設定はこの端末だけに保存し、同期で他の端末へは広げません。')}</span>
      </div></div>
      <form onSubmit={event => void submit(event)}>
        <div className="form-grid">
          <label className="span-2">{t('金庫パスフレーズ')}<input ref={passphrase} type="password" autoComplete="current-password" aria-label={t('旅行モードの前の金庫パスフレーズ')} /></label>
          {desktop
            ? <button type="button" className="secondary span-2" disabled={loadingKeyFile || busy} onClick={() => void chooseDesktopKeyFile()}><FileKey2 size={17} />{rememberedKeyFile?.name ?? (loadingKeyFile ? t('記憶済み key ファイルを確認中…') : t('解錠に使う key ファイルを選ぶ'))}</button>
            : <label className="span-2">{t('解錠に使う key ファイル')}<input type="file" accept=".kvkey,application/json" onChange={event => setBrowserKeyFile(event.target.files?.[0] ?? null)} /></label>}
        </div>
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="modal-actions"><button type="button" className="secondary" onClick={close}>{t('閉じる')}</button>
          <button type="submit" className="primary" disabled={busy || loadingKeyFile} aria-label={action}><Plane size={17} />{busy ? t('確認中…') : action}</button></div>
      </form>
    </section>
  </div>
}
