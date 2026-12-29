import { failureText } from '../i18n/failureText'
import { useRef, useState } from 'react'
import { getFormatLocale, t } from '../i18n'
import { autoBackupFailureText, type AutoBackupSettings as Settings } from '../features/backup/autoBackup'
import { validateEncryptedVaultBackup, type EncryptedVaultBackupV1 } from '../storage/vaultBackup'

function formatWhen(iso: string): string {
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString(getFormatLocale(), { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })
}

/** Automatic encrypted backup controls for the security settings window (desktop only). */
export function AutoBackupSettings({ settings, onChange, onPickFolder, onRestore, picking = false }: {
  settings: Settings
  onChange: (next: Settings) => void
  /** Opens the native folder picker; the caller stores the chosen folder. */
  onPickFolder: () => void
  onRestore: (backup: EncryptedVaultBackupV1, passphrase: string, keyFile: unknown) => Promise<void>
  picking?: boolean
}) {
  const [backup, setBackup] = useState<EncryptedVaultBackupV1 | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const password = useRef<HTMLInputElement>(null)
  const keyFile = useRef<HTMLInputElement>(null)
  const selectBackup = async (file: File) => {
    setBusy(true)
    setError('')
    setBackup(null)
    try {
      if (file.size > 64 * 1024 * 1024) throw new Error(t('暗号化バックアップが大きすぎます。'))
      setBackup(await validateEncryptedVaultBackup(JSON.parse(await file.text()) as unknown))
    } catch (cause) {
      setError(failureText(cause, t('暗号化バックアップを確認できませんでした。')))
    } finally {
      setBusy(false)
    }
  }
  const restore = async () => {
    const key = keyFile.current?.files?.[0]
    const passphrase = password.current?.value ?? ''
    if (!backup || !key || !passphrase) {
      setError(t('バックアップ保存時の金庫パスフレーズと key ファイルを指定してください。'))
      return
    }
    setBusy(true)
    setError('')
    try {
      if (key.size > 64 * 1024) throw new Error(t('key ファイルが大きすぎます。'))
      await onRestore(backup, passphrase, JSON.parse(await key.text()) as unknown)
    } catch (cause) {
      setError(failureText(cause, t('暗号化バックアップの復元に失敗しました。')))
    } finally {
      if (password.current) password.current.value = ''
      setBusy(false)
    }
  }
  return <fieldset className="auto-backup-setting">
    <legend>{t('自動バックアップ')}</legend>
    <small id="auto-backup-help">{t('金庫を保存するたびに暗号化された控えを作ります。直近3版と、保存した直近3日それぞれの最終版を残します。')}</small>
    <label><input type="checkbox" aria-label={t('自動バックアップを使う')} aria-describedby="auto-backup-help" checked={settings.enabled}
      onChange={event => onChange({ ...settings, enabled: event.target.checked })} />{t('自動バックアップを使う')}</label>
    <div className="auto-backup-folder"><span>{t('置き場')}</span><code>{settings.folder || t('まだ選んでいません')}</code>
      <button type="button" className="secondary" disabled={picking} onClick={onPickFolder}>{t('フォルダーを選ぶ')}</button></div>
    <p role="status" aria-label={t('自動バックアップの状態')}>{settings.lastSuccessAt ? t('最後に成功: {when}', { when: formatWhen(settings.lastSuccessAt) }) : t('まだ成功していません')}</p>
    {settings.lastFailure === 'AUTO_BACKUP_PRUNE_FAILED' ? (
      <p role="status">{autoBackupFailureText(settings.lastFailure, settings.lastCleanupFailures)}</p>
    ) : settings.lastFailure && settings.lastFailureAt && (
      <p className="form-error">{t('{when} に失敗: {reason}', { when: formatWhen(settings.lastFailureAt), reason: autoBackupFailureText(settings.lastFailure) })}</p>
    )}
    <details>
      <summary>{t('暗号化バックアップから復元')}</summary>
      <label>{t('バックアップファイル')}<input type="file" accept=".kvault" disabled={busy} onChange={event => {
        const file = event.currentTarget.files?.[0]
        if (file) void selectBackup(file)
      }} /></label>
      {backup && <>
        <p>{t('保存日時: {when}', { when: formatWhen(backup.createdAt) })}</p>
        <label>{t('保存時の金庫パスフレーズ')}<input ref={password} type="password" autoComplete="off" disabled={busy} /></label>
        <label>{t('保存時の key ファイル')}<input ref={keyFile} type="file" accept=".kvkey,application/json" disabled={busy} /></label>
        <button type="button" className="secondary" disabled={busy} onClick={() => void restore()}>{t('確認して復元')}</button>
      </>}
      {error && <p className="form-error" role="alert">{error}</p>}
    </details>
  </fieldset>
}
