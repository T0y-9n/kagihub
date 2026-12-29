import { invoke } from '@tauri-apps/api/core'
import { useEffect, useState } from 'react'
import { t, tKey } from '../i18n/index.ts'

type Settings = { status: 'saved' | 'unset' | 'unreadable', url: string | null }

const messages: Record<string, string> = {
  token_required: tKey('接続キーを貼ってください。'),
  origin_changed: tKey('接続先を変えた時は接続キーを入れ直してください'),
  invalid_token: tKey('接続キーの形が違います。43文字の英数字、ハイフン、アンダースコアを入力してください。'),
  invalid_url: tKey('URLは利用者情報やクエリ、断片のないHTTPSで入力してください。'),
  storage_error: tKey('設定を保存または削除できませんでした。'),
  unreadable: tKey('保存された設定を読めません。削除してから設定し直してください。'),
}

export function CodeWorksSettingsDialog({ onClose }: { onClose: () => void }) {
  const [settings, setSettings] = useState<Settings | null>(null)
  const [url, setUrl] = useState('')
  const [token, setToken] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(true)

  useEffect(() => {
    let active = true
    void invoke<Settings>('codeworks_settings_read').then((value) => {
      if (active) { setSettings(value); setUrl(value.url ?? ''); setBusy(false) }
    }).catch(() => {
      if (active) { setSettings({ status: 'unreadable', url: null }); setBusy(false) }
    })
    return () => { active = false }
  }, [])

  const save = async () => {
    setBusy(true); setError('')
    try {
      await invoke('codeworks_settings_save', { url, token })
      setToken('')
      const value = await invoke<Settings>('codeworks_settings_read')
      setSettings(value); setUrl(value.url ?? '')
    } catch (caught) { setError(t(messages[String(caught)] ?? messages.storage_error!)) }
    finally { setBusy(false) }
  }

  const clear = async () => {
    setBusy(true); setError('')
    try {
      await invoke('codeworks_settings_clear')
      setToken(''); setUrl(''); setSettings({ status: 'unset', url: null })
    } catch { setError(t(messages.storage_error!)) }
    finally { setBusy(false) }
  }

  return <div className="modal-backdrop"><section className="modal" role="dialog" aria-modal="true" aria-labelledby="codeworks-settings-title">
    <div className="modal-header"><h2 id="codeworks-settings-title">{t('連絡用サーバーの設定')}</h2><button type="button" className="icon-button" data-escape-closes onClick={onClose} disabled={busy} aria-label={t('閉じる')}>×</button></div>
    <p className="dialog-lead">{t('連絡用サーバーは、チームの連絡に使う別のサーバーです。つなぐと、この金庫が解錠中か施錠中かとその時刻を送り、解錠の頼みを受け取ります。項目の名前や値は送りません。')}</p>
    <p role="status">{settings === null ? t('設定を確認中…') : settings.status === 'saved' ? t('接続キーは保存済みです。') : settings.status === 'unset' ? t('接続キーは未設定です。') : t('保存された設定を読めません。削除してから設定し直してください。')}</p>
    <label>{t('連絡用サーバーのURL')}<input type="url" value={url} onChange={(event) => setUrl(event.target.value)} autoComplete="off" disabled={busy || settings?.status === 'unreadable'} /></label>
    <label>{t('この端末の接続キー')}<input type="password" value={token} onChange={(event) => setToken(event.target.value)} autoComplete="off" spellCheck={false} disabled={busy || settings?.status === 'unreadable'} /></label>
    <p className="local-note">{t('接続キーは貼り付けて保存します。保存後は表示されません。同じ接続先のまま保存する時だけ空欄にできます。接続先を変えた時は接続キーを入れ直してください。')}</p>
    {error && <p className="form-error" role="alert">{error}</p>}
    <button type="button" className="primary" disabled={busy || settings?.status === 'unreadable'} onClick={() => void save()}>{t('保存')}</button>
    <button type="button" className="secondary" disabled={busy || settings?.status === 'unset'} onClick={() => void clear()}>{t('設定を削除')}</button>
  </section></div>
}
