import { ShieldCheck, X } from 'lucide-react'
import { useEffect, useRef } from 'react'
import type { WindowsProviderStatus } from '../features/passkeys/windowsProvider'
import { t } from '../i18n/index.ts'
import { nativeText } from '../i18n/nativeText'

// KagiHub as a Windows 11 passkey provider: one switch, and what Windows needs next.
export function WindowsPasskeyProviderDialog({ status, busy, error, onChange, onClose }: {
  status: WindowsProviderStatus | null
  busy: boolean
  error: string
  onChange: (enabled: boolean) => void
  onClose: () => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => { if (dialog.current && !dialog.current.open) dialog.current.showModal() }, [])
  const registered = status?.state === 'disabled' || status?.state === 'enabled'
  const usable = status !== null && status.state !== 'missing' && status.state !== 'unavailable'
  return <dialog ref={dialog} className="modal" aria-labelledby="windows-passkey-title" onCancel={event => { event.preventDefault(); onClose() }}>
    <div className="modal-header"><h2 id="windows-passkey-title">{t('Windows のパスキー')}</h2><button type="button" className="icon-button" onClick={onClose} aria-label={t('Windows のパスキーの設定を閉じる')}><X /></button></div>
    <div className="safety-callout"><ShieldCheck /><p><strong>{t('秘密鍵は金庫から出ません')}</strong>{t('Windows に渡すのはパスキーの名前と ID だけです。サイトがパスキーを求めると、鍵ハブが金庫の中で署名します。金庫が閉じていれば開くように頼みます。')}</p></div>
    <label className="lock-with-computer"><input type="checkbox" checked={registered} disabled={busy || !usable} onChange={event => onChange(event.target.checked)} /><span><strong>{t('Windows のパスキーの画面で KagiHub を使う')}</strong><small>{t('ブラウザでもアプリでも、Windows がパスキーを聞く画面に KagiHub が出ます。この端末だけの設定です。')}</small></span></label>
    <p role="status">{busy ? t('切り替えています…') : status ? t(nativeText(status.message)) : t('状態を読んでいます…')}</p>
    {error && <p className="form-error" role="alert">{error}</p>}
    <div className="modal-actions"><button type="button" className="primary" onClick={onClose}>{t('閉じる')}</button></div>
  </dialog>
}
