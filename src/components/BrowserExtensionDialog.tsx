import { failureText } from '../i18n/failureText'
import { PlugZap, ShieldCheck, X } from 'lucide-react'
import { useState } from 'react'
import { acceptsExtensionId, getBrowserExtensionId, saveBrowserExtensionId, SHIPPED_EXTENSION_ID } from '../integrations/browserExtension'
import { t } from '../i18n/index.ts'

export function BrowserExtensionDialog({ onConnect, onClose }: { onConnect: (extensionId: string) => Promise<void>; onClose: () => void }) {
  // The extension the setup installs always has the same ID, so the field starts with it.
  const [extensionId, setExtensionId] = useState(getBrowserExtensionId() || SHIPPED_EXTENSION_ID)
  const fixedId = !acceptsExtensionId('', globalThis.location?.hostname)
  const [message, setMessage] = useState('')
  const [connected, setConnected] = useState(false)
  const [busy, setBusy] = useState(false)
  const connect = async () => {
    setBusy(true); setMessage(''); setConnected(false)
    try {
      const saved = saveBrowserExtensionId(extensionId)
      await onConnect(saved)
      setConnected(true)
      setMessage(t('接続しました。解錠中だけ自動入力候補を利用できます。'))
    } catch (error) {
      setMessage(failureText(error, t('拡張機能へ接続できませんでした。')))
    } finally { setBusy(false) }
  }
  return <div className="modal-backdrop"><section className="modal extension-dialog" role="dialog" aria-modal="true" aria-label={t('ブラウザ自動入力を接続')}>
    <div className="modal-header"><div><span className="eyebrow">{t('PCブラウザ')}</span><h2>{t('自動入力を接続')}</h2></div><button type="button" className="icon-button" data-escape-closes onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
    <p className="dialog-lead">{t('鍵ハブ拡張とこの画面をつなぎます。候補は解錠中だけ、最大15分のセッションとして渡されます。')}</p>
    <ol className="extension-steps">
      <li>{t('ChromeまたはEdgeの拡張機能の画面で「デベロッパーモード」を入にし、「パッケージ化されていない拡張機能を読み込む」で ')}<code>C:\Program Files\Key-Vault\extension</code>{t(' を選びます（鍵ハブのデスクトップアプリを入れると、このフォルダができます）。')}</li>
      <li>{t('拡張の接続設定に、このアプリのURL ')}<code>{globalThis.location?.origin}</code>{t(' を登録します。')}</li>
      <li>{t('下の拡張機能IDはそのままで「接続する」を押します（拡張機能IDは決まっています）。')}</li>
    </ol>
    <label>{t('拡張機能ID')}<input value={extensionId} readOnly={fixedId} onChange={(event) => setExtensionId(event.target.value)} placeholder="abcdefghijklmnopqrstuvwxzyabcdef" autoComplete="off" spellCheck={false} /></label>
    {message && <p className={connected ? 'form-success' : 'form-error'} role="status">{message}</p>}
    <div className="modal-actions"><button type="button" className="secondary" onClick={onClose}>{t('閉じる')}</button><button type="button" className="primary" onClick={() => void connect()} disabled={busy}><PlugZap size={17} />{busy ? t('接続中…') : t('接続する')}</button></div>
    <p className="local-note"><ShieldCheck size={15} />{t('金庫全体はWebページへ渡さず、選択した1件だけを対象タブへ入力します。')}</p>
  </section></div>
}
