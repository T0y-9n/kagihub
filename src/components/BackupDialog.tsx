import { Archive, Download, FileKey2, ShieldCheck, X } from 'lucide-react'
import { useState } from 'react'
import { createEncryptedVaultBackup, downloadEncryptedVaultBackup } from '../storage/vaultBackup'
import { t } from '../i18n/index.ts'

export function BackupDialog({ onClose }: { onClose: () => void }) {
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [saved, setSaved] = useState(false)
  const download = async () => {
    setBusy(true); setMessage(''); setSaved(false)
    try {
      downloadEncryptedVaultBackup(await createEncryptedVaultBackup())
      setSaved(true)
      setMessage(t('暗号化バックアップを保存しました。key ファイルは別の場所に保管してください。'))
    } catch { setMessage(t('暗号化バックアップを作成できませんでした。')) }
    finally { setBusy(false) }
  }
  return <div className="modal-backdrop" role="presentation"><section className="modal backup-dialog" role="dialog" aria-modal="true" aria-labelledby="backup-title">
    <div className="modal-header"><div><h2 id="backup-title">{t('金庫をバックアップ')}</h2></div><button type="button" className="icon-button" data-escape-closes onClick={onClose} aria-label={t('閉じる')}><X /></button></div>
    <p className="dialog-lead">{t('暗号化した共有と個人の金庫を、保護された会社の管理鍵とともに1つの ')}<code>.kvault</code>{t(' に保存します。IDやパスワードをそのまま読める形では保存せず、端末の接続情報も含めません。')}</p>
    <div className="backup-boundary"><ShieldCheck /><div><strong>{t('復元後も二重鍵が必要です')}</strong><span>{t('このバックアップだけでは開けません。金庫パスフレーズと ')}<code>.kvkey</code>{t(' を別々に保管してください。')}</span></div></div>
    <div className="backup-boundary"><FileKey2 /><div><strong>{t('定期的に新しく保存')}</strong><span>{t('重要な変更後に作り直してください。別端末で同期するには、復元後に新端末として追加します。')}</span></div></div>
    {message && <p className={saved ? 'form-success' : 'form-error'} role="status">{message}</p>}
    <div className="modal-actions"><button type="button" className="secondary" onClick={onClose}>{t('閉じる')}</button><button type="button" className="primary" disabled={busy} onClick={() => void download()}><Download size={17} />{busy ? t('作成中…') : t('暗号化バックアップを保存')}</button></div>
    <p className="local-note"><Archive size={15} />{t('復元は、データのない新規端末の初期画面から行えます。')}</p>
  </section></div>
}
