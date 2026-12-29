import { DownloadCloud, X } from 'lucide-react'
import { t } from '../i18n/index.ts'

export function UpdatePrompt({ onUpdate, onDismiss, message = t('保存後に更新できます'), busy = false }: {
  onUpdate: () => void
  onDismiss: () => void
  message?: string
  busy?: boolean
}) {
  return <div className="update-toast" role="status" aria-live="polite"><DownloadCloud size={20} /><div><strong>{t('新しいバージョンがあります')}</strong><span>{message}</span></div><button className="text-button" type="button" onClick={onUpdate} disabled={busy}>{busy ? t('更新中…') : t('更新')}</button><button className="icon-button" type="button" onClick={onDismiss} disabled={busy} aria-label={t('閉じる')}><X size={17} /></button></div>
}
