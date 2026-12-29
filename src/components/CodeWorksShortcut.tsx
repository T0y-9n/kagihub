import { invoke, isTauri } from '@tauri-apps/api/core'
import { Settings } from 'lucide-react'
import { useEffect, useState } from 'react'
import { t } from '../i18n'

type Status = 'saved' | 'unset' | 'unreadable'

export function codeWorksShortcutVisible(status: Status | null): boolean {
  return status === 'saved' || status === 'unreadable'
}

/** A device without the connection sets it up from the security settings, so most people never see this button. */
export function CodeWorksShortcut({ className, icon = false, onOpen }: { className: string; icon?: boolean; onOpen: () => void }) {
  const [status, setStatus] = useState<Status | null>(null)
  useEffect(() => {
    if (!isTauri()) return
    let active = true
    void invoke<{ status: Status }>('codeworks_settings_read')
      .then((value) => { if (active) setStatus(value.status) })
      .catch(() => { if (active) setStatus('unreadable') })
    return () => { active = false }
  }, [])
  if (!codeWorksShortcutVisible(status)) return null
  const label = t('連絡用サーバーの設定')
  return <button type="button" className={className} onClick={onOpen} aria-label={label} title={label}>
    {icon ? <><Settings size={17} /><span>{label}</span></> : label}</button>
}
