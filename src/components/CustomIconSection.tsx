import { failureText } from '../i18n/failureText'
import { ImagePlus, X } from 'lucide-react'
import { useId, useRef, useState } from 'react'
import { CUSTOM_ICON_ACCEPT } from '../features/vault/customIcons'
import type { VaultEntry } from '../features/vault/types'
import { EntryIcon } from './EntryIcon'
import { t } from '../i18n/index.ts'

export interface CustomIconHandlers {
  /** Check, shrink and store the picked local image as the item's icon (throws with a message). */
  onChooseCustomIcon: (file: File) => Promise<void>
  /** Take the picked image off the item (the previous version in history still has it). */
  onRemoveCustomIcon: () => Promise<void>
}

/**
 * The item's own image (KeePass custom icon). Only a local file can be chosen; the app never asks the
 * item's site for its icon, because that would tell the outside which services are in the vault.
 */
export function CustomIconSection({ entry, onChooseCustomIcon, onRemoveCustomIcon }: { entry: VaultEntry } & CustomIconHandlers) {
  const inputId = useId()
  const input = useRef<HTMLInputElement>(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const run = async (work: () => Promise<void>) => {
    setBusy(true)
    setMessage('')
    try { await work() } catch (error) { setMessage(failureText(error, t('項目の絵柄を変えられませんでした。もう一度お試しください。'))) } finally { setBusy(false) }
  }
  return <section className="custom-icon-section" aria-labelledby={`${inputId}-title`}>
    <h3 id={`${inputId}-title`}>{t('項目の絵柄')}</h3>
    <div className="custom-icon-row">
      <span className={`entry-icon ${entry.kind}`}><EntryIcon title={entry.title} url={entry.url} kind={entry.kind} icon={entry.icon}
        customIcon={entry.customIcon} space={entry.space} size={19} /></span>
      <input ref={input} id={inputId} type="file" accept={CUSTOM_ICON_ACCEPT} hidden disabled={busy} onChange={(event) => {
        const file = event.target.files?.[0]
        event.target.value = ''
        if (file) void run(() => onChooseCustomIcon(file))
      }} />
      <button type="button" className="secondary" disabled={busy} onClick={() => input.current?.click()}>
        <ImagePlus size={16} />{entry.customIcon ? t('画像を付け替える') : t('手元の画像を選ぶ')}</button>
      {entry.customIcon && <button type="button" className="secondary" disabled={busy} onClick={() => void run(onRemoveCustomIcon)}>
        <X size={16} />{t('絵柄を外す')}</button>}
    </div>
    <small>{t('PNG・JPEG・WebP・ICO（256 KB まで）。64×64 に縮めて金庫の中に暗号化して持ちます。サイトから絵柄は取りに行きません。')}</small>
    {message && <p className="form-error" role="alert">{message}</p>}
  </section>
}
