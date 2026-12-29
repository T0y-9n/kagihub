import { X } from 'lucide-react'
import { useEffect, useRef, type KeyboardEvent as ReactKeyboardEvent } from 'react'
import type { AttachmentPreview } from '../features/vault/attachmentPreview'
import { dialogFocusLoopTarget } from './dialogFocus'
import { t } from '../i18n/index.ts'

interface Props {
  name: string
  preview: AttachmentPreview | null
  returnFocus: HTMLElement
  onClose: () => void
}

export function AttachmentPreviewDialog({ name, preview, returnFocus: returnFocusElement, onClose }: Props) {
  const dialog = useRef<HTMLElement>(null)
  const closeButton = useRef<HTMLButtonElement>(null)
  const closeRef = useRef(onClose)
  const returnFocus = useRef(returnFocusElement)
  closeRef.current = onClose
  useEffect(() => {
    const focusTarget = returnFocus.current
    const close = (event: KeyboardEvent) => { if (event.key === 'Escape') closeRef.current() }
    closeButton.current?.focus()
    window.addEventListener('keydown', close)
    return () => { window.removeEventListener('keydown', close); focusTarget?.focus() }
  }, [])
  const keepFocusInside = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (event.key !== 'Tab') return
    const focusable = Array.from(dialog.current?.querySelectorAll<HTMLElement>('button:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])') ?? [])
    const target = dialogFocusLoopTarget(focusable.indexOf(document.activeElement as HTMLElement), focusable.length, event.shiftKey)
    if (target === null) return
    event.preventDefault()
    focusable[target]?.focus()
  }
  return <div className="modal-backdrop" onKeyDown={keepFocusInside} onClick={(event) => { if (event.target === event.currentTarget) onClose() }}>
    <section ref={dialog} className="modal attachment-preview-dialog" role="dialog" aria-modal="true" aria-label={t('{name}を表示', { name })}>
      <div className="modal-header">
        <div><span className="eyebrow">{t('添付ファイルを見る')}</span><h2>{name}</h2></div>
        <button ref={closeButton} type="button" className="icon-button" onClick={onClose} aria-label={t('閉じる')} autoFocus><X /></button>
      </div>
      <div className="attachment-preview-body">
        {!preview && <p className="attachment-preview-unavailable" role="status">{t('読み込んでいます…')}</p>}
        {preview?.kind === 'image' && <img src={preview.url} alt={name} />}
        {preview?.kind === 'text' && <pre tabIndex={0} aria-label={t('{name}の内容', { name })}>{preview.text}</pre>}
        {preview?.kind === 'unavailable' && <p className="attachment-preview-unavailable">{preview.message}</p>}
      </div>
    </section>
  </div>
}
