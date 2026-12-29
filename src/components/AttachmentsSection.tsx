import { failureText } from '../i18n/failureText'
import { Download, Eye, Paperclip, X } from 'lucide-react'
import { useEffect, useId, useRef, useState, type DragEvent } from 'react'
import { droppedFiles, hasDraggedFiles } from '../features/vault/attachmentDrop'
import { ATTACHMENT_LIMIT_NOTICE, formatAttachmentSize } from '../features/vault/attachments'
import { createAttachmentPreview, releaseAttachmentPreview, type AttachmentPreview } from '../features/vault/attachmentPreview'
import type { EntryAttachment, VaultEntry } from '../features/vault/types'
import { AttachmentPreviewDialog } from './AttachmentPreviewDialog'
import { t } from '../i18n'

export interface AttachmentHandlers {
  /** Attach the chosen files to the item (each checked against the limits; throws with a message). */
  onAttach?: (files: File[]) => Promise<void>
  /** Decrypt one file and hand it to the person as a download. */
  onSaveAttachment?: (attachment: EntryAttachment) => Promise<void>
  /** Decrypt one file in memory for the built-in viewer. */
  onViewAttachment?: (attachment: EntryAttachment) => Promise<Uint8Array>
  /** Tell the app while a preview is decrypting or open, so global shortcuts stay behind it. */
  onAttachmentPreviewActivityChange?: (active: boolean) => void
  /** Increment to dismiss the preview before another app-level surface takes focus. */
  attachmentPreviewCloseToken?: number
  /** Take the file off the item (the previous version in history still has it). */
  onRemoveAttachment?: (attachment: EntryAttachment) => Promise<void>
}

/**
 * Files attached to an item (KeePass Attachments, 1Password "Attach file"). Names and sizes only;
 * the content is decrypted only when the person asks to save one file.
 */
export function AttachmentsSection({ entry, onAttach, onSaveAttachment, onViewAttachment, onAttachmentPreviewActivityChange,
  onRemoveAttachment, acceptDrop = false }: { entry: VaultEntry; /** Take files dropped on the section (edit dialog only). */ acceptDrop?: boolean } & AttachmentHandlers) {
  const inputId = useId()
  const [busy, setBusy] = useState(false)
  const [dropping, setDropping] = useState(false)
  const [message, setMessage] = useState('')
  const [opened, setOpened] = useState<{ name: string; preview: AttachmentPreview | null; returnFocus: HTMLElement } | null>(null)
  const previewRef = useRef<AttachmentPreview | null>(null)
  const previewRequest = useRef(0)
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      previewRequest.current += 1
      releaseAttachmentPreview(previewRef.current)
      previewRef.current = null
      onAttachmentPreviewActivityChange?.(false)
    }
  }, [onAttachmentPreviewActivityChange])
  if (entry.kind === 'group') return null
  const attachments = entry.attachments ?? []
  if (attachments.length === 0 && !onAttach) return null

  const run = async (work: () => Promise<void>) => {
    setBusy(true)
    setMessage('')
    try { await work() } catch (error) { setMessage(failureText(error, t('添付ファイルを扱えませんでした。もう一度お試しください。'))) } finally { setBusy(false) }
  }
  const clearPreview = () => {
    releaseAttachmentPreview(previewRef.current)
    previewRef.current = null
    setOpened(null)
  }
  const closePreview = () => {
    previewRequest.current += 1
    clearPreview()
    setBusy(false)
    onAttachmentPreviewActivityChange?.(false)
  }
  const showPreview = async (attachment: EntryAttachment, returnFocus: HTMLElement) => {
    const request = ++previewRequest.current
    clearPreview()
    setBusy(true)
    setMessage('')
    onAttachmentPreviewActivityChange?.(true)
    setOpened({ name: attachment.name, preview: null, returnFocus })
    try {
      const bytes = await onViewAttachment!(attachment)
      if (!mounted.current || request !== previewRequest.current) return
      const preview = createAttachmentPreview(attachment.name, bytes)
      previewRef.current = preview
      setOpened({ name: attachment.name, preview, returnFocus })
    } catch (error) {
      if (mounted.current && request === previewRequest.current) {
        setOpened(null)
        setMessage(failureText(error, t('添付ファイルを開けませんでした。')))
        onAttachmentPreviewActivityChange?.(false)
      }
    } finally {
      if (mounted.current && request === previewRequest.current) setBusy(false)
    }
  }

  // Dropped files take the same path as picked ones (onAttach checks the limits and stores them).
  const dropHandlers = acceptDrop && onAttach ? {
    onDragEnter: (event: DragEvent<HTMLDivElement>) => {
      if (!hasDraggedFiles(event.dataTransfer)) return
      event.preventDefault()
      if (!busy) setDropping(true)
    },
    onDragOver: (event: DragEvent<HTMLDivElement>) => {
      if (!hasDraggedFiles(event.dataTransfer)) return
      event.preventDefault()
      event.dataTransfer.dropEffect = busy ? 'none' : 'copy'
    },
    onDragLeave: (event: DragEvent<HTMLDivElement>) => {
      // Moving onto a child of the section is not leaving it.
      if (event.relatedTarget instanceof Node && event.currentTarget.contains(event.relatedTarget)) return
      setDropping(false)
    },
    onDrop: (event: DragEvent<HTMLDivElement>) => {
      if (!hasDraggedFiles(event.dataTransfer)) return
      event.preventDefault()
      setDropping(false)
      if (busy) return
      const { files, folders } = droppedFiles(event.dataTransfer)
      const folderNotice = t('フォルダは付けられません。中のファイルを選んで落としてください。')
      if (files.length) void run(async () => { await onAttach(files); if (folders) throw new Error(folderNotice) })
      else if (folders) setMessage(folderNotice)
    },
  } : {}

  return <div className={`detail-section attachments-section${dropping ? ' is-drop-target' : ''}`} {...dropHandlers}><h3>{t('添付ファイル')}</h3>
    {attachments.length > 0 && <ul className="attachment-list">{attachments.map((attachment) => <li key={attachment.id}>
      <span className="attachment-meta"><Paperclip size={15} aria-hidden="true" />
        <span className="attachment-name" title={attachment.name}>{attachment.name}</span>
        <span className="attachment-size">{formatAttachmentSize(attachment.size)}</span></span>
      <span className="attachment-actions">
      {onViewAttachment && <button type="button" className="secondary attachment-button" disabled={busy} aria-label={t('{name}を見る', { name: attachment.name })}
        onClick={(event) => { void showPreview(attachment, event.currentTarget) }}><Eye size={15} />{t('見る')}</button>}
      {onSaveAttachment && <button type="button" className="secondary attachment-button" disabled={busy} aria-label={t('{name}を保存', { name: attachment.name })}
        onClick={() => { void run(() => onSaveAttachment(attachment)) }}><Download size={15} />{t('保存')}</button>}
      {onRemoveAttachment && <button type="button" className="danger-quiet attachment-button" disabled={busy} aria-label={t('{name}を外す', { name: attachment.name })}
        onClick={() => { void run(() => onRemoveAttachment(attachment)) }}><X size={15} />{t('外す')}</button>}</span>
    </li>)}</ul>}
    {onAttach && <div className="attachment-add">
      <label htmlFor={inputId} className={`secondary attachment-pick${busy ? ' is-busy' : ''}`}><Paperclip size={15} />{t('ファイルを付ける')}
        <input id={inputId} type="file" multiple disabled={busy} onChange={(event) => {
          const files = [...(event.target.files ?? [])]
          event.target.value = ''
          if (files.length) void run(() => onAttach(files))
        }} /></label>
      <p className="attachment-limit">{acceptDrop ? t('ここにファイルを落としても付けられます。') : ''}{t(ATTACHMENT_LIMIT_NOTICE)}</p>
    </div>}
    {message && <p className="form-error" role="alert">{message}</p>}
    {opened && <AttachmentPreviewDialog name={opened.name} preview={opened.preview} returnFocus={opened.returnFocus} onClose={closePreview} />}
  </div>
}
