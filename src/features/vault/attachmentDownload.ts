import type { EntryAttachment } from './types'

/** Hand decrypted bytes to the person as a file download (nothing is written anywhere else). */
export function downloadAttachment(attachment: EntryAttachment, bytes: Uint8Array): void {
  const url = URL.createObjectURL(new Blob([Uint8Array.from(bytes)], { type: attachment.type || 'application/octet-stream' }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = attachment.name
  anchor.rel = 'noopener'
  document.body.append(anchor)
  anchor.click()
  anchor.remove()
  // Let the download start before the object URL goes away.
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
