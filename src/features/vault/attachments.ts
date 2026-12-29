import { fromBase64Url, sha256, toBase64Url } from '../../core/encoding'
import type { VaultSettings } from '../../core/types'
import type { EntryAttachment } from './types'
import { t, tKey } from '../../i18n/translate'

/**
 * Limits for files attached to items.
 *
 * The whole space document is one JSON value encrypted as a whole, and its envelope travels to the
 * sync server, which refuses envelopes over 10 MiB per space. A file is stored base64url inside the
 * JSON (×4/3) and the encrypted JSON is again base64url in the envelope (×4/3), so the bytes grow
 * about 1.78 times. 4 MiB of files ≈ 7.1 MiB of envelope, leaving room for the items themselves.
 * Content only old versions refer to counts too: clearing history frees it.
 */
export const ATTACHMENT_MAX_FILE_BYTES = 4 * 1024 * 1024
export const ATTACHMENT_MAX_SPACE_BYTES = 4 * 1024 * 1024
/** Settings key of the per-space content pool. Older apps keep unknown settings keys as they are. */
export const ATTACHMENT_BLOBS_SETTING = 'attachmentBlobs'
export const ATTACHMENT_LIMIT_NOTICE = tKey('1 ファイル 4 MB まで・この空間で合わせて 4 MB まで（履歴に残る添付も数えます）')

/** Stored content, addressed by the lower-case hex SHA-256 of the bytes (`id`), bytes as base64url. */
export interface AttachmentBlob { id: string; data: string }
export interface AttachmentFile { name: string; type: string; bytes: Uint8Array }

const MEDIA_TYPE = /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/i
export const SHA256_HEX = /^[0-9a-f]{64}$/

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

/** Keep only the last path segment and drop control characters; never empty. */
function cleanName(name: string): string {
  const base = name.split(/[\\/]/).pop() ?? ''
  // eslint-disable-next-line no-control-regex
  const cleaned = base.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 255)
  return cleaned || t('名前のないファイル')
}

function cleanType(type: string): string {
  const value = type.trim().toLowerCase()
  return MEDIA_TYPE.test(value) && value.length <= 127 ? value : 'application/octet-stream'
}

export function formatAttachmentSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

/** Build the reference and the stored content for one file. Refuses files over the per-file limit. */
export async function createAttachment(file: AttachmentFile, now: Date = new Date()): Promise<{ attachment: EntryAttachment; blob: AttachmentBlob }> {
  if (file.bytes.byteLength > ATTACHMENT_MAX_FILE_BYTES) {
    throw new Error(t('「{cleanName}」は {formatAttachmentSize} あります。添付は 1 ファイル 4 MB までです。', { cleanName: cleanName(file.name), formatAttachmentSize: formatAttachmentSize(file.bytes.byteLength) }))
  }
  const digest = hex(await sha256(file.bytes))
  return {
    attachment: {
      id: crypto.randomUUID(), name: cleanName(file.name), type: cleanType(file.type),
      size: file.bytes.byteLength, sha256: digest, addedAt: now.toISOString(),
    },
    blob: { id: digest, data: toBase64Url(file.bytes) },
  }
}

/** The content pool kept in a space document's settings (well-formed members only). */
export function attachmentPool(settings: VaultSettings | undefined): AttachmentBlob[] {
  const value = settings?.[ATTACHMENT_BLOBS_SETTING]
  if (!Array.isArray(value)) return []
  return value.filter((item): item is AttachmentBlob => typeof item === 'object' && item !== null &&
    typeof (item as AttachmentBlob).id === 'string' && SHA256_HEX.test((item as AttachmentBlob).id) &&
    typeof (item as AttachmentBlob).data === 'string')
}

/** Decoded size of a base64url string without decoding it. */
function decodedLength(data: string): number {
  const length = data.replace(/=+$/, '').length
  return Math.floor((length * 3) / 4)
}

export function attachmentPoolBytes(pool: readonly AttachmentBlob[]): number {
  return pool.reduce((total, blob) => total + decodedLength(blob.data), 0)
}

/** Refuse adding `addedBytes` when the space would pass its total. */
export function assertSpaceRoom(pool: readonly AttachmentBlob[], addedBytes: number): void {
  const used = attachmentPoolBytes(pool)
  if (used + addedBytes > ATTACHMENT_MAX_SPACE_BYTES) {
    throw new Error(t('この空間の添付は合わせて 4 MB までです（いま {formatAttachmentSize} 使用）。', { formatAttachmentSize: formatAttachmentSize(used) }) +
      t('要らない添付を外し、その項目の履歴を消すと空きます。'))
  }
}

/** Union of pools by content id (first one wins; same id means same bytes). */
export function unionAttachmentPools(...pools: readonly (readonly AttachmentBlob[])[]): AttachmentBlob[] {
  const byId = new Map<string, AttachmentBlob>()
  for (const pool of pools) for (const blob of pool) if (!byId.has(blob.id)) byId.set(blob.id, { id: blob.id, data: blob.data })
  return [...byId.values()].sort((left, right) => left.id.localeCompare(right.id))
}

/** The bytes of one attachment, checked against its SHA-256. */
export async function attachmentBytes(pool: readonly AttachmentBlob[], attachment: EntryAttachment): Promise<Uint8Array> {
  const blob = pool.find((item) => item.id === attachment.sha256)
  if (!blob) throw new Error(t('「{name}」の中身が見つかりません。', { name: attachment.name }))
  let bytes: Uint8Array
  try {
    bytes = fromBase64Url(blob.data)
  } catch {
    throw new Error(t('「{name}」の中身が壊れています。', { name: attachment.name }))
  }
  if (hex(await sha256(bytes)) !== attachment.sha256) throw new Error(t('「{name}」の中身が壊れています。', { name: attachment.name }))
  return bytes
}
