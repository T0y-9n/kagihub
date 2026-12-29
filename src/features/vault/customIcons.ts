import { fromBase64Url, sha256, toBase64Url } from '../../core/encoding'
import { hex, SHA256_HEX, type AttachmentBlob } from './attachments'
import { t } from '../../i18n/translate.ts'

/**
 * Item icons chosen by the person (KeePass CustomIcons, 1Password item icons).
 *
 * The image is never fetched from the item's site: asking a site (or a favicon service) for its icon
 * tells the outside which services are in the vault. The person picks a local file instead.
 *
 * Storage: the picked image is shrunk to a 64x64 PNG and kept in the space's encrypted content pool
 * (`settings.attachmentBlobs`, the same pool as attached files), named by the SHA-256 of its bytes, so
 * one image used by many items is stored once. The item holds only that SHA-256 in `customIcon`.
 * Sharing the pool means sync, moving between spaces, history and cleanup already treat icons right.
 */
export const CUSTOM_ICON_MAX_SOURCE_BYTES = 256 * 1024
/** Width and height of the stored icon in pixels. */
export const CUSTOM_ICON_PIXELS = 64

export type CustomIconType = 'image/png' | 'image/jpeg' | 'image/webp' | 'image/x-icon'

export const CUSTOM_ICON_ACCEPT = 'image/png,image/jpeg,image/webp,image/x-icon,image/vnd.microsoft.icon,.png,.jpg,.jpeg,.webp,.ico'

function startsWith(bytes: Uint8Array, prefix: readonly number[], offset = 0): boolean {
  return bytes.length >= offset + prefix.length && prefix.every((value, index) => bytes[offset + index] === value)
}

function looksLikeSvg(bytes: Uint8Array): boolean {
  const head = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, 1024)).replace(/^\ufeff/, '').trimStart().toLowerCase()
  return head.startsWith('<') && head.includes('<svg')
}

/** The image type read from the first bytes, or null when it is none of the accepted ones. */
function sniff(bytes: Uint8Array): CustomIconType | null {
  if (startsWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'image/png'
  if (startsWith(bytes, [0xff, 0xd8, 0xff])) return 'image/jpeg'
  if (startsWith(bytes, [0x52, 0x49, 0x46, 0x46]) && startsWith(bytes, [0x57, 0x45, 0x42, 0x50], 8)) return 'image/webp'
  // ICONDIR: reserved 0, type 1 (icon), at least one image.
  if (startsWith(bytes, [0x00, 0x00, 0x01, 0x00]) && bytes.length >= 6 && (bytes[4]! | (bytes[5]! << 8)) > 0) return 'image/x-icon'
  return null
}

/**
 * Check a picked or imported image: size first (before decoding anything), then its type by its first
 * bytes, never by the file name. SVG is refused: it is a document that can carry scripts and links.
 */
export function checkCustomIconSource(bytes: Uint8Array): CustomIconType {
  if (bytes.byteLength > CUSTOM_ICON_MAX_SOURCE_BYTES) throw new Error(t('絵柄の画像は 256 KB までです。小さい画像を選んでください。'))
  const type = sniff(bytes)
  if (type) return type
  if (looksLikeSvg(bytes)) throw new Error(t('SVG は絵柄に使えません。PNG・JPEG・WebP・ICO の画像を選んでください。'))
  throw new Error(t('画像として読めません。PNG・JPEG・WebP・ICO の画像を選んでください。'))
}

/** Name the icon bytes by their SHA-256 and prepare them for the content pool. */
export async function createCustomIcon(bytes: Uint8Array): Promise<{ id: string; blob: AttachmentBlob }> {
  checkCustomIconSource(bytes)
  const id = hex(await sha256(bytes))
  return { id, blob: { id, data: toBase64Url(bytes) } }
}

/** The stored icon bytes, checked against their name; undefined when missing, broken or not an image. */
export async function customIconBytes(pool: readonly AttachmentBlob[], id: string): Promise<Uint8Array | undefined> {
  if (!SHA256_HEX.test(id)) return undefined
  const blob = pool.find((item) => item.id === id)
  if (!blob) return undefined
  let bytes: Uint8Array
  try { bytes = fromBase64Url(blob.data) } catch { return undefined }
  if (hex(await sha256(bytes)) !== id || !sniff(bytes)) return undefined
  return bytes
}

function base64(bytes: Uint8Array): string {
  let binary = ''
  for (let offset = 0; offset < bytes.length; offset += 0x8000) binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000))
  return btoa(binary)
}

/** A `data:` URL for showing the icon (the CSP allows `img-src data:`); undefined when it cannot be shown. */
export async function customIconDataUrl(pool: readonly AttachmentBlob[], id: string): Promise<string | undefined> {
  const bytes = await customIconBytes(pool, id)
  return bytes ? `data:${sniff(bytes)};base64,${base64(bytes)}` : undefined
}

/** KeePass custom icon UUID (base64 of 16 bytes) derived from the SHA-256, so the same image gets one UUID. */
export function customIconKdbxUuid(id: string): string {
  if (!SHA256_HEX.test(id)) throw new Error(t('絵柄の名前が正しくありません。'))
  const bytes = Uint8Array.from(id.slice(0, 32).match(/../g)!, (pair) => Number.parseInt(pair, 16))
  return base64(bytes)
}

/**
 * Shrink a picked image to a 64x64 PNG with a canvas (browser and desktop WebView only). The image keeps
 * its proportions and is centred on a transparent square, so the list and the detail pane show it whole.
 */
export async function resizeCustomIcon(bytes: Uint8Array, type: CustomIconType): Promise<Uint8Array> {
  let bitmap: ImageBitmap
  try {
    bitmap = await createImageBitmap(new Blob([Uint8Array.from(bytes)], { type }))
  } catch {
    throw new Error(t('画像を読めませんでした。別の画像を選んでください。'))
  }
  try {
    const canvas = document.createElement('canvas')
    canvas.width = CUSTOM_ICON_PIXELS
    canvas.height = CUSTOM_ICON_PIXELS
    const context = canvas.getContext('2d')
    if (!context || bitmap.width === 0 || bitmap.height === 0) throw new Error(t('画像を読めませんでした。別の画像を選んでください。'))
    const scale = Math.min(CUSTOM_ICON_PIXELS / bitmap.width, CUSTOM_ICON_PIXELS / bitmap.height)
    const width = Math.max(1, Math.round(bitmap.width * scale))
    const height = Math.max(1, Math.round(bitmap.height * scale))
    context.imageSmoothingEnabled = true
    context.imageSmoothingQuality = 'high'
    context.drawImage(bitmap, Math.floor((CUSTOM_ICON_PIXELS - width) / 2), Math.floor((CUSTOM_ICON_PIXELS - height) / 2), width, height)
    const png = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, 'image/png'))
    if (!png) throw new Error(t('画像を縮められませんでした。別の画像を選んでください。'))
    return new Uint8Array(await png.arrayBuffer())
  } finally {
    bitmap.close()
  }
}

/** A picked local file, checked, shrunk to 64x64 and named: what the edit dialog stores. */
export async function customIconFromPickedFile(bytes: Uint8Array): Promise<{ id: string; blob: AttachmentBlob }> {
  const type = checkCustomIconSource(bytes)
  return createCustomIcon(await resizeCustomIcon(bytes, type))
}
