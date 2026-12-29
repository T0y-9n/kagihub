import { t, tKey } from '../../i18n/translate.ts'

export const ATTACHMENT_TEXT_PREVIEW_MAX_BYTES = 1024 * 1024
export const ATTACHMENT_IMAGE_PREVIEW_MAX_BYTES = 20 * 1024 * 1024
export const ATTACHMENT_PREVIEW_UNAVAILABLE = tKey('この形はアプリの中では見られません。保存して開いてください')
export const ATTACHMENT_PREVIEW_TOO_LARGE = tKey('ファイルが大きすぎるため、アプリの中では見られません。保存して開いてください')

export type AttachmentPreview =
  | { kind: 'image'; mediaType: string; url: string }
  | { kind: 'text'; text: string }
  | { kind: 'unavailable'; message: string }

const TEXT_EXTENSIONS = new Set(['txt', 'md', 'markdown', 'csv', 'tsv', 'json', 'log', 'xml', 'yaml', 'yml', 'toml', 'ini', 'cfg', 'conf'])

function extensionOf(name: string): string {
  const index = name.lastIndexOf('.')
  return index >= 0 ? name.slice(index + 1).toLowerCase() : ''
}

function startsWith(bytes: Uint8Array, signature: readonly number[]): boolean {
  return signature.every((byte, index) => bytes[index] === byte)
}

function containsInPrefix(bytes: Uint8Array, signature: readonly number[], limit: number): boolean {
  const last = Math.min(bytes.length, limit) - signature.length
  for (let offset = 0; offset <= last; offset += 1) {
    if (signature.every((byte, index) => bytes[offset + index] === byte)) return true
  }
  return false
}

function detectedImageMediaType(bytes: Uint8Array): string | null {
  if (startsWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'image/png'
  if (startsWith(bytes, [0xff, 0xd8, 0xff])) return 'image/jpeg'
  if (startsWith(bytes, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) || startsWith(bytes, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61])) return 'image/gif'
  if (startsWith(bytes, [0x52, 0x49, 0x46, 0x46]) && bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50) return 'image/webp'
  return null
}

function skipDoctype(text: string, start: number): number {
  let quote = ''
  let subsetDepth = 0
  for (let index = start; index < text.length; index += 1) {
    if (!quote && text.startsWith('<!--', index)) {
      const end = text.indexOf('-->', index + 4)
      if (end < 0) return -1
      index = end + 2
      continue
    }
    if (!quote && text.startsWith('<?', index)) {
      const end = text.indexOf('?>', index + 2)
      if (end < 0) return -1
      index = end + 1
      continue
    }
    const character = text[index]!
    if (quote) {
      if (character === quote) quote = ''
      continue
    }
    if (character === '"' || character === "'") { quote = character; continue }
    if (character === '[') { subsetDepth += 1; continue }
    if (character === ']') { subsetDepth = Math.max(0, subsetDepth - 1); continue }
    if (character === '>' && subsetDepth === 0) return index + 1
  }
  return -1
}

function looksLikeSvg(text: string): boolean {
  let offset = text.charCodeAt(0) === 0xfeff ? 1 : 0
  while (true) {
    while (/\s/u.test(text[offset] ?? '')) offset += 1
    const lower = text.slice(offset, offset + 10).toLowerCase()
    let end = -1
    if (text.startsWith('<?', offset)) end = text.indexOf('?>', offset + 2)
    else if (text.startsWith('<!--', offset)) end = text.indexOf('-->', offset + 4)
    else if (lower.startsWith('<!doctype')) end = skipDoctype(text, offset + 9) - 1
    else break
    if (end < 0) return false
    offset = end + (text.startsWith('<?', offset) ? 2 : text.startsWith('<!--', offset) ? 3 : 1)
  }
  if (text[offset] !== '<') return false
  const afterOpen = text.slice(offset + 1)
  const nameEnd = afterOpen.search(/[\s/>]/u)
  const elementName = (nameEnd < 0 ? afterOpen : afterOpen.slice(0, nameEnd)).toLocaleLowerCase('en-US')
  return elementName === 'svg' || elementName.endsWith(':svg')
}

function looksLikePdf(bytes: Uint8Array): boolean {
  return containsInPrefix(bytes, [0x25, 0x50, 0x44, 0x46, 0x2d], 1024)
}

export function createAttachmentPreview(name: string, bytes: Uint8Array): AttachmentPreview {
  const extension = extensionOf(name)
  const expectedImageType = extension === 'png' ? 'image/png' : extension === 'jpg' || extension === 'jpeg' ? 'image/jpeg'
    : extension === 'gif' ? 'image/gif' : extension === 'webp' ? 'image/webp' : null
  const detectedImageType = detectedImageMediaType(bytes)
  if (expectedImageType && detectedImageType === expectedImageType) {
    if (bytes.byteLength > ATTACHMENT_IMAGE_PREVIEW_MAX_BYTES) return { kind: 'unavailable', message: t(ATTACHMENT_PREVIEW_TOO_LARGE) }
    const content = Uint8Array.from(bytes).buffer
    return { kind: 'image', mediaType: expectedImageType, url: URL.createObjectURL(new Blob([content], { type: expectedImageType })) }
  }
  if (TEXT_EXTENSIONS.has(extension)) {
    if (detectedImageType || looksLikePdf(bytes)) return { kind: 'unavailable', message: t(ATTACHMENT_PREVIEW_UNAVAILABLE) }
    if (bytes.byteLength > ATTACHMENT_TEXT_PREVIEW_MAX_BYTES) return { kind: 'unavailable', message: t(ATTACHMENT_PREVIEW_TOO_LARGE) }
    try {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
      if (looksLikeSvg(text)) return { kind: 'unavailable', message: t(ATTACHMENT_PREVIEW_UNAVAILABLE) }
      return { kind: 'text', text }
    }
    catch { return { kind: 'unavailable', message: t(ATTACHMENT_PREVIEW_UNAVAILABLE) } }
  }
  return { kind: 'unavailable', message: t(ATTACHMENT_PREVIEW_UNAVAILABLE) }
}

export function releaseAttachmentPreview(preview: AttachmentPreview | null): void {
  if (preview?.kind === 'image') URL.revokeObjectURL(preview.url)
}
