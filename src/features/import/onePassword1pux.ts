import { normalizeTotpInput } from '../../core/totp'
import type { UrlRule } from '../../core/types'
import { createAttachment, type AttachmentBlob } from '../vault/attachments'
import { normalizeCardExpiry, type ItemKind } from '../vault/itemKinds'
import type { CredentialField, EntryAttachment, ItemFieldPurpose, VaultEntry } from '../vault/types'
import { markDuplicates } from './bitwardenJson'
import type { ImportedBatch, ImportedLogin } from './csv'
import { asArray as array, asRecord as record, asText as text } from './importRows'
import { getFormatLocale, t } from '../../i18n/translate.ts'

export const ONE_PASSWORD_LIMITS = Object.freeze({
  maxArchiveBytes: 64 * 1024 * 1024,
  maxZipEntries: 25_000,
  maxItems: 20_000,
  maxExpandedBytes: 96 * 1024 * 1024,
})

interface ZipEntry { name: string; flags: number; method: number; crc: number; compressedSize: number; size: number; localOffset: number }

const decoder = new TextDecoder()

function crc32(bytes: Uint8Array): number {
  let value = 0xffffffff
  for (const byte of bytes) {
    value ^= byte
    for (let bit = 0; bit < 8; bit += 1) value = (value >>> 1) ^ (value & 1 ? 0xedb88320 : 0)
  }
  return (value ^ 0xffffffff) >>> 0
}

function findEnd(view: DataView): number {
  const first = Math.max(0, view.byteLength - 65_557)
  for (let offset = view.byteLength - 22; offset >= first; offset -= 1) {
    if (view.getUint32(offset, true) === 0x06054b50) return offset
  }
  return -1
}

function centralDirectory(bytes: Uint8Array): ZipEntry[] {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const end = findEnd(view)
  if (end < 0) throw new Error(t('壊れたZIPです。中央ディレクトリが見つかりません。'))
  const disk = view.getUint16(end + 4, true)
  const centralDisk = view.getUint16(end + 6, true)
  const diskCount = view.getUint16(end + 8, true)
  const count = view.getUint16(end + 10, true)
  const centralSize = view.getUint32(end + 12, true)
  const centralOffset = view.getUint32(end + 16, true)
  const commentLength = view.getUint16(end + 20, true)
  if (disk !== 0 || centralDisk !== 0 || diskCount !== count || end + 22 + commentLength > bytes.byteLength) {
    throw new Error(t('壊れたZIPです。複数ディスクまたは末尾の情報を読めません。'))
  }
  if (count === 0xffff || centralSize === 0xffffffff || centralOffset === 0xffffffff) throw new Error(t('ZIP64形式の1PUXは読めません。'))
  if (count > ONE_PASSWORD_LIMITS.maxZipEntries) throw new Error(t('ZIPの項目は{count}件までです。', { count: ONE_PASSWORD_LIMITS.maxZipEntries.toLocaleString(getFormatLocale()) }))
  if (centralOffset + centralSize > end) throw new Error(t('壊れたZIPです。中央ディレクトリの範囲が正しくありません。'))
  const entries: ZipEntry[] = []
  const names = new Set<string>()
  let offset = centralOffset
  let expanded = 0
  for (let index = 0; index < count; index += 1) {
    if (offset + 46 > bytes.byteLength || view.getUint32(offset, true) !== 0x02014b50) throw new Error(t('壊れたZIPです。中央ディレクトリを読めません。'))
    const flags = view.getUint16(offset + 8, true)
    const method = view.getUint16(offset + 10, true)
    const crc = view.getUint32(offset + 16, true)
    const compressedSize = view.getUint32(offset + 20, true)
    const size = view.getUint32(offset + 24, true)
    const nameLength = view.getUint16(offset + 28, true)
    const extraLength = view.getUint16(offset + 30, true)
    const entryCommentLength = view.getUint16(offset + 32, true)
    const localOffset = view.getUint32(offset + 42, true)
    const next = offset + 46 + nameLength + extraLength + entryCommentLength
    if (next > bytes.byteLength || [compressedSize, size, localOffset].includes(0xffffffff)) throw new Error(t('壊れたZIPです。項目の範囲を読めません。'))
    const name = decoder.decode(bytes.subarray(offset + 46, offset + 46 + nameLength)).replace(/\\/g, '/')
    if (!name || names.has(name)) throw new Error(t('壊れたZIPです。ファイル名が空か重複しています。'))
    names.add(name)
    if ((flags & 1) !== 0) throw new Error(t('暗号化されたZIPは読めません。暗号化されていない1PUXを書き出してください。'))
    if (method !== 0 && method !== 8) throw new Error(t('ZIPの圧縮方式 {method} は読めません。', { method }))
    expanded += size
    if (expanded > ONE_PASSWORD_LIMITS.maxExpandedBytes) throw new Error(t('ZIPの展開後の大きさは{value}MBまでです。', { value: ONE_PASSWORD_LIMITS.maxExpandedBytes / 1024 / 1024 }))
    entries.push({ name, flags, method, crc, compressedSize, size, localOffset })
    offset = next
  }
  if (offset !== centralOffset + centralSize) throw new Error(t('壊れたZIPです。中央ディレクトリの大きさが一致しません。'))
  return entries
}

async function inflate(bytes: Uint8Array, expectedSize: number): Promise<Uint8Array> {
  try {
    const source = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer
    const stream = new Blob([source]).stream().pipeThrough(new DecompressionStream('deflate-raw'))
    const reader = stream.getReader()
    const chunks: Uint8Array[] = []
    let total = 0
    while (true) {
      const read = await reader.read()
      if (read.done) break
      total += read.value.byteLength
      if (total > expectedSize || total > ONE_PASSWORD_LIMITS.maxExpandedBytes) {
        await reader.cancel()
        throw new Error(t('壊れたZIPです。展開後の大きさが中央ディレクトリと一致しません。'))
      }
      chunks.push(read.value)
    }
    const result = new Uint8Array(total)
    let offset = 0
    for (const chunk of chunks) { result.set(chunk, offset); offset += chunk.byteLength }
    return result
  } catch {
    throw new Error(t('壊れたZIPです。圧縮された内容を展開できません。'))
  }
}

export async function readZip(bytes: Uint8Array): Promise<Map<string, Uint8Array>> {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const files = new Map<string, Uint8Array>()
  for (const entry of centralDirectory(bytes)) {
    const offset = entry.localOffset
    if (offset + 30 > bytes.byteLength || view.getUint32(offset, true) !== 0x04034b50) throw new Error(t('壊れたZIPです。ファイルの先頭を読めません。'))
    const flags = view.getUint16(offset + 6, true)
    const method = view.getUint16(offset + 8, true)
    const nameLength = view.getUint16(offset + 26, true)
    const extraLength = view.getUint16(offset + 28, true)
    if ((flags & 1) !== 0) throw new Error(t('暗号化されたZIPは読めません。暗号化されていない1PUXを書き出してください。'))
    if (method !== entry.method) throw new Error(t('壊れたZIPです。圧縮方式が一致しません。'))
    const start = offset + 30 + nameLength + extraLength
    const end = start + entry.compressedSize
    if (end > bytes.byteLength) throw new Error(t('壊れたZIPです。ファイルの内容が途中で切れています。'))
    const compressed = bytes.subarray(start, end)
    const content = entry.method === 0 ? new Uint8Array(compressed) : await inflate(compressed, entry.size)
    if (content.byteLength !== entry.size || crc32(content) !== entry.crc) throw new Error(t('壊れたZIPです。ファイルの大きさまたは検査値が一致しません。'))
    files.set(entry.name, content)
  }
  return files
}

const CATEGORY: Record<string, ItemKind | 'login'> = {
  '001': 'login', login: 'login',
  '002': 'card', 'credit card': 'card', creditcard: 'card',
  '003': 'note', 'secure note': 'note', securenote: 'note',
  '004': 'identity', identity: 'identity',
  '005': 'login', password: 'login',
  '100': 'license', 'software license': 'license', softwarelicense: 'license',
  '101': 'bank', 'bank account': 'bank', bankaccount: 'bank',
  '102': 'server', database: 'server',
  '109': 'wifi', 'wireless router': 'wifi', wirelessrouter: 'wifi',
  '110': 'server', server: 'server',
  'ssh key': 'ssh-key', sshkey: 'ssh-key',
  passkey: 'passkey',
}

function category(value: unknown): ItemKind | 'login' {
  const key = text(value).trim().toLowerCase()
  return CATEGORY[key] ?? CATEGORY[key.replace(/[ _-]/g, '')] ?? 'note'
}

function fieldValue(value: unknown): { value: string; sensitive: boolean; fileId?: string; otp?: string } {
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return { value: String(value), sensitive: false }
  const data = record(value)
  const file = record(data.file)
  if (text(file.documentId)) return { value: '', sensitive: false, fileId: text(file.documentId) }
  if (text(data.otp)) return { value: text(data.otp), sensitive: true, otp: text(data.otp) }
  const choices: Array<[string, boolean]> = [['concealed', true], ['string', false], ['email', false], ['url', false], ['phone', false], ['date', false], ['monthYear', false], ['menu', false], ['reference', false]]
  for (const [key, sensitive] of choices) if (data[key] !== undefined) return { value: text(data[key]), sensitive }
  if (Object.keys(data).length === 0) return { value: '', sensitive: false }
  return { value: JSON.stringify(data), sensitive: false }
}

// i18n-data: words matched against the imported field names.
function purposeFor(kind: ItemKind | 'login', label: string): ItemFieldPurpose | undefined {
  const key = label.toLowerCase().replace(/[\s_()-]/g, '')
  const matches = (...parts: string[]) => parts.some((part) => key.includes(part))
  if (kind === 'card') {
    if (matches('cardholder', '名義')) return 'card-holder'
    if (matches('ccnum', 'cardnumber', '番号')) return 'card-number'
    if (matches('expiry', 'expiration', '有効期限')) return 'card-expiry'
    if (matches('cvc', 'cvv', 'securitycode', 'セキュリティコード')) return 'card-cvc'
    if (matches('pin', '暗証')) return 'card-pin'
  } else if (kind === 'identity') {
    if (matches('type', '種類')) return 'id-type'
    if (matches('name', '氏名')) return 'id-name'
    if (matches('number', '番号')) return 'id-number'
    if (matches('issued', '交付')) return 'id-issued'
    if (matches('expiry', '有効期限')) return 'id-expiry'
    if (matches('issuer', '発行')) return 'id-issuer'
  } else if (kind === 'license') {
    if (matches('product', '製品')) return 'license-product'
    if (matches('key', 'license', 'ライセンス')) return 'license-key'
    if (matches('registered', '登録')) return 'license-registered-name'
    if (matches('purchase', '購入')) return 'license-purchased'
    if (matches('expiry', '期限')) return 'license-expiry'
  } else if (kind === 'bank') {
    if (matches('bankname', '銀行')) return 'bank-name'
    if (matches('branch', '支店')) return 'bank-branch'
    if (matches('accounttype', '口座種別')) return 'bank-account-type'
    if (matches('accountnumber', '口座番号')) return 'bank-account-number'
    if (matches('pin', '暗証')) return 'bank-pin'
  } else if (kind === 'wifi') {
    if (matches('ssid', 'networkname', 'ネットワーク')) return 'wifi-ssid'
    if (matches('security', 'wirelesssecurity', '暗号')) return 'wifi-security'
    if (matches('password', 'passphrase', 'パスワード')) return 'wifi-password'
  } else if (kind === 'server') {
    if (matches('type', '種類')) return 'server-type'
    if (matches('host', 'hostname', 'ホスト')) return 'server-host'
    if (matches('port', 'ポート')) return 'server-port'
    if (matches('database', 'データベース')) return 'server-database'
    if (matches('username', 'user', 'ユーザー')) return 'server-username'
    if (matches('password', 'パスワード')) return 'server-password'
  } else if (kind === 'ssh-key') {
    if (matches('private', '秘密鍵')) return 'ssh-private-key'
    if (matches('public', '公開鍵')) return 'ssh-public-key'
    if (matches('fingerprint', '指紋')) return 'ssh-fingerprint'
    if (matches('keytype', '鍵種類')) return 'ssh-key-type'
  } else if (kind === 'passkey') {
    if (matches('rpid', 'relyingparty', 'サイト')) return 'passkey-rp-id'
    if (matches('username', '利用者名')) return 'passkey-username'
    if (matches('userhandle', '利用者id')) return 'passkey-user-handle'
    if (matches('credentialid', '資格情報id')) return 'passkey-credential-id'
    if (matches('private', '秘密鍵')) return 'passkey-private-key'
    if (matches('signcount', '署名回数')) return 'passkey-sign-count'
  }
  return undefined
}

function cardExpiry(value: string): string {
  const digits = value.trim()
  if (/^\d{6}$/.test(digits)) return normalizeCardExpiry(`${digits.slice(0, 4)}-${digits.slice(4)}`) ?? digits
  return normalizeCardExpiry(digits) ?? digits
}

interface PreparedDocument { attachment: EntryAttachment; blob: AttachmentBlob }

async function prepareDocuments(items: Record<string, unknown>[], files: Map<string, Uint8Array>): Promise<{ documents: Map<string, PreparedDocument>; skipped: number }> {
  const documents = new Map<string, PreparedDocument>()
  let skipped = 0
  for (const item of items) {
    const details = record(item.details)
    const attributes = record(details.documentAttributes)
    const file = record(item.file)
    const fileAttrs = record(file.attrs)
    const documentId = text(attributes.documentId) || text(fileAttrs.documentId)
    if (!documentId || documents.has(documentId)) continue
    const path = text(file.path)
    const found = files.get(path) ?? [...files].find(([name]) => name.startsWith(`files/${documentId}___`))?.[1]
    if (!found) { skipped += 1; continue }
    try {
      const made = await createAttachment({ name: text(attributes.fileName) || path.split('/').pop()?.replace(`${documentId}___`, '') || t('名前のないファイル'),
        type: text(attributes.contentType) || text(fileAttrs.contentType), bytes: found })
      documents.set(documentId, made)
    } catch { skipped += 1 }
  }
  return { documents, skipped }
}

/** Read the documented 1PUX account/vault/item tree without third-party ZIP code.
 * Source: https://support.1password.com/1pux-format/
 */
export async function importOnePassword1pux(file: File, existing: VaultEntry[]): Promise<ImportedBatch> {
  if (file.size > ONE_PASSWORD_LIMITS.maxArchiveBytes) throw new Error(t('1PUXは{value}MB以下にしてください。', { value: ONE_PASSWORD_LIMITS.maxArchiveBytes / 1024 / 1024 }))
  const files = await readZip(new Uint8Array(await file.arrayBuffer()))
  const dataBytes = files.get('export.data')
  if (!dataBytes) throw new Error(t('壊れたZIPです。export.dataがありません。'))
  let parsed: unknown
  try { parsed = JSON.parse(decoder.decode(dataBytes)) } catch { throw new Error(t('1Passwordのexport.dataをJSONとして読めません。')) }
  const root = record(parsed)
  if (!Array.isArray(root.accounts)) throw new Error(t('1Passwordの書き出しデータではありません。'))
  const vaults = root.accounts.flatMap((account) => array(record(account).vaults).map(record))
  const allItems = vaults.flatMap((vault) => array(vault.items).map(record))
  if (allItems.length > ONE_PASSWORD_LIMITS.maxItems) throw new Error(t('一度に取り込めるのは{count}件までです。', { count: ONE_PASSWORD_LIMITS.maxItems.toLocaleString(getFormatLocale()) }))
  const { documents, skipped: initialAttachmentSkipped } = await prepareDocuments(allItems, files)
  const rows: ImportedLogin[] = []
  let skippedTrashed = 0
  let attachmentsSkipped = initialAttachmentSkipped
  const attachmentBlobs = new Map<string, AttachmentBlob>()

  for (const vault of vaults) {
    const attrs = record(vault.attrs)
    const folderId = crypto.randomUUID()
    rows.push({ id: folderId, kind: 'group', internal: true, name: text(attrs.name).trim() || '1Password', url: '', username: '', password: '',
      note: '', space: 'personal', parentId: null, tags: [t('1Password取込')], favorite: false, included: true })
    for (const item of array(vault.items).map(record)) {
      if (item.trashed === true || text(item.state).toLowerCase() === 'trashed') { skippedTrashed += 1; continue }
      const overview = record(item.overview)
      const details = record(item.details)
      const kind = category(item.categoryUuid)
      const name = text(overview.title).trim() || t('名称未設定')
      const urls = [...new Set([text(overview.url), ...array(overview.urls).map((value) => text(record(value).url))].map((value) => value.trim()).filter(Boolean))]
      const urlRules: UrlRule[] = urls.map((url) => ({ id: crypto.randomUUID(), url, mode: 'host' }))
      const tags = [...new Set([...array(item.tags).map(text), ...array(overview.tags).map(text)].filter(Boolean).concat(t('1Password取込')))]
      const loginFields = array(details.loginFields).map(record)
      let username = text(loginFields.find((field) => text(field.designation).toLowerCase() === 'username')?.value)
      let password = text(loginFields.find((field) => text(field.designation).toLowerCase() === 'password')?.value)
        || text(details.password)
      const extras: CredentialField[] = loginFields.filter((field) => !['username', 'password'].includes(text(field.designation).toLowerCase()))
        .flatMap((field): CredentialField[] => text(field.value) ? [{ id: crypto.randomUUID(), label: text(field.name) || t('追加の欄'),
          purpose: text(field.fieldType).toUpperCase() === 'P' ? 'secret' : 'text', value: text(field.value),
          sensitive: text(field.fieldType).toUpperCase() === 'P', autofill: false }] : [])
      const itemValues: Partial<Record<ItemFieldPurpose, string>> = {}
      const attachments: EntryAttachment[] = []
      let totp: string | undefined
      for (const section of array(details.sections).map(record)) for (const rawField of array(section.fields)) {
        const field = record(rawField)
        const label = text(field.title) || text(field.id) || text(section.title) || t('追加の欄')
        const read = fieldValue(field.value)
        if (read.fileId) {
          const prepared = documents.get(read.fileId)
          if (prepared) {
            attachments.push({ ...prepared.attachment, id: crypto.randomUUID() })
            attachmentBlobs.set(prepared.blob.id, prepared.blob)
          } else attachmentsSkipped += 1
          continue
        }
        if (!read.value) continue
        if (kind === 'login' && /(^|[^a-z])user(name)?([^a-z]|$)|ログイン|ユーザー/i.test(`${field.id} ${label}`) && !username) {
          username = read.value
          continue
        }
        if (kind === 'login' && /password|passphrase|パスワード/i.test(`${field.id} ${label}`) && !password) {
          password = read.value
          continue
        }
        if (read.otp || /(^|[^a-z])otp([^a-z]|$)|one.?time|確認コード/i.test(`${field.id} ${label}`)) {
          try { totp = normalizeTotpInput(read.otp ?? read.value, { issuer: name, account: username }) }
          catch { extras.push({ id: crypto.randomUUID(), label, purpose: 'secret', value: read.value, sensitive: true, autofill: false }) }
          continue
        }
        const purpose = purposeFor(kind, `${field.id} ${label}`)
        if (purpose) itemValues[purpose] = purpose === 'card-expiry' ? cardExpiry(read.value) : read.value
        else extras.push({ id: crypto.randomUUID(), label, purpose: read.sensitive ? 'secret' : 'text', value: read.value, sensitive: read.sensitive, autofill: false })
      }
      const documentId = text(record(details.documentAttributes).documentId)
      if (documentId && !attachments.some((attachment) => attachment.sha256 === documents.get(documentId)?.attachment.sha256)) {
        const prepared = documents.get(documentId)
        if (prepared) {
          attachments.push({ ...prepared.attachment, id: crypto.randomUUID() })
          attachmentBlobs.set(prepared.blob.id, prepared.blob)
        }
      }
      const common = { id: crypto.randomUUID(), name, note: kind === 'note' ? '' : text(details.notesPlain), space: 'personal' as const,
        parentId: folderId, tags, favorite: Number(item.favIndex) > 0, attachments, extraFields: extras, included: true }
      if (kind === 'login') rows.push({ ...common, url: urls[0] ?? '', urlRules, username, password, ...(totp ? { totp } : {}) })
      else rows.push({ ...common, kind, itemValues: kind === 'note' ? { 'note-body': text(details.notesPlain) } : itemValues,
        url: '', username: '', password: '', ...(urls.length ? { extraFields: [...extras, ...urls.map((url, index) => ({ id: crypto.randomUUID(),
          label: index === 0 ? 'URL' : `URL ${index + 1}`, purpose: 'text' as const, value: url, sensitive: false, autofill: false }))] } : {}) })
    }
  }
  if (rows.every((row) => row.internal)) throw new Error(t('取り込める項目がありません。'))
  markDuplicates(rows, existing)
  return { rows, attachmentBlobs: [...attachmentBlobs.values()], skippedTrashed, attachmentsSkipped, source: '1Password' }
}
