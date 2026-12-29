import type { ImportedBatch, ImportedLogin } from '../import/csv'
import type { VaultEntry } from '../vault/types'
import { fromBase64Url, toBase64Url } from '../../core/encoding'
import { toOtpAuthUri, totpConfigFromField, TOTP_LIMITS, base32Decode, type TotpConfig } from '../../core/totp'
import { t } from '../../i18n/translate.ts'

const BASE64URL = /^[A-Za-z0-9_-]+$/u
export interface CxfAccountIdentity { accountId: string; username: string; email: string }
type JsonObject = Record<string, unknown>

function object(value: unknown, label: string): JsonObject {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(t('CXFの{label}が不正です。取り込みを中止しました。', { label }))
  return value as JsonObject
}
function text(value: unknown, label: string, allowEmpty = false): string {
  if (typeof value !== 'string' || (!allowEmpty && !value)) throw new Error(t('CXFの{label}が不正です。取り込みを中止しました。', { label }))
  return value
}
function b64url(value: unknown, label: string): string {
  const encoded = text(value, label)
  try { if (!BASE64URL.test(encoded) || toBase64Url(fromBase64Url(encoded)) !== encoded) throw new Error('invalid') }
  catch { throw new Error(t('CXFの{label}がbase64urlではありません。取り込みを中止しました。', { label })) }
  return encoded
}
function opaqueId(value: string): string { return toBase64Url(new TextEncoder().encode(value)) }
function fieldValue(entry: VaultEntry, purpose: VaultEntry['fields'][number]['purpose']): string {
  return entry.fields.find(field => field.purpose === purpose)?.value ?? ''
}
function pemToPkcs8(value: string): Uint8Array {
  const body = value.match(/^-----BEGIN PRIVATE KEY-----\s*([A-Za-z0-9+/=\s]+)\s*-----END PRIVATE KEY-----$/u)?.[1]?.replace(/\s/gu, '')
  if (!body) throw new Error(t('CXFへ書き出せないパスキー秘密鍵があります。'))
  try { return Uint8Array.from(atob(body), character => character.charCodeAt(0)) }
  catch { throw new Error(t('CXFへ書き出せないパスキー秘密鍵があります。')) }
}
/** The PKCS#8 algorithm of an EC key on P-256 (ES256), the only kind of passkey this app can sign with. */
const P256_ALGORITHM = '301306072a8648ce3d020106082a8648ce3d030107'

/** The key as PEM, or null when it is a PKCS#8 key of another algorithm, which could never sign in. */
function pkcs8ToPem(value: string): string | null {
  const bytes = fromBase64Url(value)
  if (bytes.length < 8 || bytes[0] !== 0x30) throw new Error(t('CXFのパスキー秘密鍵がPKCS#8ではありません。取り込みを中止しました。'))
  // The algorithm follows the outer header (2 to 4 bytes) and the 3-byte version.
  const head = Array.from(bytes.subarray(0, 32), byte => byte.toString(16).padStart(2, '0')).join('')
  if (!/^30(?:[0-7].|81..|82....)02010[01]/u.test(head) || !head.includes(P256_ALGORITHM)) return null
  let binary = ''; for (const byte of bytes) binary += String.fromCharCode(byte)
  const body = btoa(binary).match(/.{1,64}/gu)?.join('\n') ?? ''
  return `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----`
}

/** The one-time password as a CXF TOTP dictionary holds it; counter-based and Steam codes have no place there. */
function exportableTotp(entry: VaultEntry): TotpConfig | null {
  try {
    const config = totpConfigFromField(fieldValue(entry, 'otp-secret'))
    return config && config.encoder !== 'steam' ? config : null
  } catch { return null }
}

export function isWritten(entry: VaultEntry): boolean {
  return entry.kind === 'passkey' || entry.kind === 'login' || entry.kind === 'note'
}

/** Whether a written item holds a filled field that its CXF dictionary has no place for. */
export function losesCxfFields(entry: VaultEntry): boolean {
  if (!isWritten(entry)) return false
  const carried = entry.kind === 'login' ? ['username', 'password', 'otp-secret'] : entry.kind === 'note' ? ['note-body'] : []
  return entry.fields.some((field, index) => {
    if (!field.value.trim() || (entry.kind === 'passkey' && field.purpose.startsWith('passkey-'))) return false
    // Only the first field of a purpose is written.
    return !carried.includes(field.purpose) || entry.fields.findIndex(item => item.purpose === field.purpose) !== index
  })
}

/** What a CXF file made from these items will hold, so the screen can say what stays behind. Folders are not counted. */
export function cxfCoverage(entries: VaultEntry[]): { written: number; skipped: number; oneTimePasswordsLost: number } {
  const items = entries.filter(entry => entry.kind !== 'group')
  const written = items.filter(isWritten)
  return { written: written.length, skipped: items.length - written.length,
    oneTimePasswordsLost: written.filter(entry => fieldValue(entry, 'otp-secret').trim() !== '' && !exportableTotp(entry)).length }
}

function passkeyCredential(entry: VaultEntry): JsonObject {
  try {
    return { type: 'passkey', credentialId: b64url(fieldValue(entry, 'passkey-credential-id'), 'credentialId'),
      rpId: text(fieldValue(entry, 'passkey-rp-id'), 'rpId'), username: fieldValue(entry, 'passkey-username'), userDisplayName: entry.title,
      userHandle: b64url(fieldValue(entry, 'passkey-user-handle'), 'userHandle'), key: toBase64Url(pemToPkcs8(fieldValue(entry, 'passkey-private-key'))) }
  } catch { throw new Error(t('「{title}」のパスキーは CXF にできない形のため、書き出しを中止しました。', { title: entry.title })) }
}

function credentialsFor(entry: VaultEntry): JsonObject[] {
  if (entry.kind === 'passkey') return [passkeyCredential(entry)]
  if (entry.kind === 'note') return [{ type: 'note', content: { fieldType: 'string', value: fieldValue(entry, 'note-body') } }]
  const totp = exportableTotp(entry)
  return [
    { type: 'basic-auth', username: { fieldType: 'string', value: fieldValue(entry, 'username') },
      password: { fieldType: 'concealed-string', value: fieldValue(entry, 'password') } },
    ...(totp ? [{ type: 'totp', secret: totp.secret, period: totp.period, digits: totp.digits, algorithm: totp.algorithm.toLowerCase(),
      ...(totp.account ? { username: totp.account } : {}), ...(totp.issuer ? { issuer: totp.issuer } : {}) }] : []),
  ]
}

/** A TOTP dictionary as the stored URI, or null when its values are outside what this app can generate codes for. */
function importedTotp(credential: JsonObject): string | null {
  const { secret, period, digits, algorithm } = credential
  if (typeof secret !== 'string' || (digits !== 6 && digits !== 7 && digits !== 8)) return null
  if (typeof period !== 'number' || !Number.isInteger(period) || period < TOTP_LIMITS.minPeriod || period > TOTP_LIMITS.maxPeriod) return null
  const name = algorithm === 'sha1' ? 'SHA1' : algorithm === 'sha256' ? 'SHA256' : algorithm === 'sha512' ? 'SHA512' : null
  if (!name) return null
  try {
    const length = base32Decode(secret).length
    if (length < TOTP_LIMITS.minSecretBytes || length > TOTP_LIMITS.maxSecretBytes) return null
  } catch { return null }
  return toOtpAuthUri({ secret: secret.toUpperCase().replace(/[\s-]/gu, '').replace(/=+$/u, ''), algorithm: name, digits, period,
    issuer: typeof credential.issuer === 'string' ? credential.issuer : '', account: typeof credential.username === 'string' ? credential.username : '' })
}

/** FIDO CXF 1.0 Review Draft header with the Passkey, BasicAuth, TOTP and Note dictionaries. */
export function exportCxf(entries: VaultEntry[], identity: CxfAccountIdentity): string {
  const items = entries.filter(isWritten).map(entry => {
    const seconds = (value?: string) => value && Number.isFinite(Date.parse(value)) ? Math.floor(Date.parse(value) / 1000) : undefined
    return { id: opaqueId(entry.id), ...(seconds(entry.createdAt) !== undefined ? { creationAt: seconds(entry.createdAt) } : {}),
      ...(seconds(entry.updatedAt) !== undefined ? { modifiedAt: seconds(entry.updatedAt) } : {}), title: entry.title,
      ...(entry.description ? { subtitle: entry.description } : {}), ...(entry.favorite ? { favorite: true } : {}),
      ...(entry.kind === 'login' && entry.url ? { scope: { urls: [entry.url], androidApps: [] } } : {}), credentials: credentialsFor(entry),
      ...(entry.tags.length ? { tags: entry.tags } : {}) }
  })
  return `${JSON.stringify({ version: { major: 1, minor: 0 }, exporterRpId: 'key-vault.local', exporterDisplayName: 'KagiHub',
    timestamp: Math.floor(Date.now() / 1000), accounts: [{ id: opaqueId(identity.accountId), username: identity.username, email: identity.email,
      collections: [], items }] }, null, 2)}\n`
}

/** Parses the complete document before returning; no valid prefix can be applied. */
export function importCxf(input: string, existing: VaultEntry[]): ImportedBatch {
  let root: JsonObject
  try { root = object(JSON.parse(input), t('文書')) } catch (reason) {
    if (reason instanceof Error && reason.message.startsWith('CXF')) throw reason
    throw new Error(t('CXFをJSONとして読み取れません。取り込みを中止しました。'))
  }
  const version = object(root.version, 'version')
  if (version.major !== 1 || version.minor !== 0) throw new Error(t('対応していないCXF版です。取り込みを中止しました。'))
  if (!Array.isArray(root.accounts)) throw new Error(t('CXFのaccountsが不正です。取り込みを中止しました。'))
  const existingIds = new Set(existing.filter(entry => entry.kind === 'passkey').map(entry => fieldValue(entry, 'passkey-credential-id')))
  const rows: ImportedLogin[] = []
  let unsupportedCredentials = 0
  for (const accountValue of root.accounts) {
    const account = object(accountValue, 'account'); b64url(account.id, 'account.id')
    if (!Array.isArray(account.items)) throw new Error(t('CXFのaccount.itemsが不正です。取り込みを中止しました。'))
    for (const itemValue of account.items) {
      const item = object(itemValue, 'item'); b64url(item.id, 'item.id'); const title = text(item.title, 'item.title')
      if (!Array.isArray(item.credentials)) throw new Error(t('CXFのcredentialsが不正です。取り込みを中止しました。'))
      let login: ImportedLogin | undefined
      let totp: string | undefined
      const common = () => ({ id: crypto.randomUUID(), name: title, url: '', username: '', password: '',
        note: typeof item.subtitle === 'string' ? item.subtitle : '', space: 'personal' as const, parentId: null, included: true,
        tags: Array.isArray(item.tags) ? item.tags.map((tag, index) => text(tag, `tags[${index}]`)) : [], favorite: item.favorite === true })
      for (const credentialValue of item.credentials) {
        const credential = object(credentialValue, 'credential')
        if (credential.type === 'basic-auth') {
          const username = object(credential.username, 'basic-auth.username'); const password = object(credential.password, 'basic-auth.password')
          const urls = object(item.scope ?? { urls: [] }, 'scope').urls
          const row: ImportedLogin = { ...common(), url: Array.isArray(urls) && typeof urls[0] === 'string' ? urls[0] : '',
            username: text(username.value, 'basic-auth.username.value', true), password: text(password.value, 'basic-auth.password.value', true) }
          rows.push(row)
          login ??= row
          continue
        }
        if (credential.type === 'totp') {
          const uri = importedTotp(credential)
          if (uri && !totp) totp = uri
          else unsupportedCredentials += 1
          continue
        }
        if (credential.type === 'note') {
          rows.push({ ...common(), kind: 'note',
            itemValues: { 'note-body': text(object(credential.content, 'note.content').value, 'note.content.value', true) } })
          continue
        }
        if (credential.type !== 'passkey') { unsupportedCredentials += 1; continue }
        const credentialId = b64url(credential.credentialId, 'credentialId'); const duplicate = existingIds.has(credentialId) ? 'vault' as const : undefined
        const privateKey = pkcs8ToPem(b64url(credential.key, 'key'))
        if (!privateKey) { unsupportedCredentials += 1; continue }
        rows.push({ id: crypto.randomUUID(), kind: 'passkey', name: title, url: '', username: '', password: '',
          note: typeof item.subtitle === 'string' ? item.subtitle : '', space: 'personal', parentId: null,
          tags: Array.isArray(item.tags) ? item.tags.map((tag, index) => text(tag, `tags[${index}]`)) : [], favorite: item.favorite === true,
          itemValues: { 'passkey-credential-id': credentialId, 'passkey-rp-id': text(credential.rpId, 'rpId'),
            'passkey-user-handle': b64url(credential.userHandle, 'userHandle'), 'passkey-private-key': privateKey,
            'passkey-username': text(credential.username, 'username', true) }, duplicate, included: !duplicate })
      }
      // The dictionaries of one item may come in any order; a one-time password alone still becomes a login.
      if (totp) {
        if (login) login.totp = totp
        else rows.push({ ...common(), totp })
      }
    }
  }
  return { rows, attachmentBlobs: [], skippedTrashed: 0, attachmentsSkipped: 0, source: 'CXF', unsupportedCredentials }
}
