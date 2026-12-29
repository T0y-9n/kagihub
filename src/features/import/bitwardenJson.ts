import { normalizeTotpInput } from '../../core/totp'
import type { UrlRule } from '../../core/types'
import { normalizeCardExpiry, type ItemKind } from '../vault/itemKinds'
import type { CredentialField, ItemFieldPurpose, VaultEntry } from '../vault/types'
import type { ImportedBatch, ImportedLogin } from './csv'
import { asArray as array, asRecord as record, asText as text } from './importRows'
import { getFormatLocale, t } from '../../i18n/translate.ts'

const MAX_BYTES = 20 * 1024 * 1024
const MAX_ITEMS = 20_000

function extraFields(value: unknown): CredentialField[] {
  if (!Array.isArray(value)) return []
  return value.flatMap((raw): CredentialField[] => {
    const field = record(raw)
    const label = text(field.name).trim()
    const fieldValue = text(field.value)
    const type = Number(field.type)
    if (!label || ![0, 1, 2].includes(type)) return []
    const sensitive = type === 1
    return [{ id: crypto.randomUUID(), label, purpose: sensitive ? 'secret' : 'text', value: fieldValue,
      sensitive, autofill: false }]
  })
}

function itemRow(kind: ItemKind, raw: Record<string, unknown>, itemValues: Partial<Record<ItemFieldPurpose, string>>,
  parentId: string | null, additional: CredentialField[]): ImportedLogin {
  return {
    id: crypto.randomUUID(), kind, itemValues, extraFields: additional,
    name: text(raw.name).trim() || t('名称未設定'), url: '', username: '', password: '', note: text(raw.notes),
    space: 'personal', parentId, tags: [t('Bitwarden取込')], favorite: raw.favorite === true, ...reprompt(raw), included: true,
  }
}

/** Bitwarden's Master password re-prompt is `reprompt: 1` on the item (0 = none). */
function reprompt(raw: Record<string, unknown>): { reprompt?: true } {
  return Number(raw.reprompt) === 1 ? { reprompt: true } : {}
}

function identityRow(raw: Record<string, unknown>, parentId: string | null, additional: CredentialField[]): ImportedLogin {
  const identity = record(raw.identity)
  const numbers: Array<[string, string]> = [['licenseNumber', t('運転免許証')], ['passportNumber', t('パスポート')], ['ssn', t('社会保障番号')]]
  const [first, ...others] = numbers.filter(([key]) => text(identity[key]).trim())
  const extra = (label: string, value: string, sensitive = false): CredentialField[] => value.trim()
    ? [{ id: crypto.randomUUID(), label, purpose: sensitive ? 'secret' : 'text', value: value.trim(), sensitive, autofill: false }] : []
  const address = [identity.postalCode, identity.state, identity.city, identity.address1, identity.address2, identity.address3]
    .map(text).filter(Boolean).join(' ')
  return itemRow('identity', raw, {
    'id-type': first ? t(first[1]) : '',
    'id-name': [identity.lastName, identity.firstName, identity.middleName].map(text).filter(Boolean).join(' '),
    'id-number': first ? text(identity[first[0]]).trim() : '',
  }, parentId, [
    ...additional,
    ...others.flatMap(([key, label]) => extra(t('{label}の番号', { label }), text(identity[key]), true)),
    ...extra(t('住所'), address), ...extra(t('メールアドレス'), text(identity.email)), ...extra(t('電話'), text(identity.phone)),
    ...extra(t('会社'), text(identity.company)),
  ])
}

/** `matchWithoutUrl` also compares saved logins that have no URL at all, by user name alone. */
export function markDuplicates(rows: ImportedLogin[], existing: VaultEntry[], options: { matchWithoutUrl?: boolean } = {}): void {
  const identity = (url: string, username: string) => JSON.stringify([url.trim(), username])
  const registered = new Set(existing.filter((entry) => entry.kind === 'login').flatMap((entry) => {
    const usernames = entry.fields.filter((field) => field.purpose === 'username').map((field) => field.value)
    const urls = [entry.url, ...(entry.urlRules ?? []).map((rule) => rule.url)].filter(Boolean)
    if (options.matchWithoutUrl && urls.length === 0) urls.push('')
    return urls.flatMap((url) => (usernames.length ? usernames : ['']).map((username) => identity(url, username)))
  }))
  const counts = new Map<string, number>()
  for (const row of rows) {
    if (row.kind) continue
    const key = identity(row.url, row.username)
    counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  for (const row of rows) {
    if (row.kind) continue
    const key = identity(row.url, row.username)
    row.duplicate = registered.has(key) ? 'vault' : (counts.get(key) ?? 0) > 1 ? 'csv' : undefined
    row.included = !row.duplicate
  }
}

/** Bitwarden's unencrypted JSON export (item types 1 through 5).
 * Source: https://bitwarden.com/help/condition-bitwarden-import/
 */
export function importBitwardenJson(source: string, existing: VaultEntry[]): ImportedBatch {
  if (new Blob([source]).size > MAX_BYTES) throw new Error(t('Bitwarden の書き出しは20MB以下にしてください。'))
  let parsed: unknown
  try { parsed = JSON.parse(source) } catch { throw new Error(t('JSONとして読めません。Bitwardenの暗号化されていないJSONを選んでください。')) }
  const root = record(parsed)
  if (root.encrypted === true) throw new Error(t('暗号化された Bitwarden の書き出しは読めません。暗号化なしで書き出してください。'))
  if (!Array.isArray(root.items)) throw new Error(t('Bitwardenの書き出しJSONではありません。'))
  if (root.items.length > MAX_ITEMS) throw new Error(t('一度に取り込めるのは{count}件までです。', { count: MAX_ITEMS.toLocaleString(getFormatLocale()) }))

  const folderIds = new Map<string, string>()
  const rows: ImportedLogin[] = []
  if (Array.isArray(root.folders)) for (const rawFolder of root.folders) {
    const folder = record(rawFolder)
    const sourceId = text(folder.id)
    const name = text(folder.name).trim()
    if (!sourceId || !name) continue
    const id = crypto.randomUUID()
    folderIds.set(sourceId, id)
    rows.push({ id, kind: 'group', internal: true, name, url: '', username: '', password: '', note: '', space: 'personal',
      parentId: null, tags: [t('Bitwarden取込')], favorite: false, included: true })
  }

  let skippedItems = 0, skippedPasskeys = 0
  for (const rawItem of root.items) {
    const raw = record(rawItem)
    const type = Number(raw.type)
    const parentId = folderIds.get(text(raw.folderId)) ?? null
    const additional = extraFields(raw.fields)
    if (type === 1) {
      const login = record(raw.login)
      skippedPasskeys += array(login.fido2Credentials).length
      const urls = Array.isArray(login.uris) ? login.uris.map((uri) => text(record(uri).uri).trim()).filter(Boolean) : []
      const urlRules: UrlRule[] = [...new Set(urls)].map((url) => ({ id: crypto.randomUUID(), url, mode: 'host' }))
      let totp: string | undefined
      if (text(login.totp).trim()) {
        try { totp = normalizeTotpInput(text(login.totp), { issuer: text(raw.name), account: text(login.username) }) }
        catch { throw new Error(t('「{value}」の確認コードを読み取れません。取り込みを中止しました。', { value: text(raw.name).trim() || t('名称未設定') })) }
      }
      rows.push({ id: crypto.randomUUID(), name: text(raw.name).trim() || t('名称未設定'), url: urls[0] ?? '', urlRules,
        username: text(login.username), password: text(login.password), ...(totp ? { totp } : {}), extraFields: additional,
        note: text(raw.notes), space: 'personal', parentId, tags: [t('Bitwarden取込')], favorite: raw.favorite === true, ...reprompt(raw), included: true })
    } else if (type === 2) rows.push(itemRow('note', raw, { 'note-body': text(raw.notes) }, parentId, additional))
    else if (type === 3) {
      const card = record(raw.card)
      const month = text(card.expMonth).trim(), year = text(card.expYear).trim()
      rows.push(itemRow('card', raw, {
        'card-holder': text(card.cardholderName), 'card-number': text(card.number), 'card-cvc': text(card.code),
        'card-expiry': month && year ? normalizeCardExpiry(`${month}/${year}`) ?? `${month}/${year}` : '',
      }, parentId, additional))
    } else if (type === 4) rows.push(identityRow(raw, parentId, additional))
    else if (type === 5) {
      const ssh = record(raw.sshKey)
      rows.push(itemRow('ssh-key', raw, {
        'ssh-private-key': text(ssh.privateKey), 'ssh-public-key': text(ssh.publicKey), 'ssh-fingerprint': text(ssh.fingerprint),
      }, parentId, additional))
    } else skippedItems += 1
  }
  if (rows.every((row) => row.internal)) throw new Error(t('取り込める項目がありません。'))
  markDuplicates(rows, existing)
  return { rows, attachmentBlobs: [], skippedTrashed: 0, attachmentsSkipped: 0, source: 'Bitwarden',
    ...(skippedItems ? { skippedItems } : {}), ...(skippedPasskeys ? { skippedPasskeys } : {}) }
}
