import type { ItemKind } from '../vault/itemKinds'
import type { CredentialField, ItemFieldPurpose, VaultEntry } from '../vault/types'
import { markDuplicates } from './bitwardenJson'
import { normalizeHeader, parseCsv, type ImportedBatch, type ImportedLogin } from './csv'
import { asArray, asRecord, asText, extraField, folderTree, kindRow, loginRow, readTotp } from './importRows'
import { getFormatLocale, t, tKey } from '../../i18n/translate.ts'

// Proton Pass export. Proton's help page names the exports (https://proton.me/support/pass-export) but not their
// layout, so the shapes follow Proton's own open-source exporter (github.com/ProtonMail/WebClients):
//   packages/pass/lib/export/csv.ts      CSV columns type,name,url,autofillUrls,email,username,password,note,totp,
//                                        createTime,modifyTime,vault; cards and identities write their content as JSON in note
//   packages/pass/lib/export/archive.ts  ZIP entry "Proton Pass/data.json", or "Proton Pass/data.pgp" when encrypted
//   packages/pass/lib/export/types.ts    data.json = { version, vaults: { [shareId]: { name, folders, items } } }
//   packages/pass/types/protobuf/item-v1.ts  item contents per type

const TAG = tKey('Proton Pass取込')
const MAX_ITEMS = 20_000
export const PROTON_DATA_JSON = 'Proton Pass/data.json'
export const PROTON_DATA_PGP = 'Proton Pass/data.pgp'
export const PROTON_ENCRYPTED_MESSAGE = tKey('暗号化された Proton Pass の書き出しは読めません。Proton Pass で「暗号化しない ZIP」か「CSV」を選んで書き出してください。')

// WifiSecurity in item-v1.static.ts: 0 unspecified, 1 WPA, 2 WPA2, 3 WPA3, 4 WEP.
const WIFI_SECURITY: Record<number, string> = { 1: 'WPA-Personal', 2: 'WPA2-Personal', 3: 'WPA3-Personal', 4: 'WEP' }

// Labels for an identity's named values; anything not listed keeps Proton's key as its label.
const IDENTITY_LABELS: Record<string, string> = {
  email: tKey('メールアドレス'), phoneNumber: tKey('電話'), secondPhoneNumber: tKey('電話（2）'), firstName: tKey('名'), middleName: tKey('ミドルネーム'), lastName: tKey('姓'),
  birthdate: tKey('生年月日'), gender: tKey('性別'), organization: tKey('組織'), streetAddress: tKey('住所'), zipOrPostalCode: tKey('郵便番号'), city: tKey('市区町村'),
  stateOrProvince: tKey('都道府県・州'), countryOrRegion: tKey('国・地域'), floor: tKey('階'), county: tKey('郡'), website: tKey('ウェブサイト'), company: tKey('会社'),
  jobTitle: tKey('役職'), personalWebsite: tKey('個人のウェブサイト'), workPhoneNumber: tKey('勤務先の電話'), workEmail: tKey('勤務先のメールアドレス'),
}
const IDENTITY_NUMBERS: Array<[string, string]> = [['passportNumber', tKey('パスポート')], ['licenseNumber', tKey('運転免許証')], ['socialSecurityNumber', tKey('社会保障番号')]]

/** True when the CSV header is Proton Pass's. */
export function isProtonPassHeader(headers: readonly string[]): boolean {
  const names = new Set(headers.map(normalizeHeader))
  return ['type', 'name', 'vault', 'createtime', 'modifytime'].every((name) => names.has(name))
}

/** True when parsed JSON is Proton Pass's data.json. */
export function isProtonPassJson(root: Record<string, unknown>): boolean {
  return typeof root.version === 'string' && typeof root.vaults === 'object' && root.vaults !== null && !Array.isArray(root.vaults)
}

/** Proton's extra fields: text, hidden, totp and timestamp. */
function protonFields(value: unknown, prefix = ''): CredentialField[] {
  return asArray(value).flatMap((raw) => {
    const field = asRecord(raw)
    const data = asRecord(field.data)
    const label = `${prefix}${asText(field.fieldName).trim() || t('項目')}`
    const type = asText(field.type)
    if (type === 'totp') return extraField(label, asText(data.totpUri), true)
    if (type === 'timestamp') {
      const seconds = Number(asRecord(data.timestamp).seconds)
      return extraField(label, Number.isFinite(seconds) ? new Date(seconds * 1000).toISOString().slice(0, 10) : JSON.stringify(data.timestamp ?? ''))
    }
    return extraField(label, asText(data.content), type === 'hidden')
  })
}

function sectionFields(sections: unknown): CredentialField[] {
  return asArray(sections).flatMap((raw) => {
    const section = asRecord(raw)
    const name = asText(section.sectionName).trim()
    return protonFields(section.sectionFields, name ? `${name} / ` : '')
  })
}

function identityItem(content: Record<string, unknown>): { values: Partial<Record<ItemFieldPurpose, string>>; fields: CredentialField[] } {
  const numbers = IDENTITY_NUMBERS.filter(([key]) => asText(content[key]).trim())
  const [first, ...others] = numbers
  const fullName = asText(content.fullName).trim() || [content.lastName, content.firstName, content.middleName].map(asText).filter(Boolean).join(' ')
  const fields: CredentialField[] = others.flatMap(([key, label]) => extraField(t('{label}の番号', { label: t(label) }), asText(content[key]), true))
  for (const [key, value] of Object.entries(content)) {
    if (key === 'fullName' || key === 'note' || IDENTITY_NUMBERS.some(([number]) => number === key)) continue
    if (Array.isArray(value)) fields.push(...(key === 'extraSections' ? sectionFields(value) : protonFields(value)))
    else fields.push(...extraField(t(Object.hasOwn(IDENTITY_LABELS, key) ? IDENTITY_LABELS[key]! : key), asText(value)))
  }
  return { values: { 'id-type': first ? t(first[1]) : '', 'id-name': fullName, 'id-number': first ? asText(content[first[0]]).trim() : '' }, fields }
}

function cardValues(content: Record<string, unknown>): Partial<Record<ItemFieldPurpose, string>> {
  return { 'card-holder': asText(content.cardholderName), 'card-number': asText(content.number), 'card-cvc': asText(content.verificationNumber),
    'card-pin': asText(content.pin), 'card-expiry': asText(content.expirationDate) }
}

function finish(rows: ImportedLogin[], existing: VaultEntry[], skippedTrashed: number): ImportedBatch {
  if (rows.every((row) => row.internal)) throw new Error(t('取り込める項目がありません。'))
  markDuplicates(rows, existing)
  return { rows, attachmentBlobs: [], skippedTrashed, attachmentsSkipped: 0, source: 'Proton Pass' }
}

export function importProtonPassCsv(text: string, existing: VaultEntry[]): ImportedBatch {
  if (new Blob([text]).size > 5 * 1024 * 1024) throw new Error(t('CSVは5MB以下にしてください。'))
  const table = parseCsv(text)
  if (table.length < 2) throw new Error(t('取り込める項目がありません。'))
  if (table.length > 10_001) throw new Error(t('一度に取り込めるのは10,000件までです。'))
  const headers = table[0].map(normalizeHeader)
  const rows: ImportedLogin[] = []
  const folder = folderTree(rows, t(TAG))
  for (const cells of table.slice(1)) {
    const get = (name: string) => { const index = headers.indexOf(name); return index < 0 ? '' : cells[index] ?? '' }
    const type = get('type').trim()
    const name = get('name')
    const parentId = folder([get('vault')])
    const email = get('email')
    const username = get('username').trim() ? get('username') : email
    if (type === 'login' || type === 'alias' || (!type && (get('url') || get('password')))) {
      let urls = get('url').split(',')
      try { urls = asArray(JSON.parse(get('autofillurls') || '[]')).map((entry) => asText(asRecord(entry).url)).concat(urls) } catch { /* the url column is enough */ }
      rows.push(loginRow(t(TAG), { name, urls, username, password: get('password'), totp: readTotp(get('totp'), name, username), note: get('note'), parentId,
        extraFields: username === email ? [] : extraField(t('メールアドレス'), email) }))
      continue
    }
    // Cards and identities write their whole content, note included, as JSON in the note column.
    let content: Record<string, unknown> | null = null
    if (type === 'creditCard' || type === 'identity') {
      try { content = asRecord(JSON.parse(get('note'))) } catch { content = null }
    }
    if (content && type === 'creditCard') rows.push(kindRow(t(TAG), 'card', name, cardValues(content), asText(content.note), parentId))
    else if (content && type === 'identity') {
      const identity = identityItem(content)
      rows.push(kindRow(t(TAG), 'identity', name, identity.values, asText(content.note), parentId, identity.fields))
    } else if (type === 'wifi') rows.push(kindRow(t(TAG), 'wifi', name, { 'wifi-password': get('password') }, get('note'), parentId))
    else {
      // Notes, SSH keys and custom items: the CSV carries only the note (and a password when there is one).
      rows.push(kindRow(t(TAG), 'note', name, { 'note-body': get('note') }, '', parentId,
        [...extraField(t('パスワード'), get('password'), true), ...(type && type !== 'note' ? extraField(t('Proton Passの種類'), type) : [])]))
    }
  }
  return finish(rows, existing, 0)
}

export function importProtonPassJson(source: string, existing: VaultEntry[]): ImportedBatch {
  let parsed: unknown
  try { parsed = JSON.parse(source) } catch { throw new Error(t('Proton Pass の data.json を JSON として読めません。')) }
  const root = asRecord(parsed)
  if (!isProtonPassJson(root)) throw new Error(t('Proton Pass の書き出しデータではありません。'))
  const vaults = Object.values(asRecord(root.vaults)).map(asRecord)
  if (vaults.reduce((total, vault) => total + asArray(vault.items).length, 0) > MAX_ITEMS) {
    throw new Error(t('一度に取り込めるのは{count}件までです。', { count: MAX_ITEMS.toLocaleString(getFormatLocale()) }))
  }
  const rows: ImportedLogin[] = []
  const folder = folderTree(rows, t(TAG))
  let skippedTrashed = 0
  vaults.forEach((vault, vaultIndex) => {
    const vaultName = asText(vault.name).trim() || `Proton Pass ${vaultIndex + 1}`
    const folders = new Map(asArray(vault.folders).map(asRecord).map((entry) => [asText(entry.folderId), entry]))
    const pathOf = (folderId: string): string[] => {
      const names: string[] = []
      const seen = new Set<string>()
      for (let current = folders.get(folderId); current && !seen.has(asText(current.folderId)); current = folders.get(asText(current.parentFolderId))) {
        seen.add(asText(current.folderId))
        names.unshift(asText(current.name))
      }
      return [`${vaultName}`, ...names]
    }
    for (const rawItem of asArray(vault.items)) {
      const item = asRecord(rawItem)
      if (Number(item.state) === 2) { skippedTrashed += 1; continue }
      const data = asRecord(item.data)
      const metadata = asRecord(data.metadata)
      const content = asRecord(data.content)
      const type = asText(data.type)
      const name = asText(metadata.name)
      const note = asText(metadata.note)
      const parentId = folder(pathOf(asText(item.folderId)))
      const fields = protonFields(data.extraFields)
      const sections = sectionFields(content.sections)
      const push = (kind: ItemKind, values: Partial<Record<ItemFieldPurpose, string>>, extra: CredentialField[] = []) =>
        rows.push(kindRow(t(TAG), kind, name, values, note, parentId, [...extra, ...sections, ...fields]))
      if (type === 'login' || type === 'alias') {
        const email = type === 'alias' ? asText(item.aliasEmail) : asText(content.itemEmail)
        const username = asText(content.itemUsername).trim() ? asText(content.itemUsername) : email
        const urls = [...asArray(content.autofillUrls).map((entry) => asText(asRecord(entry).url)), ...asArray(content.urls).map(asText)]
        rows.push(loginRow(t(TAG), { name, urls, username, password: asText(content.password), totp: readTotp(asText(content.totpUri), name, username),
          note, parentId, extraFields: [...(username === email ? [] : extraField(t('メールアドレス'), email)), ...fields,
            ...extraField(t('パスキー'), asArray(content.passkeys).length ? t('{count}件（Proton Pass の書き出しからは移せません）', { count: asArray(content.passkeys).length }) : '')] }))
      } else if (type === 'creditCard') push('card', cardValues(content))
      else if (type === 'identity') { const identity = identityItem(content); push('identity', identity.values, identity.fields) }
      else if (type === 'sshKey') push('ssh-key', { 'ssh-private-key': asText(content.privateKey), 'ssh-public-key': asText(content.publicKey) })
      else if (type === 'wifi') {
        push('wifi', { 'wifi-ssid': asText(content.ssid), 'wifi-password': asText(content.password),
          ...(WIFI_SECURITY[Number(content.security)] ? { 'wifi-security': WIFI_SECURITY[Number(content.security)] } : {}) })
      } else push('note', { 'note-body': note }, type && type !== 'note' ? extraField(t('Proton Passの種類'), type) : [])
    }
  })
  // A note item keeps its text in the body, not twice.
  for (const row of rows) if (row.kind === 'note' && row.itemValues?.['note-body'] === row.note) row.note = ''
  return finish(rows, existing, skippedTrashed)
}
