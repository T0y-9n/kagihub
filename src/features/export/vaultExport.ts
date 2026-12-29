import {
  decryptVaultEnvelope,
  deriveUserKekForWrap,
  readEntryHistoryLimit,
  readKeyFileSecret,
  unwrapSpaceKey,
  type EntryHistoryLimit,
  userKdfForEnvelope,
  userWrapOf,
  type VaultEnvelope,
  type VaultDocument,
} from '../../core'
import { parseOtpAuthUri } from '../../core/totp'
import { exportableForMember, parseShareState } from '../sharing/itemShares'
import { resolveFieldReference, rewriteFieldReferenceIds } from '../vault/fieldReferences'
import { customIconKdbxUuid } from '../vault/customIcons'
import type { SpaceKind, VaultEntry } from '../vault/types'
import { kdbxMetaForSpaces, type SpaceProfile } from '../vault/spaceProfile'
import { normalizeSignInWith, signInAccountDisplay } from '../vault/signInWith'
import { entryColorDefinition } from '../vault/entryColor'
import {
  keePassFieldNames,
  portableAutoTypeRules,
  portableExtraUrls,
  portableFields,
  KEY_VAULT_KDBX_REPROMPT_ITEM,
  KEY_VAULT_KDBX_SIGNIN_ACCOUNT_FIELD,
  KEY_VAULT_KDBX_SIGNIN_WITH_FIELD,
  KEY_VAULT_KDBX_METADATA_FIELD,
  KEY_VAULT_KDBX_METADATA_MAX_CHARS,
  KEY_VAULT_KDBX_METADATA_MAX_FIELDS,
  KEY_VAULT_KDBX_METADATA_SOURCE,
  KEEPASSXC_BROWSER_HIDE_ENTRY,
  KEEPASSXC_BROWSER_SKIP_AUTO_SUBMIT,
  type KeyVaultKdbxMetadata,
} from '../import/keepass'
import { cxfCoverage, exportCxf, isWritten, losesCxfFields } from '../credentialExchange/cxf'
import { getLocale, setLocale, t, tKey, type Locale } from '../../i18n/translate.ts'

const KDBX_EXPORT_ARGON2_MEMORY_BYTES = 64 * 1024 * 1024
const KDBX_EXPORT_ARGON2_PASSES = 4
const KDBX_EXPORT_ARGON2_LANES = 2

export interface VaultExportAttachment {
  space: SpaceKind
  sha256: string
  name: string
  bytes: Uint8Array
}

export const KDBX_EXPORT_MIN_PASSPHRASE_LENGTH = 12
export const KDBX_EXPORT_SHORT_PASSPHRASE_MESSAGE = tKey('KeePass用パスワードは12文字以上にしてください。')

export interface VerifiedVaultExportInput {
  passphrase: string
  keyFile: unknown
  envelope: VaultEnvelope
  userId: string
  entries: VaultEntry[]
  spaces: SpaceKind[]
  format: 'csv' | 'kdbx' | 'cxf'
  csvMode?: 'spreadsheet' | 'migration'
  exportPassphrase?: string
  attachments: VaultExportAttachment[] | ((entries: readonly VaultEntry[]) => Promise<VaultExportAttachment[]>)
  signal?: AbortSignal
  /** History limit to write to the KDBX; absent means the verified space's own setting. */
  historyMaxItems?: EntryHistoryLimit
  /** Each space's default user name and description, written into the KDBX Meta (kdbxMetaForSpaces). */
  profiles?: Partial<Record<SpaceKind, SpaceProfile>>
}

export interface VaultKdbxOptions {
  /** Written to KeePass HistoryMaxItems (-1 = unlimited); absent leaves the KeePass default. */
  historyMaxItems?: EntryHistoryLimit
  /** KeePass key file bytes used together with (or instead of) the export password. */
  keyFile?: Uint8Array
}

export interface VaultExportFile {
  bytes: Uint8Array
  extension: 'csv' | 'kdbx' | 'cxf'
  mediaType: string
  count: number
  /** CSV only: items written with a `{REF:…}` text whose target could not be read. */
  unresolvedReferences?: number
}

export class VaultExportAuthenticationError extends Error {}
/** A failure whose message is written for the person and already translated. */
export class VaultExportProblem extends Error {}

function kdbxUuidBytesFromVaultId(id: string): ArrayBuffer | undefined {
  const hex = id.replaceAll('-', '')
  if (!/^[0-9a-f]{32}$/i.test(hex)) return undefined
  return Uint8Array.from(hex.match(/.{2}/g)!, (pair) => Number.parseInt(pair, 16)).buffer
}

const CSV_HEADER = ['name', 'url', 'username', 'password', 'note', 'totp', 'tags', 'folder', 'expires_at', 'sign_in_with', 'sign_in_account'] as const

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw signal.reason instanceof Error ? signal.reason : new DOMException('Export cancelled', 'AbortError')
}

function selectedEntries(entries: readonly VaultEntry[], spaces: readonly SpaceKind[]): VaultEntry[] {
  const included = new Set(spaces)
  return entries.filter((entry) => included.has(entry.space))
}

function folderPath(entry: VaultEntry, byId: ReadonlyMap<string, VaultEntry>): string[] {
  const path: string[] = []
  const seen = new Set<string>()
  let parent = entry.parentId ? byId.get(entry.parentId) : undefined
  while (parent && !seen.has(parent.id)) {
    seen.add(parent.id)
    if (parent.kind === 'group') path.unshift(parent.title)
    parent = parent.parentId ? byId.get(parent.parentId) : undefined
  }
  return path
}

function noteText(entry: VaultEntry, extra: readonly VaultEntry['fields'][number][]): string {
  return [entry.description, ...extra.map((item) => `${t(item.label)}: ${item.value}`)].filter(Boolean).join('\n')
}

function portableSignInWith(entry: VaultEntry, entries: readonly VaultEntry[]) {
  const method = normalizeSignInWith(entry.signInWith)
  if (!method) return undefined
  const account = signInAccountDisplay(entry, entries)
  return { provider: method.provider, ...(account.state === 'unspecified' ? {} : { accountLabel: account.label }) }
}

function csvCell(value: string, mode: 'spreadsheet' | 'migration'): string {
  const protect = mode === 'spreadsheet' && /^[=+@\t\r\n-]/u.test(value)
  const text = protect ? `'${value}` : value
  return protect || /[",\r\n]/u.test(text) ? `"${text.replace(/"/gu, '""')}"` : text
}

function uniqueFilename(name: string, used: Set<string>): string {
  if (!used.has(name)) { used.add(name); return name }
  const dot = name.lastIndexOf('.')
  const stem = dot > 0 ? name.slice(0, dot) : name
  const extension = dot > 0 ? name.slice(dot) : ''
  let suffix = 2
  while (used.has(`${stem} (${suffix})${extension}`)) suffix += 1
  const unique = `${stem} (${suffix})${extension}`
  used.add(unique)
  return unique
}

/** A reference that cannot be resolved stays as it is written, so one broken item does not stop the others. */
function resolveReferences(entry: VaultEntry, entries: readonly VaultEntry[]): { entry: VaultEntry; unresolved: boolean } {
  let unresolved = false
  const read = (value: string): string => {
    try { return resolveFieldReference(value, entries, { source: entry }) }
    catch { unresolved = true; return value }
  }
  const resolved = { ...entry, title: read(entry.title), url: read(entry.url), description: read(entry.description),
    fields: entry.fields.map((field) => ({ ...field, value: read(field.value) })) }
  return { entry: resolved, unresolved }
}

/** How many of the exported items keep a reference the CSV cannot resolve. */
export function countUnresolvedReferences(entries: VaultEntry[], spaces: SpaceKind[]): number {
  return selectedEntries(entries, spaces).filter((entry) => entry.kind !== 'group' && resolveReferences(entry, entries).unresolved).length
}

/** What the chosen items hold that the format has no place for, shown before the export. Labels are translation keys. */
export function exportOmissions(entries: readonly VaultEntry[], spaces: readonly SpaceKind[], format: 'csv' | 'kdbx' | 'cxf'): { label: string; count: number }[] {
  const items = selectedEntries(entries, spaces).filter((entry) => entry.kind !== 'group')
  if (format === 'cxf') {
    const { skipped, oneTimePasswordsLost } = cxfCoverage(items)
    return [{ label: tKey('ログイン・メモ・パスキー以外の項目'), count: skipped }, { label: tKey('この形式で表せないワンタイムパスワード'), count: oneTimePasswordsLost },
      { label: tKey('追加の欄'), count: items.filter(losesCxfFields).length },
      { label: tKey('添付ファイル'), count: items.filter((entry) => isWritten(entry) && Boolean(entry.attachments?.length)).length },
      { label: tKey('2つ目からの URL'), count: items.filter((entry) => isWritten(entry) && portableExtraUrls(entry).length > 0).length }]
      .filter((item) => item.count > 0)
  }
  const csv = format === 'csv'
  const checks: [string, (entry: VaultEntry) => boolean][] = [
    [tKey('アーカイブの印'), (entry) => entry.archived === true],
    [tKey('お気に入りの印'), (entry) => entry.favorite && (csv || entry.kind === 'login')],
    [tKey('関連する項目'), (entry) => Boolean(entry.relatedIds?.length)],
    [tKey('ログイン連携先の URL'), (entry) => Boolean(entry.idpOrigins?.length)],
    [tKey('パスワードの更新期限の日数'), (entry) => entry.passwordMaxAgeDays !== undefined],
    [tKey('URL の合わせ方'), (entry) => Boolean(entry.urlRules?.some((rule) => rule.mode !== 'host'))],
    ...(csv ? [
      [tKey('2つ目からの URL'), (entry) => portableExtraUrls(entry).length > 0],
      [tKey('添付ファイル'), (entry) => Boolean(entry.attachments?.length)],
      [tKey('自動入力のウィンドウの決まり'), (entry) => Boolean(entry.autoTypeRules?.length)],
      [tKey('パスキーの秘密鍵'), (entry) => entry.kind === 'passkey'],
    ] satisfies [string, (entry: VaultEntry) => boolean][] : []),
  ]
  return checks.map(([label, held]) => ({ label, count: items.filter(held).length })).filter((item) => item.count > 0)
}

export function exportVaultCsv(entries: VaultEntry[], spaces: SpaceKind[], mode: 'spreadsheet' | 'migration' = 'spreadsheet'): string {
  const selected = selectedEntries(entries, spaces).map((entry) => resolveReferences(entry, entries).entry)
  const byId = new Map(selected.map((entry) => [entry.id, entry]))
  const includeSpace = new Set(spaces).size > 1
  const rows = selected.filter((entry) => entry.kind !== 'group').map((entry) => {
    const values = portableFields(entry)
    const signInWith = portableSignInWith(entry, selected)
    const path = folderPath(entry, byId)
    if (includeSpace) path.unshift(entry.space === 'shared' ? t('共有') : t('個人'))
    const csvExtra = entry.kind === 'passkey' ? values.extra.filter((item) => item.purpose !== 'passkey-private-key') : values.extra
    return [entry.title, entry.url, signInWith ? '' : values.username?.value ?? '', signInWith ? '' : values.password?.value ?? '', noteText(entry, csvExtra),
      signInWith ? '' : values.totp?.value ?? '', entry.tags.join(';'), path.join(' / '), entry.expiresAt ?? '', signInWith?.provider ?? '', signInWith?.accountLabel ?? '']
  })
  return `\ufeff${[CSV_HEADER, ...rows].map((row) => row.map((value) => csvCell(value, mode)).join(',')).join('\r\n')}\r\n`
}

export async function exportVaultKdbx(
  entries: VaultEntry[],
  spaces: SpaceKind[],
  exportPassphrase: string,
  attachments: VaultExportAttachment[],
  signal?: AbortSignal,
  options: VaultKdbxOptions = {},
  /** KeePass Database Settings: DefaultUserName and DatabaseDescription. */
  meta?: SpaceProfile,
): Promise<ArrayBuffer> {
  throwIfAborted(signal)
  if (!exportPassphrase && !options.keyFile?.byteLength) throw new Error(t('KeePass用パスワードかキーファイルを指定してください。'))
  const [{ Consts, Credentials, Int64, Kdbx, KdbxUuid, ProtectedValue, VarDictionary }] = await Promise.all([
    import('kdbxweb'),
    import('../import/keepass-argon2'),
  ])
  throwIfAborted(signal)
  const keyFile = options.keyFile ? Uint8Array.from(options.keyFile) : null
  const credentials = new Credentials(exportPassphrase ? ProtectedValue.fromString(exportPassphrase) : null, keyFile)
  try {
    await credentials.ready
    const database = Kdbx.create(credentials, t('鍵ハブ書き出し'))
    // kdbxweb's default Argon2d is 1 MiB and 2 passes, which KeePass reports as weak key transformation.
    // Use KeePass's recommended Argon2d with 64 MiB, 4 passes and 2 lanes so the file needs no upgrade prompt.
    database.setKdf(Consts.KdfId.Argon2d)
    const kdfParameters = database.header.kdfParameters!
    kdfParameters.set('M', VarDictionary.ValueType.UInt64, Int64.from(KDBX_EXPORT_ARGON2_MEMORY_BYTES))
    kdfParameters.set('I', VarDictionary.ValueType.UInt64, Int64.from(KDBX_EXPORT_ARGON2_PASSES))
    kdfParameters.set('P', VarDictionary.ValueType.UInt32, KDBX_EXPORT_ARGON2_LANES)
    // HistoryMaxSize keeps the KeePass default: Key Vault limits history by count only.
    if (options.historyMaxItems !== undefined) database.meta.historyMaxItems = options.historyMaxItems ?? -1
    if (meta?.defaultUserName) database.meta.defaultUser = meta.defaultUserName
    if (meta?.description) database.meta.desc = meta.description
    const root = database.getDefaultGroup()
    const selected = selectedEntries(entries, spaces)
    const byId = new Map(selected.map((entry) => [entry.id, entry]))
    const groups = new Map<string, ReturnType<typeof database.createGroup>>()
    const spaceGroups = new Map<SpaceKind, ReturnType<typeof database.createGroup>>()
    for (const space of [...new Set(spaces)]) {
      throwIfAborted(signal)
      spaceGroups.set(space, database.createGroup(root, space === 'shared' ? t('共有') : t('個人')))
    }
    const ensureGroup = (entry: VaultEntry): ReturnType<typeof database.createGroup> => {
      const existing = groups.get(entry.id)
      if (existing) return existing
      const parent = entry.parentId ? byId.get(entry.parentId) : undefined
      const parentGroup = parent?.kind === 'group' ? ensureGroup(parent) : spaceGroups.get(entry.space)!
      const created = database.createGroup(parentGroup, entry.title)
      groups.set(entry.id, created)
      return created
    }
    for (const entry of selected) if (entry.kind === 'group') ensureGroup(entry)
    const outputs = new Map<VaultEntry, ReturnType<typeof database.createEntry>>()
    const selectedIdCounts = new Map<string, number>()
    for (const entry of selected) if (entry.kind !== 'group') selectedIdCounts.set(entry.id, (selectedIdCounts.get(entry.id) ?? 0) + 1)
    for (const source of selected) {
      throwIfAborted(signal)
      if (source.kind === 'group') continue
      const parent = source.parentId ? byId.get(source.parentId) : undefined
      const parentGroup = parent?.kind === 'group' ? ensureGroup(parent) : spaceGroups.get(source.space)!
      const output = database.createEntry(parentGroup)
      const sourceUuid = selectedIdCounts.get(source.id) === 1 ? kdbxUuidBytesFromVaultId(source.id) : undefined
      if (sourceUuid) output.uuid = new KdbxUuid(sourceUuid)
      outputs.set(source, output)
    }
    // One table per space: an id used in both spaces means the item of the referring item's own space.
    const entriesById = new Map<string, VaultEntry[]>()
    for (const entry of outputs.keys()) entriesById.set(entry.id, [...(entriesById.get(entry.id) ?? []), entry])
    const referenceIdsBySpace = new Map([...new Set(spaces)].map((space) => [space, new Map([...entriesById].flatMap(([id, matches]) => {
      const target = matches.find((entry) => entry.space === space) ?? (matches.length === 1 ? matches[0] : undefined)
      return target ? [[id, outputs.get(target)!.uuid.id] as const] : []
    }))] as const))
    const attachmentByKey = new Map(attachments.map((item) => [`${item.space}:${item.sha256}`, item]))
    for (const source of selected) {
      throwIfAborted(signal)
      if (source.kind === 'group') continue
      const output = outputs.get(source)!
      const referenceIds = referenceIdsBySpace.get(source.space)!
      const keepReference = (value: string) => rewriteFieldReferenceIds(value, referenceIds).value
      const values = portableFields(source)
      const signInWith = portableSignInWith(source, selected)
      output.fields.set('Title', keepReference(source.title))
      output.fields.set('UserName', signInWith ? '' : keepReference(values.username?.value ?? ''))
      output.fields.set('Password', ProtectedValue.fromString(signInWith ? '' : keepReference(values.password?.value ?? '')))
      output.fields.set('URL', keepReference(source.url))
      // KeePassXC and Keepass2Android read further URLs of an entry from KP2A_URL, KP2A_URL_1 and so on.
      portableExtraUrls(source).forEach((url, index) => output.fields.set(index ? `KP2A_URL_${index}` : 'KP2A_URL', keepReference(url)))
      output.fields.set('Notes', keepReference(source.description))
      if (source.kind === 'login') {
        output.customData ??= new Map()
        if (source.browserFill?.mode === 'never') output.customData.set(KEEPASSXC_BROWSER_HIDE_ENTRY, { value: 'true' })
        // Key-Vault never submits a form after filling it, so KeePassXC is always told to skip auto-submit too.
        output.customData.set(KEEPASSXC_BROWSER_SKIP_AUTO_SUBMIT, { value: 'true' })
      }
      const autoType = portableAutoTypeRules(source)
      if (autoType.rules.length) {
        output.autoType.enabled = autoType.enabled
        output.autoType.items = autoType.rules.map((rule) => ({ window: rule.windowTitle!, keystrokeSequence: rule.sequence }))
      }
      if (!signInWith && values.totp?.value) {
        const otpValue = keepReference(values.totp.value)
        output.fields.set('otp', ProtectedValue.fromString(otpValue))
        try {
          const otpConfig = parseOtpAuthUri(otpValue)
          output.fields.set('TimeOtp-Secret-Base32', ProtectedValue.fromString(otpConfig.secret))
          output.fields.set('TimeOtp-Algorithm', `HMAC-${otpConfig.algorithm.replace(/^SHA/u, 'SHA-')}`)
          output.fields.set('TimeOtp-Length', String(otpConfig.digits))
          output.fields.set('TimeOtp-Period', String(otpConfig.period))
        } catch {
          // Keep legacy or referenced otp values without inventing KeePass TimeOtp fields.
        }
      }
      const metadataFields: KeyVaultKdbxMetadata['fields'] = []
      for (const [item, name] of keePassFieldNames(source)) {
        const value = keepReference(item.value)
        output.fields.set(name, item.sensitive ? ProtectedValue.fromString(value) : value)
        if (source.kind !== 'login') metadataFields.push({ key: name, label: item.label, purpose: item.purpose, sensitive: item.sensitive, autofill: item.autofill })
      }
      if (signInWith) {
        output.fields.set(KEY_VAULT_KDBX_SIGNIN_WITH_FIELD, ProtectedValue.fromString(signInWith.provider))
        if (signInWith.accountLabel) output.fields.set(KEY_VAULT_KDBX_SIGNIN_ACCOUNT_FIELD, ProtectedValue.fromString(signInWith.accountLabel))
      }
      if (source.kind !== 'login') {
        const metadata: KeyVaultKdbxMetadata = {
          source: KEY_VAULT_KDBX_METADATA_SOURCE, version: 1, kind: source.kind,
          environment: source.environment, ownerLabel: source.ownerLabel, favorite: source.favorite, fields: metadataFields,
        }
        const serialized = JSON.stringify(metadata)
        if (metadataFields.length > KEY_VAULT_KDBX_METADATA_MAX_FIELDS || serialized.length > KEY_VAULT_KDBX_METADATA_MAX_CHARS) {
          throw new VaultExportProblem(t('「{title}」は欄が多すぎるか長すぎるため、KeePass の形式に書き出せません。', { title: source.title }))
        }
        output.fields.set(KEY_VAULT_KDBX_METADATA_FIELD, ProtectedValue.fromString(serialized))
      }
      output.tags = [...source.tags]
      if (source.reprompt === true) {
        output.customData ??= new Map()
        output.customData.set(KEY_VAULT_KDBX_REPROMPT_ITEM, { value: 'true' })
      }
      const color = entryColorDefinition(source.color)
      if (color) output.bgColor = color.hex
      const createdAt = source.createdAt ? new Date(source.createdAt) : undefined
      const updatedAt = source.updatedAt ? new Date(source.updatedAt) : undefined
      if (createdAt && Number.isFinite(createdAt.getTime())) output.times.creationTime = createdAt
      if (updatedAt && Number.isFinite(updatedAt.getTime())) output.times.lastModTime = updatedAt
      if (source.expiresAt) {
        const day = source.expiresAt.slice(0, 10)
        const expiry = new Date(`${day}T00:00:00.000Z`)
        if (Number.isFinite(expiry.getTime()) && expiry.toISOString().slice(0, 10) === day) {
          output.times.expires = true
          output.times.expiryTime = expiry
        }
      }
      // Item icon: one Meta/CustomIcons record per image (the UUID comes from its SHA-256), referenced by CustomIconUUID.
      const iconItem = source.customIcon ? attachmentByKey.get(`${source.space}:${source.customIcon}`) : undefined
      if (iconItem) {
        const iconUuid = customIconKdbxUuid(iconItem.sha256)
        if (!database.meta.customIcons.has(iconUuid)) database.meta.customIcons.set(iconUuid, { data: Uint8Array.from(iconItem.bytes).buffer })
        output.customIcon = new KdbxUuid(iconUuid)
      }
      const attachmentNames = new Set<string>()
      for (const reference of source.attachments ?? []) {
        throwIfAborted(signal)
        const item = attachmentByKey.get(`${source.space}:${reference.sha256}`)
        if (item) output.binaries.set(uniqueFilename(reference.name, attachmentNames), await database.createBinary(Uint8Array.from(item.bytes).buffer))
      }
    }
    throwIfAborted(signal)
    const saved = await database.save()
    throwIfAborted(signal)
    return saved
  } finally {
    keyFile?.fill(0)
    await credentials.setPassword(null)
    await credentials.setKeyFile(null)
  }
}

export interface VaultExportWorkerRequest {
  entries: VaultEntry[]
  spaces: SpaceKind[]
  exportPassphrase: string
  attachments: VaultExportAttachment[]
  options?: VaultKdbxOptions
  meta?: SpaceProfile
  /** The language of the screen; a worker starts without one. Filled in by runVaultExportWorker. */
  locale?: Locale
}

/** `problem`: the message is a VaultExportProblem's, written for the person. */
export type VaultExportWorkerResponse = { ok: true; data: ArrayBuffer } | { ok: false; message: string; problem?: true }

export interface VaultExportWorkerPort {
  postMessage(message: VaultExportWorkerRequest, transfer: Transferable[]): void
  terminate(): void | Promise<unknown>
  onMessage(listener: (message: VaultExportWorkerResponse) => void): () => void
  onError(listener: (reason: unknown) => void): () => void
}

export async function processVaultExportWorkerRequest(request: VaultExportWorkerRequest): Promise<VaultExportWorkerResponse> {
  try {
    if (request.locale) setLocale(request.locale)
    return { ok: true, data: await exportVaultKdbx(request.entries, request.spaces, request.exportPassphrase, request.attachments, undefined, request.options, request.meta) }
  } catch (reason) {
    if (reason instanceof VaultExportProblem) return { ok: false, message: reason.message, problem: true }
    return { ok: false, message: 'KeePass export failed' }
  }
}

export function runVaultExportWorker(
  port: VaultExportWorkerPort,
  request: VaultExportWorkerRequest,
  signal?: AbortSignal,
): Promise<ArrayBuffer> {
  return new Promise<ArrayBuffer>((resolve, reject) => {
    let settled = false
    let removeMessage: () => void = () => undefined
    let removeError: () => void = () => undefined
    const finish = (result: { data: ArrayBuffer } | { error: unknown }) => {
      if (settled) return
      settled = true
      removeMessage(); removeError(); signal?.removeEventListener('abort', abort)
      void Promise.resolve(port.terminate()).catch(() => undefined).then(() => {
        if ('data' in result) resolve(result.data)
        else reject(result.error)
      })
    }
    const abort = () => finish({ error: signal?.reason instanceof Error ? signal.reason : new DOMException('Export cancelled', 'AbortError') })
    removeMessage = port.onMessage((message) => finish(message.ok ? { data: message.data } : { error: message.problem ? new VaultExportProblem(message.message) : new Error(message.message) }))
    removeError = port.onError((reason) => finish({ error: reason instanceof Error ? reason : new Error('KeePass export worker failed') }))
    if (signal?.aborted) { abort(); return }
    signal?.addEventListener('abort', abort, { once: true })
    const buffers = [...new Set(request.attachments.map((item) => item.bytes.buffer).filter((buffer): buffer is ArrayBuffer => buffer instanceof ArrayBuffer))]
    try { port.postMessage({ ...request, locale: getLocale() }, buffers) } catch (reason) { finish({ error: reason }) }
  })
}

function browserExportWorkerPort(worker: Worker): VaultExportWorkerPort {
  return {
    postMessage: (message, transfer) => worker.postMessage(message, transfer),
    terminate: () => worker.terminate(),
    onMessage: (listener) => {
      const receive = (event: MessageEvent<VaultExportWorkerResponse>) => listener(event.data)
      worker.addEventListener('message', receive)
      return () => worker.removeEventListener('message', receive)
    },
    onError: (listener) => {
      const receive = (event: ErrorEvent) => listener(event.error ?? new Error(event.message))
      worker.addEventListener('error', receive)
      return () => worker.removeEventListener('error', receive)
    },
  }
}

export function exportVaultKdbxAbortable(
  entries: VaultEntry[], spaces: SpaceKind[], exportPassphrase: string, attachments: VaultExportAttachment[], signal?: AbortSignal,
  options: VaultKdbxOptions = {},
  meta?: SpaceProfile,
): Promise<ArrayBuffer> {
  if (typeof Worker === 'undefined') return exportVaultKdbx(entries, spaces, exportPassphrase, attachments, signal, options, meta)
  const worker = new Worker(new URL('./vaultExport.worker.ts', import.meta.url), { type: 'module', name: 'KagiHub export' })
  return runVaultExportWorker(browserExportWorkerPort(worker), { entries, spaces, exportPassphrase, attachments, options, ...(meta ? { meta } : {}) }, signal)
}

export async function verifyVaultExportCredential(passphrase: string, keyFile: unknown, envelope: VaultEnvelope, userId: string): Promise<VaultDocument> {
  let keyFileSecret: Uint8Array | undefined
  let userKek: Uint8Array | undefined
  let dek: Uint8Array | undefined
  try {
    keyFileSecret = await readKeyFileSecret(keyFile)
    userKek = await deriveUserKekForWrap(passphrase, keyFileSecret, userKdfForEnvelope(envelope, userId),
      userWrapOf(envelope, userId), envelope.vaultId)
    const wrapped = envelope.wrappedKeys.find((item) => item.recipientType === 'user' && item.recipientId === userId)
    if (!wrapped) throw new Error('Vault key is unavailable')
    dek = await unwrapSpaceKey(wrapped, userKek, envelope.vaultId)
    return await decryptVaultEnvelope(envelope, dek)
  } catch {
    throw new VaultExportAuthenticationError('Vault export authentication failed')
  } finally {
    keyFileSecret?.fill(0)
    userKek?.fill(0)
    dek?.fill(0)
  }
}

export async function createVerifiedVaultExport(input: VerifiedVaultExportInput): Promise<VaultExportFile> {
  throwIfAborted(input.signal)
  if (input.format === 'kdbx' && (input.exportPassphrase ?? '').length < KDBX_EXPORT_MIN_PASSPHRASE_LENGTH) {
    throw new Error(t(KDBX_EXPORT_SHORT_PASSPHRASE_MESSAGE))
  }
  const document = await verifyVaultExportCredential(input.passphrase, input.keyFile, input.envelope, input.userId)
  throwIfAborted(input.signal)
  const exportEntries = exportableForMember(input.entries, parseShareState(document.settings), input.userId)
  const count = selectedEntries(exportEntries, input.spaces).filter((entry) => entry.kind !== 'group').length
  if (input.format === 'csv') {
    return { bytes: new TextEncoder().encode(exportVaultCsv(exportEntries, input.spaces, input.csvMode)), extension: 'csv', mediaType: 'text/csv;charset=utf-8', count,
      unresolvedReferences: countUnresolvedReferences(exportEntries, input.spaces) }
  }
  if (input.format === 'cxf') {
    const entries = selectedEntries(exportEntries, input.spaces)
    let text: string
    try { text = exportCxf(entries, { accountId: input.userId, username: input.userId, email: '' }) }
    // The only failure is an unwritable passkey, and its message names the item for the person.
    catch (reason) { throw new VaultExportProblem(reason instanceof Error ? reason.message : String(reason)) }
    return { bytes: new TextEncoder().encode(text),
      extension: 'cxf', mediaType: 'application/json;charset=utf-8', count: cxfCoverage(entries).written }
  }
  const attachments = typeof input.attachments === 'function' ? await input.attachments(exportEntries) : input.attachments
  throwIfAborted(input.signal)
  const historyMaxItems = input.historyMaxItems !== undefined ? input.historyMaxItems : readEntryHistoryLimit(document.settings)
  const data = await exportVaultKdbxAbortable(exportEntries, input.spaces, input.exportPassphrase ?? '', attachments, input.signal, { historyMaxItems },
    input.profiles ? kdbxMetaForSpaces(input.profiles, input.spaces) : undefined)
  return { bytes: new Uint8Array(data), extension: 'kdbx', mediaType: 'application/octet-stream', count }
}

export function downloadVaultExport(file: Pick<VaultExportFile, 'bytes' | 'mediaType'>, filename: string): void {
  const url = URL.createObjectURL(new Blob([Uint8Array.from(file.bytes)], { type: file.mediaType }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  anchor.rel = 'noopener'
  document.body.append(anchor)
  anchor.click()
  anchor.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
