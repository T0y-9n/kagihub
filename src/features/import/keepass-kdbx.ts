import { Credentials, Kdbx, ProtectedValue } from 'kdbxweb'
import { ATTACHMENT_MAX_FILE_BYTES, createAttachment } from '../vault/attachments'
import { createCustomIcon } from '../vault/customIcons'
import { KEEPASSXC_BROWSER_HIDE_ENTRY, KEY_VAULT_KDBX_REPROMPT_ITEM, keePassHistoryMaxItems, normalizeKeePassOtp, type KeePassAttachmentFile, type KeePassCustomField, type KeePassDocument, type KeePassEntry } from './keepass'
import './keepass-argon2'
import { t } from '../../i18n/translate.ts'

const MAX_DATABASE_BYTES = 50 * 1024 * 1024

interface KdbxSourceOptions { keyFile?: Uint8Array; sourceName?: string }

/**
 * Unlock KDBX inside the browser and convert it to the existing KeePass import contract. The file and
 * plaintext are never sent out.
 */
export async function parseKeePassKdbx(data: ArrayBuffer, password: string, options: KdbxSourceOptions = {}): Promise<KeePassDocument> {
  if (data.byteLength === 0 || data.byteLength > MAX_DATABASE_BYTES) throw new Error(t('KeePass データベースのサイズは50MB以下にしてください。'))
  if (!password && !options.keyFile?.byteLength) throw new Error(t('マスターパスワードかキーファイルを指定してください。'))
  if (options.keyFile && options.keyFile.byteLength > 10 * 1024 * 1024) throw new Error(t('KeePass キーファイルのサイズは10MB以下にしてください。'))

  const keyFile = options.keyFile ? Uint8Array.from(options.keyFile) : null
  const credentials = new Credentials(password ? ProtectedValue.fromString(password) : null, keyFile)
  let database: Kdbx
  try {
    try {
      await credentials.ready
      database = await Kdbx.load(data, credentials)
    } catch {
      throw new Error(t('KeePass データベースを開けません。マスターパスワード、キーファイル、または対応形式を確認してください。'))
    }
    try {
      return await toKeePassDocument(database, options.sourceName)
    } catch {
      throw new Error(t('KeePass データベースは開けましたが、中身を読み取れませんでした。'))
    }
  } finally {
    keyFile?.fill(0)
    await credentials.setPassword(null)
    await credentials.setKeyFile(null)
  }
}

function fieldText(value: string | ProtectedValue | undefined): string {
  if (value instanceof ProtectedValue) return value.getText()
  return typeof value === 'string' ? value : ''
}

function dateText(value: Date | undefined): string | undefined {
  return value && Number.isFinite(value.getTime()) ? value.toISOString() : undefined
}

function customDataBoolean(entry: { customData?: Map<string, { value?: string }> }, key: string): boolean | undefined {
  const value = entry.customData?.get(key)?.value?.trim().toLowerCase()
  return value === 'true' ? true : value === 'false' ? false : undefined
}

type KdbxBinaryValue = ProtectedValue | ArrayBuffer | { value: ProtectedValue | ArrayBuffer }

/** The bytes of one KDBX binary (plain, protected, or referenced from the header with its hash). */
function binaryBytes(value: KdbxBinaryValue): Uint8Array {
  const inner = value instanceof ProtectedValue || value instanceof ArrayBuffer ? value : value.value
  return inner instanceof ProtectedValue ? inner.getBinary() : new Uint8Array(inner)
}

/** Read every attached file; files over the per-file limit keep their name and size only. */
async function attachmentFiles(binaries: Map<string, KdbxBinaryValue>, at: Date): Promise<KeePassAttachmentFile[]> {
  const files: KeePassAttachmentFile[] = []
  for (const [name, value] of binaries) {
    const bytes = binaryBytes(value)
    if (bytes.byteLength > ATTACHMENT_MAX_FILE_BYTES) { files.push({ name, size: bytes.byteLength }); continue }
    files.push({ name, size: bytes.byteLength, prepared: await createAttachment({ name, type: '', bytes }, at) })
  }
  return files
}

async function toKeePassDocument(database: Kdbx, sourceName?: string): Promise<KeePassDocument> {
  const root = database.getDefaultGroup()
  const recycleBinUuid = database.meta.recycleBinUuid?.id
  const groups: KeePassDocument['groups'] = []
  const entries: KeePassEntry[] = []
  const pendingFiles: Array<{ entry: KeePassEntry; binaries: Map<string, KdbxBinaryValue> }> = []
  const pendingIcons: Array<{ entry: KeePassEntry; data: ArrayBuffer }> = []

  const visit = (group: typeof root, parentPath: string[], parentInRecycleBin: boolean) => {
    const isRoot = group === root
    const path = isRoot ? parentPath : [...parentPath, group.name?.trim() || t('(無題)')]
    const inRecycleBin = parentInRecycleBin || Boolean(recycleBinUuid && group.uuid.id === recycleBinUuid)
    if (!isRoot) groups.push({ path, inRecycleBin })

    for (const entry of group.entries) {
      const rawFields: KeePassCustomField[] = [...entry.fields].map(([key, value]) => ({
        key,
        value: fieldText(value),
        protected: value instanceof ProtectedValue,
      }))
      const byName = new Map(rawFields.map((field) => [field.key.toLowerCase(), field]))
      const get = (name: string) => byName.get(name.toLowerCase())?.value ?? ''
      const title = get('Title')
      const username = get('UserName')
      const standard = new Set(['title', 'username', 'password', 'url', 'notes'])
      const additional = rawFields.filter((field) => !standard.has(field.key.toLowerCase()))
      const otp = normalizeKeePassOtp(additional, title, username)
      const extraUrls = additional.filter((field) => /^KP2A_URL(?:_\d+)?$/i.test(field.key) && field.value.trim()).map((field) => field.value.trim())
      const custom = additional.filter((field) => !otp.consumed.has(field.key) && !/^KP2A_URL(?:_\d+)?$/i.test(field.key))
      const browserHideEntry = customDataBoolean(entry, KEEPASSXC_BROWSER_HIDE_ENTRY)
      // BrowserSkipAutoSubmit is ignored: Key-Vault never submits after a fill, whatever KeePassXC stored.
      const browserFill = browserHideEntry === true ? { mode: 'never' as const }
        : browserHideEntry === false ? { mode: 'normal' as const } : undefined
      const imported: KeePassEntry = {
        uuid: entry.uuid.id,
        groupPath: path,
        title,
        username,
        password: get('Password'),
        url: get('URL'),
        extraUrls,
        notes: get('Notes'),
        otp: otp.otp,
        ...(otp.error ? { otpError: otp.error } : {}),
        custom,
        ...(browserFill ? { browserFill } : {}),
        ...(entry.autoType.items.length ? { autoTypeAssociations: entry.autoType.items.map((association) => ({
          window: association.window,
          sequence: association.keystrokeSequence,
          enabled: entry.autoType.enabled,
        })) } : {}),
        tags: [...entry.tags],
        ...(entry.bgColor?.trim() ? { backgroundColor: entry.bgColor.trim() } : {}),
        ...(entry.customData?.get(KEY_VAULT_KDBX_REPROMPT_ITEM)?.value?.trim() === 'true' ? { reprompt: true } : {}),
        ...(dateText(entry.times.creationTime) ? { created: dateText(entry.times.creationTime)! } : {}),
        ...(dateText(entry.times.lastModTime) ? { modified: dateText(entry.times.lastModTime)! } : {}),
        ...(entry.times.expires && dateText(entry.times.expiryTime) ? { expires: dateText(entry.times.expiryTime)! } : {}),
        historyCount: entry.history.length,
        attachments: [...entry.binaries.keys()],
        inRecycleBin,
      }
      entries.push(imported)
      if (entry.binaries.size > 0) pendingFiles.push({ entry: imported, binaries: entry.binaries as Map<string, KdbxBinaryValue> })
      const icon = entry.customIcon ? database.meta.customIcons.get(entry.customIcon.id) : undefined
      if (icon) pendingIcons.push({ entry: imported, data: icon.data })
    }
    for (const child of group.groups) visit(child, path, inRecycleBin)
  }

  visit(root, [], false)
  const at = new Date()
  for (const { entry, binaries } of pendingFiles) entry.attachmentFiles = await attachmentFiles(binaries, at)
  for (const { entry, data } of pendingIcons) {
    const bytes = new Uint8Array(data)
    // An icon that is too large, an SVG or not an image is left out; the item still imports.
    try { entry.customIcon = { ...await createCustomIcon(bytes), size: bytes.byteLength } } catch { /* left out */ }
  }
  const selectedName = sourceName?.split(/[\\/]/).pop()
  const historyMaxItems = keePassHistoryMaxItems(database.meta.historyMaxItems)
  const defaultUserName = database.meta.defaultUser?.trim()
  const description = database.meta.desc?.trim()
  const deletedObjectUuids = database.deletedObjects.flatMap((item) => item.uuid ? [item.uuid.id] : [])
  return {
    format: 'kdbx', databaseName: database.meta.name ?? '', ...(selectedName ? { sourceName: selectedName } : {}),
    ...(defaultUserName ? { defaultUserName } : {}), ...(description ? { description } : {}),
    ...(deletedObjectUuids.length ? { deletedObjectUuids } : {}), groups, entries,
    ...(historyMaxItems !== undefined ? { historyMaxItems } : {}),
  }
}
