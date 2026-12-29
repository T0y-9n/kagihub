import type { VaultSession } from '../../storage/vaultPersistence'
import type { VaultSyncConfig } from '../../sync/vaultSync'
import { getFormatLocale, t, tKey } from '../../i18n/translate.ts'

/**
 * The facts printed on the emergency kit (1Password's Emergency Kit).
 *
 * Every field is a plain display string chosen here on purpose. The passphrase, the key file contents,
 * DEKs, envelopes, the sync device token and item values never enter this object: the sheet only ever
 * renders what this module returns, so this is the single gate for what reaches paper.
 */
export interface EmergencyKitFacts {
  createdOn: string
  deviceName: string
  role: string
  spaces: string[]
  /** Host (and port) of the sync server, or null when sync is not configured. */
  syncHost: string | null
  /** File name of the key file without its folder, or null when this device did not keep the name. */
  keyFileName: string | null
  windowsHello: boolean
}

export interface EmergencyKitSource {
  now: Date
  deviceName?: string
  session: VaultSession
  syncConfig?: VaultSyncConfig | null
  /** Only `name` is read. The key file value may be present and is deliberately ignored. */
  keyFile?: { name: string; value?: unknown } | null
  windowsHelloEnabled: boolean
}

const DEFAULT_DEVICE_NAME = tKey('この端末')
const DEVICE_NAME_LIMIT = 100
const ROLE_LABELS: Record<VaultSession['identity']['role'], string> = { owner: tKey('所有者'), manager: tKey('管理者'), member: tKey('メンバー') }

/** Normalizes a typed device name for the sheet: trimmed, at most 100 characters, "this device" when empty.
 * */
export function kitDeviceName(value: string | undefined): string {
  const trimmed = (value ?? '').trim()
  if (trimmed) return Array.from(trimmed).slice(0, DEVICE_NAME_LIMIT).join('')
  // The same words also stand inside sentences, so their translation starts in lower case.
  const fallback = t(DEFAULT_DEVICE_NAME)
  return fallback.charAt(0).toUpperCase() + fallback.slice(1)
}

/** Host and port only: user info, path, query and fragment of the sync URL are dropped. */
function syncHostOf(config: VaultSyncConfig | null | undefined): string | null {
  if (!config?.baseUrl) return null
  try { return new URL(config.baseUrl).host || null }
  catch { return null }
}

/** The last path segment only, so a folder such as the user's profile path is never printed. */
function keyFileNameOf(keyFile: { name: string } | null | undefined): string | null {
  if (!keyFile || typeof keyFile.name !== 'string') return null
  const base = keyFile.name.split(/[\\/]/u).filter(Boolean).at(-1)?.trim()
  return base ? base : null
}

/** Collects the facts that may be printed. Reads nothing secret from the session beyond the role. */
export function collectEmergencyKitFacts(source: EmergencyKitSource): EmergencyKitFacts {
  return {
    createdOn: new Intl.DateTimeFormat(getFormatLocale(), { dateStyle: 'long' }).format(source.now),
    deviceName: kitDeviceName(source.deviceName),
    role: t(ROLE_LABELS[source.session.identity.role] ?? tKey('メンバー')),
    spaces: [t('個人の金庫'), t('共有の金庫')],
    syncHost: syncHostOf(source.syncConfig),
    keyFileName: keyFileNameOf(source.keyFile),
    windowsHello: source.windowsHelloEnabled === true,
  }
}
