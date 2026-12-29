// ---- Standing grants (unlocking = approval) and delivery history ----
//
// Why this lives in the PWA
//   Only the PWA can write the vault. The extension merely queues proposals ("the person ticked the box")
//   and delivery records; **only the path through this file stores them as settings in the encrypted
//   VaultDocument**. Because grants live inside the vault, while locked it cannot even be told whether
//   an app has a grant.
//
// **VaultEntry / CredentialField are not changed.** Service credentials need no schema extension
//   (host/port/user are not sensitive and stay in the app's settings; only the password comes from the
//   vault).
import type { VaultSettings } from '../../core/types'
import type { SpaceKind, VaultEntry } from '../vault/types'
import { SERVER_INSTALL_DEST_RE } from '../vault/serverInstallDest'
import { readInstallHostPins, type InstallHostPin } from './installHostPins'

/** A grant expires after 90 days without use, so unused grants disappear on their own. */
export const GRANT_IDLE_MS = 90 * 24 * 60 * 60 * 1000
export const MAX_DELIVERY_LOG = 500
// Keep one maximum-sized extension receipt batch in the encrypted vault even when its entries
// are older than the visible 500-item history window. This lets the PWA commit before acking.
export const MAX_STORED_DELIVERY_LOG = MAX_DELIVERY_LOG + 50
export const MAX_GRANTS = 100

export interface AppGrant {
  id: string
  appId: string
  appLabel: string
  entryId: string
  entrySpace?: SpaceKind
  installation?: { destination: string; valueDigest: string }
  /** Empty string means the whole entry. Applies only when it matches the broker's purpose. */
  purpose: string
  createdAt: string
  createdByDeviceId: string
  lastUsedAt: string | null
  /** A revocation is kept as a tombstone (not deleted). */
  revokedAt: string | null
  /** The executable at grant time. If it changes, automatic delivery stops and the person is asked. */
  binaryPath: string | null
  binarySha256: string | null
  identityUpdatedAt: string | null
}

export interface AppDeliveryLog {
  id: string
  at: string
  deviceId: string
  appId: string
  appLabel: string
  entryId: string
  entrySpace?: SpaceKind
  /** Full path for display. **Never put secret values here.** */
  entryPath: string
  /** true = delivered without confirmation, under a grant. */
  auto: boolean
  result: 'DELIVERED' | 'FAILED' | 'DENIED'
}

/** A proposal by which the extension only reports that the person ticked the box once. */
export interface AppGrantProposal {
  proposalId: string
  appId: string
  appLabel: string
  entryId: string
  entrySpace?: SpaceKind
  installation?: AppGrant['installation']
  purpose: string
  binaryPath: string | null
  binarySha256: string | null
  createdAt: string
}

export interface AppAccessState {
  grants: AppGrant[]
  logs: AppDeliveryLog[]
  installHostPins?: InstallHostPin[]
}

export interface AppAccessRecords {
  proposals: AppGrantProposal[]
  logs: AppDeliveryLog[]
}

export const EMPTY_APP_ACCESS: AppAccessState = { grants: [], logs: [] }

const APP_ID = /^[a-z0-9][a-z0-9-]{0,63}$/
const SHA256_HEX = /^[0-9a-f]{64}$/
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function isIso(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value))
}

function optionalIso(value: unknown): string | null {
  return isIso(value) ? value : null
}

function optionalText(value: unknown, max: number): string | null {
  return typeof value === 'string' && value.length > 0 && value.length <= max ? value : null
}

function parseInstallation(value: unknown): AppGrant['installation'] {
  if (!value || typeof value !== 'object') return undefined
  const { destination, valueDigest } = value as Record<string, unknown>
  if (typeof destination !== 'string' || !SERVER_INSTALL_DEST_RE.test(destination) ||
    typeof valueDigest !== 'string' || !SHA256_HEX.test(valueDigest)) return undefined
  return { destination, valueDigest }
}

export function parseAppGrant(value: unknown): AppGrant | null {
  if (!value || typeof value !== 'object') return null
  const item = value as Record<string, unknown>
  if (typeof item.id !== 'string' || !UUID.test(item.id)) return null
  if (typeof item.appId !== 'string' || !APP_ID.test(item.appId)) return null
  if (typeof item.entryId !== 'string' || item.entryId.length === 0 || item.entryId.length > 100) return null
  if (!isIso(item.createdAt)) return null
  const sha = optionalText(item.binarySha256, 64)
  const installation = parseInstallation(item.installation)
  if (item.purpose === 'server_secret_install' && !installation) return null
  return {
    id: item.id, appId: item.appId,
    appLabel: typeof item.appLabel === 'string' ? item.appLabel.slice(0, 80) : item.appId,
    entryId: item.entryId,
    ...(item.entrySpace === 'personal' || item.entrySpace === 'shared' ? { entrySpace: item.entrySpace } : {}),
    ...(item.purpose === 'server_secret_install' && installation ? { installation } : {}),
    purpose: typeof item.purpose === 'string' ? item.purpose.slice(0, 64) : '',
    createdAt: item.createdAt,
    createdByDeviceId: typeof item.createdByDeviceId === 'string' ? item.createdByDeviceId.slice(0, 100) : '',
    lastUsedAt: optionalIso(item.lastUsedAt), revokedAt: optionalIso(item.revokedAt),
    binaryPath: optionalText(item.binaryPath, 4096),
    binarySha256: sha && SHA256_HEX.test(sha) ? sha : null,
    identityUpdatedAt: optionalIso(item.identityUpdatedAt),
  }
}

export function parseDeliveryLog(value: unknown): AppDeliveryLog | null {
  if (!value || typeof value !== 'object') return null
  const item = value as Record<string, unknown>
  if (typeof item.id !== 'string' || !UUID.test(item.id) || !isIso(item.at)) return null
  if (typeof item.appId !== 'string' || !APP_ID.test(item.appId)) return null
  if (item.result !== 'DELIVERED' && item.result !== 'FAILED' && item.result !== 'DENIED') return null
  return {
    id: item.id, at: item.at,
    deviceId: typeof item.deviceId === 'string' ? item.deviceId.slice(0, 100) : '',
    appId: item.appId,
    appLabel: typeof item.appLabel === 'string' ? item.appLabel.slice(0, 80) : item.appId,
    entryId: typeof item.entryId === 'string' ? item.entryId.slice(0, 100) : '',
    ...(item.entrySpace === 'personal' || item.entrySpace === 'shared' ? { entrySpace: item.entrySpace } : {}),
    entryPath: typeof item.entryPath === 'string' ? item.entryPath.slice(0, 1000) : '',
    auto: item.auto === true, result: item.result,
  }
}

export function parseGrantProposal(value: unknown): AppGrantProposal | null {
  if (!value || typeof value !== 'object') return null
  const item = value as Record<string, unknown>
  if (typeof item.proposalId !== 'string' || !UUID.test(item.proposalId)) return null
  if (typeof item.appId !== 'string' || !APP_ID.test(item.appId)) return null
  if (typeof item.entryId !== 'string' || item.entryId.length === 0 || item.entryId.length > 100) return null
  if (item.entrySpace !== undefined && item.entrySpace !== 'personal' && item.entrySpace !== 'shared') return null
  if (!isIso(item.createdAt)) return null
  if (item.purpose === 'server_secret_install') return null
  const sha = optionalText(item.binarySha256, 64)
  return {
    proposalId: item.proposalId, appId: item.appId,
    appLabel: typeof item.appLabel === 'string' ? item.appLabel.slice(0, 80) : item.appId,
    entryId: item.entryId,
    ...(item.entrySpace ? { entrySpace: item.entrySpace } : {}),
    purpose: typeof item.purpose === 'string' ? item.purpose.slice(0, 64) : '',
    binaryPath: optionalText(item.binaryPath, 4096),
    binarySha256: sha && SHA256_HEX.test(sha) ? sha : null,
    createdAt: item.createdAt,
  }
}

/**
 * Read from the vault settings. Corrupt items are dropped (safer if only what could be read takes
 * effect).
 */
export function readAppAccess(settings: VaultSettings | undefined, space: SpaceKind = 'personal'): AppAccessState {
  const grants = Array.isArray(settings?.appGrants) ? settings.appGrants.map(parseAppGrant).filter((item): item is AppGrant => item !== null) : []
  const logs = Array.isArray(settings?.appDeliveryLog) ? settings.appDeliveryLog.map(parseDeliveryLog).filter((item): item is AppDeliveryLog => item !== null) : []
  const installHostPins = space === 'personal' ? readInstallHostPins(settings?.installHostPins) : []
  return { grants, logs, ...(installHostPins.length ? { installHostPins } : {}) }
}

export function appAccessSettings(state: AppAccessState): VaultSettings {
  return {
    appGrants: state.grants.map((grant) => ({ ...grant })),
    appDeliveryLog: state.logs.map((log) => ({ ...log })),
    ...(state.installHostPins?.length ? { installHostPins: state.installHostPins } : {}),
  }
}

export function mergeAppAccess(...states: AppAccessState[]): AppAccessState {
  const grants = new Map<string, AppGrant>()
  const logs = new Map<string, AppDeliveryLog>()
  const pins = new Map<string, InstallHostPin>()
  for (const state of states) {
    for (const grant of state.grants) grants.set(grant.id, grant)
    for (const log of state.logs) logs.set(log.id, log)
    for (const pin of state.installHostPins ?? []) pins.set(pin.id, pin)
  }
  return {
    grants: [...grants.values()], logs: [...logs.values()].sort((left, right) => right.at.localeCompare(left.at)),
    ...(pins.size ? { installHostPins: [...pins.values()] } : {}),
  }
}

/**
 * Grants and history are written to the document of the space that holds the referenced item.
 * A personal item's grant in a shared document would show other members of the organization what that
 * person allows apps to use. Items of unknown space fall back to **personal** (the narrower audience).
 */
export function splitAppAccessBySpace(entries: VaultEntry[], state: AppAccessState): Record<SpaceKind, AppAccessState> {
  const spaceOf = new Map(entries.map((entry) => [entry.id, entry.space]))
  const split: Record<SpaceKind, AppAccessState> = { shared: { grants: [], logs: [] }, personal: { grants: [], logs: [] } }
  for (const grant of state.grants) split[grant.entrySpace ?? spaceOf.get(grant.entryId) ?? 'personal'].grants.push(grant)
  for (const log of state.logs) split[log.entrySpace ?? spaceOf.get(log.entryId) ?? 'personal'].logs.push(log)
  if (state.installHostPins?.length) split.personal.installHostPins = state.installHostPins
  return split
}

export function grantIsLive(grant: AppGrant, now = Date.now()): boolean {
  if (grant.revokedAt) return false
  const touched = Date.parse(grant.lastUsedAt ?? grant.createdAt)
  return Number.isFinite(touched) && now - touched < GRANT_IDLE_MS
}

/** Only live grants go into the extension's unlock session. Revocation takes effect at the next sync. */
export function grantsForExtension(state: AppAccessState, now = Date.now()): AppGrant[] {
  return state.grants.filter((grant) => grant.purpose !== 'server_secret_install' && grantIsLive(grant, now)).slice(0, MAX_GRANTS)
}

/**
 * The list cut to MAX_GRANTS: grants that lapsed unused go first, then the oldest. Revoked ones are not preferred,
 * because a device that has not synced yet would bring back the live copy.
 */
function withinLimit(grants: AppGrant[], now: number): AppGrant[] {
  let extra = grants.length - MAX_GRANTS
  if (extra <= 0) return grants
  const kept = grants.filter((grant) => grant.revokedAt || grantIsLive(grant, now) || extra-- <= 0)
  return kept.slice(-MAX_GRANTS)
}

export function revokeAppGrant(state: AppAccessState, grantId: string, now = new Date().toISOString()): AppAccessState {
  return { ...state, grants: state.grants.map((grant) => grant.id === grantId && !grant.revokedAt ? { ...grant, revokedAt: now } : grant) }
}

/**
 * Fold proposals and history taken from the extension into the vault state.
 * - Proposals: if a live grant exists for the same (appId, entryId, purpose), **update its executable
 *   record**
 *   (this handles the single confirmation asked each time the app is rebuilt). Otherwise create one.
 * - History: appended as is. An `auto` record with `DELIVERED` advances the grant's `lastUsedAt`
 *   (the only input to the 90-day unused expiry, so no separate path is needed).
 * Proposals pointing to items not in the vault are discarded.
 */
export function applyExtensionRecords(
  state: AppAccessState,
  incoming: AppAccessRecords,
  options: { entries: VaultEntry[]; deviceId: string; now?: string; newId?: () => string },
): { state: AppAccessState; created: AppGrant[]; updated: AppGrant[]; logged: AppDeliveryLog[]; rejected: AppGrantProposal[] } {
  const now = options.now ?? new Date().toISOString()
  const newId = options.newId ?? (() => crypto.randomUUID())
  let grants = [...state.grants]
  const created: AppGrant[] = []
  const updated: AppGrant[] = []
  const rejected: AppGrantProposal[] = []

  for (const proposal of incoming.proposals) {
    const isInstall = proposal.purpose === 'server_secret_install'
    if ((isInstall && !proposal.installation) || !options.entries.some((entry) => entry.id === proposal.entryId &&
      (isInstall ? entry.kind !== 'group' : entry.kind === 'login') &&
      (!proposal.entrySpace || entry.space === proposal.entrySpace))) { rejected.push(proposal); continue }
    const sameItem = (grant: AppGrant) => grant.appId === proposal.appId && grant.entryId === proposal.entryId
      && grant.purpose === proposal.purpose && grant.installation?.destination === proposal.installation?.destination
    const scoped = grants.find(grant => sameItem(grant) && grant.entrySpace === proposal.entrySpace && grantIsLive(grant, Date.parse(now)))
    const legacy = proposal.entrySpace ? grants.filter(grant => sameItem(grant) && !grant.entrySpace && !grant.revokedAt) : []
    const existing = scoped ?? legacy[0]
    if (existing) {
      const next: AppGrant = { ...existing, appLabel: proposal.appLabel, binaryPath: proposal.binaryPath, binarySha256: proposal.binarySha256, identityUpdatedAt: now,
        ...(proposal.entrySpace ? { entrySpace: proposal.entrySpace } : {}),
        ...(!existing.entrySpace && proposal.entrySpace ? { createdAt: proposal.createdAt, createdByDeviceId: options.deviceId, lastUsedAt: null } : {}),
        ...(isInstall && proposal.installation ? { installation: proposal.installation } : {}) }
      grants = grants.flatMap(grant => grant.id === existing.id ? [next] : legacy.includes(grant) ? [] : [grant])
      updated.push(next)
      continue
    }
    const grant: AppGrant = {
      id: newId(), appId: proposal.appId, appLabel: proposal.appLabel, entryId: proposal.entryId, purpose: proposal.purpose,
      ...(proposal.entrySpace ? { entrySpace: proposal.entrySpace } : {}),
      ...(isInstall && proposal.installation ? { installation: proposal.installation } : {}),
      createdAt: proposal.createdAt, createdByDeviceId: options.deviceId, lastUsedAt: null, revokedAt: null,
      binaryPath: proposal.binaryPath, binarySha256: proposal.binarySha256, identityUpdatedAt: null,
    }
    grants = withinLimit([...grants, grant], Date.parse(now))
    created.push(grant)
  }

  const logged = incoming.logs.map((log) => ({ ...log, deviceId: log.deviceId || options.deviceId }))
  for (const log of logged) {
    if (!log.auto || log.result !== 'DELIVERED') continue
    // A clock running ahead must not postpone the 90-day lapse.
    const usedAt = log.at > now ? now : log.at
    grants = grants.map((grant) => grant.appId === log.appId && grant.entryId === log.entryId && grant.entrySpace === log.entrySpace && !grant.revokedAt
      && (grant.lastUsedAt === null || grant.lastUsedAt < usedAt) ? { ...grant, lastUsedAt: usedAt } : grant)
  }
  // Keep the newest 500 already persisted records plus every record in this bounded extension
  // batch. A queued receipt must remain in the encrypted result even if it is older than the
  // visible history window or has already appeared in a prior save whose ack failed.
  const existingWindow = [...state.logs].sort((left, right) => right.at.localeCompare(left.at)).slice(0, MAX_DELIVERY_LOG)
  const queued = new Map(logged.map((log) => [log.id, log]))
  const logs = [...existingWindow.filter((log) => !queued.has(log.id)), ...queued.values()]
    .sort((left, right) => right.at.localeCompare(left.at)).slice(0, MAX_STORED_DELIVERY_LOG)
  return { state: { ...state, grants, logs }, created, updated, logged, rejected }
}
