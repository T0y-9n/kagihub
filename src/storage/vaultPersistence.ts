import { deriveUseOnlyTrustKey } from '../core/useOnlyTrustRegistry'
import {
  copyEntrySearchTerms,
  laterDocumentMembers,
  laterEntryMembers,
  decryptVaultEnvelope,
  canonicalPassphrase,
  deriveUserKek,
  deriveUserKekForWrap,
  encryptVaultDocument,
  generateOrganizationManagementKey,
  generateSpaceDek,
  isLiveVaultWrappingKey,
  type VaultWrappingKey,
  readKeyFileSecret,
  unwrapSpaceKey,
  unwrapOrganizationManagementKey,
  managementWrapContext,
  userKdfForEnvelope,
  userWrapOf,
  wrapOrganizationManagementKey,
  wrapSpaceKey,
  type KdfParameters,
  type ChangeEvent,
  type VaultDocument,
  type VaultEnvelope,
  type VaultSettings,
  type VaultEntryVersion,
  type DeletedVaultEntry,
  type GeneratedPasswordHistoryItem,
  entryHistoryLimitSettings,
  keepNewestEntryVersions,
  readEntryHistoryLimit,
  trimEntryVersions,
  type EntryHistoryLimit,
  type VaultEntry as CoreVaultEntry,
  type WrappedSpaceKey,
  type DeviceTransferV1,
  type PairingKeyPair,
  createTombstone,
  validateDeviceTransfer,
} from '../core'
import { withRewrapTag } from '../core/rewrapTag'
import { derivePersonalRecoverySecret, personalRecoveryWrapContext, recoverySharedDestination } from '../core/staffDeviceRecovery'
import { openVaultRotationEnvelope } from '../core/vaultRotationEnvelope'
import { verifySyncRevision, withSyncRevision } from '../core/syncRevision'
import type { DeviceIdentity } from '../core/deviceIdentity'
import { finishDeviceSigningKeyRewrap, readBoundDeviceId } from '../core/deviceSigningKey'
import { isLiveKeyBuffer } from '../core/liveKey'
import type { EntryAttachment, SpaceKind, VaultEntry as ViewEntry } from '../features/vault/types'
import { normalizeSignInWith } from '../features/vault/signInWith'
import {
  ATTACHMENT_BLOBS_SETTING, attachmentBytes, attachmentPool, unionAttachmentPools, type AttachmentBlob,
} from '../features/vault/attachments'
import { appAccessSettings, mergeAppAccess, readAppAccess, splitAppAccessBySpace, type AppAccessState } from '../features/appGrants/appGrants'
import { createInstallClientKey, findInstallClientKey, installClientKeySettings, isCurrentInstallHostPin, readInstallClientKeys } from '../features/appGrants/installClientKeys'
import type { InstallHostPin } from '../features/appGrants/installHostPins'
import { appendGeneratedPasswordHistory, generatedPasswordHistoryFromSettings, generatedPasswordHistorySettings } from '../features/security/generatedPasswordHistory'
import { emailAliasBaseFromSettings, emailAliasBaseSettings } from '../features/security/usernameGenerator'
import { savedSearchesFromSettings, savedSearchesSettings, type SavedSearch } from '../features/vault/savedSearches'
import { mergeRecentUse, recentUseFromSettings, recentUseSettings, type RecentUseMap } from '../features/vault/recentUse'
import { activityFromDocuments, activityLogFromSettings, appendActivityLog, clearActivityLogSettings, pendingActivity, settleActivity, type ActivityRecord } from '../features/vault/activityLog'
import { itemTemplateSpaceSettings, mergeItemTemplateRecords, parseItemTemplateRecords, type ItemTemplateRecord } from '../features/vault/itemTemplates'
import { readSpaceProfile, spaceProfileFromImport, spaceProfileSettings, type SpaceProfile } from '../features/vault/spaceProfile'
import { tagColorsFromSettings, tagColorsSettings, type TagColors } from '../features/vault/tagColors'
import { clipboardClearFromSettings, clipboardClearSettings, type ClipboardClearSeconds } from '../features/security/clipboardClearDelay'
import { equivalentDomainSettings, equivalentDomainSettingsFromSettings, type EquivalentDomainSettings } from '../core/equivalentDomains'
import { emailBreachWatchFromSettings, emailBreachWatchSettings, type EmailBreachWatch } from '../features/security/emailBreaches'
import { deletedEntryKept, SHARED_TRASH_RETENTION, trashRetentionFromSettings, trashRetentionSettings, type TrashRetention } from '../features/vault/trashRetention'
import { indexedDbDeviceLocalStore } from './deviceLocalStore'
import {
  desktopSigningKeySettings, readDesktopSigningKey, readTrustedExtensionKeys, trustedExtensionKeysSettings,
} from '../features/browserExtension/trustedExtensionKeys'
import { createDesktopSigningKey, type StoredDesktopSigningKey } from '../../extension/desktop-trust.js'
import { commitEntryEnvelopes, countStoredVaultRecords, indexedDbEncryptedVaultStore, LocalVaultWriteConflict } from './encryptedVaultStore'
import { t } from '../i18n/translate'

export interface SpaceSession {
  dek: Uint8Array
  envelope: VaultEnvelope
  revision: number
}

export interface VaultSession {
  identity: VaultIdentity
  shared: SpaceSession
  personal: SpaceSession
  useOnlyTrustKey?: Uint8Array
}

export interface VaultIdentity {
  organizationId: string
  userId: string
  ownerUserId: string
  role: 'owner' | 'manager' | 'member'
  spaceIds: Record<SpaceKind, string>
}

export interface LocalVaultUnlockTarget {
  vaultId: string
  userId: string
}

/** This device has no vault to open, as opposed to a wrong passphrase or key file. */
export class LocalVaultMissingError extends Error {}

export class UserKekMismatchError extends Error {
  constructor(message = 'Vault could not be decrypted or was modified') {
    super(message)
    this.name = 'UserKekMismatchError'
  }
}

/** Every vault names itself. Earlier releases gave all vaults the same ids, so those vaults keep theirs in their metadata. */
function newVaultIdentity(): VaultIdentity {
  const userId = crypto.randomUUID()
  return {
    organizationId: crypto.randomUUID(), userId, ownerUserId: userId, role: 'owner',
    spaceIds: { shared: crypto.randomUUID(), personal: crypto.randomUUID() },
  }
}

/** **Public** identity used to record who wrote. It contains no secrets at all. */
type DocumentAuthor = Pick<DeviceIdentity, 'deviceId' | 'deviceName'>

/**
 * The shared device ID from before the migration. **No longer used as the author of new records.**
 *
 * Every device claimed this one ID, so **there was no way to tell later which device had written**.
 * Revocation could not stop just one device either: it was all or nothing
 * (see UnlockAttestationV1, device identity).
 *
 * **Past records are not rewritten.** Changing the record of who did something after the fact is the thing
 * to avoid most from an audit point of view. Existing items carry over `previous.updatedByDeviceId`, and
 * readers keep this value as a reserved one meaning "**written before the migration**".
 *
 * It is also the default when `documentFor` is called without an author. **Recording "author unknown" is
 * more correct than making up the ID of a device that does not exist.** In production, authors are stamped
 * only by `prepareSpace`, which passes the device ID the signing key is bound to (with no key yet, this value
 * stays and means "author unknown").
 */
const PRE_MIGRATION_DEVICE_ID = 'pwa-local'
const LOCAL_DEVICE_NAME = /* i18n-data */ 'この端末'
const UNATTRIBUTED_AUTHOR: DocumentAuthor = { deviceId: PRE_MIGRATION_DEVICE_ID, deviceName: LOCAL_DEVICE_NAME }
function snapshotEntryVersion(entry: CoreVaultEntry): VaultEntryVersion {
  const { lastUsedAt: _lastUsedAt, siteRotation: _siteRotation, ...snapshot } = structuredClone(entry)
  return {
    id: crypto.randomUUID(), entryId: entry.id, revision: entry.revision,
    updatedAt: entry.updatedAt, updatedByDeviceId: entry.updatedByDeviceId, snapshot,
  }
}

/** A password that belonged to another item, to be recorded in the history of `entryId`. */
export interface PasswordVersionRequest {
  entryId: string
  password: string
  updatedAt: string
}

/** The item as it was before this save, but holding the given password: one more page of its history. */
function passwordVersionOf(entry: CoreVaultEntry, request: PasswordVersionRequest): VaultEntryVersion {
  const version = snapshotEntryVersion(entry)
  const fields = version.snapshot.fields
  const index = fields.findIndex((field) => field.purpose === 'password')
  if (index >= 0) fields[index] = { ...fields[index]!, value: request.password }
  else fields.push({ id: crypto.randomUUID(), label: /* i18n-data */ 'パスワード', purpose: 'password', value: request.password, sensitive: true, autofill: true })
  version.updatedAt = request.updatedAt
  version.snapshot.updatedAt = request.updatedAt
  return version
}

/**
 * Versions of live items, without duplicates. Like KeePass, the space's limit is applied to the items
 * that gained a version in this save (`savedEntryIds`); other items keep what they have until the
 * person trims them, so lowering the limit never drops history behind their back.
 */
function keepEntryVersions(
  versions: VaultEntryVersion[], activeEntryIds: Set<string>, limit: EntryHistoryLimit, savedEntryIds: ReadonlySet<string>,
): VaultEntryVersion[] {
  const unique = new Map<string, VaultEntryVersion>()
  for (const version of versions) {
    if (!activeEntryIds.has(version.entryId) || version.snapshot.id !== version.entryId) continue
    const identity = JSON.stringify([version.entryId, version.revision, version.updatedAt, version.updatedByDeviceId, version.snapshot])
    if (!unique.has(identity)) unique.set(identity, version)
  }
  return keepNewestEntryVersions([...unique.values()], (entryId) => savedEntryIds.has(entryId) ? limit : null)
}

/** How many kept versions exceed the space's limit (what "trim now" would remove). */
export function entryVersionsOverLimit(document: VaultDocument): number {
  const versions = document.entryVersions ?? []
  return versions.length - trimEntryVersions(versions, readEntryHistoryLimit(document.settings)).length
}

/** Trim every item, archived ones included, to the space's limit; live items and settings stay as they are. */
export function documentWithTrimmedEntryHistory(document: VaultDocument, at: string): { document: VaultDocument; removed: number } {
  const versions = document.entryVersions ?? []
  const kept = trimEntryVersions(versions, readEntryHistoryLimit(document.settings))
  const removed = versions.length - kept.length
  if (removed === 0) return { document, removed }
  const settings = structuredClone(document.settings)
  // File content only the dropped versions referred to goes with them.
  const pool = keptAttachmentPool(attachmentPool(document.settings), document.entries, kept, document.deletedEntries ?? [])
  if (pool.length) settings[ATTACHMENT_BLOBS_SETTING] = pool
  else delete settings[ATTACHMENT_BLOBS_SETTING]
  return { document: { ...document, entryVersions: kept, settings, updatedAt: at }, removed }
}

/** `retention` is the personal choice (trashRetention.ts) or the shared space's fixed 30 days. */
function keptDeletedEntries(entries: DeletedVaultEntry[], activeEntryIds: Set<string>, now: string, retention: TrashRetention): DeletedVaultEntry[] {
  return entries.filter((entry) => !activeEntryIds.has(entry.entryId) && deletedEntryKept(entry.deletedAt, retention, now))
}

function entryPath(entries: Map<string, CoreVaultEntry>, entry: CoreVaultEntry): string {
  const titles: string[] = []
  const seen = new Set<string>()
  let current: CoreVaultEntry | undefined = entry
  while (current && !seen.has(current.id)) {
    seen.add(current.id); titles.unshift(current.title)
    current = current.parentId ? entries.get(current.parentId) : undefined
  }
  return titles.join(' / ')
}

/**
 * Reads the device doing this save from **the ID the signing key is bound to**.
 *
 * The point is not to create a new `crypto.randomUUID()` here. The device ID is held by the registry
 * (XServer), and `prepareDeviceSigner` binds the signing key to that ID (`current.id` of `listOwnDevices`).
 * **The revocation list and the `deviceId` in unlock attestations refer to the same ID.** If the records
 * alone used another UUID, it would look like a device ID but **appear in no revocation list or
 * attestation**, and we would be back to the `pwa-local` problem of not being able to tell which device
 * wrote.
 *
 * A device with no signing key yet (before unlocking and preparing the signer) gets `null`. In that case
 * **record the author as unknown**; do not make up the ID of a device that does not exist.
 */
async function installationAuthor(): Promise<DocumentAuthor> {
  const deviceId = await readBoundDeviceId(indexedDbDeviceLocalStore)
  return deviceId === null ? UNATTRIBUTED_AUTHOR : { deviceId, deviceName: LOCAL_DEVICE_NAME }
}

/**
 * Stops a save that was overtaken by a lock, **right before writing**.
 *
 * `state.dek` is the same array as `session[space].dek`. Locking (`applyVaultLock` → `clearVaultSession`)
 * zero-fills that array in place, so if a lock happens while the save is awaiting (decryption, reading the
 * author, JSON comparison), **this reference turns into 32 zero bytes.** `encryptVaultDocument` only checks
 * the length (`assert32ByteKey`), so it encrypts even with all zeros, and the result is written to storage
 * with the revision advanced by 1. Then
 *
 *   - that envelope **can be decrypted from public inputs alone** (the key is known to be all zeros)
 *   - the real DEK does not open it, so **to the user the vault is broken** (double key, so no recovery)
 *
 * A save is one sequence with awaits, and a lock can cut in partway. So "it was unlocked when we started" is
 * not grounds for writing: **check that the key is alive right before using it.**
 *
 * There is not a single await between the call and the point where `crypto.subtle.importKey` copies the key
 * bytes (the first half of `encryptVaultDocument` is synchronous, and `importAesKey` copies the bytes
 * synchronously before returning its promise). **This check is only meaningful because there is no such
 * gap.**
 */
function requireUnlockedSpaceKey(dek: Uint8Array): void {
  if (!isLiveKeyBuffer(dek)) throw new Error(t('金庫が施錠されたため、保存を中止しました。'))
}

function entryContent(entry: CoreVaultEntry): Record<string, unknown> {
  return {
    archived: entry.archived, auditIgnore: entry.auditIgnore, travelSafe: entry.travelSafe, reprompt: entry.reprompt, fillOnly: entry.fillOnly,
    categoryKey: entry.categoryKey, referenceCategoryId: entry.referenceCategoryId,
    ...copyEntrySearchTerms(entry),
    parentId: entry.parentId, kind: entry.kind, title: entry.title, icon: entry.icon, customIcon: entry.customIcon, color: entry.color, templateId: entry.templateId,
    passwordChangedAt: entry.passwordChangedAt, passwordMaxAgeDays: entry.passwordMaxAgeDays, expiresAt: entry.expiresAt, description: entry.description,
    environment: entry.environment, ownerLabel: entry.ownerLabel, urls: entry.urls, idpOrigins: entry.idpOrigins, fields: entry.fields,
    siteRotation: entry.siteRotation, relatedIds: entry.relatedIds, signInWith: entry.signInWith, browserFill: entry.browserFill ? { mode: entry.browserFill.mode } : undefined,
    autoTypeRules: entry.autoTypeRules, tags: entry.tags, favorite: entry.favorite,
    attachments: entry.attachments?.length ? entry.attachments : undefined,
  }
}

function copyAttachments(attachments: readonly EntryAttachment[] | undefined): { attachments?: EntryAttachment[] } {
  return attachments?.length ? { attachments: attachments.map((attachment) => ({ ...attachment })) } : {}
}

function copyRelatedIds(value: unknown): { relatedIds?: string[] } {
  if (!Array.isArray(value)) return {}
  const relatedIds = [...new Set(value.filter((id): id is string => typeof id === 'string' && id.trim().length > 0))]
  return relatedIds.length ? { relatedIds } : {}
}

function toCoreEntry(entry: ViewEntry, previous: CoreVaultEntry | undefined, now: string, author: DocumentAuthor): CoreVaultEntry {
  const retainedUrls = entry.urlRules ?? previous?.urls
  const firstUrl = retainedUrls?.[0]
  const urls = entry.url ? [{ ...(firstUrl ?? { id: crypto.randomUUID(), mode: 'exact' as const }), url: entry.url },
    ...(retainedUrls?.slice(1).map((url) => ({ ...url })) ?? [])] : []
  const autoTypeRules = entry.autoTypeRules ?? previous?.autoTypeRules
  const lastUsedAt = entry.lastUsedAt ?? previous?.lastUsedAt
  const candidate: CoreVaultEntry = {
    ...laterEntryMembers(previous),
    ...(entry.kind === 'group' && entry.categoryKey ? { categoryKey: entry.categoryKey } : {}),
    ...(entry.kind === 'login' && entry.referenceCategoryId ? { referenceCategoryId: entry.referenceCategoryId } : {}),
    ...copyEntrySearchTerms(entry, previous),
    id: entry.id, parentId: entry.parentId, kind: entry.kind, title: entry.title,
    ...(entry.templateId ? { templateId: entry.templateId } : {}),
    ...(entry.archived === undefined ? {} : { archived: entry.archived }),
    ...(entry.auditIgnore ? { auditIgnore: { kinds: [...entry.auditIgnore.kinds], at: entry.auditIgnore.at } } : {}),
    ...(entry.kind === 'group' && entry.travelSafe === true ? { travelSafe: true } : {}),
    ...(entry.kind !== 'group' && entry.reprompt === true ? { reprompt: true } : {}),
    ...(entry.kind !== 'group' && entry.space === 'shared' && entry.fillOnly === true ? { fillOnly: true } : {}),
    ...(entry.icon ? { icon: entry.icon } : {}),
    ...(entry.kind !== 'group' && typeof entry.color === 'string' && entry.color ? { color: entry.color } : {}),
    ...(entry.kind !== 'group' && entry.customIcon ? { customIcon: entry.customIcon } : {}),
    ...(entry.passwordChangedAt ? { passwordChangedAt: entry.passwordChangedAt } : {}),
    ...(entry.passwordMaxAgeDays !== undefined ? { passwordMaxAgeDays: entry.passwordMaxAgeDays } : {}),
    ...(entry.expiresAt ? { expiresAt: entry.expiresAt } : {}),
    ...copyRelatedIds(entry.relatedIds),
    ...(normalizeSignInWith(entry.signInWith) ? { signInWith: normalizeSignInWith(entry.signInWith)! } : {}),
    ...(entry.kind === 'login' && entry.browserFill ? { browserFill: { mode: entry.browserFill.mode } } : {}),
    description: entry.description || undefined, environment: entry.environment, ownerLabel: entry.ownerLabel || undefined,
    urls,
    ...(entry.idpOrigins ? { idpOrigins: [...entry.idpOrigins] } : previous?.idpOrigins ? { idpOrigins: [...previous.idpOrigins] } : {}),
    ...(entry.space === 'personal' && entry.siteRotation ? { siteRotation: { ...entry.siteRotation } } : {}),
    fields: entry.fields.map((field) => ({ ...field })),
    ...(autoTypeRules ? { autoTypeRules: autoTypeRules.map((rule) => ({ ...rule })) } : {}),
    ...(entry.kind === 'group' ? {} : copyAttachments(entry.attachments)),
    tags: [...entry.tags], favorite: entry.favorite,
    ...(lastUsedAt === undefined ? {} : { lastUsedAt }),
    createdAt: previous?.createdAt ?? now, updatedAt: previous?.updatedAt ?? now,
    // Existing items keep the ID of the device that wrote them before. **Never rewrite past authors.**
    updatedByDeviceId: previous?.updatedByDeviceId ?? author.deviceId, revision: previous?.revision ?? 1,
  }
  if (!previous || JSON.stringify(entryContent(previous)) === JSON.stringify(entryContent(candidate))) return candidate
  return { ...candidate, updatedAt: now, updatedByDeviceId: author.deviceId, revision: previous.revision + 1 }
}

/** Map an encrypted historical core entry back into the active UI representation. */
export function restoreEntryView(current: ViewEntry, snapshot: VaultEntryVersion['snapshot']): ViewEntry {
  if (current.siteRotation) throw new Error(t('サイトの変更を確定または取り消してから履歴を復元してください。'))
  const { urls, createdAt: _createdAt, updatedByDeviceId: _updatedByDeviceId, revision: _revision, ...content } = structuredClone(snapshot)
  return {
    ...current,
    ...content,
    categoryKey: snapshot.categoryKey,
    referenceCategoryId: snapshot.referenceCategoryId,
    icon: snapshot.icon,
    color: typeof snapshot.color === 'string' && snapshot.color ? snapshot.color : undefined,
    // Restoring an older version never takes the protection away; the mark is removed in the editor only.
    reprompt: snapshot.kind !== 'group' && (snapshot.reprompt === true || current.reprompt === true) ? true : undefined,
    customIcon: snapshot.customIcon,
    passwordChangedAt: snapshot.passwordChangedAt,
    passwordMaxAgeDays: snapshot.passwordMaxAgeDays,
    expiresAt: snapshot.expiresAt,
    // Who may see the values is a setting of the item now, not part of an older version.
    fillOnly: current.fillOnly,
    relatedIds: copyRelatedIds(snapshot.relatedIds).relatedIds,
    signInWith: normalizeSignInWith(snapshot.signInWith),
    browserFill: snapshot.browserFill ? { mode: snapshot.browserFill.mode } : undefined,
    description: snapshot.description ?? '',
    ownerLabel: snapshot.ownerLabel ?? '',
    url: urls[0]?.url ?? '',
    urlRules: urls.map((rule) => ({ ...rule })),
    fields: snapshot.fields.map((field) => ({ ...field })),
    idpOrigins: [...(snapshot.idpOrigins ?? [])],
    autoTypeRules: (snapshot.autoTypeRules ?? []).map((rule) => ({ ...rule })),
    // A version without files restores to no files (the current list must not survive the restore).
    attachments: copyAttachments(snapshot.attachments).attachments,
    lastUsedAt: current.lastUsedAt,
    ...(current.siteRotation ? { siteRotation: structuredClone(current.siteRotation) } : { siteRotation: undefined }),
    space: current.space,
  }
}

export function viewEntriesFromDocument(document: VaultDocument, space: SpaceKind): ViewEntry[] {
  // An item whose folder record is gone is shown at the top level: no folder view would list it, and
  // saving it (a passkey saves on every use) would be refused because its folder is not in the vault.
  const ids = new Set(document.entries.map((entry) => entry.id))
  return document.entries.map((entry) => ({
    ...(entry.categoryKey ? { categoryKey: entry.categoryKey } : {}),
    ...(entry.referenceCategoryId ? { referenceCategoryId: entry.referenceCategoryId } : {}),
    ...copyEntrySearchTerms(entry),
    id: entry.id, parentId: entry.parentId !== null && ids.has(entry.parentId) ? entry.parentId : null, kind: entry.kind, title: entry.title,
    ...(entry.templateId ? { templateId: entry.templateId } : {}),
    ...(entry.archived === undefined ? {} : { archived: entry.archived }),
    ...(entry.auditIgnore ? { auditIgnore: { kinds: [...entry.auditIgnore.kinds], at: entry.auditIgnore.at } } : {}),
    ...(entry.kind === 'group' && entry.travelSafe === true ? { travelSafe: true } : {}),
    ...(entry.kind !== 'group' && entry.reprompt === true ? { reprompt: true } : {}),
    ...(entry.kind !== 'group' && space === 'shared' && entry.fillOnly === true ? { fillOnly: true } : {}),
    ...(entry.icon ? { icon: entry.icon } : {}),
    ...(entry.kind !== 'group' && typeof entry.color === 'string' && entry.color ? { color: entry.color } : {}),
    ...(entry.kind !== 'group' && entry.customIcon ? { customIcon: entry.customIcon } : {}),
    ...(entry.passwordChangedAt ? { passwordChangedAt: entry.passwordChangedAt } : {}),
    ...(entry.passwordMaxAgeDays !== undefined ? { passwordMaxAgeDays: entry.passwordMaxAgeDays } : {}),
    ...(entry.expiresAt ? { expiresAt: entry.expiresAt } : {}),
    ...copyRelatedIds(entry.relatedIds),
    ...(normalizeSignInWith(entry.signInWith) ? { signInWith: normalizeSignInWith(entry.signInWith)! } : {}),
    ...(entry.browserFill ? { browserFill: { mode: entry.browserFill.mode } } : {}),
    description: entry.description ?? '', environment: entry.environment ?? 'other', ownerLabel: entry.ownerLabel ?? '',
    url: entry.urls[0]?.url ?? '', urlRules: entry.urls.map((rule) => ({ ...rule })), fields: entry.fields.map((field) => ({ ...field })),
    ...(entry.idpOrigins ? { idpOrigins: [...entry.idpOrigins] } : {}),
    ...(entry.autoTypeRules ? { autoTypeRules: entry.autoTypeRules.map((rule) => ({ ...rule })) } : {}), tags: [...entry.tags],
    ...copyAttachments(entry.attachments),
    ...(entry.lastUsedAt ? { lastUsedAt: entry.lastUsedAt } : {}),
    ...(space === 'personal' && entry.siteRotation ? { siteRotation: { ...entry.siteRotation } } : {}),
    favorite: entry.favorite, createdAt: entry.createdAt, updatedAt: entry.updatedAt, space,
  }))
}

/**
 * Builds the document to save.
 *
 * `author` is **the device doing this save**, stamped on change history, deletion records and updated items.
 * Without it the author is "unknown" (`UNATTRIBUTED_AUTHOR`). The production save path (`prepareSpace`)
 * always passes the identity of the actual installation, so the default never enters production records.
 */
export function documentFor(
  space: SpaceKind,
  entries: ViewEntry[],
  spaceId: string,
  previous?: VaultDocument,
  settings?: VaultSettings,
  author: DocumentAuthor = UNATTRIBUTED_AUTHOR,
  externalHistoryEntries: readonly ViewEntry[] = [],
  /** Passwords of items merged into an existing item, kept as older versions of it (duplicate merge). */
  passwordVersions: readonly PasswordVersionRequest[] = [],
): VaultDocument {
  const now = new Date().toISOString()
  const viewEntries = entries.filter((entry) => entry.space === space)
  const allEntryIds = new Set(entries.map((entry) => entry.id))
  const previousEntries = new Map(previous?.entries.map((entry) => [entry.id, entry]) ?? [])
  const nextEntries = viewEntries.map((entry) => toCoreEntry(entry, previousEntries.get(entry.id), now, author))
  const activeIds = new Set(nextEntries.map((entry) => entry.id))
  const tombstones = new Map(previous?.tombstones.map((item) => [item.entryId, { ...item }]) ?? [])
  const changes = previous?.changes.map((event) => ({ ...event })) ?? []
  const entryVersions = previous?.entryVersions?.map((version) => structuredClone(version)) ?? []
  const deletedEntries = previous?.deletedEntries?.map((entry) => structuredClone(entry)) ?? []
  const newChanges: ChangeEvent[] = []
  const versionedIds = new Set<string>()
  const event = (entryId: string, type: ChangeEvent['type']) => newChanges.push({
    id: crypto.randomUUID(), entryId, type, at: now, deviceId: author.deviceId, deviceName: author.deviceName,
  })

  for (const historical of externalHistoryEntries) {
    if (historical.space !== space || !activeIds.has(historical.id)) continue
    const current = previousEntries.get(historical.id) ?? nextEntries.find((entry) => entry.id === historical.id)
    if (!current) continue
    const snapshot = toCoreEntry(historical, undefined, historical.updatedAt || now, {
      deviceId: 'keepass-file', deviceName: t('KeePass ファイル'),
    })
    snapshot.createdAt = historical.createdAt ?? current.createdAt
    snapshot.updatedAt = historical.updatedAt || now
    snapshot.updatedByDeviceId = 'keepass-file'
    snapshot.revision = current.revision
    if (JSON.stringify(entryContent(snapshot)) !== JSON.stringify(entryContent(current))) entryVersions.push(snapshotEntryVersion(snapshot))
  }

  for (const entry of nextEntries) {
    const before = previousEntries.get(entry.id)
    const restored = tombstones.delete(entry.id)
    if (!before) event(entry.id, restored ? 'restore' : 'create')
    else if (entry.revision !== before.revision) {
      entryVersions.push(snapshotEntryVersion(before))
      versionedIds.add(entry.id)
      const onlyMoved = entry.parentId !== before.parentId && JSON.stringify({ ...entryContent(entry), parentId: before.parentId }) ===
        JSON.stringify(entryContent(before))
      event(entry.id, onlyMoved ? 'move' : 'update')
    }
  }
  for (const request of passwordVersions) {
    const before = previousEntries.get(request.entryId)
    if (!before || !activeIds.has(request.entryId)) continue
    entryVersions.push(passwordVersionOf(before, request))
    // The item gained a version in this save, so the space's history limit applies to it too.
    versionedIds.add(request.entryId)
  }
  for (const entry of previous?.entries ?? []) {
    if (activeIds.has(entry.id)) continue
    tombstones.set(entry.id, createTombstone(entry, now, author.deviceId))
    event(entry.id, 'delete')
    if (!allEntryIds.has(entry.id)) {
      let root = entry
      while (root.parentId && previousEntries.has(root.parentId) && !activeIds.has(root.parentId)) root = previousEntries.get(root.parentId)!
      deletedEntries.push({ entryId: entry.id, rootEntryId: root.id, deletedAt: now,
        originalPath: entryPath(previousEntries, entry), snapshot: structuredClone(entry) })
    }
  }

  const changed = newChanges.length > 0
  const nextSettings = { ...structuredClone(previous?.settings ?? {}), ...structuredClone(settings ?? {}) }
  const activeVersions = keepEntryVersions(entryVersions, activeIds, readEntryHistoryLimit(nextSettings), versionedIds)
  // The personal trash follows the choice stored in this same document; the shared trash keeps 30 days.
  const retention = space === 'personal' ? trashRetentionFromSettings(nextSettings) : SHARED_TRASH_RETENTION
  const recoverableDeleted = keptDeletedEntries(deletedEntries, activeIds, now, retention)
  // File content: what this space already held plus what the caller offers (new files, or the other
  // space's pool when an entry moves), kept only while an item or a kept version refers to it.
  const pool = keptAttachmentPool(unionAttachmentPools(attachmentPool(previous?.settings), attachmentPool(settings)), nextEntries, activeVersions, recoverableDeleted)
  if (pool.length) nextSettings[ATTACHMENT_BLOBS_SETTING] = pool
  else delete nextSettings[ATTACHMENT_BLOBS_SETTING]
  return {
    ...laterDocumentMembers(previous),
    schemaVersion: 1, vaultId: previous?.vaultId ?? crypto.randomUUID(), spaceId,
    name: previous?.name ?? (space === 'shared' ? t('共有保管庫') : t('個人保管庫')),
    createdAt: previous?.createdAt ?? now, updatedAt: changed ? now : (previous?.updatedAt ?? now),
    entries: nextEntries, tombstones: [...tombstones.values()], changes: [...changes, ...newChanges],
    ...(activeVersions.length || previous?.entryVersions ? { entryVersions: activeVersions } : {}),
    ...(recoverableDeleted.length || previous?.deletedEntries ? { deletedEntries: recoverableDeleted } : {}),
    ...(previous?.staffRecovery ? { staffRecovery: previous.staffRecovery } : {}),
    // For settings, overwrite only the keys passed in, so that a save without appGrants / appDeliveryLog
    // (editing an item, for example) does not erase grants or history that are already there.
    settings: nextSettings,
  }
}

/** Restore the requested deletion batches together; entries whose parents are missing return at the top level. */
export function restoreDeletedEntries(document: VaultDocument, entryId: string | readonly string[], space: SpaceKind): ViewEntry[] {
  const requested = typeof entryId === 'string' ? [entryId] : entryId
  const deleted = document.deletedEntries ?? []
  const byId = new Map(deleted.map((entry) => [entry.entryId, entry]))
  const roots = new Set(requested.map((id) => {
    const entry = byId.get(id)
    if (!entry) throw new Error(t('削除した項目を確認できません。開き直してください。'))
    return entry.rootEntryId
  }))
  const batch = deleted.filter((entry) => roots.has(entry.rootEntryId))
  const restoringIds = new Set(batch.map((entry) => entry.entryId))
  const existingIds = new Set(document.entries.map((entry) => entry.id))
  const restored = batch.map((entry) => ({ ...entry.snapshot,
    parentId: entry.snapshot.parentId && (existingIds.has(entry.snapshot.parentId) || restoringIds.has(entry.snapshot.parentId))
      ? entry.snapshot.parentId : null }))
  return viewEntriesFromDocument({ ...document, entries: [...document.entries, ...restored] }, space)
}

/** Content (files and item icons) referred to by a current item or a kept version; everything else is let go. */
function keptAttachmentPool(pool: AttachmentBlob[], entries: readonly CoreVaultEntry[], versions: readonly VaultEntryVersion[], deleted: readonly DeletedVaultEntry[] = []): AttachmentBlob[] {
  const referenced = new Set<string>()
  const refer = (entry: Pick<CoreVaultEntry, 'attachments' | 'customIcon'>) => {
    for (const attachment of entry.attachments ?? []) referenced.add(attachment.sha256)
    // Item icons live in the same pool (see customIcons.ts).
    if (entry.customIcon) referenced.add(entry.customIcon)
  }
  for (const entry of entries) refer(entry)
  for (const version of versions) refer(version.snapshot)
  for (const entry of deleted) refer(entry.snapshot)
  return pool.filter((blob) => referenced.has(blob.id))
}

async function createSpace(space: SpaceKind, identity: VaultIdentity, userKek: Uint8Array, omk: Uint8Array, kdf: KdfParameters): Promise<SpaceSession> {
  const dek = generateSpaceDek()
  // There are no items and no previous document, so no field gets an author. The identity is not read here
  // so that creating a new vault does not depend on whether that storage is available.
  const document = documentFor(space, [], identity.spaceIds[space])
  const wrapped = await wrapSpaceKey(dek, userKek, 'user', identity.userId, document.vaultId)
  const managementWrapped = await wrapSpaceKey(dek, omk, 'organization-management', identity.organizationId, document.vaultId)
  const envelope = await encryptVaultDocument(document, dek, [wrapped, managementWrapped], kdf)
  return { dek, envelope, revision: 1 }
}

/** `incomplete`: something is stored, but not a whole vault. It is not `none`: making a new vault would erase it.
 * Rejects when the storage cannot be read, which is not `none` either. */
export async function readStoredVaultState(): Promise<'none' | 'incomplete' | 'ready'> {
  const metadata = await indexedDbEncryptedVaultStore.getMetadata()
  if (!metadata) {
    const stored = await countStoredVaultRecords()
    return stored.envelopes === 0 && stored.metadata === 0 ? 'none' : 'incomplete'
  }
  const [shared, personal] = await Promise.all([
    indexedDbEncryptedVaultStore.get(metadata.spaceIds.shared), indexedDbEncryptedVaultStore.get(metadata.spaceIds.personal),
  ])
  return shared && personal ? 'ready' : 'incomplete'
}

export async function readLocalVaultUnlockTarget(): Promise<LocalVaultUnlockTarget | null> {
  const metadata = await indexedDbEncryptedVaultStore.getMetadata()
  if (!metadata) return null
  const shared = await indexedDbEncryptedVaultStore.get(metadata.spaceIds.shared)
  return shared ? { vaultId: shared.envelope.vaultId, userId: metadata.userId } : null
}

export async function createLocalVault(passphrase: string, keyFileValue: unknown): Promise<VaultSession> {
  const secret = await readKeyFileSecret(keyFileValue)
  const derived = await deriveUserKek(canonicalPassphrase(passphrase), secret)
  const omk = generateOrganizationManagementKey()
  const identity = newVaultIdentity()
  try {
    const wrappedManagementKey = await wrapOrganizationManagementKey(omk, derived.key, identity.userId, identity.organizationId)
    const [shared, personal] = await Promise.all([
      createSpace('shared', identity, derived.key, omk, derived.kdf),
      createSpace('personal', identity, derived.key, omk, derived.kdf),
    ])
    const savedAt = new Date().toISOString()
    // One transaction: a failed attempt must not leave records that no later vault id would overwrite.
    await indexedDbEncryptedVaultStore.replaceAll([
      { spaceId: identity.spaceIds.shared, revision: shared.revision, envelope: shared.envelope, savedAt },
      { spaceId: identity.spaceIds.personal, revision: personal.revision, envelope: personal.envelope, savedAt },
    ], { id: 'organization', ...identity, wrappedManagementKey, savedAt })
    return { identity, shared, personal, useOnlyTrustKey: await deriveUseOnlyTrustKey(identity.organizationId, omk) }
  } finally { secret.fill(0); derived.key.fill(0); omk.fill(0) }
}

/** Owner-only recovery path foundation. The returned OMK must be cleared by its caller. */
export async function unlockLocalManagementKey(passphrase: string, keyFileValue: unknown): Promise<Uint8Array> {
  const metadata = await indexedDbEncryptedVaultStore.getMetadata()
  if (!metadata || metadata.role !== 'owner' || !metadata.wrappedManagementKey) throw new Error(t('会社管理鍵が見つかりません。'))
  const sharedRecord = await indexedDbEncryptedVaultStore.get(metadata.spaceIds.shared)
  if (!sharedRecord) throw new Error(t('会社管理鍵が見つかりません。'))
  const secret = await readKeyFileSecret(keyFileValue)
  const userKek = await deriveUserKekForWrap(
    passphrase,
    secret,
    metadata.wrappedManagementKey.kdf ?? userKdfForEnvelope(sharedRecord.envelope, metadata.userId),
    metadata.wrappedManagementKey,
    managementWrapContext(metadata.organizationId),
  )
  try {
    return await unwrapOrganizationManagementKey(metadata.wrappedManagementKey, userKek, metadata.organizationId)
  } finally { secret.fill(0); userKek.fill(0) }
}

async function unlockSpaceRecord(
  space: SpaceKind,
  identity: VaultIdentity,
  userKek: VaultWrappingKey,
  record: { revision: number; envelope: VaultEnvelope },
  transferred = false,
): Promise<{ session: SpaceSession; entries: ViewEntry[] }> {
  const wrapped = record.envelope.wrappedKeys.find((key) => key.recipientType === 'user' && key.recipientId === identity.userId)
  if (!wrapped) throw new Error(t('この利用者の鍵が見つかりません。'))
  let dek: Uint8Array
  try {
    dek = await unwrapSpaceKey(wrapped, userKek, record.envelope.vaultId)
  } catch {
    if (!transferred) throw new UserKekMismatchError()
    throw new Error(t('{value}領域の利用者鍵を復号できません。元の金庫と同じ金庫パスフレーズ・key ファイルか確認してください。', { value: space === 'shared' ? t('共有') : t('個人') }))
  }
  try {
    const document = await decryptVaultEnvelope(record.envelope, dek)
    return { session: { dek, envelope: record.envelope, revision: record.revision }, entries: viewEntriesFromDocument(document, space) }
  } catch {
    dek.fill(0)
    if (!transferred) throw new Error('Vault could not be decrypted or was modified')
    throw new Error(t('{value}領域の暗号文を検証できません。元の端末で同期してから、新しい端末追加QRを発行してください。', { value: space === 'shared' ? t('共有') : t('個人') }))
  }
}

async function unlockSpace(space: SpaceKind, identity: VaultIdentity, userKek: VaultWrappingKey): Promise<{ session: SpaceSession; entries: ViewEntry[] }> {
  const record = await indexedDbEncryptedVaultStore.get(identity.spaceIds[space])
  if (!record) throw new Error(t('金庫が見つかりません。'))
  return unlockSpaceRecord(space, identity, userKek, record)
}

async function attachOwnerTrustKey(
  session: VaultSession, wrappedManagementKey: WrappedSpaceKey | undefined, userKek: VaultWrappingKey,
): Promise<void> {
  if (session.identity.role !== 'owner' || !wrappedManagementKey) return
  const { organizationId } = session.identity
  let omk: Uint8Array | undefined
  try {
    omk = await unwrapOrganizationManagementKey(wrappedManagementKey, userKek, organizationId)
    session.useOnlyTrustKey = await deriveUseOnlyTrustKey(organizationId, omk)
  } catch {
    // The spaces can be opened even when the company management wrap needs recovery.
  } finally {
    omk?.fill(0)
  }
}

export async function unlockLocalVaultWithUserKek(userKek: VaultWrappingKey): Promise<{ session: VaultSession; entries: ViewEntry[] }> {
  if (!isLiveVaultWrappingKey(userKek)) throw new Error(t('利用者の鍵が正しくありません。'))
  const metadata = await indexedDbEncryptedVaultStore.getMetadata()
  if (!metadata) throw new Error(t('利用者情報が見つかりません。'))
  const identity: VaultIdentity = {
    organizationId: metadata.organizationId, userId: metadata.userId, ownerUserId: metadata.ownerUserId,
    role: metadata.role, spaceIds: { ...metadata.spaceIds },
  }
  let shared: Awaited<ReturnType<typeof unlockSpace>> | undefined
  let personal: Awaited<ReturnType<typeof unlockSpace>> | undefined
  try {
    shared = await unlockSpace('shared', identity, userKek)
    personal = await unlockSpace('personal', identity, userKek)
    const session: VaultSession = { identity, shared: shared.session, personal: personal.session }
    await attachOwnerTrustKey(session, metadata.wrappedManagementKey, userKek)
    await finishDeviceSigningKeyRewrap(indexedDbDeviceLocalStore, personal.session.dek).catch(() => undefined)
    return { session, entries: [...shared.entries, ...personal.entries] }
  } catch (error) {
    shared?.session.dek.fill(0)
    personal?.session.dek.fill(0)
    throw error
  }
}

export async function deriveVerifiedLocalUserKek(
  passphrase: string,
  keyFileValue: unknown,
): Promise<{ userKek: Uint8Array; target: LocalVaultUnlockTarget }> {
  const metadata = await indexedDbEncryptedVaultStore.getMetadata()
  if (!metadata) throw new LocalVaultMissingError(t('利用者情報が見つかりません。'))
  const sharedRecord = await indexedDbEncryptedVaultStore.get(metadata.spaceIds.shared)
  if (!sharedRecord) throw new LocalVaultMissingError(t('金庫が見つかりません。'))
  const identity: VaultIdentity = {
    organizationId: metadata.organizationId, userId: metadata.userId, ownerUserId: metadata.ownerUserId,
    role: metadata.role, spaceIds: { ...metadata.spaceIds },
  }
  const secret = await readKeyFileSecret(keyFileValue)
  let userKek: Uint8Array | undefined
  try {
    userKek = await deriveUserKekForWrap(passphrase, secret, userKdfForEnvelope(sharedRecord.envelope, metadata.userId),
    userWrapOf(sharedRecord.envelope, metadata.userId), sharedRecord.envelope.vaultId)
    const verified = await unlockSpaceRecord('shared', identity, userKek, sharedRecord)
    verified.session.dek.fill(0)
    return { userKek, target: { vaultId: sharedRecord.envelope.vaultId, userId: identity.userId } }
  } catch (error) {
    userKek?.fill(0)
    throw error
  } finally {
    secret.fill(0)
  }
}

export async function unlockLocalVault(passphrase: string, keyFileValue: unknown): Promise<{ session: VaultSession; entries: ViewEntry[] }> {
  const metadata = await indexedDbEncryptedVaultStore.getMetadata()
  if (!metadata) throw new Error(t('利用者情報が見つかりません。'))
  const sharedRecord = await indexedDbEncryptedVaultStore.get(metadata.spaceIds.shared)
  if (!sharedRecord) throw new Error(t('金庫が見つかりません。'))
  const secret = await readKeyFileSecret(keyFileValue)
  const userKek = await deriveUserKekForWrap(passphrase, secret, userKdfForEnvelope(sharedRecord.envelope, metadata.userId),
    userWrapOf(sharedRecord.envelope, metadata.userId), sharedRecord.envelope.vaultId)
  try {
    return await unlockLocalVaultWithUserKek(userKek)
  } finally { secret.fill(0); userKek.fill(0) }
}

/**
 * Authenticates both transferred Spaces entirely in memory. No envelope, metadata, token, or ACK is written here.
 * This must succeed before installPairedDeviceTransfer is allowed to replace the local encrypted store.
 */
export async function unlockPairedDeviceTransfer(
  transfer: DeviceTransferV1,
  passphrase: string,
  keyFileValue: unknown,
  recoveryRecipient?: PairingKeyPair,
): Promise<{ session: VaultSession; entries: ViewEntry[] }> {
  validateDeviceTransfer(transfer, true)
  if (Date.parse(transfer.expiresAt) <= Date.now()) throw new Error(t('端末追加の有効期限が切れています。'))
  const existing = await indexedDbEncryptedVaultStore.getMetadata()
  if (existing && (existing.organizationId !== transfer.organizationId || existing.userId !== transfer.userId)) {
    throw new Error(t('この端末には別の利用者の金庫があります。上書きせず停止しました。'))
  }
  const identity: VaultIdentity = {
    organizationId: transfer.organizationId,
    userId: transfer.userId,
    ownerUserId: transfer.ownerUserId,
    role: transfer.role,
    spaceIds: { shared: transfer.spaces.shared.spaceId, personal: transfer.spaces.personal.spaceId },
  }
  const secret = await readKeyFileSecret(keyFileValue)
  let userKek: Uint8Array | undefined
  let shared: Awaited<ReturnType<typeof unlockSpaceRecord>> | undefined
  let personal: Awaited<ReturnType<typeof unlockSpaceRecord>> | undefined
  try {
    const credentialEnvelope = transfer.recoveryPersonal || transfer.recoverySharedKey
      ? transfer.spaces.personal.envelope : transfer.spaces.shared.envelope
    const kdf = transfer.recoveryPersonal?.credentialWrap.kdf ??
      userKdfForEnvelope(transfer.recoverySharedKey ? transfer.spaces.personal.envelope : transfer.spaces.shared.envelope, transfer.userId)
    userKek = await deriveUserKekForWrap(
      passphrase,
      secret,
      kdf,
      transfer.recoveryPersonal?.credentialWrap ?? userWrapOf(credentialEnvelope, transfer.userId),
      credentialEnvelope.vaultId,
    )
    let personalRecord = transfer.spaces.personal
    if (transfer.recoveryPersonal) {
      const { envelope, revision } = personalRecord
      const { credentialWrap, nextKeyWrap } = transfer.recoveryPersonal
      let oldDek: Uint8Array | undefined
      let recoverySecret: Uint8Array | undefined
      let dek: Uint8Array | undefined
      try {
        oldDek = await unwrapSpaceKey(credentialWrap, userKek, envelope.vaultId)
        recoverySecret = await derivePersonalRecoverySecret(oldDek, envelope, transfer.userId)
        dek = await unwrapSpaceKey(nextKeyWrap, recoverySecret, personalRecoveryWrapContext(transfer))
        if (!await verifySyncRevision(dek, envelope, revision)) throw new Error(t('復旧する個人金庫の版が一致しません。'))
        const userWrap = await withRewrapTag(dek, envelope, {
          ...await wrapSpaceKey(dek, userKek, 'user', transfer.userId, envelope.vaultId),
          generation: (credentialWrap.generation ?? 0) + 1, kdf,
        })
        personalRecord = { ...personalRecord, envelope: await withSyncRevision(dek, {
          ...envelope, wrappedKeys: [...envelope.wrappedKeys, userWrap],
        }, revision) }
      } catch {
        throw new Error(t('個人領域の利用者鍵を復号できません。元の金庫と同じ金庫パスフレーズ・key ファイルか確認してください。'))
      } finally {
        oldDek?.fill(0)
        recoverySecret?.fill(0)
        dek?.fill(0)
      }
    }
    personal = await unlockSpaceRecord('personal', identity, userKek, personalRecord, true)
    let sharedRecord = transfer.spaces.shared
    if (transfer.recoverySharedKey) {
      if (!recoveryRecipient) throw new Error(t('復旧用の暗号交換鍵が見つかりません。'))
      const { envelope, revision } = sharedRecord
      const dek = await openVaultRotationEnvelope(transfer.recoverySharedKey, recoverySharedDestination(transfer), recoveryRecipient)
      try {
        if (!await verifySyncRevision(dek, envelope, revision)) throw new Error(t('復旧用の共有金庫を確認できませんでした。'))
        const userWrap = await withRewrapTag(dek, envelope, {
          ...await wrapSpaceKey(dek, userKek, 'user', transfer.userId, envelope.vaultId), generation: 1, kdf,
        })
        const wrappedKeys = envelope.wrappedKeys.filter((wrap) => wrap.recipientType !== 'user' || wrap.recipientId !== transfer.userId)
        sharedRecord = { ...sharedRecord, envelope: await withSyncRevision(dek, { ...envelope, wrappedKeys: [...wrappedKeys, userWrap] }, revision) }
      } finally {
        dek.fill(0)
      }
    }
    shared = await unlockSpaceRecord('shared', identity, userKek, sharedRecord, true)
    const session: VaultSession = { identity, shared: shared.session, personal: personal.session }
    await attachOwnerTrustKey(session, transfer.wrappedManagementKey, userKek)
    return { session, entries: [...shared.entries, ...personal.entries] }
  } catch (error) {
    shared?.session.dek.fill(0)
    personal?.session.dek.fill(0)
    throw error
  } finally {
    secret.fill(0)
    userKek?.fill(0)
  }
}

async function prepareSpace(
  space: SpaceKind, entries: ViewEntry[], state: SpaceSession, identity: VaultIdentity, settings?: VaultSettings, parentId?: string | null,
  decrypted?: VaultDocument, externalHistoryEntries: readonly ViewEntry[] = [], passwordVersions: readonly PasswordVersionRequest[] = [],
  /** Called with the document about to be written (the activity log is added here, before the no-change check). */
  finish?: (previous: VaultDocument, document: VaultDocument) => VaultDocument,
): Promise<SpaceSession> {
  const previousDocument = decrypted ?? await decryptVaultEnvelope(state.envelope, state.dek)
  if (parentId != null && (!previousDocument.entries.some(entry => entry.id === parentId)
    || !entries.some(entry => entry.id === parentId && entry.space === space))) {
    throw new Error(t('保存先が変更されました。'))
  }
  // **The only place where authors are stamped in production.** Only here is the actual installation's
  // identity passed.
  const written = documentFor(space, entries, identity.spaceIds[space], previousDocument, settings, await installationAuthor(), externalHistoryEntries, passwordVersions)
  const document = finish ? finish(previousDocument, written) : written
  if (JSON.stringify(document) === JSON.stringify(previousDocument)) return state
  const wrapped: WrappedSpaceKey[] = state.envelope.wrappedKeys.map((key) => ({ ...key }))
  // Do not add any await below this point. A wait between the check and encryption makes the check
  // meaningless.
  requireUnlockedSpaceKey(state.dek)
  const envelope = await encryptVaultDocument(document, state.dek, wrapped, state.envelope.kdf, state.envelope.formatVersion)
  const revision = state.revision + 1
  return { ...state, envelope, revision }
}
const spaces = ['shared', 'personal'] as const

async function commitPreparedSpaces(session: VaultSession, next: VaultSession, signal?: AbortSignal): Promise<VaultSession> {
  await commitEntryEnvelopes(spaces.map(space => {
    const spaceId = session.identity.spaceIds[space]
    const { revision, envelope } = session[space]
    return {
      expected: { spaceId, revision, envelope },
      replacement: next[space] === session[space] ? undefined : {
        spaceId, revision: next[space].revision, envelope: next[space].envelope, savedAt: new Date().toISOString(),
      },
    }
  }), undefined, { signal })
  return next
}

/**
 * Activity rows for one save of both spaces: what is waiting (copies, unlock, export ...) and the item
 * changes the save makes in each space. An import row stands for its items, so their create rows are not
 * added one by one. Rows carry no value (see features/vault/activityLog.ts).
 */
export function activityForSave(
  previous: Record<SpaceKind, VaultDocument>, next: Record<SpaceKind, VaultDocument>, waiting: readonly ActivityRecord[], at: string,
): ActivityRecord[] {
  const imported = waiting.some(record => record.kind === 'import')
  const derived = spaces.flatMap(space => activityFromDocuments(space, previous[space], next[space], at))
    .filter(record => !(imported && record.kind === 'create'))
  return [...waiting, ...derived]
}

let savesInFlight = 0

/** True while a save is between reading the session and committing; a background flush waits for it. */
export function isLocalSaveInFlight(): boolean {
  return savesInFlight > 0
}

async function tracked<T>(work: () => Promise<T>): Promise<T> {
  savesInFlight += 1
  try { return await work() } finally { savesInFlight -= 1 }
}

function saveSpaces(
  entries: ViewEntry[], session: VaultSession, settings: Partial<Record<SpaceKind, VaultSettings>>, entry?: ViewEntry, signal?: AbortSignal,
  addedBlobs: readonly AttachmentBlob[] = [], externalHistoryEntries: readonly ViewEntry[] = [], passwordVersions: readonly PasswordVersionRequest[] = [],
): Promise<VaultSession> {
  return tracked(async () => {
    const documents = await Promise.all(spaces.map((space) => decryptVaultEnvelope(session[space].envelope, session[space].dek)))
    const prepare = (space: SpaceKind, index: number, finish: (previous: VaultDocument, document: VaultDocument) => VaultDocument) => {
      // Each space is offered the other space's content so a file follows an item moved between them;
      // documentFor keeps only content an item or kept version of this space refers to.
      const offered = unionAttachmentPools(attachmentPool(settings[space]), addedBlobs, attachmentPool(documents[1 - index]!.settings))
      const spaceSettings = offered.length ? { ...settings[space], [ATTACHMENT_BLOBS_SETTING]: offered } : settings[space]
      return prepareSpace(space, entries, session[space], session.identity, spaceSettings,
        space === entry?.space ? entry.parentId : undefined, documents[index], externalHistoryEntries, passwordVersions, finish)
    }
    // The shared space is prepared first so its item changes can be written into the personal log of the same save.
    const waiting = pendingActivity()
    let sharedNext: VaultDocument = documents[0]!
    const shared = await prepare('shared', 0, (_previous, document) => { sharedNext = document; return document })
    const personal = await prepare('personal', 1, (previous, document) => {
      const at = new Date().toISOString()
      const records = activityForSave({ shared: documents[0]!, personal: previous }, { shared: sharedNext, personal: document }, waiting, at)
      if (!records.length) return document
      return { ...document, settings: { ...document.settings, ...appendActivityLog(document.settings, records) } }
    })
    const saved = await commitPreparedSpaces(session, { ...session, shared, personal }, signal)
    settleActivity(waiting.map(record => record.id))
    return saved
  })
}

/**
 * Confirm the selected parent in the same document checked by the encrypted store.
 * `addedBlobs` carries the content of files newly attached to `entry` (see attachments.ts).
 */
export function saveLocalEntry(entries: ViewEntry[], session: VaultSession, entry: ViewEntry, addedBlobs: readonly AttachmentBlob[] = []): Promise<VaultSession> {
  return saveSpaces(entries, session, {}, entry, undefined, addedBlobs)
}

/** Saves one KeePass sync result and the unchosen KeePass-side values in the same encrypted commit. */
export function saveLocalKeePassSync(
  entries: ViewEntry[], session: VaultSession, incomingHistoryEntries: readonly ViewEntry[], addedBlobs: readonly AttachmentBlob[] = [],
): Promise<VaultSession> {
  return saveSpaces(entries, session, {}, undefined, undefined, addedBlobs, incomingHistoryEntries)
}

/** Decrypt one attached file of an item in the selected space (only when the person asks to save it). */
export async function readLocalAttachment(space: SpaceKind, attachment: EntryAttachment, session: VaultSession): Promise<Uint8Array> {
  const document = await decryptVaultEnvelope(session[space].envelope, session[space].dek)
  return attachmentBytes(attachmentPool(document.settings), attachment)
}

/** Bytes of file content the space holds now (items and kept versions), for the room check. */
export async function readLocalAttachmentPool(space: SpaceKind, session: VaultSession): Promise<AttachmentBlob[]> {
  const document = await decryptVaultEnvelope(session[space].envelope, session[space].dek)
  return attachmentPool(document.settings)
}

/** Read history only from the selected space's decrypted encrypted-vault document. */
export async function readLocalEntryHistory(space: SpaceKind, entryId: string, session: VaultSession): Promise<VaultEntryVersion[]> {
  const document = await decryptVaultEnvelope(session[space].envelope, session[space].dek)
  if (!document.entries.some((entry) => entry.id === entryId)) return []
  return (document.entryVersions ?? []).filter((version) => version.entryId === entryId)
    .sort((left, right) => right.revision - left.revision || right.updatedAt.localeCompare(left.updatedAt))
}

export async function readLocalRecentlyDeleted(space: SpaceKind, session: VaultSession): Promise<DeletedVaultEntry[]> {
  const document = await decryptVaultEnvelope(session[space].envelope, session[space].dek)
  return (document.deletedEntries ?? []).filter((entry) => entry.entryId === entry.rootEntryId)
    .sort((left, right) => right.deletedAt.localeCompare(left.deletedAt))
}

/** Read user-defined item templates only from the selected encrypted space. */
export async function readLocalItemTemplateRecords(space: SpaceKind, session: VaultSession): Promise<ItemTemplateRecord[]> {
  const document = await decryptVaultEnvelope(session[space].envelope, session[space].dek)
  return parseItemTemplateRecords(document.settings)
}

/** Save template definitions in one encrypted space without changing the other space's settings. */
export async function saveLocalItemTemplateRecords(
  entries: ViewEntry[], session: VaultSession, space: SpaceKind, records: readonly ItemTemplateRecord[],
): Promise<VaultSession> {
  const current = await decryptVaultEnvelope(session[space].envelope, session[space].dek)
  return saveSpaces(entries, session, itemTemplateSpaceSettings(space, mergeItemTemplateRecords(current.settings, records)))
}

export async function restoreLocalDeletedEntry(space: SpaceKind, entryId: string | readonly string[], session: VaultSession): Promise<{ session: VaultSession; entries: ViewEntry[] }> {
  const documents = await Promise.all(spaces.map((kind) => decryptVaultEnvelope(session[kind].envelope, session[kind].dek)))
  const target = space === 'shared' ? documents[0] : documents[1]
  const restored = restoreDeletedEntries(target, entryId, space)
  const entries = [...viewEntriesFromDocument(documents[0], 'shared'), ...viewEntriesFromDocument(documents[1], 'personal')]
    .filter((entry) => entry.space !== space).concat(restored)
  return { session: await saveLocalVault(entries, session), entries }
}

export function purgeLocalDeletedEntry(space: SpaceKind, entryId: string, session: VaultSession): Promise<VaultSession> {
  return tracked(() => purgeDeletedEntry(space, entryId, session))
}

async function purgeDeletedEntry(space: SpaceKind, entryId: string, session: VaultSession): Promise<VaultSession> {
  const state = session[space]
  const previous = await decryptVaultEnvelope(state.envelope, state.dek)
  const selected = previous.deletedEntries?.find((entry) => entry.entryId === entryId)
  if (!selected) return session
  const deletedEntries = (previous.deletedEntries ?? []).filter((entry) => entry.rootEntryId !== selected.rootEntryId)
  const settings = structuredClone(previous.settings)
  const pool = keptAttachmentPool(attachmentPool(previous.settings), previous.entries, previous.entryVersions ?? [], deletedEntries)
  if (pool.length) settings[ATTACHMENT_BLOBS_SETTING] = pool
  else delete settings[ATTACHMENT_BLOBS_SETTING]
  const document = { ...previous, deletedEntries, settings, updatedAt: new Date().toISOString() }
  const wrapped: WrappedSpaceKey[] = state.envelope.wrappedKeys.map((key) => ({ ...key }))
  requireUnlockedSpaceKey(state.dek)
  const envelope = await encryptVaultDocument(document, state.dek, wrapped, state.envelope.kdf, state.envelope.formatVersion)
  return commitPreparedSpaces(session, { ...session, [space]: { ...state, envelope, revision: state.revision + 1 } })
}

/** Read the default user name and description of one encrypted space. */
export async function readLocalSpaceProfile(space: SpaceKind, session: VaultSession): Promise<SpaceProfile> {
  const document = await decryptVaultEnvelope(session[space].envelope, session[space].dek)
  return readSpaceProfile(document.settings)
}

/** Save one space's default user name and description without touching the other space's settings. */
export function saveLocalSpaceProfile(entries: ViewEntry[], session: VaultSession, space: SpaceKind, profile: SpaceProfile): Promise<VaultSession> {
  return saveSpaces(entries, session, { [space]: spaceProfileSettings(profile) })
}

/**
 * Save a KeePass import (entries and file content) and, in the same save, fill the target space's
 * profile from the file's Meta — only fields that are empty in the space (spaceProfileFromImport).
 */
export async function saveLocalImport(
  entries: ViewEntry[], session: VaultSession, addedBlobs: readonly AttachmentBlob[],
  imported?: { space: SpaceKind; profile: Partial<SpaceProfile> },
): Promise<VaultSession> {
  if (!imported) return saveSpaces(entries, session, {}, undefined, undefined, addedBlobs)
  const current = readSpaceProfile((await decryptVaultEnvelope(session[imported.space].envelope, session[imported.space].dek)).settings)
  const next = spaceProfileFromImport(current, imported.profile)
  const settings = next.defaultUserName === current.defaultUserName && next.description === current.description
    ? {} : { [imported.space]: spaceProfileSettings(next) }
  return saveSpaces(entries, session, settings, undefined, undefined, addedBlobs)
}

/** Read generated values only from the current user's encrypted personal document. */
export async function readLocalGeneratedPasswordHistory(session: VaultSession, now = new Date()): Promise<GeneratedPasswordHistoryItem[]> {
  const document = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  return generatedPasswordHistoryFromSettings(document.settings, now)
}

/** Record a generated value in the personal document even when its related item belongs to the shared space. */
export async function recordLocalGeneratedPassword(
  entries: ViewEntry[],
  session: VaultSession,
  value: string,
  context: { entryTitle?: string; entryUrl?: string },
  now = new Date(),
): Promise<{ session: VaultSession; history: GeneratedPasswordHistoryItem[] }> {
  const document = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  const item: GeneratedPasswordHistoryItem = {
    id: crypto.randomUUID(), value, generatedAt: now.toISOString(),
    ...(context.entryTitle?.trim() ? { entryTitle: context.entryTitle.trim() } : {}),
    ...(context.entryUrl?.trim() ? { entryUrl: context.entryUrl.trim() } : {}),
  }
  const history = appendGeneratedPasswordHistory(document.settings, item, now)
  const saved = await saveLocalVault(entries, session, undefined, generatedPasswordHistorySettings(history))
  return { session: saved, history }
}

export async function removeLocalGeneratedPasswordHistory(
  entries: ViewEntry[], session: VaultSession, id: string, now = new Date(),
): Promise<{ session: VaultSession; history: GeneratedPasswordHistoryItem[] }> {
  const history = (await readLocalGeneratedPasswordHistory(session, now)).filter((item) => item.id !== id)
  const saved = await saveLocalVault(entries, session, undefined, generatedPasswordHistorySettings(history))
  return { session: saved, history }
}

/** Read the saved searches from the current user's encrypted personal document only. */
export async function readLocalSavedSearches(session: VaultSession): Promise<SavedSearch[]> {
  const document = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  return savedSearchesFromSettings(document.settings)
}

/** Replace the saved-search list in the personal document; shared items stay searchable but the list is private. */
export async function saveLocalSavedSearches(
  entries: ViewEntry[], session: VaultSession, list: readonly SavedSearch[],
): Promise<{ session: VaultSession; searches: SavedSearch[] }> {
  const saved = await saveLocalVault(entries, session, undefined, savedSearchesSettings(savedSearchesFromSettings(savedSearchesSettings(list))))
  return { session: saved, searches: await readLocalSavedSearches(saved) }
}

/** Read the recent-use map from the current user's encrypted personal document only. */
export async function readLocalRecentUse(session: VaultSession): Promise<Map<string, string>> {
  const document = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  return recentUseFromSettings(document.settings)
}

/**
 * Write the uses recorded in memory into the personal document, merged with what it already holds
 * (the later instant of each item wins). Items in the shared space are recorded here too, so other
 * members never see when this person used them.
 */
export async function recordLocalEntryUses(
  entries: ViewEntry[], session: VaultSession, uses: RecentUseMap,
): Promise<{ session: VaultSession; recentUse: Map<string, string> }> {
  const recentUse = mergeRecentUse(await readLocalRecentUse(session), uses)
  const saved = await saveLocalVault(entries, session, undefined, recentUseSettings(recentUse))
  return { session: saved, recentUse }
}

/** The activity log, newest first, from the current user's encrypted personal document only. */
export async function readLocalActivityLog(session: VaultSession): Promise<ActivityRecord[]> {
  const document = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  return activityLogFromSettings(document.settings)
}

/** Empty the activity log (the caller asks the person first; the rows cannot come back). */
export function clearLocalActivityLog(entries: ViewEntry[], session: VaultSession, now: string = new Date().toISOString()): Promise<VaultSession> {
  return saveLocalVault(entries, session, undefined, clearActivityLogSettings(now))
}

/**
 * Write the waiting activity rows with no other change. Returns null when nothing waits or another save
 * is under way (that save writes them, or the caller tries again later).
 */
export async function flushLocalActivity(entries: ViewEntry[], session: VaultSession): Promise<VaultSession | null> {
  if (!pendingActivity().length || isLocalSaveInFlight()) return null
  return saveLocalVault(entries, session)
}

/** The tag colors of both spaces, kept in the current user's encrypted personal document. */
export async function readLocalTagColors(session: VaultSession): Promise<TagColors> {
  const document = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  return tagColorsFromSettings(document.settings)
}

/** Replace every tag color in the personal document; the shared document is not written for a color. */
export async function saveLocalTagColors(
  entries: ViewEntry[], session: VaultSession, colors: TagColors,
): Promise<{ session: VaultSession; colors: TagColors }> {
  const saved = await saveLocalVault(entries, session, undefined, tagColorsSettings(colors))
  return { session: saved, colors: await readLocalTagColors(saved) }
}

/** The personal trash retention (only the personal space's trash follows it). */
export async function readLocalTrashRetention(session: VaultSession): Promise<TrashRetention> {
  const document = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  return trashRetentionFromSettings(document.settings)
}

/**
 * Store a new personal trash retention. The same save drops personal deleted items that are now
 * outside it, so the caller asks the person first when the setting gets shorter.
 */
export function saveLocalTrashRetention(entries: ViewEntry[], session: VaultSession, retention: TrashRetention): Promise<VaultSession> {
  return saveLocalVault(entries, session, undefined, trashRetentionSettings(retention))
}

/** How long a copied secret stays on the clipboard (clipboardClearDelay.ts), from the personal settings. */
export async function readLocalClipboardClearSeconds(session: VaultSession): Promise<ClipboardClearSeconds> {
  const document = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  return clipboardClearFromSettings(document.settings)
}

/** Store the clipboard clear delay in the encrypted personal settings (never in localStorage). */
export function saveLocalClipboardClearSeconds(entries: ViewEntry[], session: VaultSession, choice: ClipboardClearSeconds): Promise<VaultSession> {
  return saveLocalVault(entries, session, undefined, clipboardClearSettings(choice))
}

/** The equivalent domain choices (bundled groups switched off, the person's own groups) from the personal settings. */
export async function readLocalEquivalentDomains(session: VaultSession): Promise<EquivalentDomainSettings> {
  const document = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  return equivalentDomainSettingsFromSettings(document.settings)
}

/** Store the equivalent domain choices in the encrypted personal settings (never in localStorage). */
export function saveLocalEquivalentDomains(entries: ViewEntry[], session: VaultSession, value: EquivalentDomainSettings): Promise<VaultSession> {
  return saveLocalVault(entries, session, undefined, equivalentDomainSettings(value))
}

export async function readLocalTrustedExtensionKeys(session: VaultSession, installationId: string) {
  const document = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  return readTrustedExtensionKeys(document.settings, installationId)
}

export async function readLocalDesktopSigningKey(session: VaultSession, installationId: string): Promise<StoredDesktopSigningKey | null> {
  const document = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  return readDesktopSigningKey(document.settings, installationId)
}

/** Creates this installation's signing key when the first extension connects, and keeps it from then on. */
export function ensureLocalDesktopSigningKey(
  session: VaultSession, installationId: string, signal: AbortSignal,
): Promise<{ session: VaultSession; key: StoredDesktopSigningKey }> {
  return tracked(async () => {
    const state = session.personal
    const current = await decryptVaultEnvelope(state.envelope, state.dek)
    const existing = readDesktopSigningKey(current.settings, installationId)
    if (existing) return { session, key: existing }
    const key = await createDesktopSigningKey()
    const document = {
      ...current, updatedAt: new Date().toISOString(),
      settings: { ...current.settings, ...desktopSigningKeySettings(installationId, key) },
    }
    signal.throwIfAborted()
    requireUnlockedSpaceKey(state.dek)
    const envelope = await encryptVaultDocument(document, state.dek, state.envelope.wrappedKeys, state.envelope.kdf, state.envelope.formatVersion)
    const saved = await commitPreparedSpaces(session, { ...session, personal: { ...state, envelope, revision: state.revision + 1 } }, signal)
    return { session: saved, key }
  })
}

export function rememberLocalTrustedExtensionKey(
  session: VaultSession, installationId: string, id: string, fingerprint: string, signal: AbortSignal,
): Promise<VaultSession> {
  return tracked(async () => {
    const state = session.personal
    const current = await decryptVaultEnvelope(state.envelope, state.dek)
    const trusted = readTrustedExtensionKeys(current.settings, installationId)
    if (Object.hasOwn(trusted, id)) return session
    const document = {
      ...current, updatedAt: new Date().toISOString(),
      settings: { ...current.settings, ...trustedExtensionKeysSettings(installationId, { ...trusted, [id]: fingerprint }) },
    }
    signal.throwIfAborted()
    requireUnlockedSpaceKey(state.dek)
    const envelope = await encryptVaultDocument(document, state.dek, state.envelope.wrappedKeys, state.envelope.kdf, state.envelope.formatVersion)
    return commitPreparedSpaces(session, { ...session, personal: { ...state, envelope, revision: state.revision + 1 } }, signal)
  })
}

/** Opens the dedicated key only for the caller handling the approved installation. */
export async function readLocalInstallClientKey(session: VaultSession, pin: InstallHostPin) {
  const state = session.personal
  requireUnlockedSpaceKey(state.dek)
  const document = await decryptVaultEnvelope(state.envelope, state.dek)
  requireUnlockedSpaceKey(state.dek)
  return findInstallClientKey(document.settings, pin)
}

/** Creates the key in the personal document before returning its public registration line. */
export function ensureLocalInstallClientKey(
  session: VaultSession, pin: InstallHostPin, signal: AbortSignal,
): Promise<{ session: VaultSession; publicKey: string }> {
  return tracked(async () => {
    signal.throwIfAborted()
    const state = session.personal
    requireUnlockedSpaceKey(state.dek)
    const current = await decryptVaultEnvelope(state.envelope, state.dek)
    signal.throwIfAborted()
    requireUnlockedSpaceKey(state.dek)
    if (!isCurrentInstallHostPin(current.settings, pin)) throw new Error('SSH host pin changed')
    const existing = findInstallClientKey(current.settings, pin)
    if (existing) return { session, publicKey: existing.publicKey }
    const keys = readInstallClientKeys(current.settings)
    if (keys.some(key => key.hostPinId === pin.id)) throw new Error('Conflicting SSH installation keys')

    const key = await createInstallClientKey(pin)
    signal.throwIfAborted()
    requireUnlockedSpaceKey(state.dek)
    const document = {
      ...current, updatedAt: new Date().toISOString(),
      settings: { ...current.settings, ...installClientKeySettings([...keys, key]) },
    }
    const envelope = await encryptVaultDocument(document, state.dek, state.envelope.wrappedKeys, state.envelope.kdf, state.envelope.formatVersion)
    const saved = await commitPreparedSpaces(session, { ...session, personal: { ...state, envelope, revision: state.revision + 1 } }, signal)
    return { session: saved, publicKey: key.publicKey }
  })
}

/** The e-mail breach watch (on/off, the HIBP API key, the addresses left out) from the encrypted personal settings. */
export async function readLocalEmailBreachWatch(session: VaultSession): Promise<EmailBreachWatch> {
  const document = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  return emailBreachWatchFromSettings(document.settings)
}

/** Store the e-mail breach watch in the encrypted personal settings (the API key never goes to localStorage). */
export function saveLocalEmailBreachWatch(entries: ViewEntry[], session: VaultSession, watch: EmailBreachWatch): Promise<VaultSession> {
  return saveLocalVault(entries, session, undefined, emailBreachWatchSettings(watch))
}

export async function clearLocalGeneratedPasswordHistory(entries: ViewEntry[], session: VaultSession): Promise<VaultSession> {
  return saveLocalVault(entries, session, undefined, generatedPasswordHistorySettings([]))
}

/** The last base address used for email aliases, read only from the encrypted personal document. */
export async function readLocalEmailAliasBase(session: VaultSession): Promise<string> {
  const document = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  return emailAliasBaseFromSettings(document.settings)
}

export async function saveLocalEmailAliasBase(entries: ViewEntry[], session: VaultSession, base: string): Promise<VaultSession> {
  return saveLocalVault(entries, session, undefined, emailAliasBaseSettings(base))
}

/** Reapply an older entry's editable content through the regular encrypted save path. */
/** The place an older version was in, or the current place when that folder is gone or now lies inside the item. */
function restoredParentId(entries: readonly ViewEntry[], current: ViewEntry, parentId: string | null): string | null {
  const groups = new Map(entries.filter((entry) => entry.space === current.space && entry.kind === 'group').map((entry) => [entry.id, entry]))
  const seen = new Set<string>()
  for (let id = parentId; id !== null; id = groups.get(id)!.parentId) {
    if (id === current.id || !groups.has(id) || seen.has(id)) return current.parentId
    seen.add(id)
  }
  return parentId
}

export async function restoreLocalEntryVersion(
  space: SpaceKind,
  entryId: string,
  versionId: string,
  session: VaultSession,
): Promise<{ session: VaultSession; entries: ViewEntry[] }> {
  const [sharedDocument, personalDocument] = await Promise.all(spaces.map(async (kind) =>
    decryptVaultEnvelope(session[kind].envelope, session[kind].dek)))
  const document = space === 'shared' ? sharedDocument : personalDocument
  const entries = [
    ...viewEntriesFromDocument(sharedDocument, 'shared'),
    ...viewEntriesFromDocument(personalDocument, 'personal'),
  ]
  const current = entries.find((entry) => entry.id === entryId && entry.space === space)
  const version = document.entryVersions?.find((item) => item.id === versionId && item.entryId === entryId)
  if (!current || !version || version.snapshot.id !== current.id) throw new Error(t('以前の版を確認できません。項目を開き直してください。'))
  if (version.snapshot.kind !== 'group' && entries.some((entry) => entry.space === space && entry.parentId === entryId)) {
    throw new Error(t('中に項目があるフォルダーは、ログイン情報などの以前の版に戻せません。中の項目を別の場所へ移してから復元してください。'))
  }
  const restored = { ...restoreEntryView(current, version.snapshot), parentId: restoredParentId(entries, current, version.snapshot.parentId) }
  const nextEntries = entries.map((entry) => entry.id === entryId && entry.space === current.space ? restored : entry)
  const nextSession = await saveLocalEntry(nextEntries, session, restored)
  return { session: nextSession, entries: nextEntries }
}

/** Only the owner and managers change the shared space's settings; members only read them. */
function requireSpaceSettingsWriter(space: SpaceKind, identity: VaultIdentity): void {
  const writer = (identity.role === 'owner' && identity.userId === identity.ownerUserId) || identity.role === 'manager'
  if (space === 'shared' && !writer) throw new Error(t('共有の設定を変えられるのは、共有を書ける人だけです。'))
}

/** The history limit chosen for one encrypted space (the default when it never chose). */
export async function readLocalEntryHistoryLimit(space: SpaceKind, session: VaultSession): Promise<EntryHistoryLimit> {
  const document = await decryptVaultEnvelope(session[space].envelope, session[space].dek)
  return readEntryHistoryLimit(document.settings)
}

/** How many versions in one space are over its limit; only the number, never their content. */
export async function countLocalEntryHistoryOverLimit(space: SpaceKind, session: VaultSession): Promise<number> {
  return entryVersionsOverLimit(await decryptVaultEnvelope(session[space].envelope, session[space].dek))
}

/** Record a new limit inside the space's encrypted settings; it takes effect on the next save of each item. */
export async function saveLocalEntryHistoryLimit(
  entries: ViewEntry[], session: VaultSession, space: SpaceKind, limit: EntryHistoryLimit,
): Promise<VaultSession> {
  requireSpaceSettingsWriter(space, session.identity)
  return saveSpaces(entries, session, { [space]: entryHistoryLimitSettings(limit, new Date().toISOString()) })
}

/** Drop every version over the space's limit now and say how many went. */
export async function trimLocalEntryHistory(space: SpaceKind, session: VaultSession): Promise<{ session: VaultSession; removed: number }> {
  requireSpaceSettingsWriter(space, session.identity)
  const state = session[space]
  const previous = await decryptVaultEnvelope(state.envelope, state.dek)
  const { document, removed } = documentWithTrimmedEntryHistory(previous, new Date().toISOString())
  if (removed === 0) return { session, removed }
  const wrapped: WrappedSpaceKey[] = state.envelope.wrappedKeys.map((key) => ({ ...key }))
  // Same rule as prepareSpace: check the key right before encrypting, with no await in between.
  requireUnlockedSpaceKey(state.dek)
  const envelope = await encryptVaultDocument(document, state.dek, wrapped, state.envelope.kdf, state.envelope.formatVersion)
  const updated = await commitPreparedSpaces(session, { ...session, [space]: { ...state, envelope, revision: state.revision + 1 } })
  return { session: updated, removed }
}

/** Returns the document without deletion records, change history and earlier versions. Live items and
 * settings are unchanged. */
export function documentWithoutHistory(document: VaultDocument, at: string): VaultDocument {
  const settings = structuredClone(document.settings)
  // Content only old versions referred to goes with them (this is how the person frees room).
  const pool = keptAttachmentPool(attachmentPool(document.settings), document.entries, [])
  if (pool.length) settings[ATTACHMENT_BLOBS_SETTING] = pool
  else delete settings[ATTACHMENT_BLOBS_SETTING]
  return { ...document, tombstones: [], changes: [], entryVersions: [], updatedAt: at, settings }
}

/**
 * Temporary migration function. Discards only the deletion records (tombstones), change history and earlier
 * versions of the given space and saves again. Live items are not touched.
 *
 * History exists so that other devices follow deletions. Discarding it while some device has not synced yet
 * can bring back items that should be gone. Use this only while there is a single device, or when you can
 * confirm that all devices are synced.
 */
export function purgeSpaceHistory(
  space: SpaceKind,
  session: VaultSession,
): Promise<{ session: VaultSession; removedTombstones: number; removedChanges: number; removedEntryVersions: number }> {
  return tracked(() => purgeHistory(space, session))
}

async function purgeHistory(
  space: SpaceKind,
  session: VaultSession,
): Promise<{ session: VaultSession; removedTombstones: number; removedChanges: number; removedEntryVersions: number }> {
  const state = session[space]
  const previous = await decryptVaultEnvelope(state.envelope, state.dek)
  const removedTombstones = previous.tombstones.length
  const removedChanges = previous.changes.length
  const removedEntryVersions = previous.entryVersions?.length ?? 0
  if (removedTombstones === 0 && removedChanges === 0 && removedEntryVersions === 0) return { session, removedTombstones: 0, removedChanges: 0, removedEntryVersions: 0 }
  const document = documentWithoutHistory(previous, new Date().toISOString())
  const wrapped: WrappedSpaceKey[] = state.envelope.wrappedKeys.map((key) => ({ ...key }))
  // Checked right before writing, for the same reason as in prepareSpace. Add no await below here either.
  requireUnlockedSpaceKey(state.dek)
  const envelope = await encryptVaultDocument(document, state.dek, wrapped, state.envelope.kdf, state.envelope.formatVersion)
  const revision = state.revision + 1
  const updated = await commitPreparedSpaces(session, { ...session, [space]: { ...state, envelope, revision } })
  return { session: updated, removedTombstones, removedChanges, removedEntryVersions }
}

/**
 * Standing grants to apps and the delivery history are kept **encrypted inside the vault data**.
 * While locked there is no decryption key, so even "does this app have a grant?" cannot be answered: this is
 * why unlocking means approval. A save without `appAccess` leaves the existing settings alone, so ordinary
 * item editing never erases grants.
 */
export async function saveLocalVault(
  entries: ViewEntry[],
  session: VaultSession,
  appAccess?: AppAccessState,
  personalExtra?: VaultSettings,
  write?: { space: SpaceKind; signal: AbortSignal; expectedRevision: number } | { signal?: AbortSignal },
  /** Content of files attached by this save (KeePass import). */
  addedBlobs: readonly AttachmentBlob[] = [],
  /** Passwords of merged-away items, recorded as older versions of the kept item in this same save. */
  passwordVersions: readonly PasswordVersionRequest[] = [],
): Promise<VaultSession> {
  const split = appAccess ? splitAppAccessBySpace(entries, appAccess) : null
  const personalSettings = {
    ...(split ? appAccessSettings(split.personal) : {}),
    ...(personalExtra ?? {}),
  }
  if (write && 'space' in write) return tracked(async () => {
    const { space, signal, expectedRevision } = write
    signal.throwIfAborted()
    const state = session[space]
    if (state.revision !== expectedRevision) throw new LocalVaultWriteConflict(t('端末内の金庫が更新されました。'))
    const baseSettings = space === 'shared' ? split ? appAccessSettings(split.shared) : undefined
      : Object.keys(personalSettings).length > 0 ? personalSettings : undefined
    const settings = addedBlobs.length ? { ...baseSettings, [ATTACHMENT_BLOBS_SETTING]: [...addedBlobs] } : baseSettings
    const replacement = await prepareSpace(space, entries, state, session.identity, settings, undefined, undefined, [], passwordVersions)
    signal.throwIfAborted()
    await commitEntryEnvelopes([{
      expected: { spaceId: session.identity.spaceIds[space], revision: state.revision, envelope: state.envelope },
      ...(replacement === state ? {} : { replacement: {
        spaceId: session.identity.spaceIds[space], revision: replacement.revision,
        envelope: replacement.envelope, savedAt: new Date().toISOString(),
      } }),
    }], undefined, { signal })
    return { ...session, [space]: replacement }
  })
  return saveSpaces(entries, session, {
    shared: split ? appAccessSettings(split.shared) : undefined,
    personal: Object.keys(personalSettings).length > 0 ? personalSettings : undefined,
  }, undefined, write?.signal, addedBlobs, [], passwordVersions)
}

/** Reads the grants and history of both spaces from the unlocked session and merges them into one. */
export async function readLocalAppAccess(session: VaultSession): Promise<AppAccessState> {
  const [shared, personal] = await Promise.all([
    decryptVaultEnvelope(session.shared.envelope, session.shared.dek),
    decryptVaultEnvelope(session.personal.envelope, session.personal.dek),
  ])
  return mergeAppAccess(readAppAccess(shared.settings, 'shared'), readAppAccess(personal.settings, 'personal'))
}

/** Stores only encrypted Space envelopes and identity bindings from an authenticated pairing transfer. */
export async function installPairedDeviceTransfer(transfer: DeviceTransferV1, allowV2 = false): Promise<void> {
  validateDeviceTransfer(transfer, allowV2)
  if (Date.parse(transfer.expiresAt) <= Date.now()) throw new Error(t('端末追加の有効期限が切れています。'))
  const existing = await indexedDbEncryptedVaultStore.getMetadata()
  if (existing && (existing.organizationId !== transfer.organizationId || existing.userId !== transfer.userId)) {
    throw new Error(t('この端末には別の利用者の金庫があります。上書きせず停止しました。'))
  }
  const savedAt = new Date().toISOString()
  const records = (['shared', 'personal'] as const).map((kind) => ({
    spaceId: transfer.spaces[kind].spaceId,
    revision: transfer.spaces[kind].revision,
    envelope: transfer.spaces[kind].envelope,
    savedAt,
  }))
  await indexedDbEncryptedVaultStore.replaceAll(records, {
    id: 'organization', organizationId: transfer.organizationId, userId: transfer.userId,
    ownerUserId: transfer.ownerUserId, role: transfer.role,
    spaceIds: { shared: transfer.spaces.shared.spaceId, personal: transfer.spaces.personal.spaceId },
    ...(transfer.wrappedManagementKey ? { wrappedManagementKey: transfer.wrappedManagementKey } : {}),
    savedAt,
  })
}

export function clearVaultSession(session: VaultSession | null): void {
  if (!session) return
  session.shared.dek.fill(0); session.personal.dek.fill(0)
  session.useOnlyTrustKey?.fill(0)
}
