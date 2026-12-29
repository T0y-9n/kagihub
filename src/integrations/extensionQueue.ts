import { decryptVaultEnvelope } from '../core'
import { applyExtensionRecords, type AppGrant, type AppGrantProposal } from '../features/appGrants/appGrants'
import type { SpaceKind, VaultEntry } from '../features/vault/types'
import { readLocalAppAccess, saveLocalVault, type VaultSession } from '../storage/vaultPersistence'
import { noteActivity, settleActivity } from '../features/vault/activityLog'
import {
  acknowledgeExtensionQueue, applyRecordedMacros, applyRotationRecords, pullAppGrantRecords,
  pullRecordedMacros, pullRotationRecords, type ExtensionQueueReceipt,
} from './browserExtension'
import { t } from '../i18n/translate.ts'

// Extension IDs are shared across installations. Keep each browser profile's outstanding
// receipts in its own encrypted settings slot when the personal space syncs to another device.
async function profileReceiptKey(extensionId: string): Promise<string> {
  const key = 'key-vault-extension-queue-profile'
  return navigator.locks.request(key, () => {
    let profile = localStorage.getItem(key)
    if (!profile) {
      profile = crypto.randomUUID()
      localStorage.setItem(key, profile)
    }
    return `extensionQueueReceipts:${extensionId}:${profile}`
  })
}

function grantScope(grant: Pick<AppGrant, 'appId' | 'entryId' | 'entrySpace' | 'purpose'>): string {
  return JSON.stringify([grant.appId, grant.entryId, grant.entrySpace ?? null, grant.purpose])
}

export function persistedGrantProposalIds(proposals: AppGrantProposal[], grants: AppGrant[]): Set<string> {
  const persisted = new Set(grants.map(grant =>
    `${grantScope(grant)}\n${grant.binaryPath ?? ''}\n${grant.binarySha256 ?? ''}`))
  const groups = new Map<string, AppGrantProposal[]>()
  for (const proposal of proposals) {
    const key = grantScope(proposal)
    groups.set(key, [...(groups.get(key) ?? []), proposal])
  }
  const accepted = new Set<string>()
  for (const group of groups.values()) {
    const latest = group.at(-1)!
    const key = `${grantScope(latest)}\n${latest.binaryPath ?? ''}\n${latest.binarySha256 ?? ''}`
    // The persisted final proposal supersedes earlier queued versions of the same grant. Ack the
    // contiguous group together so an older proposal cannot be replayed over a newer decision.
    if (persisted.has(key)) for (const proposal of group) accepted.add(proposal.proposalId)
  }
  for (const proposalId of supersededGrantProposalIds(proposals, grants)) accepted.add(proposalId)
  return accepted
}

export function knownExtensionQueueReceiptTokens(settings: Record<string, unknown>, extensionId: string): Set<string> {
  const prefix = `extensionQueueReceipts:${extensionId}:`
  const known = new Set<string>()
  for (const [key, value] of Object.entries(settings)) {
    if (!key.startsWith(prefix) || !Array.isArray(value)) continue
    for (const valueKey of value) if (typeof valueKey === 'string') known.add(valueKey)
  }
  return known
}

export function supersededGrantProposalIds(proposals: AppGrantProposal[], grants: AppGrant[]): Set<string> {
  const superseded = new Set<string>()
  for (const proposal of proposals) {
    const proposalAt = Date.parse(proposal.createdAt)
    if (!Number.isFinite(proposalAt)) continue
    if (grants.some(current => grantScope(current) === grantScope(proposal) && (
      Date.parse(current.createdAt) > proposalAt ||
      (current.identityUpdatedAt !== null && Date.parse(current.identityUpdatedAt) > proposalAt) ||
      (current.revokedAt !== null && Date.parse(current.revokedAt) >= proposalAt)
    ))) superseded.add(proposal.proposalId)
  }
  return superseded
}

export async function pullExtensionQueue(extensionId: string) {
  const [macros, rotations, grants] = await Promise.all([
    pullRecordedMacros(extensionId), pullRotationRecords(extensionId), pullAppGrantRecords(extensionId),
  ])
  if (!macros.length && !rotations.some(r => r.newPassword || r.outcome) && !grants.proposals.length && !grants.logs.length) return null
  return { macros, rotations, grants }
}

/** `queue` is read before the vault's turn to be written, so an extension that answers late holds no save. */
export async function persistExtensionQueue(
  base: { session: VaultSession; entries: VaultEntry[] }, space: SpaceKind, extensionId: string, signal?: AbortSignal,
  queue?: Awaited<ReturnType<typeof pullExtensionQueue>>,
) {
  const pulled = queue ?? await pullExtensionQueue(extensionId)
  if (!pulled) return null
  const { macros, rotations, grants } = pulled
  signal?.throwIfAborted()
  const [document, access] = await Promise.all([
    decryptVaultEnvelope(base.session.personal.envelope, base.session.personal.dek), readLocalAppAccess(base.session),
  ])
  const key = await profileReceiptKey(extensionId)
  const known = knownExtensionQueueReceiptTokens(document.settings, extensionId)
  const receipt: ExtensionQueueReceipt = { macros: [], rotations: [], proposals: [], logs: [] }
  const retained = new Set<string>()
  let entries = base.entries
  const notices: string[] = []
  for (const macro of macros) {
    const queueRecordKey = 'macro:' + macro.proposalId
    if (!known.has(queueRecordKey)) {
      const result = applyRecordedMacros(entries, [macro], { space })
      if (!result.applied.length) continue
      entries = result.entries
      notices.push(t('入力ルールを保存しました'))
    }
    retained.add(queueRecordKey); receipt.macros.push(macro.proposalId)
  }
  for (const rotation of rotations) {
    if (!rotation.newPassword && !rotation.outcome) continue
    const queueRecordKey = 'rotation:' + rotation.handoffId + ':' + (rotation.outcome ?? 'staged')
    if (!known.has(queueRecordKey)) {
      const result = applyRotationRecords(entries, [rotation])
      if (!result.acknowledge.length) continue
      entries = result.entries
      notices.push(rotation.outcome === 'promote' ? t('メールのパスワードを更新しました')
        : rotation.outcome === 'rollback' ? t('メールのパスワードは元の値のままです') : t('メールのパスワード更新を保留として保存しました'))
    }
    retained.add(queueRecordKey); receipt.rotations.push({ handoffId: rotation.handoffId, outcome: rotation.outcome })
  }
  const incoming = {
    proposals: grants.proposals.filter(p => !known.has('grant:' + p.proposalId)
      && !supersededGrantProposalIds([p], access.grants).has(p.proposalId)),
    logs: grants.logs,
  }
  const applied = applyExtensionRecords(access, incoming, { entries, deviceId: 'pwa-local' })
  const accessChanged = applied.created.length + applied.updated.length + applied.logged.length > 0
  const appAccess = accessChanged ? { grants: applied.state.grants, logs: applied.logged.length ? applied.state.logs : access.logs } : access
  const rejected = new Set(applied.rejected.map(p => p.proposalId))
  const persistedProposalIds = persistedGrantProposalIds(grants.proposals, appAccess.grants)
  for (const proposal of grants.proposals) {
    const queueRecordKey = 'grant:' + proposal.proposalId
    if (known.has(queueRecordKey)) {
      retained.add(queueRecordKey); receipt.proposals.push(proposal.proposalId)
      continue
    }
    if (rejected.has(proposal.proposalId) || !persistedProposalIds.has(proposal.proposalId)) continue
    retained.add(queueRecordKey); receipt.proposals.push(proposal.proposalId)
  }
  const persistedLogs = new Set(appAccess.logs.map(log => log.id))
  for (const log of grants.logs) {
    if (!persistedLogs.has(log.id)) continue
    retained.add('log:' + log.id); receipt.logs.push(log.id)
  }
  if (applied.created.length + applied.updated.length) notices.push(t('アプリの常設許可を保存しました'))
  if (incoming.logs.some(log => persistedLogs.has(log.id) && log.auto)) notices.push(t('確認なしの受け渡しを記録しました'))
  if (!retained.size) return null
  // A delivery the extension made for an item is an input by the extension: noted in the personal
  // activity log by the same save (the item name only; the log never holds a value).
  const noted = grants.logs.filter(log => persistedLogs.has(log.id) && !known.has('log:' + log.id) && log.result === 'DELIVERED')
    .map(log => {
      const entry = entries.find(item => item.id === log.entryId && (!log.entrySpace || item.space === log.entrySpace))
      return noteActivity({ kind: 'autofill', entryId: log.entryId, entryTitle: entry?.title ?? log.appLabel, ...(entry ? { space: entry.space } : {}) })
    }).filter((id): id is string => id !== null)
  let session: VaultSession
  try { session = await saveLocalVault(entries, base.session, accessChanged ? appAccess : undefined, { [key]: [...retained] }, { signal }) }
  catch (error) { settleActivity(noted); throw error }
  return { session, entries, appAccess, notice: [...new Set(notices)].join('。'),
    acknowledge: () => acknowledgeExtensionQueue(extensionId, receipt) }
}
