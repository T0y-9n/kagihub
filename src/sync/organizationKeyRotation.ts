import {
  decryptVaultEnvelope, encryptVaultDocument, generateOrganizationManagementKey, generateSpaceDek,
  unwrapOrganizationManagementKey, unwrapSpaceKey, userKdfForEnvelope, wrapOrganizationManagementKey, wrapSpaceKey,
  isLiveVaultWrappingKey, type VaultWrappingKey,
} from '../core/crypto'
import { toBase64Url, utf8 } from '../core/encoding'
import { derivePersonalRecoverySecret } from '../core/staffDeviceRecovery'
import { isLiveKeyBuffer } from '../core/liveKey'
import { managementRewrapContext, withRecipientProof, withRewrapTag } from '../core/rewrapTag'
import { canonicalJson, verifySyncRevision, withSyncRevision } from '../core/syncRevision'
import type { KdfParameters, VaultEnvelope, WrappedSpaceKey } from '../core/types'
import {
  openUseOnlyTrustRegistry, sealUseOnlyTrustRegistry, type SealedUseOnlyTrustRegistry, type UseOnlyTrustCheckpoint,
} from '../core/useOnlyTrustRegistry'
import { verifyVaultRecipientKeyProof, type VaultRecipientKeyClaim } from '../core/vaultRecipientKeyProof'
import { sealVaultRotationEnvelope } from '../core/vaultRotationEnvelope'
import { isConfirmedDevice, type ConfirmedDeviceKeys } from './confirmedDeviceKeys'
import {
  vaultRotationBodyHash, vaultRotationEnvelopeHash, vaultRotationHash, type VaultRotationRecord,
} from '../core/vaultRotationRecord'

interface RotationDevice {
  userId: string
  deviceId: string
  deviceName?: string
  recipientKey: {
    claim: VaultRecipientKeyClaim
    signingPublicKey: string
    signature: string
  } | null
}

interface RotationSpace {
  spaceId: string
  kind: 'shared' | 'personal'
  ownerUserId: string | null
  revision: number
  envelope: VaultEnvelope
  devices: RotationDevice[]
  excludedDeviceIds: string[]
}

interface RotationParameters {
  operationId: string
  organizationId: string
  ownerUserId: string
  signer: VaultRotationRecord['signer']
  spaces: RotationSpace[]
  trust?: SealedUseOnlyTrustRegistry
  trustCheckpoint?: UseOnlyTrustCheckpoint
  nextUserKek: Uint8Array
  nextKdf: KdfParameters
  signal: AbortSignal
  /** Signing keys the caller traced to its own trust, never the keys listed with the spaces. */
  confirmedDevices: ConfirmedDeviceKeys
}

type RotationPreparation = RotationParameters & ({
  management: WrappedSpaceKey
  oldUserKek: Uint8Array
  successor?: never
} | {
  management?: never
  oldUserKek?: never
  successor: { oldOwnerUserId: string; oldManagementKey: Uint8Array; managementGeneration: number }
})

function wrapper(envelope: VaultEnvelope, type: WrappedSpaceKey['recipientType'], id: string): WrappedSpaceKey {
  const matching = envelope.wrappedKeys.filter(item => item.recipientType === type && item.recipientId === id)
  if (matching.length !== 1 || !matching[0]) throw new Error('VAULT_ROTATION_WRAP_MISSING')
  return matching[0]
}

type SpaceRotationPreparation = Pick<RotationParameters, 'organizationId' | 'ownerUserId' | 'nextKdf' | 'signal' | 'confirmedDevices'> &
  Pick<RotationPreparation, 'successor'> & { nextUserKek: VaultWrappingKey; ownerPersonalDek: Uint8Array }

async function prepareSpace(input: SpaceRotationPreparation, space: RotationSpace, oldManagement: Uint8Array,
  newManagement: Uint8Array, nextDek: Uint8Array) {
  const { organizationId, ownerUserId, nextKdf, nextUserKek, signal } = input
  if (space.envelope.spaceId !== space.spaceId || !Number.isSafeInteger(space.revision) || space.revision < 1 ||
      space.revision >= Number.MAX_SAFE_INTEGER || (space.kind === 'personal' && !space.ownerUserId)) {
    throw new Error('VAULT_ROTATION_SPACE_INVALID')
  }
  const current = space.envelope
  const ownerWrap = space.kind === 'shared' || space.ownerUserId === ownerUserId
  const adminWrap = wrapper(current, 'organization-management', organizationId)
  const currentDek = await unwrapSpaceKey(adminWrap, oldManagement, current.vaultId)
  try {
    if (current.formatVersion === 2 && !await verifySyncRevision(currentDek, current, space.revision)) {
      throw new Error('VAULT_ROTATION_REVISION_INVALID')
    }
    const document = await decryptVaultEnvelope(current, currentDek)
    if (space.kind === 'personal' && space.ownerUserId) {
      if (ownerWrap) {
        delete document.staffRecovery
      } else if (space.ownerUserId === input.successor?.oldOwnerUserId || document.staffRecovery) {
        const userWrap = current.wrappedKeys.find(item =>
          item.recipientType === 'user' && item.recipientId === space.ownerUserId)
        if (userWrap) {
          const secret = await derivePersonalRecoverySecret(currentDek, current, space.ownerUserId)
          try {
            document.staffRecovery = {
              userWrap: { ...userWrap, kdf: userKdfForEnvelope(current, space.ownerUserId) },
              secret: toBase64Url(secret),
            }
          } finally {
            secret.fill(0)
          }
        }
      }
    }
    const wrappedKeys = [await withRewrapTag(nextDek, current, {
      ...await wrapSpaceKey(nextDek, newManagement, 'organization-management', organizationId, current.vaultId),
      generation: (adminWrap.generation ?? 0) + 1,
    })]
    if (ownerWrap) {
      // A member can have a local user wrap while the server keeps only the management wrap.
      const previous = input.successor
        ? current.wrappedKeys.find(wrap => wrap.recipientType === 'user' && wrap.recipientId === ownerUserId)
        : wrapper(current, 'user', ownerUserId)
      const wrapped = await withRewrapTag(nextDek, current, {
        ...await wrapSpaceKey(nextDek, nextUserKek, 'user', ownerUserId, current.vaultId),
        generation: (previous?.generation ?? 0) + 1, kdf: nextKdf,
      })
      wrappedKeys.push(space.kind === 'shared'
        ? await withRecipientProof(input.ownerPersonalDek, { organizationId, vaultId: current.vaultId, spaceId: current.spaceId }, wrapped)
        : wrapped)
    }
    const envelope = await withSyncRevision(nextDek, await encryptVaultDocument(
      document, nextDek, wrappedKeys, ownerWrap ? nextKdf : current.kdf, 2,
    ), space.revision + 1)

    const seen = new Set<string>()
    const excluded = new Set(space.excludedDeviceIds)
    if (excluded.size !== space.excludedDeviceIds.length) throw new Error('VAULT_ROTATION_EXCLUSIONS_INVALID')
    const deliveries = []
    const committedDeliveries: VaultRotationRecord['spaces'][number]['deliveries'] = []
    for (const device of space.devices) {
      signal.throwIfAborted()
      const { deviceId, userId, recipientKey } = device
      if (seen.has(deviceId) || (space.kind === 'personal' && space.ownerUserId !== userId)) {
        throw new Error('VAULT_ROTATION_RECIPIENT_INVALID')
      }
      seen.add(deviceId)
      if (!recipientKey) {
        if (!excluded.delete(deviceId)) throw new Error('VAULT_ROTATION_RECIPIENT_UNREGISTERED')
        continue
      }
      const { claim, signature, signingPublicKey } = recipientKey
      if (excluded.has(deviceId) || claim.organizationId !== organizationId || claim.deviceId !== deviceId ||
          claim.userId !== userId || !await verifyVaultRecipientKeyProof(claim, signature, signingPublicKey)) {
        throw new Error('VAULT_ROTATION_RECIPIENT_INVALID')
      }
      // The proof above only shows that the listed keys belong together; the server chose both.
      if (!isConfirmedDevice(input.confirmedDevices, { userId, deviceId, signingPublicKey })) {
        throw new Error('VAULT_ROTATION_RECIPIENT_UNVERIFIED')
      }
      const recipientGeneration = claim.recipientGeneration
      const delivery = await sealVaultRotationEnvelope(nextDek, {
        organizationId, spaceId: space.spaceId, revision: space.revision + 1, userId, deviceId, recipientGeneration,
      }, claim.recipientPublicKey)
      deliveries.push({ deviceId, recipientGeneration, ...delivery })
      committedDeliveries.push([userId, deviceId, recipientGeneration, await vaultRotationEnvelopeHash(delivery)])
    }
    if (excluded.size !== 0) throw new Error('VAULT_ROTATION_EXCLUSIONS_INVALID')
    const committed: VaultRotationRecord['spaces'][number] = {
      spaceId: space.spaceId,
      body: [space.revision, space.revision + 1, await vaultRotationBodyHash(envelope)],
      deliveries: committedDeliveries,
      excludedDeviceIds: space.excludedDeviceIds,
    }
    return {
      request: { spaceId: space.spaceId, revision: space.revision, devices: space.devices,
        excludedDeviceIds: space.excludedDeviceIds, envelope, deliveries },
      committed,
    }
  } finally {
    currentDek.fill(0)
  }
}

export async function prepareStaffSharedKeyRotation(input: {
  operationId: string
  organizationId: string
  ownerUserId: string
  signer: VaultRotationRecord['signer']
  spaces: RotationSpace[]
  management: WrappedSpaceKey
  userKek: VaultWrappingKey
  ownerPersonalDek: Uint8Array
  signal: AbortSignal
  confirmedDevices: ConfirmedDeviceKeys
}) {
  const { operationId, organizationId, ownerUserId, userKek, signal } = input
  const spaces = structuredClone(input.spaces)
  if (spaces.length === 0 || new Set(spaces.map(space => space.spaceId)).size !== spaces.length ||
      spaces.some(space => space.kind !== 'shared') ||
      input.management.recipientType !== 'user' || input.management.recipientId !== ownerUserId) {
    throw new Error('VAULT_ROTATION_SHARED_SPACES_INVALID')
  }
  const management = await unwrapOrganizationManagementKey(input.management, userKek, organizationId)
  try {
    const prepared = []
    for (const space of spaces) {
      signal.throwIfAborted()
      const dek = generateSpaceDek()
      try {
        prepared.push(await prepareSpace({ organizationId, ownerUserId, signal, ownerPersonalDek: input.ownerPersonalDek,
          confirmedDevices: input.confirmedDevices,
          nextKdf: userKdfForEnvelope(space.envelope, ownerUserId), nextUserKek: userKek }, space, management, management, dek))
      } finally {
        dek.fill(0)
      }
    }
    const record: VaultRotationRecord = {
      organizationId, operationId, signer: { ...input.signer },
      management: null, trust: null, spaces: prepared.map(space => space.committed),
    }
    return { spaces: prepared.map(space => space.request), record }
  } finally {
    management.fill(0)
  }
}

export async function prepareOrganizationKeyRotation(input: RotationPreparation) {
  const { organizationId, ownerUserId, signal } = input
  signal.throwIfAborted()
  const spaces = structuredClone(input.spaces)
  const expectedGeneration = input.successor ? input.successor.managementGeneration : input.management.generation ?? 0
  const ownerPersonal = spaces.filter(space => space.kind === 'personal' && space.ownerUserId === ownerUserId)
  if (ownerPersonal.length !== 1 || spaces.filter(space => space.kind === 'shared').length !== 1 ||
      new Set(spaces.map(space => space.spaceId)).size !== spaces.length ||
      !Number.isSafeInteger(expectedGeneration) || expectedGeneration < 0 || expectedGeneration >= Number.MAX_SAFE_INTEGER ||
      (input.trustCheckpoint && !input.trust)) {
    throw new Error('VAULT_ROTATION_ORGANIZATION_INVALID')
  }

  if (input.successor) {
    const { oldOwnerUserId, oldManagementKey } = input.successor
    if (ownerUserId === oldOwnerUserId || !isLiveKeyBuffer(oldManagementKey) ||
        spaces.some(space => space.devices.some(device => device.userId === oldOwnerUserId))) {
      throw new Error('VAULT_ROTATION_SUCCESSOR_INVALID')
    }
  } else if (input.management.recipientType !== 'user' || input.management.recipientId !== ownerUserId) {
    throw new Error('VAULT_ROTATION_ORGANIZATION_INVALID')
  }

  const oldManagement = input.successor
    ? input.successor.oldManagementKey.slice()
    : await unwrapOrganizationManagementKey(input.management, input.oldUserKek, organizationId)
  const newManagement = generateOrganizationManagementKey()
  const personalDek = generateSpaceDek()
  try {
    const record: VaultRotationRecord = {
      operationId: input.operationId, organizationId, signer: { ...input.signer },
      management: [expectedGeneration, expectedGeneration + 1, ''], trust: null, spaces: [],
    }
    const requestSpaces = []
    for (const space of spaces) {
      signal.throwIfAborted()
      const dek = space === ownerPersonal[0] ? personalDek : generateSpaceDek()
      try {
        const prepared = await prepareSpace({ ...input, ownerPersonalDek: personalDek }, space, oldManagement, newManagement, dek)
        requestSpaces.push(prepared.request)
        record.spaces.push(prepared.committed)
      } finally {
        if (dek !== personalDek) dek.fill(0)
      }
    }
    const wrappedKey = await withRewrapTag(personalDek, managementRewrapContext(organizationId), {
      ...await wrapOrganizationManagementKey(newManagement, input.nextUserKek, ownerUserId, organizationId),
      generation: expectedGeneration + 1, kdf: { ...input.nextKdf },
    })
    record.management = [expectedGeneration, expectedGeneration + 1, await vaultRotationHash(utf8(canonicalJson(wrappedKey)))]
    let trust: SealedUseOnlyTrustRegistry | null = null
    if (input.trust) {
      const { registry } = await openUseOnlyTrustRegistry(organizationId, oldManagement, input.trust, input.trustCheckpoint)
      trust = await sealUseOnlyTrustRegistry(organizationId, newManagement, { ...registry, revision: registry.revision + 1 })
      record.trust = [registry.revision, trust.revision, await vaultRotationHash(utf8(canonicalJson(trust)))]
    }
    signal.throwIfAborted()
    return { request: { spaces: requestSpaces, management: { expectedGeneration, wrappedKey }, trust }, record }
  } finally {
    personalDek.fill(0)
    oldManagement.fill(0)
    newManagement.fill(0)
  }
}

export async function wrapReceivedVaultRotation(
  envelope: VaultEnvelope,
  verifiedDek: Uint8Array,
  previous: VaultEnvelope,
  userId: string,
  userKek: VaultWrappingKey,
): Promise<WrappedSpaceKey> {
  if (envelope.spaceId !== previous.spaceId || envelope.vaultId !== previous.vaultId ||
      envelope.wrappedKeys.some(item => item.recipientType === 'user' && item.recipientId === userId) ||
      !envelope.syncRevision || !await verifySyncRevision(verifiedDek, envelope, envelope.syncRevision.revision)) {
    throw new Error('VAULT_ROTATION_RECEIVED_SPACE_INVALID')
  }
  const oldWrap = wrapper(previous, 'user', userId)
  if (!isLiveVaultWrappingKey(userKek)) throw new Error('VAULT_ROTATION_LOCAL_WRAP_INVALID')
  return withRewrapTag(verifiedDek, envelope, {
    ...await wrapSpaceKey(verifiedDek, userKek, 'user', userId, envelope.vaultId),
    kdf: userKdfForEnvelope(previous, userId), generation: (oldWrap.generation ?? 0) + 1,
  })
}
