import { fromBase64Url, sha256Hex, toBase64Url, utf8 } from './encoding'
import { isIdentityUuid } from './identityUuid'

const HASH = /^[0-9a-f]{64}$/u
const KEY_ID = /^[a-z0-9-]{1,64}$/u
const ACTIONS = ['checkpoint', 'device-revoke', 'signing-key-revoke', 'staff-suspend', 'owner-transfer',
  'owner-recovery-key', 'owner-recover', 'staff-grant'] as const

export interface RevocationHead {
  organizationId: string
  revision: number
  hash: string
}

export interface RevocationRecord {
  organizationId: string
  actorUserId: string
  actorDeviceId: string
  actorSigningKeyId: string
  actorRole: 'owner' | 'manager' | 'member'
  action: typeof ACTIONS[number]
  targetUserId: string
  revokedDeviceIds: readonly string[]
  revokedSigningKeyIds: readonly string[]
  keyRevocation?: { deviceId: string; minimumEpoch: number }
  ownerTransfer?: { id: string; rotationDigest: string; deviceId: string; signingKeyId: string; publicKey: string }
  recoveryPublicKey?: string | null
  recoveredOwner?: { deviceId: string; signingKeyId: string; publicKey: string }
  staffGrant?: { deviceId: string; signingKeyId: string; role: 'member' | 'manager'; publicKey: string }
  previousRevision: number
  previousHash: string
  revision: number
}

export interface RevocationAuthority {
  organizationId: string
  userId: string
  deviceId: string
  signingKeyId: string
  role: RevocationRecord['actorRole']
  publicKey: string
  recoveryPublicKey?: string
}

export interface RevocationAuthorityGrant {
  subject: RevocationAuthority
  issuerUserId: string
  issuerDeviceId: string
  issuerSigningKeyId: string
}

export function revocationAuthorityGrantBytes(grant: RevocationAuthorityGrant): Uint8Array {
  const { subject, issuerUserId, issuerDeviceId, issuerSigningKeyId } = grant
  return utf8(JSON.stringify([
    'key-vault/revocation-authority/v1', subject.organizationId, issuerUserId, issuerDeviceId, issuerSigningKeyId,
    subject.userId, subject.deviceId, subject.signingKeyId, subject.role, subject.publicKey,
  ]))
}

/** The Owner identity comes from an earlier trusted checkpoint or verified Owner transfer. */
export async function verifyRevocationAuthorityGrant(
  grant: RevocationAuthorityGrant,
  signature: string,
  owner: RevocationAuthority,
): Promise<RevocationAuthority> {
  const { subject } = grant
  if (!subject || owner.role !== 'owner' || subject.organizationId !== owner.organizationId ||
      grant.issuerUserId !== owner.userId || grant.issuerDeviceId !== owner.deviceId ||
      grant.issuerSigningKeyId !== owner.signingKeyId ||
      !isIdentityUuid(subject.userId) || !isIdentityUuid(subject.deviceId) || subject.userId === owner.userId ||
      subject.deviceId === owner.deviceId || typeof subject.signingKeyId !== 'string' || !KEY_ID.test(subject.signingKeyId) ||
      (subject.role !== 'manager' && subject.role !== 'member')) {
    throw new Error('REVOCATION_HISTORY_AUTHORITY_INVALID')
  }
  canonicalBytes(subject.publicKey, 32)
  await verifyRevocationSignature(revocationAuthorityGrantBytes(grant), signature, owner.publicKey)
  return subject
}

function isSortedUniqueList(values: readonly string[], validId: (value: string) => boolean): boolean {
  return Array.isArray(values) && values.length <= 10_000 &&
    Array.from(values).every((value, index) => typeof value === 'string' && validId(value) &&
      (index === 0 || values[index - 1] < value))
}

export function revocationRecordBytes(record: RevocationRecord): Uint8Array {
  const payload: unknown[] = [
    'key-vault/revocation-history/v1', record.organizationId, record.previousRevision, record.previousHash,
    record.revision, record.actorUserId, record.actorDeviceId, record.actorSigningKeyId, record.actorRole,
    record.action, record.targetUserId, record.revokedDeviceIds, record.revokedSigningKeyIds,
  ]
  if (record.keyRevocation) payload.push([record.keyRevocation.deviceId, record.keyRevocation.minimumEpoch])
  if (record.ownerTransfer) {
    const { id, rotationDigest, deviceId, signingKeyId, publicKey } = record.ownerTransfer
    payload.push([id, rotationDigest, deviceId, signingKeyId, publicKey])
  }
  if (record.recoveryPublicKey !== undefined) payload.push([record.recoveryPublicKey])
  if (record.recoveredOwner) {
    const { deviceId, signingKeyId, publicKey } = record.recoveredOwner
    payload.push([deviceId, signingKeyId, publicKey])
  }
  if (record.staffGrant) {
    const { deviceId, signingKeyId, role, publicKey } = record.staffGrant
    payload.push([deviceId, signingKeyId, role, publicKey])
  }
  return utf8(JSON.stringify(payload))
}

export function parseRevocationRecord(payload: string): RevocationRecord {
  const fields: unknown = JSON.parse(payload)
  if (!Array.isArray(fields) || fields[0] !== 'key-vault/revocation-history/v1') {
    throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  }
  const [, organizationId, previousRevision, previousHash, revision, actorUserId, actorDeviceId,
    actorSigningKeyId, actorRole, action, targetUserId, revokedDeviceIds, revokedSigningKeyIds, details] = fields
  const detailLengths = { 'owner-transfer': 5, 'signing-key-revoke': 2, 'owner-recovery-key': 1, 'owner-recover': 3, 'staff-grant': 4 }
  const expectedLength = Object.hasOwn(detailLengths, action) ? detailLengths[action as keyof typeof detailLengths] : 0
  if (fields.length !== (expectedLength ? 14 : 13) ||
      (expectedLength && (!Array.isArray(details) || details.length !== expectedLength)) ||
      ![organizationId, previousHash, actorUserId, actorDeviceId, actorSigningKeyId, targetUserId]
        .every((value) => typeof value === 'string') ||
      !Number.isSafeInteger(previousRevision) || !Number.isSafeInteger(revision) ||
      !['owner', 'manager', 'member'].includes(actorRole) || !ACTIONS.includes(action) ||
      !Array.isArray(revokedDeviceIds) || !Array.isArray(revokedSigningKeyIds)) {
    throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  }
  const record: RevocationRecord = {
    organizationId, previousRevision, previousHash, revision, actorUserId, actorDeviceId,
    actorSigningKeyId, actorRole, action, targetUserId, revokedDeviceIds, revokedSigningKeyIds,
  }
  if (action === 'signing-key-revoke') {
    const [deviceId, minimumEpoch] = details
    record.keyRevocation = { deviceId, minimumEpoch }
  }
  if (action === 'owner-transfer') {
    const [id, rotationDigest, deviceId, signingKeyId, publicKey] = details
    record.ownerTransfer = { id, rotationDigest, deviceId, signingKeyId, publicKey }
  }
  if (action === 'owner-recovery-key') [record.recoveryPublicKey] = details
  if (action === 'owner-recover') {
    const [deviceId, signingKeyId, publicKey] = details
    record.recoveredOwner = { deviceId, signingKeyId, publicKey }
  }
  if (action === 'staff-grant') {
    const [deviceId, signingKeyId, role, publicKey] = details
    record.staffGrant = { deviceId, signingKeyId, role, publicKey }
  }
  if (new TextDecoder().decode(revocationRecordBytes(record)) !== payload) {
    throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  }
  return record
}

export async function verifyRevocationPage(
  previous: RevocationHead | null,
  page: unknown,
  authorityFor: (record: RevocationRecord) => RevocationAuthority | undefined,
  onVerified?: (record: RevocationRecord, head: RevocationHead) => void,
): Promise<RevocationHead | null> {
  if (!page || typeof page !== 'object' || !('head' in page) || !('records' in page) || !Array.isArray(page.records)) {
    throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  }
  const latest = page.head
  if (latest === null && previous === null && page.records.length === 0) return null
  if (!latest || typeof latest !== 'object' || !('revision' in latest) || !('hash' in latest) ||
      typeof latest.revision !== 'number' || !Number.isSafeInteger(latest.revision) || latest.revision < 1 ||
      typeof latest.hash !== 'string' || !HASH.test(latest.hash) ||
      page.records.length !== Math.min(100, latest.revision - (previous?.revision ?? 0))) {
    throw new Error('REVOCATION_HISTORY_LINK_INVALID')
  }
  let head = previous
  for (const entry of page.records) {
    if (!entry || typeof entry.payload !== 'string' || typeof entry.signature !== 'string') {
      throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
    }
    const record = parseRevocationRecord(entry.payload)
    const authority = authorityFor(record)
    if (!authority) throw new Error('REVOCATION_HISTORY_AUTHORITY_INVALID')
    head = head
      ? await verifyRevocationSuccessor(head, record, entry.signature, authority)
      : await verifyRevocationCheckpoint(record, entry.signature, authority)
    onVerified?.(record, head)
  }
  if (!head || (head.revision === latest.revision && head.hash !== latest.hash)) {
    throw new Error('REVOCATION_HISTORY_LINK_INVALID')
  }
  return head
}

export interface OwnerRevocationTrust {
  head: RevocationHead | null
  owner: RevocationAuthority
  ownerKeyRevoked: boolean
  staff?: Record<string, RevocationAuthority>
  revokedDeviceIds?: string[]
  revokedSigningKeyIds?: string[]
  minimumEpochByDevice?: Record<string, number>
}

/** Advances the locally pinned Owner only after checking each signature in order. */
export async function verifyOwnerRevocationPage(
  previous: OwnerRevocationTrust,
  page: unknown,
  trustedStaffFor?: (record: RevocationRecord) => RevocationAuthority | undefined,
  onVerifiedHead?: (head: RevocationHead) => void,
): Promise<OwnerRevocationTrust> {
  let { owner, ownerKeyRevoked } = previous
  const staff = { ...previous.staff }
  const revokedDeviceIds = new Set(previous.revokedDeviceIds)
  const revokedSigningKeyIds = new Set(previous.revokedSigningKeyIds)
  const minimumEpochByDevice = { ...previous.minimumEpochByDevice }
  if (owner.role !== 'owner') throw new Error('REVOCATION_HISTORY_AUTHORITY_INVALID')
  const head = await verifyRevocationPage(previous.head, page, (record) => {
    if (record.actorRole !== 'owner') {
      const actor = staff[record.actorDeviceId] ?? trustedStaffFor?.(record)
      if (actor?.role !== record.actorRole ||
          record.revokedDeviceIds.some(deviceId => staff[deviceId]?.userId !== actor.userId) ||
          (record.keyRevocation && (staff[record.keyRevocation.deviceId]?.userId !== actor.userId ||
            staff[record.keyRevocation.deviceId]?.signingKeyId !== record.revokedSigningKeyIds[0]))) return undefined
      return actor
    }
    return !ownerKeyRevoked || record.action === 'owner-recover' ? owner : undefined
  }, (record, verifiedHead) => {
    onVerifiedHead?.(verifiedHead)
    for (const deviceId of record.revokedDeviceIds) revokedDeviceIds.add(deviceId)
    for (const keyId of record.revokedSigningKeyIds) revokedSigningKeyIds.add(keyId)
    if (record.keyRevocation) {
      const { deviceId, minimumEpoch } = record.keyRevocation
      minimumEpochByDevice[deviceId] = Math.max(minimumEpochByDevice[deviceId] ?? 0, minimumEpoch)
    }
    if (record.revokedDeviceIds.includes(owner.deviceId) || record.revokedSigningKeyIds.includes(owner.signingKeyId)) {
      ownerKeyRevoked = true
    }
    if (record.recoveryPublicKey !== undefined) owner = { ...owner, recoveryPublicKey: record.recoveryPublicKey ?? undefined }
    for (const [deviceId, authority] of Object.entries(staff)) {
      if (record.revokedDeviceIds.includes(deviceId) || record.revokedSigningKeyIds.includes(authority.signingKeyId) ||
          (record.action === 'owner-transfer' && record.targetUserId === authority.userId)) delete staff[deviceId]
    }
    if (record.staffGrant) {
      if (revokedDeviceIds.has(record.staffGrant.deviceId) || revokedSigningKeyIds.has(record.staffGrant.signingKeyId)) {
        throw new Error('REVOCATION_HISTORY_AUTHORITY_INVALID')
      }
      staff[record.staffGrant.deviceId] = {
        ...record.staffGrant, userId: record.targetUserId, organizationId: owner.organizationId,
      }
    }
    if (record.ownerTransfer) {
      const { deviceId, signingKeyId, publicKey } = record.ownerTransfer
      if (revokedDeviceIds.has(deviceId) || revokedSigningKeyIds.has(signingKeyId)) throw new Error('REVOCATION_HISTORY_AUTHORITY_INVALID')
      owner = { organizationId: owner.organizationId, role: 'owner', userId: record.targetUserId, deviceId, signingKeyId, publicKey }
      ownerKeyRevoked = false
    }
    if (record.recoveredOwner) {
      if (revokedDeviceIds.has(record.recoveredOwner.deviceId) || revokedSigningKeyIds.has(record.recoveredOwner.signingKeyId)) {
        throw new Error('REVOCATION_HISTORY_AUTHORITY_INVALID')
      }
      owner = { ...owner, ...record.recoveredOwner }
      ownerKeyRevoked = false
    }
  })
  return { head, owner, ownerKeyRevoked, staff, revokedDeviceIds: [...revokedDeviceIds].sort(),
    revokedSigningKeyIds: [...revokedSigningKeyIds].sort(), minimumEpochByDevice }
}

function canonicalBytes(value: string, size: number): Uint8Array {
  if (typeof value !== 'string' || value.length !== Math.ceil(size * 4 / 3)) {
    throw new Error('REVOCATION_HISTORY_SIGNATURE_INVALID')
  }
  const bytes = fromBase64Url(value)
  if (bytes.length !== size || toBase64Url(bytes) !== value) {
    throw new Error('REVOCATION_HISTORY_SIGNATURE_INVALID')
  }
  return bytes
}

/**
 * Pass the authority from records trusted before this version, not as claimed by the server serving
 * history.
 */
export async function verifyRevocationSuccessor(
  head: RevocationHead,
  record: RevocationRecord,
  signature: string,
  authority: RevocationAuthority,
): Promise<RevocationHead> {
  if (record.action === 'checkpoint' || record.organizationId !== head.organizationId ||
      !Number.isSafeInteger(head.revision) || head.revision < 1 || !HASH.test(head.hash) ||
      !Number.isSafeInteger(record.revision) || record.revision !== head.revision + 1 ||
      record.previousRevision !== head.revision || record.previousHash !== head.hash) {
    throw new Error('REVOCATION_HISTORY_LINK_INVALID')
  }
  return verifyRevocationRecord(record, signature, authority)
}

/** The initial base point is verified with the signature of an Owner device confirmed in advance. */
export async function verifyRevocationCheckpoint(
  record: RevocationRecord,
  signature: string,
  authority: RevocationAuthority,
): Promise<RevocationHead> {
  if (record.action !== 'checkpoint' || record.revision !== 1 ||
      record.previousRevision !== 0 || record.previousHash !== '0'.repeat(64)) {
    throw new Error('REVOCATION_HISTORY_LINK_INVALID')
  }
  if (authority.role !== 'owner' || record.targetUserId !== authority.userId) {
    throw new Error('REVOCATION_HISTORY_AUTHORITY_INVALID')
  }
  return verifyRevocationRecord(record, signature, authority)
}

async function verifyRevocationRecord(
  record: RevocationRecord,
  signature: string,
  authority: RevocationAuthority,
): Promise<RevocationHead> {
  if (![record.organizationId, record.actorUserId, record.actorDeviceId, record.targetUserId].every(isIdentityUuid) ||
      typeof record.actorSigningKeyId !== 'string' || !KEY_ID.test(record.actorSigningKeyId) ||
      !ACTIONS.includes(record.action) ||
      !isSortedUniqueList(record.revokedDeviceIds, isIdentityUuid) ||
      !isSortedUniqueList(record.revokedSigningKeyIds, (value) => KEY_ID.test(value))) {
    throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  }
  const details = record.keyRevocation
  if (record.action === 'signing-key-revoke'
    ? !details || !isIdentityUuid(details.deviceId) || !Number.isSafeInteger(details.minimumEpoch) ||
      details.minimumEpoch < 0 || record.revokedDeviceIds.length !== 0 || record.revokedSigningKeyIds.length !== 1
    : details !== undefined) {
    throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  }
  const successor = record.ownerTransfer
  if (record.action === 'owner-transfer'
    ? !successor || !isIdentityUuid(successor.id) || !isIdentityUuid(successor.deviceId) ||
      !isIdentityUuid(successor.signingKeyId) || successor.deviceId === record.actorDeviceId ||
      record.revokedDeviceIds.includes(successor.deviceId) || !record.revokedDeviceIds.includes(record.actorDeviceId) ||
      record.revokedSigningKeyIds.length !== 1 || record.revokedSigningKeyIds[0] !== record.actorSigningKeyId ||
      record.targetUserId === record.actorUserId
    : successor !== undefined) {
    throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  }
  if (successor) {
    canonicalBytes(successor.rotationDigest, 32)
    canonicalBytes(successor.publicKey, 32)
  }
  const recoveryKey = record.recoveryPublicKey
  if (record.action === 'owner-recovery-key'
    ? record.actorRole !== 'owner' || record.targetUserId !== record.actorUserId || recoveryKey === undefined ||
      record.revokedDeviceIds.length !== 0 || record.revokedSigningKeyIds.length !== 0
    : recoveryKey !== undefined) throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  if (recoveryKey !== null && recoveryKey !== undefined) canonicalBytes(recoveryKey, 32)
  const recovered = record.recoveredOwner
  if (record.action === 'owner-recover'
    ? record.actorRole !== 'owner' || record.targetUserId !== record.actorUserId ||
      !recovered || !isIdentityUuid(recovered.deviceId) || !isIdentityUuid(recovered.signingKeyId) ||
      recovered.deviceId === record.actorDeviceId || recovered.signingKeyId === record.actorSigningKeyId ||
      recovered.publicKey === authority.publicKey || recovered.publicKey === authority.recoveryPublicKey ||
      record.revokedDeviceIds.length !== 1 || record.revokedDeviceIds[0] !== record.actorDeviceId ||
      record.revokedSigningKeyIds.length !== 1 || record.revokedSigningKeyIds[0] !== record.actorSigningKeyId
    : recovered !== undefined) throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  if (recovered) canonicalBytes(recovered.publicKey, 32)
  const staff = record.staffGrant
  if (record.action === 'staff-grant'
    ? !staff || record.actorRole !== 'owner' || record.targetUserId === record.actorUserId ||
      !isIdentityUuid(staff.deviceId) || staff.deviceId === record.actorDeviceId || !isIdentityUuid(staff.signingKeyId) ||
      (staff.role !== 'manager' && staff.role !== 'member') ||
      record.revokedDeviceIds.length !== 0 || record.revokedSigningKeyIds.length !== 0
    : staff !== undefined) throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  if (staff) canonicalBytes(staff.publicKey, 32)
  if (record.organizationId !== authority.organizationId ||
      record.actorUserId !== authority.userId ||
      record.actorDeviceId !== authority.deviceId || record.actorSigningKeyId !== authority.signingKeyId ||
      record.actorRole !== authority.role ||
      (authority.role !== 'owner' && ((authority.role !== 'member' && authority.role !== 'manager') || record.targetUserId !== authority.userId ||
        record.action === 'staff-suspend' || record.action === 'owner-transfer'))) {
    throw new Error('REVOCATION_HISTORY_AUTHORITY_INVALID')
  }
  const { organizationId, revision } = record
  const bytes = revocationRecordBytes(record)
  const publicKey = record.action === 'owner-recover' ? authority.recoveryPublicKey : authority.publicKey
  if (!publicKey) throw new Error('REVOCATION_HISTORY_AUTHORITY_INVALID')
  await verifyRevocationSignature(bytes, signature, publicKey)
  return { organizationId, revision, hash: await sha256Hex(bytes) }
}

async function verifyRevocationSignature(bytes: Uint8Array, signature: string, publicKey: string): Promise<void> {
  const key = await crypto.subtle.importKey('raw', canonicalBytes(publicKey, 32) as BufferSource, 'Ed25519', false, ['verify'])
  const valid = await crypto.subtle.verify('Ed25519', key, canonicalBytes(signature, 64) as BufferSource, bytes as BufferSource)
  if (!valid) throw new Error('REVOCATION_HISTORY_SIGNATURE_INVALID')
}
