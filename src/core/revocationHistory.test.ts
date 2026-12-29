import { describe, expect, it } from 'vitest'
import { toBase64Url } from './encoding'
import {
  revocationRecordBytes,
  revocationAuthorityGrantBytes,
  verifyRevocationAuthorityGrant,
  verifyRevocationPage,
  verifyOwnerRevocationPage,
  verifyRevocationSuccessor,
  verifyRevocationCheckpoint,
  type RevocationRecord,
} from './revocationHistory'

describe('署名付き失効履歴の続き', () => {
  it('照合済みの管理者が組織・担当者・端末・鍵と権限を署名した場合だけスタッフの権限を確認する', async () => {
    const ownerPair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
    const staffPair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
    const rawKey = async (key: CryptoKey) => toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', key)))
    const owner = {
      organizationId: crypto.randomUUID(), userId: crypto.randomUUID(), deviceId: crypto.randomUUID(),
      signingKeyId: crypto.randomUUID(), role: 'owner' as const, publicKey: await rawKey(ownerPair.publicKey),
    }
    const subject = {
      organizationId: owner.organizationId, userId: crypto.randomUUID(), deviceId: crypto.randomUUID(),
      signingKeyId: crypto.randomUUID(), role: 'member' as const, publicKey: await rawKey(staffPair.publicKey),
    }
    const grant = { subject, issuerUserId: owner.userId, issuerDeviceId: owner.deviceId, issuerSigningKeyId: owner.signingKeyId }
    const signature = toBase64Url(new Uint8Array(await crypto.subtle.sign('Ed25519', ownerPair.privateKey,
      revocationAuthorityGrantBytes(grant) as BufferSource)))
    await expect(verifyRevocationAuthorityGrant(grant, signature, owner)).resolves.toEqual(subject)
    await expect(verifyRevocationAuthorityGrant({ ...grant, subject: { ...subject, role: 'manager' } }, signature, owner)).rejects.toThrow()
    await expect(verifyRevocationAuthorityGrant({ ...grant, subject: { ...subject, publicKey: owner.publicKey } }, signature, owner)).rejects.toThrow()
    await expect(verifyRevocationAuthorityGrant({ ...grant, subject: { ...subject, organizationId: crypto.randomUUID() } }, signature, owner))
      .rejects.toThrow('REVOCATION_HISTORY_AUTHORITY_INVALID')
    await expect(verifyRevocationAuthorityGrant(grant, signature, { ...owner, role: 'manager' }))
      .rejects.toThrow('REVOCATION_HISTORY_AUTHORITY_INVALID')
  })

  it('受け入れ済みの版に続く担当端末の署名だけを受け付ける', async () => {
    const pair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
    const record: RevocationRecord = {
      organizationId: crypto.randomUUID(),
      actorUserId: crypto.randomUUID(),
      actorDeviceId: crypto.randomUUID(),
      actorSigningKeyId: crypto.randomUUID(),
      actorRole: 'owner',
      action: 'device-revoke',
      targetUserId: crypto.randomUUID(),
      revokedDeviceIds: [crypto.randomUUID()],
      revokedSigningKeyIds: [crypto.randomUUID()],
      previousRevision: 4,
      previousHash: 'a'.repeat(64),
      revision: 5,
    }
    const authority = {
      organizationId: record.organizationId,
      userId: record.actorUserId,
      deviceId: record.actorDeviceId,
      signingKeyId: record.actorSigningKeyId,
      role: 'owner' as const,
      publicKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))),
    }
    const head = { organizationId: record.organizationId, revision: 4, hash: record.previousHash }
    const sign = async (entry: RevocationRecord) => toBase64Url(new Uint8Array(
      await crypto.subtle.sign('Ed25519', pair.privateKey, revocationRecordBytes(entry) as BufferSource),
    ))
    const checkpoint: RevocationRecord = { ...record, action: 'checkpoint', previousRevision: 0,
      previousHash: '0'.repeat(64), revision: 1, targetUserId: record.actorUserId }
    const checkpointProof = await sign(checkpoint)
    await expect(verifyRevocationCheckpoint(checkpoint, checkpointProof, authority))
      .resolves.toMatchObject({ organizationId: authority.organizationId, revision: 1 })
    await expect(verifyRevocationCheckpoint({ ...checkpoint, revokedDeviceIds: [] }, checkpointProof, authority))
      .rejects.toThrow('REVOCATION_HISTORY_SIGNATURE_INVALID')
    await expect(verifyRevocationCheckpoint(checkpoint, checkpointProof, { ...authority, role: 'member' }))
      .rejects.toThrow('REVOCATION_HISTORY_AUTHORITY_INVALID')

    const signature = await sign(record)
    const next = await verifyRevocationSuccessor(head, record, signature, authority)
    expect(next).toEqual({ organizationId: record.organizationId, revision: 5, hash: expect.stringMatching(/^[0-9a-f]{64}$/u) })
    expect(next.hash).not.toBe(head.hash)
    const payload = new TextDecoder().decode(revocationRecordBytes(record))
    const records = [{ payload, signature }]
    const resolveAuthority = () => authority
    await expect(verifyRevocationPage(head, { head: next, records }, resolveAuthority)).resolves.toEqual(next)
    await expect(verifyRevocationPage(next, { head, records: [] }, resolveAuthority))
      .rejects.toThrow('REVOCATION_HISTORY_LINK_INVALID')
    await expect(verifyRevocationPage(next, { head: { ...next, hash: 'c'.repeat(64) }, records: [] }, resolveAuthority))
      .rejects.toThrow('REVOCATION_HISTORY_LINK_INVALID')
    await expect(verifyRevocationPage(head, { head: next, records: [] }, resolveAuthority))
      .rejects.toThrow('REVOCATION_HISTORY_LINK_INVALID')
    await expect(verifyRevocationPage(head, { head: next, records: [{ payload: payload + ' ', signature }] }, resolveAuthority))
      .rejects.toThrow('REVOCATION_HISTORY_RECORD_INVALID')
    await expect(verifyRevocationPage(head, { head: next, records }, () => undefined))
      .rejects.toThrow('REVOCATION_HISTORY_AUTHORITY_INVALID')


    const gap = { ...record, revision: 6 }
    const fork = { ...record, previousHash: 'b'.repeat(64) }
    const anotherOrganization = { ...record, organizationId: crypto.randomUUID() }
    await expect(verifyRevocationSuccessor(next, record, signature, authority)).rejects.toThrow('REVOCATION_HISTORY_LINK_INVALID')
    await expect(verifyRevocationSuccessor(head, gap, await sign(gap), authority)).rejects.toThrow('REVOCATION_HISTORY_LINK_INVALID')
    await expect(verifyRevocationSuccessor(head, fork, await sign(fork), authority)).rejects.toThrow('REVOCATION_HISTORY_LINK_INVALID')
    await expect(verifyRevocationSuccessor(head, anotherOrganization, await sign(anotherOrganization), authority)).rejects.toThrow('REVOCATION_HISTORY_LINK_INVALID')
    await expect(verifyRevocationSuccessor(head, { ...record, targetUserId: crypto.randomUUID() }, signature, authority)).rejects.toThrow('REVOCATION_HISTORY_SIGNATURE_INVALID')
    await expect(verifyRevocationSuccessor(head, record, signature, { ...authority, role: 'member' })).rejects.toThrow('REVOCATION_HISTORY_AUTHORITY_INVALID')

    const keyRevocation: RevocationRecord = {
      ...record,
      action: 'signing-key-revoke',
      revokedDeviceIds: [],
      keyRevocation: { deviceId: record.revokedDeviceIds[0]!, minimumEpoch: 7 },
    }
    const transfer: RevocationRecord = {
      ...record,
      action: 'owner-transfer',
      revokedDeviceIds: [record.actorDeviceId],
      revokedSigningKeyIds: [record.actorSigningKeyId],
      ownerTransfer: {
        id: crypto.randomUUID(),
        rotationDigest: toBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        deviceId: crypto.randomUUID(),
        signingKeyId: crypto.randomUUID(),
        publicKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw',
          (await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])).publicKey))),
      },
    }
    const transferProof = await sign(transfer)
    await expect(verifyRevocationSuccessor(head, transfer, transferProof, authority)).resolves.toMatchObject({ revision: 5 })
    await expect(verifyRevocationSuccessor(head, {
      ...transfer, ownerTransfer: { ...transfer.ownerTransfer!, deviceId: crypto.randomUUID() },
    }, transferProof, authority)).rejects.toThrow('REVOCATION_HISTORY_SIGNATURE_INVALID')

    const keyProof = await sign(keyRevocation)
    await expect(verifyRevocationSuccessor(head, keyRevocation, keyProof, authority)).resolves.toMatchObject({ revision: 5 })
    await expect(verifyRevocationSuccessor(head, {
      ...keyRevocation,
      keyRevocation: { ...keyRevocation.keyRevocation!, minimumEpoch: 8 },
    }, keyProof, authority)).rejects.toThrow('REVOCATION_HISTORY_SIGNATURE_INVALID')

    const recoveryKey = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
    const recoveryPublicKey = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', recoveryKey.publicKey)))
    const registration: RevocationRecord = { ...record, targetUserId: record.actorUserId,
      action: 'owner-recovery-key', revokedDeviceIds: [], revokedSigningKeyIds: [], recoveryPublicKey }
    const registrationHead = await verifyRevocationSuccessor(head, registration, await sign(registration), authority)
    const replacementKey = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
    const recoveredOwner = { deviceId: crypto.randomUUID(), signingKeyId: crypto.randomUUID(),
      publicKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', replacementKey.publicKey))) }
    const recovered: RevocationRecord = { ...record, targetUserId: record.actorUserId, action: 'owner-recover',
      previousRevision: registrationHead.revision, previousHash: registrationHead.hash, revision: registrationHead.revision + 1,
      revokedDeviceIds: [record.actorDeviceId], revokedSigningKeyIds: [record.actorSigningKeyId], recoveredOwner }
    const recoverySignature = toBase64Url(new Uint8Array(await crypto.subtle.sign('Ed25519', recoveryKey.privateKey,
      revocationRecordBytes(recovered) as BufferSource)))
    await expect(verifyRevocationSuccessor(registrationHead, recovered, recoverySignature, authority))
      .rejects.toThrow('REVOCATION_HISTORY_AUTHORITY_INVALID')
    await expect(verifyRevocationSuccessor(registrationHead, recovered, recoverySignature, { ...authority, recoveryPublicKey }))
      .resolves.toMatchObject({ revision: registrationHead.revision + 1 })
    await expect(verifyRevocationSuccessor(registrationHead, recovered, await sign(recovered), { ...authority, recoveryPublicKey }))
      .rejects.toThrow('REVOCATION_HISTORY_SIGNATURE_INVALID')
    const entry = (record: RevocationRecord, signature: string) => ({
      payload: new TextDecoder().decode(revocationRecordBytes(record)), signature,
    })
    const afterRegistration = await verifyOwnerRevocationPage(
      { head, owner: authority, ownerKeyRevoked: false },
      { head: registrationHead, records: [entry(registration, await sign(registration))] },
    )
    expect(afterRegistration.owner.recoveryPublicKey).toBe(recoveryPublicKey)
    const staffKey = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
    const staffGrant = { deviceId: crypto.randomUUID(), signingKeyId: crypto.randomUUID(), role: 'member' as const,
      publicKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', staffKey.publicKey))) }
    const staffUser = crypto.randomUUID()
    const grantRecord: RevocationRecord = {
      ...registration, recoveryPublicKey: undefined, action: 'staff-grant', staffGrant, targetUserId: staffUser,
      previousRevision: registrationHead.revision, previousHash: registrationHead.hash, revision: registrationHead.revision + 1,
    }
    const grantProof = await sign(grantRecord)
    const grantHead = await verifyRevocationSuccessor(registrationHead, grantRecord, grantProof, afterRegistration.owner)
    const afterGrant = await verifyOwnerRevocationPage(afterRegistration,
      { head: grantHead, records: [entry(grantRecord, grantProof)] })
    const staffAuthority = afterGrant.staff?.[staffGrant.deviceId]
    expect(staffAuthority).toMatchObject({ ...staffGrant, userId: staffUser })
    const baseStaffRecord: RevocationRecord = {
      ...record, actorUserId: staffUser, actorDeviceId: staffGrant.deviceId, actorSigningKeyId: staffGrant.signingKeyId,
      actorRole: 'member', targetUserId: staffUser, action: 'device-revoke', revokedDeviceIds: [staffGrant.deviceId],
      revokedSigningKeyIds: [], previousRevision: grantHead.revision, previousHash: grantHead.hash, revision: grantHead.revision + 1,
    }
    const staffSign = async (value: RevocationRecord) => toBase64Url(new Uint8Array(await crypto.subtle.sign('Ed25519',
      staffKey.privateKey, revocationRecordBytes(value) as BufferSource)))
    const ownProof = await staffSign(baseStaffRecord)
    const ownHead = await verifyRevocationSuccessor(grantHead, baseStaffRecord, ownProof, staffAuthority!)
    const afterStaffRevoke = await verifyOwnerRevocationPage(afterGrant,
      { head: ownHead, records: [entry(baseStaffRecord, ownProof)] })
    expect(afterStaffRevoke.staff?.[staffGrant.deviceId]).toBeUndefined()
    const foreignRevoke = { ...baseStaffRecord, revokedDeviceIds: [authority.deviceId] }
    const foreignProof = await staffSign(foreignRevoke)
    const foreignHead = await verifyRevocationSuccessor(grantHead, foreignRevoke, foreignProof, staffAuthority!)
    await expect(verifyOwnerRevocationPage(afterGrant,
      { head: foreignHead, records: [entry(foreignRevoke, foreignProof)] })).rejects.toThrow('REVOCATION_HISTORY_AUTHORITY_INVALID')
    const recoveredHead = await verifyRevocationSuccessor(registrationHead, recovered, recoverySignature, afterRegistration.owner)
    const afterRecovery = await verifyOwnerRevocationPage(afterRegistration,
      { head: recoveredHead, records: [entry(recovered, recoverySignature)] })
    expect(afterRecovery.owner).toMatchObject(recoveredOwner)
    expect(afterRegistration.owner.deviceId).toBe(authority.deviceId)
    await expect(verifyOwnerRevocationPage({ ...afterRegistration, owner: authority },
      { head: recoveredHead, records: [entry(recovered, recoverySignature)] })).rejects.toThrow('REVOCATION_HISTORY_AUTHORITY_INVALID')

    const revokeOwnerKey: RevocationRecord = {
      ...keyRevocation,
      previousRevision: registrationHead.revision, previousHash: registrationHead.hash,
      revision: registrationHead.revision + 1,
      revokedSigningKeyIds: [authority.signingKeyId],
      keyRevocation: { deviceId: authority.deviceId, minimumEpoch: 8 },
    }
    const revokedHead = await verifyRevocationSuccessor(
      registrationHead, revokeOwnerKey, await sign(revokeOwnerKey), afterRegistration.owner,
    )
    const afterRevocation = await verifyOwnerRevocationPage(afterRegistration,
      { head: revokedHead, records: [entry(revokeOwnerKey, await sign(revokeOwnerKey))] })
    expect(afterRevocation.ownerKeyRevoked).toBe(true)
    const registrationAfterRevocation: RevocationRecord = {
      ...registration, previousRevision: revokedHead.revision, previousHash: revokedHead.hash, revision: revokedHead.revision + 1,
    }
    const forgedHead = await verifyRevocationSuccessor(
      revokedHead, registrationAfterRevocation, await sign(registrationAfterRevocation), afterRegistration.owner,
    )
    await expect(verifyOwnerRevocationPage(afterRevocation,
      { head: forgedHead, records: [entry(registrationAfterRevocation, await sign(registrationAfterRevocation))] }))
      .rejects.toThrow('REVOCATION_HISTORY_AUTHORITY_INVALID')

  })
})
