import { describe, expect, it } from 'vitest'
import { generatePairingKeyPair } from './pairing'
import { fromBase64Url, toBase64Url } from './encoding'
import { withSyncRevision } from './syncRevision'
import {
  decryptConfirmedStaffProvisioningBundle,
  decryptOwnerStaffProvisioningBundle,
  encryptConfirmedStaffProvisioningBundle,
  encryptOwnerStaffProvisioningBundle,
  type OwnerStaffProvisioningBundleV1,
} from './staffProvisioning'
import { createTransferInviteSecret, signTransferConfirmation, type TransferTranscript } from './transferAuthentication'

const b64=(n:number)=>toBase64Url(new Uint8Array(n).fill(7))
describe('staff zero-knowledge provisioning bundle',()=>{
  it('binds encrypted DEKs to invitation and staff ephemeral key',async()=>{
    const owner=await generatePairingKeyPair();const staff=await generatePairingKeyPair();const other=await generatePairingKeyPair();const now=Date.now()
    const bundle:OwnerStaffProvisioningBundleV1={format:'key-vault-staff-provisioning-plaintext',version:1,organizationId:'org',userId:'staff',ownerUserId:'owner',role:'member',
      shared:{spaceId:'shared',revision:2,dek:b64(32),envelope:{format:'key-vault-envelope',formatVersion:1,vaultId:'vault-shared',spaceId:'shared',kdf:{name:'argon2id',salt:b64(16),userKekSalt:b64(32),memoryKiB:65536,iterations:3,parallelism:1},wrappedKeys:[],payload:{algorithm:'AES-GCM',iv:b64(12),ciphertext:b64(32)},payloadHash:b64(32)}},
      personal:{spaceId:'personal',vaultId:'vault-personal',dek:b64(32),managementWrappedKey:{recipientType:'organization-management',recipientId:'org',algorithm:'AES-GCM',iv:b64(12),ciphertext:b64(48)}},issuedAt:new Date(now).toISOString(),expiresAt:new Date(now+24*60*60_000).toISOString()}
    const encrypted=await encryptOwnerStaffProvisioningBundle(bundle,'invite',owner,staff.publicKey)
    expect(JSON.stringify(encrypted)).not.toContain(bundle.shared.dek)
    await expect(decryptOwnerStaffProvisioningBundle(encrypted,'invite',staff)).resolves.toEqual(bundle)
    await expect(decryptOwnerStaffProvisioningBundle(encrypted,'invite',other)).rejects.toThrow(/modified/)
    await expect(decryptOwnerStaffProvisioningBundle(encrypted,'other-invite',staff)).rejects.toThrow(/modified/)

    const transcript: TransferTranscript = {
      version: 2, purpose: 'staff-provisioning', syncBaseUrl: 'https://vault.example/api',
      transferId: 'invite', organizationId: bundle.organizationId,
      sender: { userId: bundle.ownerUserId, role: 'owner', publicKey: owner.publicKey },
      recipient: { userId: bundle.userId, role: bundle.role, publicKey: staff.publicKey, deviceId: 'staff-device' },
      recipientDeviceName: 'Notebook', expiresAt: Date.parse(bundle.expiresAt),
    }
    const secret = createTransferInviteSecret()
    const staffConfirmation = await signTransferConfirmation(secret, 'recipient', transcript)
    const ownerConfirmation = await signTransferConfirmation(secret, 'sender', transcript)
    const changedRecipient = { ...transcript, recipient: { ...transcript.recipient, publicKey: other.publicKey } }
    await expect(encryptConfirmedStaffProvisioningBundle(bundle, owner, changedRecipient, secret, staffConfirmation))
      .rejects.toThrow(/confirmation/)
    const malformedBundle = { ...bundle, shared: { ...bundle.shared, dek: b64(31) } }
    await expect(encryptConfirmedStaffProvisioningBundle(malformedBundle, owner, changedRecipient, secret, staffConfirmation))
      .rejects.toThrow(/confirmation/)
    await expect(encryptConfirmedStaffProvisioningBundle(malformedBundle, owner, transcript, secret, staffConfirmation))
      .rejects.toThrow(/data is invalid/)
    const sealed = await encryptConfirmedStaffProvisioningBundle(bundle, owner, transcript, secret, staffConfirmation)
    expect(sealed.version).toBe(2)
    await expect(decryptConfirmedStaffProvisioningBundle(sealed, staff, transcript, secret, ownerConfirmation))
      .resolves.toEqual(bundle)
    const signed = await withSyncRevision(fromBase64Url(bundle.shared.dek),
      { ...bundle.shared.envelope, formatVersion: 2 }, bundle.shared.revision)
    const versioned = { ...bundle, shared: { ...bundle.shared, envelope: signed } }
    const versionedBundle = await encryptConfirmedStaffProvisioningBundle(versioned, owner, transcript, secret, staffConfirmation)
    await expect(decryptConfirmedStaffProvisioningBundle(versionedBundle, staff, transcript, secret, ownerConfirmation))
      .resolves.toEqual(versioned)
    const wrongRevision = { ...versioned, shared: { ...versioned.shared, revision: bundle.shared.revision + 1 } }
    await expect(encryptConfirmedStaffProvisioningBundle(wrongRevision, owner, transcript, secret, staffConfirmation))
      .rejects.toThrow(/revision is invalid/)
    await expect(decryptConfirmedStaffProvisioningBundle(encrypted, staff, transcript, secret, ownerConfirmation))
      .rejects.toThrow(/modified/)
    const changedName = { ...transcript, recipientDeviceName: 'Another notebook' }
    const changedConfirmation = await signTransferConfirmation(secret, 'sender', changedName)
    await expect(decryptConfirmedStaffProvisioningBundle(sealed, staff, changedName, secret, changedConfirmation))
      .rejects.toThrow(/modified/)
  })
  it('accepts a server clock a few seconds ahead of this device, but not a longer lifetime',async()=>{
    const owner=await generatePairingKeyPair();const staff=await generatePairingKeyPair();const now=Date.now()
    {
    const bundle:OwnerStaffProvisioningBundleV1={format:'key-vault-staff-provisioning-plaintext',version:1,organizationId:'org',userId:'staff',ownerUserId:'owner',role:'member',
      shared:{spaceId:'shared',revision:2,dek:b64(32),envelope:{format:'key-vault-envelope',formatVersion:1,vaultId:'vault-shared',spaceId:'shared',kdf:{name:'argon2id',salt:b64(16),userKekSalt:b64(32),memoryKiB:65536,iterations:3,parallelism:1},wrappedKeys:[],payload:{algorithm:'AES-GCM',iv:b64(12),ciphertext:b64(32)},payloadHash:b64(32)}},
      personal:{spaceId:'personal',vaultId:'vault-personal',dek:b64(32),managementWrappedKey:{recipientType:'organization-management',recipientId:'org',algorithm:'AES-GCM',iv:b64(12),ciphertext:b64(48)}},issuedAt:new Date(now).toISOString(),expiresAt:new Date(now+24*60*60_000+6_000).toISOString()}
    const encrypted=await encryptOwnerStaffProvisioningBundle(bundle,'invite',owner,staff.publicKey)
    await expect(decryptOwnerStaffProvisioningBundle(encrypted,'invite',staff)).resolves.toEqual(bundle)
    }
    const bundle:OwnerStaffProvisioningBundleV1={format:'key-vault-staff-provisioning-plaintext',version:1,organizationId:'org',userId:'staff',ownerUserId:'owner',role:'member',
      shared:{spaceId:'shared',revision:2,dek:b64(32),envelope:{format:'key-vault-envelope',formatVersion:1,vaultId:'vault-shared',spaceId:'shared',kdf:{name:'argon2id',salt:b64(16),userKekSalt:b64(32),memoryKiB:65536,iterations:3,parallelism:1},wrappedKeys:[],payload:{algorithm:'AES-GCM',iv:b64(12),ciphertext:b64(32)},payloadHash:b64(32)}},
      personal:{spaceId:'personal',vaultId:'vault-personal',dek:b64(32),managementWrappedKey:{recipientType:'organization-management',recipientId:'org',algorithm:'AES-GCM',iv:b64(12),ciphertext:b64(48)}},issuedAt:new Date(now).toISOString(),expiresAt:new Date(now+24*60*60_000+6*60_000).toISOString()}
    await expect(encryptOwnerStaffProvisioningBundle(bundle,'invite',owner,staff.publicKey)).rejects.toThrow(/expiry is invalid/)
  })
})
