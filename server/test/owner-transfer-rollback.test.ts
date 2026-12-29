import { randomUUID, createHash, generateKeyPairSync } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { buildServer } from '../src/app.js'

describe('Legacy Owner transfer', () => {
  const paths: string[] = []
  afterEach(() => { for (const path of paths.splice(0)) rmSync(path, { recursive: true, force: true }) })

  it('leaves roles, organization binding, and credentials unchanged when approval is missing', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'key-vault-owner-rollback-')); paths.push(directory)
    const databasePath = join(directory, 'vault.sqlite')
    const ownerId = '00000000-0000-4000-8000-000000000002'; const ownerDeviceId = '00000000-0000-4000-8000-000000000003'
    const organizationId = '00000000-0000-4000-8000-000000000001'; const ownerToken = 'owner-token-that-is-long-enough-for-test'
    const app = await buildServer({ port: 8787, host: '127.0.0.1', databasePath,
      allowedOrigins: ['https://vault.example.test'], revisionRetention: 2, maxEnvelopeBytes: 64 * 1024, trustProxy: false,
      bootstrap: { organizationId, organizationName: 'Test', ownerUserId: ownerId, ownerEmail: 'owner@example.test',
        ownerDisplayName: 'Owner', ownerDeviceId, ownerDeviceName: 'Owner device', ownerDeviceToken: ownerToken,
        encryptedManagementKey: { algorithm: 'AES-GCM', ciphertext: 'opaque' } } })
    const database = new DatabaseSync(databasePath); const targetId = randomUUID(); const targetDeviceId = randomUUID();
    const transferId = randomUUID(); const now = new Date(); const expiresAt = new Date(now.getTime() + 15 * 60_000).toISOString()
    const wrapped = JSON.stringify({ recipientType: 'user', recipientId: targetId, algorithm: 'AES-GCM',
      iv: Buffer.alloc(12, 1).toString('base64url'), ciphertext: Buffer.alloc(48, 2).toString('base64url') })
    const signing = generateKeyPairSync('ed25519')
    const successor = JSON.stringify({ keyId: randomUUID(), generation: 1,
      publicKey: signing.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64url') })
    database.prepare(`INSERT INTO users(user_id,organization_id,email,display_name,role,status,created_at)
      VALUES(?,?,?,'Target','member','active',?)`).run(targetId, organizationId, 'target@example.test', now.toISOString())
    database.prepare(`INSERT INTO devices(device_id,user_id,token_hash,name,scope,client_type,created_at)
      VALUES(?,?,?,'Target device','full','browser',?)`).run(targetDeviceId, targetId,
        createHash('sha256').update('target-token').digest(), now.toISOString())
    database.prepare(`INSERT INTO owner_transfers(transfer_id,organization_id,old_owner_user_id,target_user_id,
      initiated_by_device_id,code_hash,state,target_public_key,owner_public_key,encrypted_owner_bundle_json,
      wrapped_management_key_json,expires_at,created_at,sender_confirmation) VALUES(?,?,?,?,?,?,'target-wrapped','public','public','{}',?,?,?,?)`)
      .run(transferId, organizationId, ownerId, targetId, ownerDeviceId, Buffer.alloc(32, 3), wrapped, expiresAt,
        now.toISOString(), Buffer.alloc(32, 5).toString('base64url'))
    const legacy = await app.inject({ method: 'POST', url: `/api/v1/owner/transfer/${transferId}/finalize`,
      headers: { authorization: `Bearer ${ownerToken}` }, payload: {} })
    expect(legacy.statusCode).toBe(404)
    database.prepare('UPDATE owner_transfers SET target_signing_key_json=? WHERE transfer_id=?').run(successor, transferId)
    const response = await app.inject({ method: 'POST', url: `/api/v1/owner/transfer/${transferId}/finalize`,
      headers: { authorization: `Bearer ${ownerToken}` }, payload: {} })
    expect(response.statusCode).toBe(409)
    expect((database.prepare('SELECT role FROM users WHERE user_id=?').get(ownerId) as {role:string}).role).toBe('owner')
    expect((database.prepare('SELECT role FROM users WHERE user_id=?').get(targetId) as {role:string}).role).toBe('member')
    expect((database.prepare('SELECT owner_user_id FROM organizations WHERE organization_id=?').get(organizationId) as {owner_user_id:string}).owner_user_id).toBe(ownerId)
    expect((database.prepare('SELECT revoked_at FROM devices WHERE device_id=?').get(ownerDeviceId) as {revoked_at:null}).revoked_at).toBeNull()
    expect((database.prepare('SELECT state FROM owner_transfers WHERE transfer_id=?').get(transferId) as {state:string}).state).toBe('target-wrapped')
    database.close(); await app.close()
  })
})
