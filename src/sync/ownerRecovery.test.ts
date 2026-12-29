import 'fake-indexeddb/auto'
import { afterEach, describe, expect, it } from 'vitest'
import { generateKeyFile } from '../core'
import { createLocalVault } from '../storage/vaultPersistence'
import { listOwnerManagedUsers } from './ownerRecovery'
import { closeRecordingServers, recordingServer } from './recordingServer.testkit'
import { storePairedVaultSyncConfig } from './vaultSync'

const users = [{ id: 'owner', displayName: 'Owner', email: 'owner@example.com', role: 'owner', status: 'active', createdAt: '2026-08-14T00:00:00.000Z' }]

/** A real vault made for this run, set to sync with a local server that records what reaches it. */
async function ownerVault() {
  const { origin, requests } = await recordingServer([{ body: { users } }])
  const session = await createLocalVault(crypto.randomUUID(), await generateKeyFile())
  const deviceToken = crypto.randomUUID() + crypto.randomUUID()
  await storePairedVaultSyncConfig(`${origin}/api`, deviceToken, session)
  return { session, deviceToken, requests }
}

describe('owner recovery API boundary', () => {
  afterEach(closeRecordingServers)

  it('keeps the Owner token in the authorization header and out of the URL', async () => {
    const { session, deviceToken, requests } = await ownerVault()
    await expect(listOwnerManagedUsers(session)).resolves.toEqual(users)
    expect(requests.map(({ method, url }) => `${method} ${url}`)).toEqual(['GET /api/v1/owner/users'])
    expect(requests[0]!.headers.authorization).toBe(`Bearer ${deviceToken}`)
  })

  it('rejects non-Owner sessions before any network request', async () => {
    const { session, requests } = await ownerVault()
    const member = { ...session, identity: { ...session.identity, role: 'member' as const, userId: 'member' } }
    await expect(listOwnerManagedUsers(member)).rejects.toThrow('管理者端末')
    expect(requests).toEqual([])
  })
})
