import { afterEach, describe, expect, it } from 'vitest'
import { closeRecordingServers, recordingServer } from './recordingServer.testkit'
import { HttpDevicePairingClient, HttpEncryptedSyncTransport } from './syncClient'

afterEach(closeRecordingServers)

describe('HttpEncryptedSyncTransport URL routing', () => {
  it('uses /api/v1 once for the XServer default base URL', async () => {
    const { origin, requests } = await recordingServer([{ headers: { 'x-vault-revision': '7' } }])
    await expect(new HttpEncryptedSyncTransport(`${origin}/api`).head('space-id', 'token')).resolves.toBe(7)
    expect(requests.map(({ method, url }) => `${method} ${url}`)).toEqual(['HEAD /api/v1/spaces/space-id'])
  })

  it('adds /api/v1 for a server origin', async () => {
    const { origin, requests } = await recordingServer([{ headers: { 'x-vault-revision': '1' } }])
    await new HttpEncryptedSyncTransport(origin).head('space-id', 'token')
    expect(requests.map(({ url }) => url)).toEqual(['/api/v1/spaces/space-id'])
  })

  it('reads the revision header emitted by the Node and XServer APIs', async () => {
    const { origin } = await recordingServer([{ headers: { 'X-Key-Vault-Revision': '9' } }])
    await expect(new HttpEncryptedSyncTransport(origin).head('space-id', 'token')).resolves.toBe(9)
  })

  it('fails closed when a HEAD response has no valid revision identity', async () => {
    const { origin } = await recordingServer([{}])
    await expect(new HttpEncryptedSyncTransport(origin).head('space-id', 'token')).rejects.toThrow('revision')
  })
})

describe('HttpDevicePairingClient', () => {
  it('keeps pairing codes and device tokens out of URLs', async () => {
    const { origin, requests } = await recordingServer([
      { body: { pairingId: 'pair', state: 'joined', expiresAt: 'later' } },
      { body: { pairingId: 'pair', state: 'approved', encryptedTransfer: {}, approverPublicKey: 'pub-a', newDevicePublicKey: 'pub-b', expiresAt: 'later' } },
      { body: { pairingId: 'pair', state: 'completed', deviceId: 'device' } },
    ])
    const client = new HttpDevicePairingClient(`${origin}/api`)
    await client.join({
      pairingId: 'pair', pairingCode: 'pair-code', deviceId: 'device', deviceName: 'iPhone',
      clientType: 'iphone', newDevicePublicKey: 'public-key',
    })
    await client.complete('pair', 'pair-code')
    await client.acknowledge('pair', 'pair-code', 'device-token')
    expect(requests).toHaveLength(3)
    for (const { url } of requests) expect(url).not.toMatch(/pair-code|device-token/)
    expect(requests[0]!.url).toBe('/api/v1/devices/pair/pair/join')
    expect(requests[2]!.headers.authorization).toBe('Pairing device-token')
  })
})
