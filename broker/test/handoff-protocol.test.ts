import { randomBytes, randomUUID } from 'node:crypto'
import { expect, it } from 'vitest'
import { startBroker } from './handoff-harness.js'

it('issues encrypted delivery grants only when the registered receiver and approving sender agree', async () => {
  const broker = await startBroker(randomBytes(32).toString('base64url'), `chrome-extension://${'e'.repeat(32)}`)
  try {
    const app = 'mail-thunder'
    const base = `/v1/apps/${app}/handoff`
    const registration = {
      appId: app, displayName: 'Mail-Thunder', deliverKeyB64: randomBytes(32).toString('base64url'),
      deliverUrl: `http://127.0.0.1:${broker.port}/v1/keyvault/deliver`, expiresAt: Date.now() + 60_000,
    }
    const request = async () => {
      const reply = await broker.call('local', 'POST', base, {
        requestId: randomUUID(), purpose: 'app_unlock', match: { email: '', hosts: [], profileHint: '試験' }, expiresAt: Date.now() + 30_000,
      })
      expect(reply.status).toBe(202)
      return `${base}/${(reply.body as { handoffId: string }).handoffId}/result`
    }
    expect((await broker.call('local', 'POST', '/v1/apps/register', { ...registration, deliveryProtocol: 2 })).status).toBe(200)
    const protectedResult = await request()
    const pending = await broker.call('extension', 'GET', '/v1/apps/pending')
    expect(pending.body).toMatchObject({ handoffs: [{ appId: app, deliveryProtocol: 2 }] })
    expect((await broker.call('extension', 'POST', protectedResult, { status: 'approve' })).status).toBe(409)
    const protectedGrant = await broker.call('extension', 'POST', protectedResult, { status: 'approve', deliveryProtocol: 2 })
    expect(protectedGrant.status).toBe(200)
    expect(protectedGrant.body).toMatchObject({ deliveryProtocol: 2 })

    expect((await broker.call('local', 'POST', '/v1/apps/register', registration)).status).toBe(200)
    const legacyResult = await request()
    const failed = await broker.call('extension', 'POST', legacyResult, { status: 'approve', deliveryProtocol: 2 })
    expect(failed.status).toBe(409)
    expect(failed.body).not.toHaveProperty('deliverKeyB64')
    const legacyGrant = await broker.call('extension', 'POST', legacyResult, { status: 'approve' })
    expect(legacyGrant.status).toBe(200)
    expect(legacyGrant.body).not.toHaveProperty('deliveryProtocol')
  } finally {
    await broker.close()
  }
})
