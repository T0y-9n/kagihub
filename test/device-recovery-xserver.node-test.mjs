import assert from 'node:assert/strict'
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import test from 'node:test'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

test('XServer preserves a permanent device revocation and allows explicit self-recovery', { timeout: 180_000 }, async t => {
  if (!await xserverPhpAvailable()) {
    t.skip('WSL with PHP, pdo_mysql and MariaDB is required.')
    return
  }
  const php = await startXServerPhp(t, { allowedOrigins: ['http://127.0.0.1'] })
  const userId = randomUUID()
  const currentDeviceId = randomUUID()
  const retiredDeviceId = randomUUID()
  const currentToken = randomBytes(32).toString('base64url')
  const retiredToken = randomBytes(32).toString('base64url')
  await php.install({
    format: 'key-vault-xserver-bootstrap', version: 1,
    bootstrap: {
      organizationId: randomUUID(), organizationName: 'Device recovery',
      ownerUserId: userId, ownerEmail: 'recovery@example.test', ownerDisplayName: 'Owner',
      ownerDeviceId: currentDeviceId, ownerDeviceName: 'Current device', ownerDeviceToken: currentToken,
      encryptedManagementKey: {
        recipientType: 'user', recipientId: userId, algorithm: 'AES-GCM',
        iv: randomBytes(12).toString('base64url'), ciphertext: randomBytes(48).toString('base64url'),
      },
    },
  })
  await php.migrate()
  const retiredHash = createHash('sha256').update(retiredToken).digest('hex')
  await php.execute(`INSERT INTO devices (device_id, user_id, token_hash, name, scope, client_type, created_at)
    VALUES ('${retiredDeviceId}', '${userId}', UNHEX('${retiredHash}'), 'Retired device', 'full', 'desktop', '${new Date().toISOString()}');`)

  const request = (method, path, token, body) => fetch(`${php.baseUrl}/v1/devices${path}`, {
    method, headers: { Authorization: `Bearer ${token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {}),
  })
  const recovery = { deviceId: randomUUID(), deviceToken: randomBytes(32).toString('base64url') }
  assert.equal((await request('DELETE', `/${retiredDeviceId}`, currentToken)).status, 204)
  assert.equal((await request('DELETE', `/${currentDeviceId}`, currentToken)).status, 204)
  assert.equal((await request('POST', '/recover-current', retiredToken)).status, 401)

  const recovered = await request('POST', '/recover-current', currentToken, recovery)
  assert.equal(recovered.status, 200)
  assert.deepEqual(await recovered.json(), { deviceId: recovery.deviceId, state: 'active', revocationRevision: 3 })
  assert.equal((await request('POST', '/recover-current', currentToken, recovery)).status, 401)
  assert.equal((await request('GET', '', currentToken)).status, 401)
  const listed = await request('GET', '', recovery.deviceToken)
  assert.equal(listed.status, 200)
  const { devices } = await listed.json()
  assert.equal(typeof devices.find(device => device.id === currentDeviceId).revokedAt, 'string')
  assert.equal(devices.find(device => device.id === recovery.deviceId).revokedAt, null)
  assert.equal(typeof devices.find(device => device.id === retiredDeviceId).revokedAt, 'string')
})
