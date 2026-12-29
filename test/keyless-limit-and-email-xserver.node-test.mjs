import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import test from 'node:test'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

// The Node server refuses the same sizes and accepts the same addresses (server/src/app.ts).
const KEYLESS_BODY_LIMIT = 262_144

test('XServer limits the body of keyless routes and takes the email addresses the app takes', { timeout: 180_000 }, async t => {
  if (!await xserverPhpAvailable()) {
    t.skip('WSL に PHP 8（pdo_mysql）と MariaDB を入れてください。')
    return
  }
  const php = await startXServerPhp(t, { allowedOrigins: ['http://127.0.0.1'] })
  const ownerUserId = randomUUID(), ownerToken = randomBytes(32).toString('base64url')
  // The app lets the Owner use this address, so the setup package it writes has to install.
  await php.install({
    format: 'key-vault-xserver-bootstrap', version: 1,
    bootstrap: {
      organizationId: randomUUID(), organizationName: 'Limits', ownerUserId, ownerEmail: '代表@example.com', ownerDisplayName: 'Owner',
      ownerDeviceId: randomUUID(), ownerDeviceName: 'Owner device', ownerDeviceToken: ownerToken,
      encryptedManagementKey: { recipientType: 'user', recipientId: ownerUserId, algorithm: 'AES-GCM',
        iv: randomBytes(12).toString('base64url'), ciphertext: randomBytes(48).toString('base64url') },
    },
  })
  const post = (path, body, headers = {}) => fetch(`${php.baseUrl}/v1${path}`, { method: 'POST', body, headers: { 'Content-Type': 'application/json', ...headers } })
  const sized = (length) => `{"pad":"${'x'.repeat(length - '{"pad":""}'.length)}"}`

  const code = randomBytes(32).toString('base64url'), pairing = `/devices/pair/${randomUUID()}`
  for (const path of [`/invitations/${code}/claim`, `${pairing}/join`, `${pairing}/complete`, `${pairing}/ack`]) {
    await t.test(path.replace(/[A-Za-z0-9_-]{36,}/u, ':id'), async () => {
      const over = await post(path, sized(KEYLESS_BODY_LIMIT + 1))
      assert.equal(over.status, 413)
      assert.match(await over.text(), /PAYLOAD_TOO_LARGE/u)
      assert.equal((await post(path, sized(KEYLESS_BODY_LIMIT))).status, 400)
    })
  }

  const owner = { Authorization: `Bearer ${ownerToken}` }
  await t.test('a route behind a device token keeps its larger limit', async () => {
    assert.equal((await post('/owner/invitations', sized(KEYLESS_BODY_LIMIT + 1), owner)).status, 400)
  })

  const invite = (email) => post('/owner/invitations', JSON.stringify({ email, displayName: 'Staff', protocolVersion: 2 }), owner)
  await t.test('an address the app accepts is accepted', async () => {
    for (const email of ['staff@example.com', '担当@example.com', 'staff.@example.com']) assert.equal((await invite(email)).status, 201, email)
  })
  await t.test('an address the app refuses is refused', async () => {
    for (const email of ['staff', 'staff@example', '@example.com', 'a b@example.com', 'a　b@example.com', 'staff@example.com\nx']) assert.equal((await invite(email)).status, 400, email)
  })
})
