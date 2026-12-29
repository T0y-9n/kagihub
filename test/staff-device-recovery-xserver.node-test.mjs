import assert from 'node:assert/strict'
import { createCipheriv, createECDH, createHash, generateKeyPairSync, hkdfSync, randomBytes, randomUUID, sign } from 'node:crypto'
import test from 'node:test'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

const hash = bytes => createHash('sha256').update(bytes).digest('hex')
const encoded = bytes => bytes.toString('base64url')

test('XServer records a confirmed staff recovery once when the new device acknowledges', { timeout: 180_000 }, async t => {
  if (!await xserverPhpAvailable()) {
    t.skip('WSL に PHP 8 と MariaDB が必要です。')
    return
  }
  const php = await startXServerPhp(t, { allowedOrigins: ['http://127.0.0.1'] })
  const organizationId = randomUUID()
  const ownerUserId = randomUUID()
  const ownerDeviceId = randomUUID()
  const staffUserId = randomUUID()
  const deviceId = randomUUID()
  const ownerToken = encoded(randomBytes(32))
  const ownerSigning = generateKeyPairSync('ed25519')
  const ownerPublic = ownerSigning.publicKey.export({ format: 'jwk' }).x
  const signingKeyId = randomUUID()
  const managementIv = randomBytes(12)
  const managementCipher = createCipheriv('aes-256-gcm', randomBytes(32), managementIv)
  const managementKey = Buffer.concat([managementCipher.update(randomBytes(32)), managementCipher.final(), managementCipher.getAuthTag()])
  await php.install({ format: 'key-vault-xserver-bootstrap', version: 1, bootstrap: {
    organizationId, organizationName: 'Staff device recovery', ownerUserId, ownerDeviceId,
    ownerEmail: 'owner@example.test', ownerDisplayName: 'Owner', ownerDeviceName: 'Owner device', ownerDeviceToken: ownerToken,
    ownerSigningKey: { signingKeyId, generation: 1, publicKey: ownerPublic },
    encryptedManagementKey: { recipientType: 'user', recipientId: ownerUserId, algorithm: 'AES-GCM',
      iv: encoded(managementIv), ciphertext: encoded(managementKey) },
  } })
  const registered = await fetch(`${php.baseUrl}/v1/devices/${ownerDeviceId}/signing-key`, {
    method: 'PUT', headers: { Authorization: `Bearer ${ownerToken}`, 'Content-Type': 'application/json', 'If-Match': '0' },
    body: JSON.stringify({ operation_id: randomUUID(), signing_key_id: signingKeyId, key_generation: 1,
      algorithm: 'Ed25519', public_key_base64url: ownerPublic, minimum_unlock_epoch: 1 }),
  })
  assert.equal(registered.status, 200, await registered.text())
  await php.execute(`INSERT INTO users (user_id, organization_id, email, display_name, role, status, created_at)
    VALUES ('${staffUserId}', '${organizationId}', 'staff@example.test', 'Staff', 'member', 'active', '${new Date().toISOString()}')`)

  await php.migrate()

  const call = (path, payload, authorization) => fetch(`${php.baseUrl}/v1${path}`, {
    method: payload === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json', ...(authorization ? { Authorization: authorization } : {}) },
    body: payload === undefined ? undefined : JSON.stringify(payload),
  })
  const owner = `Bearer ${ownerToken}`
  const sharedSpace = { id: randomUUID(), revision: 1 }
  const created = await call('/spaces', { id: sharedSpace.id, kind: 'shared',
    envelope: { format: 'key-vault-envelope', formatVersion: 1, vaultId: sharedSpace.id, spaceId: sharedSpace.id,
      kdf: { name: 'argon2id', salt: encoded(randomBytes(16)), userKekSalt: encoded(randomBytes(32)),
        memoryKiB: 65536, iterations: 3, parallelism: 1 },
      wrappedKeys: [{ recipientType: 'organization-management', recipientId: organizationId, algorithm: 'AES-GCM',
        iv: encoded(randomBytes(12)), ciphertext: encoded(managementKey) }],
      payload: { algorithm: 'AES-GCM', iv: encoded(randomBytes(12)), ciphertext: encoded(managementKey) },
      payloadHash: encoded(randomBytes(32)) } }, owner)
  assert.equal(created.status, 201, created.ok ? undefined : await created.text())
  const sender = createECDH('prime256v1')
  const recipient = createECDH('prime256v1')
  const senderKey = sender.generateKeys()
  const recipientKey = recipient.generateKeys()
  const senderPublicKey = encoded(senderKey)
  const newDevicePublicKey = encoded(recipientKey)
  const deviceSigning = generateKeyPairSync('ed25519')
  const newDeviceSigningPublicKey = deviceSigning.publicKey.export({ format: 'jwk' }).x
  const start = await call('/devices/pair', { targetUserId: staffUserId, senderPublicKey }, owner)
  assert.equal(start.status, 201, start.ok ? undefined : await start.text())
  const { pairingId, pairingCode } = await start.json()
  const prefix = `/devices/pair/${pairingId}`
  const recipientConfirmation = encoded(randomBytes(32))
  const join = await call(`${prefix}/join`, { pairingId, pairingCode, deviceId, deviceName: 'Recovered device',
    clientType: 'desktop', newDevicePublicKey, newDeviceSigningPublicKey, recipientConfirmation })
  assert.equal(join.status, 202, await join.text())

  const salt = randomBytes(32)
  const iv = randomBytes(12)
  const key = hkdfSync('sha256', sender.computeSecret(recipientKey), salt, 'staff recovery test', 32)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const ciphertext = Buffer.concat([cipher.update('test transfer'), cipher.final(), cipher.getAuthTag()])
  const deviceToken = encoded(randomBytes(32))
  const expiresAt = Date.now() + 590_000
  const approvalBytes = Buffer.from(JSON.stringify(['key-vault/staff-device-recovery/v1', organizationId, pairingId, staffUserId,
    hash(Buffer.from(newDeviceSigningPublicKey, 'base64url')), hash(recipientKey), expiresAt,
    [sharedSpace.id, sharedSpace.revision]]))
  const submission = {
    approverPublicKey: senderPublicKey, recipientConfirmation, senderConfirmation: encoded(randomBytes(32)),
    deviceTokenHash: createHash('sha256').update(deviceToken).digest('base64url'),
    recoveryApproval: { expiresAt, signature: encoded(sign(null, approvalBytes, ownerSigning.privateKey)), sharedSpace },
    encryptedTransfer: { format: 'key-vault-device-transfer', version: 2, algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
      senderPublicKey, recipientPublicKey: newDevicePublicKey, salt: encoded(salt), iv: encoded(iv), ciphertext: encoded(ciphertext) },
  }
  const denied = await call(`${prefix}/approve`, submission, owner)
  assert.equal(denied.status, 409, await denied.text())
  await php.execute(`INSERT INTO space_members (space_id, user_id, permission) VALUES ('${sharedSpace.id}', '${staffUserId}', 'write')`)
  const approve = await call(`${prefix}/approve`, submission, owner)
  assert.equal(approve.status, 200, await approve.text())

  await php.execute(`DELETE FROM space_members WHERE space_id = '${sharedSpace.id}' AND user_id = '${staffUserId}'`)
  const noAccess = await call(`${prefix}/complete`, { pairingCode })
  assert.equal(noAccess.status, 409, await noAccess.text())
  const rejectedAck = await call(`${prefix}/ack`, { pairingCode }, `Pairing ${deviceToken}`)
  assert.equal(rejectedAck.status, 409, await rejectedAck.text())
  await php.execute(`INSERT INTO space_members (space_id, user_id, permission) VALUES ('${sharedSpace.id}', '${staffUserId}', 'write')`)
  const complete = await call(`${prefix}/complete`, { pairingCode })
  assert.equal(complete.status, 200, complete.ok ? undefined : await complete.text())
  const completed = await complete.json()
  assert.equal(completed.recovery, true)
  assert.deepEqual(completed.recoverySharedSpace, sharedSpace)
  const results = await Promise.all(Array.from({ length: 2 }, () =>
    call(`${prefix}/ack`, { pairingCode }, `Pairing ${deviceToken}`)))
  for (const response of results) assert.equal(response.status, 201, await response.text())

  const devices = await call('/devices', undefined, `Bearer ${deviceToken}`)
  assert.equal(devices.status, 200, devices.ok ? undefined : await devices.text())
  assert.deepEqual((await devices.json()).devices.map(device => [device.id, device.recovered]), [[deviceId, true]])
  const history = await call(`/owner/users/${staffUserId}/status-events`, undefined, owner)
  assert.equal(history.status, 200, history.ok ? undefined : await history.text())
  const recoveryEvents = (await history.json()).events.filter(event => event.action === 'device-recovery')
  assert.deepEqual(recoveryEvents.map(event => [event.actorDeviceId, event.details.deviceId]), [[ownerDeviceId, deviceId]])

  const recoveredSigningKeyId = randomUUID()
  const registerRecovered = await fetch(`${php.baseUrl}/v1/devices/${deviceId}/signing-key`, {
    method: 'PUT', headers: { Authorization: `Bearer ${deviceToken}`, 'Content-Type': 'application/json', 'If-Match': '0' },
    body: JSON.stringify({ operation_id: randomUUID(), signing_key_id: recoveredSigningKeyId, key_generation: 1,
      algorithm: 'Ed25519', public_key_base64url: newDeviceSigningPublicKey, minimum_unlock_epoch: 1 }),
  })
  assert.equal(registerRecovered.status, 200, registerRecovered.ok ? undefined : await registerRecovered.text())
  const staffKeys = await call('/owner/revocation-history/staff-keys', undefined, owner)
  assert.equal(staffKeys.status, 200, staffKeys.ok ? undefined : await staffKeys.text())
  assert.deepEqual((await staffKeys.json()).staff, [{
    deviceId, userId: staffUserId, role: 'member', signingKeyId: recoveredSigningKeyId, publicKey: newDeviceSigningPublicKey,
  }])
  const recipientPublicKey = encoded(createECDH('prime256v1').generateKeys())
  const claim = { organizationId, userId: staffUserId, deviceId, signingKeyId: recoveredSigningKeyId,
    signingGeneration: 1, recipientGeneration: 1, recipientPublicKey }
  const claimBytes = Buffer.from(JSON.stringify(['key-vault/vault-recipient-key/v1', organizationId, staffUserId,
    deviceId, recoveredSigningKeyId, 1, 1, recipientPublicKey]))
  const receiver = await fetch(`${php.baseUrl}/v1/devices/${deviceId}/vault-recipient-key`, {
    method: 'PUT', headers: { Authorization: `Bearer ${deviceToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ claim, signature: encoded(sign(null, claimBytes, deviceSigning.privateKey)) }),
  })
  assert.equal(receiver.status, 200, receiver.ok ? undefined : await receiver.text())
})
