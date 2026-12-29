import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign, verify } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'
import { bootstrapCredentialReplacementBytes } from '../src/core/bootstrapCredential.ts'

test('the verified Owner device signs the intended bootstrap credential replacement', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const hash = () => createHash('sha256').update(randomBytes(32)).digest('base64url')
  const claim = {
    organizationId: randomUUID(), userId: randomUUID(), deviceId: randomUUID(),
    signingKeyId: randomUUID(), signingGeneration: 1, operationId: randomUUID(),
    previousTokenHash: hash(), replacementTokenHash: hash(), expiresAt: Date.now() + 120_000,
  }
  const expected = Buffer.from(JSON.stringify([
    'key-vault/bootstrap-credential-replacement/v1', claim.organizationId, claim.userId,
    claim.deviceId, claim.signingKeyId, claim.signingGeneration, claim.operationId,
    claim.previousTokenHash, claim.replacementTokenHash, claim.expiresAt,
  ]))
  const signature = sign(null, bootstrapCredentialReplacementBytes(claim), privateKey)
  assert.equal(verify(null, expected, publicKey, signature), true)
  assert.equal(verify(null, bootstrapCredentialReplacementBytes({ ...claim, replacementTokenHash: hash() }), publicKey, signature), false)
})

function testOwner() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const organizationId = randomUUID()
  const ownerUserId = randomUUID()
  const ownerDeviceId = randomUUID()
  const ownerDeviceToken = randomBytes(32).toString('base64url')
  const signingKeyId = randomUUID()
  return { privateKey, bootstrap: {
    organizationId, organizationName: 'Credential replacement test', ownerUserId, ownerDeviceId,
    ownerEmail: `${ownerUserId}@example.test`, ownerDisplayName: 'Test Owner', ownerDeviceName: 'Test Owner device', ownerDeviceToken,
    ownerSigningKey: { signingKeyId, generation: 1, publicKey: publicKey.export({ format: 'jwk' }).x },
    encryptedManagementKey: { recipientType: 'user', recipientId: ownerUserId, algorithm: 'AES-GCM',
      iv: randomBytes(12).toString('base64url'), ciphertext: randomBytes(48).toString('base64url') },
  } }
}

async function checkReplacement(baseUrl, owner) {
  const { privateKey, bootstrap } = owner
  const { organizationId, ownerUserId: userId, ownerDeviceId: deviceId, ownerDeviceToken,
    ownerSigningKey: { signingKeyId, generation: signingGeneration } } = bootstrap
  const candidate = randomBytes(32).toString('base64url')
  const hashToken = token => createHash('sha256').update(token, 'utf8').digest('base64url')
  const makeProof = (previous, replacementToken) => {
    const operationId = randomUUID()
    const expiresAt = Date.now() + 120_000
    const claim = { organizationId, userId, deviceId, signingKeyId, signingGeneration,
      operationId, previousTokenHash: hashToken(previous), replacementTokenHash: hashToken(replacementToken), expiresAt }
    return { operationId, expiresAt, replacementToken,
      signature: sign(null, bootstrapCredentialReplacementBytes(claim), privateKey).toString('base64url') }
  }
  const authorized = token => ({ Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' })
  const devices = token => fetch(`${baseUrl}/devices`, { headers: authorized(token) })
  const replace = (token, proof) => fetch(`${baseUrl}/devices/bootstrap-credential`, {
    method: 'PUT', headers: authorized(token), body: JSON.stringify(proof),
  })
  const initial = await devices(ownerDeviceToken)
  assert.equal(initial.status, 200)
  const before = await initial.json()
  assert.deepEqual(before.devices.filter(device => device.current).map(device => device.id), [deviceId])
  const replaced = await replace(ownerDeviceToken, makeProof(ownerDeviceToken, candidate))
  assert.equal(replaced.status, 204)
  assert.equal((await devices(ownerDeviceToken)).status, 401)
  const connected = await devices(candidate)
  assert.equal(connected.status, 200)
  const stableDeviceState = ({ devices, revocation_snapshot: snapshot }) => ({
    devices, revision: snapshot?.revision, minimumEpoch: snapshot?.minimum_epoch,
    revokedDevices: snapshot?.revoked_device_ids, revokedKeys: snapshot?.revoked_signing_key_ids,
  })
  assert.deepEqual(stableDeviceState(await connected.json()), stableDeviceState(before))
  const repeat = randomBytes(32).toString('base64url')
  assert.equal((await replace(candidate, makeProof(candidate, repeat))).status, 409)
  assert.equal((await devices(candidate)).status, 200)
}

test('Fastify replaces the initial credential for the same verified Owner device', async t => {
  const owner = testOwner()
  const { buildServer } = await import('../server/dist/app.js')
  const directory = await mkdtemp(join(tmpdir(), 'kv-bootstrap-replacement-'))
  const app = await buildServer({ host: '127.0.0.1', port: 0, databasePath: join(directory, 'vault.sqlite'),
    revisionRetention: 2, maxEnvelopeBytes: 64 * 1024, trustProxy: false, allowedOrigins: [], bootstrap: owner.bootstrap })
  t.after(async () => {
    await app.close()
    await rm(directory, { recursive: true, force: true })
  })
  const address = await app.listen({ host: '127.0.0.1', port: 0 })
  await checkReplacement(`${address}/api/v1`, owner)
})

test('PHP replaces the initial credential after an idempotent MariaDB migration', { timeout: 120_000 }, async t => {
  assert.equal(await xserverPhpAvailable(), true, 'WSL の PHP と MariaDB が必要です。')
  const owner = testOwner()
  const php = await startXServerPhp(t, { allowedOrigins: ['http://127.0.0.1'] })
  const { bootstrap } = owner
  await php.install({ format: 'key-vault-xserver-bootstrap', version: 1, bootstrap })
  await php.migrate()
  await php.migrate()
  const registered = await fetch(`${php.baseUrl}/v1/devices/${bootstrap.ownerDeviceId}/signing-key`, {
    method: 'PUT', headers: { Authorization: `Bearer ${bootstrap.ownerDeviceToken}`, 'Content-Type': 'application/json', 'If-Match': '0' },
    body: JSON.stringify({ operation_id: randomUUID(), signing_key_id: bootstrap.ownerSigningKey.signingKeyId,
      key_generation: 1, algorithm: 'Ed25519', public_key_base64url: bootstrap.ownerSigningKey.publicKey, minimum_unlock_epoch: 1 }),
  })
  assert.equal(registered.status, 200)
  await checkReplacement(`${php.baseUrl}/v1`, owner)
})
