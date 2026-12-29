import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import test from 'node:test'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

const bytes = (length) => randomBytes(length).toString('base64url')

test('XServer checks v2 revision numbers and retains the supplied proof', { timeout: 180_000 }, async (t) => {
  if (!await xserverPhpAvailable()) {
    t.skip('WSL に PHP 8（pdo_mysql）と MariaDB が必要です。')
    return
  }
  const php = await startXServerPhp(t, { allowedOrigins: ['http://127.0.0.1'] })
  const ownerUserId = randomUUID()
  const ownerToken = bytes(32)
  const wrap = { recipientType: 'user', recipientId: ownerUserId, algorithm: 'AES-GCM', iv: bytes(12), ciphertext: bytes(48) }
  await php.install({
    format: 'key-vault-xserver-bootstrap', version: 1,
    bootstrap: {
      organizationId: randomUUID(), organizationName: '同期版の試験', ownerUserId,
      ownerEmail: 'owner@example.test', ownerDisplayName: 'Owner', ownerDeviceId: randomUUID(),
      ownerDeviceName: 'Owner device', ownerDeviceToken: ownerToken, encryptedManagementKey: wrap,
    },
  })

  const spaceId = randomUUID()
  const envelope = {
    format: 'key-vault-envelope', formatVersion: 2, vaultId: spaceId, spaceId,
    kdf: { name: 'argon2id', salt: bytes(16), userKekSalt: bytes(32), memoryKiB: 65536, iterations: 3, parallelism: 1 },
    wrappedKeys: [wrap],
    payload: { algorithm: 'AES-GCM', iv: bytes(12), ciphertext: bytes(32) },
    payloadHash: bytes(32),
  }
  const request = (path, method, body, headers = {}) => fetch(php.baseUrl + '/v1' + path, {
    method,
    headers: { authorization: 'Bearer ' + ownerToken, 'content-type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const create = (value) => request('/spaces', 'POST', { id: spaceId, kind: 'shared', envelope: value })
  const update = (value) => request('/spaces/' + spaceId, 'PUT', { envelope: value }, { 'if-match': '"1"' })

  assert.equal((await create(envelope)).status, 400)
  assert.equal((await create({ ...envelope, syncRevision: { revision: 1, mac: bytes(32) } })).status, 201)

  const updated = { ...envelope, syncRevision: { revision: 2, mac: bytes(32) } }
  assert.equal((await update({ ...updated, syncRevision: { ...updated.syncRevision, revision: 3 } })).status, 400)
  assert.equal((await update(updated)).status, 200)
  const legacy = await request('/spaces/' + spaceId, 'PUT',
    { envelope: { ...envelope, formatVersion: 1 } }, { 'if-match': '"2"' })
  assert.equal(legacy.status, 426)
  assert.equal((await legacy.json()).error.code, 'INCOMPATIBLE_CLIENT')
  const readback = await request('/spaces/' + spaceId, 'GET')
  assert.equal(readback.status, 200)
  const stored = await readback.json()
  assert.equal(stored.revision, 2)
  assert.deepEqual(stored.envelope, updated)

  const personalId = randomUUID()
  const personal = { ...envelope, vaultId: personalId, spaceId: personalId,
    syncRevision: { revision: 1, mac: bytes(32) } }
  assert.equal((await request('/spaces', 'POST', { id: personalId, kind: 'personal', envelope: personal })).status, 201)
  const nextKdf = { ...envelope.kdf, salt: bytes(16) }
  const replacement = () => ({ ...wrap, iv: bytes(12), ciphertext: bytes(48), generation: 1,
    kdf: nextKdf, rewrapTag: bytes(32) })
  const rewrap = {
    shared: { spaceId, expectedGeneration: 0, expectedRevision: 2, wrappedKey: replacement(),
      syncRevision: { revision: 3, mac: bytes(32) } },
    personal: { spaceId: personalId, expectedGeneration: 0, expectedRevision: 1, wrappedKey: replacement(),
      syncRevision: { revision: 2, mac: bytes(32) } },
    management: { expectedGeneration: 0, wrappedKey: replacement() },
  }
  const changed = await request('/unlock-key', 'PUT', rewrap)
  assert.equal(changed.status, 200, await changed.text())
  for (const kind of ['shared', 'personal']) {
    const candidate = rewrap[kind]
    const result = await request('/spaces/' + candidate.spaceId, 'GET')
    const resultBody = await result.json()
    assert.equal(resultBody.revision, candidate.syncRevision.revision)
    assert.deepEqual(resultBody.envelope.syncRevision, candidate.syncRevision)
    assert.deepEqual(resultBody.envelope.wrappedKeys, [candidate.wrappedKey])
  }
})
