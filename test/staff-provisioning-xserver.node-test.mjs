import assert from 'node:assert/strict'
import { randomBytes, randomUUID, webcrypto } from 'node:crypto'
import test from 'node:test'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

test('XServer preserves a staff claim retry, cancels conflicting claims, and stores v2 revisions after reissue', { timeout: 180_000 }, async t => {
  if (!await xserverPhpAvailable()) {
    t.skip('WSL に PHP 8（pdo_mysql）と MariaDB を入れてください。')
    return
  }
  const php = await startXServerPhp(t, { allowedOrigins: ['http://127.0.0.1'] })
  const organizationId = randomUUID()
  const ownerUserId = randomUUID()
  const ownerToken = randomBytes(32).toString('base64url')
  await php.install({
    format: 'key-vault-xserver-bootstrap', version: 1,
    bootstrap: {
      organizationId, organizationName: 'スタッフ招待試験',
      ownerUserId, ownerEmail: 'owner@example.test', ownerDisplayName: 'Owner',
      ownerDeviceId: randomUUID(), ownerDeviceName: 'Owner device', ownerDeviceToken: ownerToken,
      encryptedManagementKey: {
        recipientType: 'user', recipientId: ownerUserId, algorithm: 'AES-GCM',
        iv: randomBytes(12).toString('base64url'), ciphertext: randomBytes(48).toString('base64url'),
      },
    },
  })
  const call = (path, payload, owner = false, authorization) => fetch(`${php.baseUrl}/v1${path}`, {
    method: payload === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json',
      ...(owner ? { Authorization: `Bearer ${ownerToken}` } : authorization ? { Authorization: authorization } : {}) },
    body: payload === undefined ? undefined : JSON.stringify(payload),
  })
  const issue = await call('/owner/invitations', {
    email: 'staff@example.test', displayName: 'Staff', protocolVersion: 2,
  }, true)
  assert.equal(issue.status, 201)
  const invitation = await issue.json()
  assert.equal(invitation.protocolVersion, 2)
  const key = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
  const payload = {
    invitationId: invitation.id, deviceId: randomUUID(), deviceName: 'Notebook', clientType: 'browser',
    staffPublicKey: Buffer.from(await webcrypto.subtle.exportKey('raw', key.publicKey)).toString('base64url'),
  }
  const claimPath = `/invitations/${invitation.code}/claim`
  assert.equal((await call(claimPath, payload)).status, 404)
  const claim = {
    ...payload, protocolVersion: 2, staffSigningPublicKey: randomBytes(32).toString('base64url'),
    recipientConfirmation: randomBytes(32).toString('base64url'),
    provisioningToken: randomBytes(32).toString('base64url'),
  }
  assert.equal((await call(claimPath, claim)).status, 202)
  const retry = await call(claimPath, claim)
  assert.equal(retry.status, 202)
  assert.equal((await retry.json()).provisioningToken, claim.provisioningToken)
  const ownerPath = `/owner/staff-provisioning/${invitation.id}`
  assert.equal((await (await call(ownerPath, undefined, true)).json()).recipientConfirmation, claim.recipientConfirmation)
  assert.equal((await (await call(ownerPath, undefined, true)).json()).newDevice.staffSigningPublicKey, claim.staffSigningPublicKey)
  assert.equal((await call(claimPath, { ...claim, staffSigningPublicKey: randomBytes(32).toString('base64url') })).status, 409)
  assert.equal((await (await call(ownerPath, undefined, true)).json()).state, 'cancelled')
  assert.equal((await call(`${ownerPath}/provision`, {}, true)).status, 404)
  const reissue = await call('/owner/invitations', {
    email: 'staff@example.test', displayName: 'Staff', protocolVersion: 2,
  }, true)
  assert.equal(reissue.status, 201)
  const replacement = await reissue.json()
  assert.equal(replacement.userId, invitation.userId)
  assert.notEqual(replacement.id, invitation.id)
  assert.equal((await call(claimPath, claim)).status, 404)

  const revisedClaim = { ...claim, invitationId: replacement.id, deviceId: randomUUID(),
    provisioningToken: randomBytes(32).toString('base64url'), recipientConfirmation: randomBytes(32).toString('base64url') }
  const accepted = await call(`/invitations/${replacement.code}/claim`, revisedClaim)
  assert.equal(accepted.status, 202, accepted.ok ? undefined : await accepted.text())
  const provisioned = await accepted.json()
  const bytes = (length) => randomBytes(length).toString('base64url')
  const wrap = (recipientType, recipientId) => ({
    recipientType, recipientId, algorithm: 'AES-GCM', iv: bytes(12), ciphertext: bytes(48),
  })
  const proof = (revision) => ({ revision, mac: bytes(32) })
  const envelope = (spaceId, wrappedKeys, revision) => ({
    format: 'key-vault-envelope', formatVersion: 2, vaultId: spaceId, spaceId, wrappedKeys,
    kdf: { name: 'argon2id', salt: bytes(16), userKekSalt: bytes(32), memoryKiB: 65536, iterations: 3, parallelism: 1 },
    payload: { algorithm: 'AES-GCM', iv: bytes(12), ciphertext: bytes(48) }, payloadHash: bytes(32),
    syncRevision: proof(revision),
  })
  const sharedSpaceId = randomUUID(), personalSpaceId = randomUUID()
  const shared = envelope(sharedSpaceId, [wrap('user', ownerUserId), wrap('organization-management', organizationId)], 1)
  const recoveryWrap = wrap('organization-management', organizationId)
  assert.equal((await call('/spaces', { id: sharedSpaceId, kind: 'shared', envelope: shared }, true)).status, 201)
  const ownerKey = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
  const ownerPublicKey = Buffer.from(await webcrypto.subtle.exportKey('raw', ownerKey.publicKey)).toString('base64url')
  const path = `/owner/staff-provisioning/${replacement.id}`
  const prepared = await call(path + '/provision', {
    ownerPublicKey, sharedSpaceId, personalSpaceId, expectedSharedRevision: 1, personalManagementWrappedKey: recoveryWrap,
    protocolVersion: 2, recipientConfirmation: revisedClaim.recipientConfirmation, senderConfirmation: bytes(32),
    encryptedOwnerBundle: {
      format: 'key-vault-staff-provisioning', version: 2, algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
      senderPublicKey: ownerPublicKey, recipientPublicKey: claim.staffPublicKey, salt: bytes(32), iv: bytes(12), ciphertext: bytes(256),
    },
  }, true)
  assert.equal(prepared.status, 200, await prepared.text())
  const submitted = {
    sharedEnvelope: { ...shared, wrappedKeys: [...shared.wrappedKeys, wrap('user', provisioned.userId)], syncRevision: proof(2) },
    personalEnvelope: envelope(personalSpaceId, [recoveryWrap, wrap('user', provisioned.userId)], 1),
  }
  const returned = await call(`/staff-provisioning/${replacement.id}/wrapped`, submitted, false,
    `Provisioning ${provisioned.provisioningToken}`)
  assert.equal(returned.status, 200, await returned.text())
  const finalized = await call(path + '/finalize', {}, true)
  assert.equal(finalized.status, 200, await finalized.text())
  for (const expected of Object.values(submitted)) {
    const response = await call(`/spaces/${expected.spaceId}`, undefined, false, `Bearer ${provisioned.provisioningToken}`)
    assert.equal(response.status, 200)
    const stored = await response.json()
    assert.equal(stored.revision, expected.syncRevision.revision)
    assert.deepEqual(stored.envelope, expected)
  }
  const suspension = await call('/owner/users/' + provisioned.userId + '/suspend', {}, true)
  assert.equal(suspension.status, 200, await suspension.text())
  const read = await call('/spaces/' + sharedSpaceId, undefined, true)
  assert.equal(read.status, 200)
  assert.equal((await read.json()).revision, 2)
  const save = await fetch(php.baseUrl + '/v1/spaces/' + sharedSpaceId, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + ownerToken, 'If-Match': '2' },
    body: JSON.stringify({ envelope: { ...submitted.sharedEnvelope, syncRevision: proof(3) } }),
  })
  assert.equal(save.status, 409)
  assert.equal((await save.json()).error.code, 'SHARED_KEY_ROTATION_PENDING')
})
