import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign, webcrypto } from 'node:crypto'
import test from 'node:test'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

const bytes = size => randomBytes(size).toString('base64url')
async function publicKey() {
  const key = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
  return Buffer.from(await webcrypto.subtle.exportKey('raw', key.publicKey)).toString('base64url')
}

test('XServer accepts only confirmed Owner transfers and handles retries and competing claims', { timeout: 180_000 }, async t => {
  if (!await xserverPhpAvailable()) {
    t.skip('WSL に PHP 8（pdo_mysql）と MariaDB が必要です。')
    return
  }
  const php = await startXServerPhp(t, { allowedOrigins: ['http://127.0.0.1'] })
  const organizationId = randomUUID()
  const ownerUserId = randomUUID()
  const ownerDeviceId = randomUUID()
  const targetUserId = randomUUID()
  const targetDeviceId = randomUUID()
  const ownerSigning = generateKeyPairSync('ed25519')
  const ownerSigningKey = { signingKeyId: randomUUID(), generation: 1,
    publicKey: ownerSigning.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64url') }
  const ownerToken = bytes(32)
  const targetToken = bytes(32)
  const wrap = id => ({ recipientType: 'user', recipientId: id, algorithm: 'AES-GCM', iv: bytes(12), ciphertext: bytes(48) })
  await php.install({
    format: 'key-vault-xserver-bootstrap', version: 1,
    bootstrap: {
      organizationId, organizationName: '管理者移譲試験', ownerUserId,
      ownerEmail: 'owner@example.test', ownerDisplayName: 'Owner', ownerDeviceId,
      ownerDeviceName: 'Owner device', ownerDeviceToken: ownerToken, encryptedManagementKey: wrap(ownerUserId), ownerSigningKey,
    },
  })
  const now = new Date().toISOString()
  const tokenHash = createHash('sha256').update(targetToken).digest('hex')
  const invitationId = randomUUID()
  const targetPublicKey = await publicKey()
  const signing = generateKeyPairSync('ed25519')
  const targetSigningKey = { keyId: randomUUID(), generation: 1,
    publicKey: signing.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64url') }
  await php.execute(`INSERT INTO users(user_id,organization_id,email,display_name,role,status,created_at)
    VALUES('${targetUserId}','${organizationId}','staff@example.test','Staff','member','active','${now}');
    INSERT INTO devices(device_id,user_id,token_hash,name,scope,client_type,created_at)
    VALUES('${targetDeviceId}','${targetUserId}',UNHEX('${tokenHash}'),'Notebook','full','browser','${now}');
    INSERT INTO invitations(invitation_id,organization_id,user_id,code_hash,staff_protocol_version,expires_at,created_at)
    VALUES('${invitationId}','${organizationId}','${targetUserId}',UNHEX('${tokenHash}'),2,'${now}','${now}');
    INSERT INTO staff_provisionings(invitation_id,organization_id,user_id,state,device_id,device_name,client_type,staff_public_key,
      staff_signing_public_key,recipient_confirmation,sender_confirmation,provisioning_token_hash,expires_at,created_at,activated_at)
    VALUES('${invitationId}','${organizationId}','${targetUserId}','activated','${targetDeviceId}','Notebook','browser',
      '${targetPublicKey}','${targetSigningKey.publicKey}','${bytes(32)}','${bytes(32)}',UNHEX('${tokenHash}'),'${now}','${now}','${now}');`)
  await php.migrate()
  const registeredOwner = await fetch(`${php.baseUrl}/v1/devices/${ownerDeviceId}/signing-key`, {
    method: 'PUT', headers: { Authorization: `Bearer ${ownerToken}`, 'Content-Type': 'application/json', 'If-Match': '0' },
    body: JSON.stringify({ operation_id: randomUUID(), signing_key_id: ownerSigningKey.signingKeyId,
      key_generation: 1, algorithm: 'Ed25519', public_key_base64url: ownerSigningKey.publicKey, minimum_unlock_epoch: 1 }),
  })
  assert.equal(registeredOwner.status, 200, await registeredOwner.text())
  const put = (suffix, body, extraHeaders) => fetch(`${php.baseUrl}/v1/devices/${targetDeviceId}/${suffix}`, {
    method: 'PUT',
    headers: { Authorization: `Bearer ${targetToken}`, 'Content-Type': 'application/json', ...extraHeaders },
    body: JSON.stringify(body),
  })
  const enrolled = await put('signing-key', { operation_id: randomUUID(), signing_key_id: targetSigningKey.keyId,
    key_generation: 1, algorithm: 'Ed25519', public_key_base64url: targetSigningKey.publicKey, minimum_unlock_epoch: 1 }, { 'If-Match': '0' })
  assert.equal(enrolled.status, 200, await enrolled.text())
  const claim = { organizationId, userId: targetUserId, deviceId: targetDeviceId, signingKeyId: targetSigningKey.keyId,
    signingGeneration: 1, recipientGeneration: 1, recipientPublicKey: targetPublicKey }
  const proof = Buffer.from(JSON.stringify(['key-vault/vault-recipient-key/v1', organizationId, targetUserId, targetDeviceId,
    targetSigningKey.keyId, 1, 1, targetPublicKey]))
  const registered = await put('vault-recipient-key', { claim, signature: sign(null, proof, signing.privateKey).toString('base64url') })
  assert.equal(registered.status, 200, await registered.text())
  const sharedSpaceId = randomUUID()
  const personalSpaceId = randomUUID()
  const stored = [sharedSpaceId, personalSpaceId].map(spaceId => {
    const envelope = { format: 'key-vault-envelope', formatVersion: 1, spaceId, vaultId: spaceId,
      kdf: { name: 'argon2id', salt: bytes(16), memoryKiB: 65536, iterations: 3, parallelism: 1 },
      wrappedKeys: [], payload: { algorithm: 'AES-GCM', iv: bytes(12), ciphertext: bytes(32) } }
    const kind = spaceId === sharedSpaceId ? 'shared' : 'personal'
    const user = kind === 'shared' ? 'NULL' : `'${targetUserId}'`
    return `('${spaceId}','${organizationId}','${kind}',${user},1,'${JSON.stringify(envelope)}','${bytes(32)}','${bytes(32)}',
      '${now}','${now}','${ownerDeviceId}')`
  })
  await php.execute(`INSERT INTO spaces(space_id,organization_id,kind,owner_user_id,revision,envelope_json,payload_hash,
    envelope_hash,created_at,updated_at,updated_by_device_id) VALUES ${stored.join(',')};
    INSERT INTO space_members(space_id,user_id,permission) VALUES('${sharedSpaceId}','${ownerUserId}','write');`)

  const call = (path, token, payload) => fetch(`${php.baseUrl}/v1${path}`, {
    method: payload === undefined ? 'GET' : 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: payload === undefined ? undefined : JSON.stringify(payload),
  })
  const ownerPublicKey = await publicKey()
  const recipientConfirmation = bytes(32)
  const senderConfirmation = bytes(32)
  const start = async () => {
    const response = await call('/owner/transfer', ownerToken, { targetUserId, ownerPublicKey })
    assert.equal(response.status, 201)
    return response.json()
  }
  const join = (transfer, targetDeviceName = 'Notebook') => call(`/owner-transfer/${transfer.transferId}/join`, targetToken, {
    transferCode: transfer.transferCode, targetPublicKey, targetDeviceId, targetDeviceName, recipientConfirmation, targetSigningKey,
  })
  assert.equal((await call('/owner/transfer', ownerToken, { targetUserId })).status, 400)
  const cancelled = await start()
  assert.equal((await join(cancelled)).status, 200)
  assert.equal((await join(cancelled)).status, 200)
  assert.equal((await join(cancelled, 'Different device')).status, 409)
  const cancelledStatus = await (await call(`/owner/transfer/${cancelled.transferId}`, ownerToken)).json()
  assert.equal(cancelledStatus.state, 'cancelled')
  assert.equal(cancelledStatus.encryptedOwnerBundle, undefined)

  const transfer = await start()
  assert.equal((await call(`/owner-transfer/${transfer.transferId}/join`, targetToken, {
    transferCode: transfer.transferCode, targetPublicKey, targetDeviceId, targetDeviceName: 'Notebook', recipientConfirmation,
  })).status, 400)
  assert.equal((await join(transfer)).status, 200)
  const encryptedOwnerBundle = {
    format: 'key-vault-owner-transfer', version: 2, algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
    senderPublicKey: ownerPublicKey, recipientPublicKey: targetPublicKey,
    salt: bytes(32), iv: bytes(12), ciphertext: bytes(64),
  }
  const provision = (transaction, version) => call(`/owner/transfer/${transaction.transferId}/provision`, ownerToken, {
    ownerPublicKey, recipientConfirmation, senderConfirmation, encryptedOwnerBundle: { ...encryptedOwnerBundle, version },
  })
  const rotationPath = `/owner-transfer/${transfer.transferId}/rotation`
  assert.equal((await call(rotationPath, targetToken)).status, 404)
  assert.equal((await provision(cancelled, 2)).status, 404)
  assert.equal((await provision(transfer, 1)).status, 400)
  assert.equal((await provision(transfer, 2)).status, 200)
  assert.equal((await provision(transfer, 2)).status, 200)
  assert.equal((await call(rotationPath, ownerToken)).status, 404)
  const snapshot = await call(rotationPath, targetToken)
  assert.equal(snapshot.status, 200, await snapshot.clone().text())
  const { managementGeneration, spaces, trust } = await snapshot.json()
  assert.equal(managementGeneration, 0)
  assert.equal(trust, null)
  assert.equal(spaces.length, 2)
  assert.equal(spaces.find(space => space.spaceId === personalSpaceId).revision, 1)
  assert.deepEqual(spaces.find(space => space.spaceId === sharedSpaceId).devices.map(device => device.userId), [targetUserId])
  const received = await (await call(`/owner-transfer/${transfer.transferId}`, targetToken)).json()
  assert.equal(received.senderConfirmation, senderConfirmation)
  assert.deepEqual(received.encryptedOwnerBundle, encryptedOwnerBundle)
  const record = Buffer.from(JSON.stringify(['key-vault/vault-rotation-record/v1', transfer.transferId, organizationId,
    [targetDeviceId, targetSigningKey.keyId, 1], [0, 1, bytes(32)], null, []]))
  const signature = sign(null, record, signing.privateKey).toString('base64url')
  const stage = (proof, bearer = targetToken) => fetch(`${php.baseUrl}/v1${rotationPath}`, {
    method: 'PUT', headers: { Authorization: `Bearer ${bearer}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ record: record.toString('base64url'), signature: proof, request: { spaces: [], management: {}, trust: null } }),
  })
  assert.equal((await stage(signature, ownerToken)).status, 404)
  assert.equal((await stage(sign(null, record, generateKeyPairSync('ed25519').privateKey).toString('base64url'))).status, 403)
  const staged = await stage(signature)
  assert.equal(staged.status, 200, await staged.clone().text())
  const digest = createHash('sha256').update(record).digest('base64url')
  assert.deepEqual(await staged.json(), { rotationDigest: digest })
  assert.deepEqual(await (await stage(signature)).json(), { rotationDigest: digest })
  const ownerView = await call(`/owner/transfer/${transfer.transferId}`, ownerToken)
  assert.deepEqual((await ownerView.json()).rotationCandidate, { record: record.toString('base64url'), signature, rotationDigest: digest })
  assert.equal((await call(`/owner/transfer/${transfer.transferId}/finalize`, ownerToken, {})).status, 409)
  const zero = '0'.repeat(64)
  const checkpoint = JSON.stringify(['key-vault/revocation-history/v1', organizationId, 0, zero, 1,
    ownerUserId, ownerDeviceId, ownerSigningKey.signingKeyId, 'owner', 'checkpoint', ownerUserId, [], []])
  const historyHash = createHash('sha256').update(checkpoint).digest('hex')
  const ownerSign = value => sign(null, Buffer.from(value), ownerSigning.privateKey).toString('base64url')
  await php.runPhp(String.raw`
    require 'src/autoload.php';
    [$org, $zero, $payload, $signature, $key] = json_decode(stream_get_contents(STDIN), true);
    $db = new KeyVault\XServer\Database(KeyVault\XServer\Config::load());
    $db->transaction(fn () => $db->appendRevocationHistory($org, 0, $zero, $payload, $signature, $key));
  `, [organizationId, zero, checkpoint, ownerSign(checkpoint), ownerSigningKey.publicKey])
  const approval = JSON.stringify(['key-vault/owner-rotation-approval/v1', organizationId, transfer.transferId,
    [ownerUserId, ownerDeviceId, ownerSigningKey.signingKeyId, 1, ownerSigningKey.publicKey],
    [targetUserId, targetDeviceId, targetSigningKey.keyId, 1, targetSigningKey.publicKey], digest])
  const payload = JSON.stringify(['key-vault/revocation-history/v1', organizationId, 1, historyHash, 2,
    ownerUserId, ownerDeviceId, ownerSigningKey.signingKeyId, 'owner', 'owner-transfer', targetUserId,
    [ownerDeviceId], [ownerSigningKey.signingKeyId],
    [transfer.transferId, digest, targetDeviceId, targetSigningKey.keyId, targetSigningKey.publicKey]])
  const finish = (history) => call(`/owner/transfer/${transfer.transferId}/finalize`, ownerToken, {
    rotationDigest: digest, signature: ownerSign(approval), ...(history ? { history } : {}),
  })
  const absent = await finish()
  assert.equal(absent.status, 409, await absent.text())
  const history = { previousRevision: 1, previousHash: historyHash, signature: ownerSign(payload) }
  const mismatch = await finish({ ...history, signature: ownerSign(checkpoint) })
  assert.equal(mismatch.status, 403, await mismatch.text())
  const lateFailure = await finish(history)
  assert.equal(lateFailure.status, 400, await lateFailure.text())
  assert.match(await php.execute('SELECT COUNT(*) FROM revocation_history'), /\b1\s*$/u)
  assert.equal((await call('/owner/users', ownerToken)).status, 200)
  assert.equal((await join(transfer, 'Cancel draft')).status, 409)
  const legacyTransfer = await start()
  assert.equal((await join(legacyTransfer)).status, 200)
  assert.equal((await provision(legacyTransfer, 2)).status, 200)
  const wrapped = { wrappedManagementKey: wrap(targetUserId) }
  const wrapPath = `/owner-transfer/${legacyTransfer.transferId}/wrapped`
  assert.equal((await call(wrapPath, targetToken, wrapped)).status, 200)
  assert.equal((await call(wrapPath, targetToken, wrapped)).status, 200)
  assert.equal((await call(`/owner/transfer/${legacyTransfer.transferId}/finalize`, ownerToken, {})).status, 409)
  assert.equal((await call('/owner/users', targetToken)).status, 404)
  assert.equal((await call('/owner/users', ownerToken)).status, 200)
})
