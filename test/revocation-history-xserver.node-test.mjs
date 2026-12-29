import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto'
import { test } from 'node:test'
import { tsImport } from 'tsx/esm/api'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

test('PHP の失効履歴を MariaDB に保存し、履歴が続かないときは失効も取り消す', { timeout: 120_000 }, async (t) => {
  if (!await xserverPhpAvailable()) {
    t.skip('PHP と MariaDB が必要です')
    return
  }
  const php = await startXServerPhp(t, { allowedOrigins: ['https://key-vault.test'] })
  const [organizationId, userId, deviceId, signingKeyId] = Array.from({ length: 4 }, () => randomUUID())
  await php.install({ format: 'key-vault-xserver-bootstrap', version: 1, bootstrap: {
    organizationId, organizationName: 'Test', ownerUserId: userId, ownerEmail: 'owner@example.test',
    ownerDisplayName: 'Owner', ownerDeviceId: deviceId, ownerDeviceName: 'Owner device',
    ownerDeviceToken: randomBytes(32).toString('base64url'), encryptedManagementKey: {},
  } })
  assert.match(await php.execute('SHOW TABLES LIKE "revocation_history"'), /revocation_history/u)
  await php.execute('DROP TABLE revocation_history')
  await php.migrate()
  await php.migrate()

  const zeroHash = '0'.repeat(64)
  const digest = (payload) => createHash('sha256').update(payload).digest('hex')
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const rawPublicKey = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64url')
  const proof = (payload) => sign(null, Buffer.from(payload), privateKey).toString('base64url')
  const payload = (revision, previousHash, action, devices) => JSON.stringify([
    'key-vault/revocation-history/v1', organizationId, revision - 1, previousHash, revision,
    userId, deviceId, signingKeyId, 'owner', action, userId, devices, [],
  ])
  const checkpoint = payload(1, zeroHash, 'checkpoint', [])
  const next = payload(2, digest(checkpoint), 'device-revoke', [deviceId])
  const output = await php.runPhp(String.raw`
    require 'src/autoload.php';
    $db = new KeyVault\XServer\Database(KeyVault\XServer\Config::load());
    [$org, $device, $zero, $first, $firstSig, $hash, $second, $secondSig, $publicKey] = json_decode(stream_get_contents(STDIN), true);
    $read = $db->pdo->prepare('SELECT revoked_at FROM devices WHERE device_id = ?');
    $write = $db->pdo->prepare('UPDATE devices SET revoked_at = ? WHERE device_id = ?');
    $db->transaction(fn () => $db->appendRevocationHistory($org, 0, $zero, $first, $firstSig, $publicKey));
    $rejected = false;
    try {
        $db->transaction(function () use ($db, $write, $org, $device, $zero, $second, $secondSig, $publicKey) {
            $write->execute(['2026-12-10T00:00:00Z', $device]);
            $db->appendRevocationHistory($org, 0, $zero, $second, $secondSig, $publicKey);
        });
    } catch (KeyVault\XServer\ApiException $error) {
        $rejected = $error->errorCode === 'REVOCATION_HISTORY_LINK_INVALID';
    }
    $read->execute([$device]);
    $afterFailure = $read->fetchColumn();
    $invalidSignature = false;
    try {
        $db->transaction(function () use ($db, $write, $org, $device, $hash, $second, $firstSig, $publicKey) {
            $write->execute(['2026-12-10T00:00:00Z', $device]);
            $db->appendRevocationHistory($org, 1, $hash, $second, $firstSig, $publicKey);
        });
    } catch (KeyVault\XServer\ApiException $error) {
        $invalidSignature = $error->errorCode === 'REVOCATION_HISTORY_SIGNATURE_INVALID';
    }
    $read->execute([$device]);
    $afterInvalidSignature = $read->fetchColumn();
    $db->transaction(function () use ($db, $write, $org, $device, $hash, $second, $secondSig, $publicKey) {
        $write->execute(['2026-12-10T00:00:00Z', $device]);
        $db->appendRevocationHistory($org, 1, $hash, $second, $secondSig, $publicKey);
    });
    $read->execute([$device]);
    echo json_encode([$rejected, $afterFailure, $invalidSignature, $afterInvalidSignature, $read->fetchColumn()]);
  `, [organizationId, deviceId, zeroHash, checkpoint, proof(checkpoint), digest(checkpoint), next, proof(next), rawPublicKey])
  assert.deepEqual(JSON.parse(output), [true, null, true, null, '2026-12-10T00:00:00Z'])
  const rows = await php.execute('SELECT revision, record_sha256 FROM revocation_history ORDER BY revision')
  assert.match(rows, new RegExp(`2\\s+${digest(next)}`, 'u'))
})

test('PHP の端末失効は基点の後に署名付き履歴を要求する', { timeout: 120_000 }, async (t) => {
  if (!await xserverPhpAvailable()) { t.skip('PHP と MariaDB が必要です'); return }
  const php = await startXServerPhp(t, { allowedOrigins: ['https://key-vault.test'] })
  const [organizationId, userId, deviceId, signingKeyId, targetId, alreadyRevoked] = Array.from({ length: 6 }, () => randomUUID())
  const token = randomBytes(32).toString('base64url')
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const trustedKey = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64url')
  await php.install({ format: 'key-vault-xserver-bootstrap', version: 1, bootstrap: {
    organizationId, organizationName: 'Test', ownerUserId: userId, ownerEmail: 'owner@example.test',
    ownerDisplayName: 'Owner', ownerDeviceId: deviceId, ownerDeviceName: 'Owner device',
    ownerDeviceToken: token, encryptedManagementKey: {},
    ownerSigningKey: { signingKeyId, publicKey: trustedKey, generation: 1 },
  } })
  const register = await fetch(`${php.baseUrl}/v1/devices/${deviceId}/signing-key`, {
    method: 'PUT', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', 'If-Match': '0' },
    body: JSON.stringify({ operation_id: randomUUID(), signing_key_id: signingKeyId, key_generation: 1,
      algorithm: 'Ed25519', public_key_base64url: trustedKey, minimum_unlock_epoch: 1 }),
  })
  assert.equal(register.status, 200, await register.text())
  const zeroHash = '0'.repeat(64)
  const proof = (value) => sign(null, Buffer.from(value), privateKey).toString('base64url')
  const checkpoint = JSON.stringify(['key-vault/revocation-history/v1', organizationId, 0, zeroHash, 1,
    userId, deviceId, signingKeyId, 'owner', 'checkpoint', userId, [alreadyRevoked], []])
  await php.runPhp(String.raw`
    require 'src/autoload.php';
    [$user, $target, $old] = json_decode(stream_get_contents(STDIN), true);
    $db = new KeyVault\XServer\Database(KeyVault\XServer\Config::load());
    $db->pdo->prepare("INSERT INTO devices (device_id,user_id,token_hash,name,created_at) VALUES (?,?,?,?,?)")
        ->execute([$target, $user, random_bytes(32), 'Target', '2026-12-10T00:00:00Z']);
    $db->pdo->prepare("INSERT INTO devices (device_id,user_id,token_hash,name,created_at,revoked_at) VALUES (?,?,?,?,?,?)")
        ->execute([$old, $user, random_bytes(32), 'Old device', '2026-12-10T00:00:00Z', '2026-12-10T00:01:00Z']);
  `, [userId, targetId, alreadyRevoked])
  const checkpointUrl = `${php.baseUrl}/v1/owner/revocation-history/checkpoint`
  const headers = { Authorization: `Bearer ${token}` }
  const draft = await fetch(checkpointUrl, { headers })
  assert.equal(draft.status, 200, await draft.clone().text())
  assert.deepEqual(await draft.json(), { payload: checkpoint, head: null })
  const writeCheckpoint = signature => fetch(checkpointUrl, {
    method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ signature }),
  })
  const falseProof = await writeCheckpoint(proof(checkpoint.replace(alreadyRevoked, targetId)))
  assert.equal(falseProof.status, 403, await falseProof.text())
  const created = await writeCheckpoint(proof(checkpoint))
  assert.equal(created.status, 201, await created.clone().text())
  const head = (await created.json()).head
  const repeated = await writeCheckpoint(proof(checkpoint))
  assert.equal(repeated.status, 409, await repeated.text())
  const remove = (signature) => fetch(`${php.baseUrl}/v1/devices/${targetId}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${token}`, ...(signature ? { 'Content-Type': 'application/json' } : {}) },
    ...(signature ? { body: JSON.stringify({ history: { previousRevision: head.revision, previousHash: head.hash, signature } }) } : {}),
  })
  const denied = await remove()
  assert.equal(denied.status, 409, await denied.text())
  const mismatch = await remove(proof(checkpoint))
  assert.equal(mismatch.status, 403, await mismatch.text())
  assert.match(await php.execute(`SELECT revoked_at FROM devices WHERE device_id = '${targetId}'`), /NULL/u)
  const next = JSON.stringify(['key-vault/revocation-history/v1', organizationId, 1, head.hash, 2,
    userId, deviceId, signingKeyId, 'owner', 'device-revoke', userId, [targetId], []])
  const success = await remove(proof(next))
  assert.equal(success.status, 204, await success.text())
  const history = await php.execute('SELECT payload_json FROM revocation_history WHERE revision = 2')
  assert.ok(history.includes(next))
  const historyUrl = `${php.baseUrl}/v1/devices/revocation-history`
  assert.equal((await fetch(historyUrl)).status, 401)
  assert.equal((await fetch(`${historyUrl}?after=9007199254740992`, { headers })).status, 400)
  const response = await fetch(`${historyUrl}?after=1`, { headers })
  assert.equal(response.status, 200, await response.clone().text())
  const nextHead = { revision: 2, hash: createHash('sha256').update(next).digest('hex') }
  const received = await response.json()
  assert.deepEqual(received, { head: nextHead, records: [{ payload: next, signature: proof(next) }] })
  const { verifyRevocationPage } = await tsImport('../src/core/revocationHistory.ts', import.meta.url)
  const authority = { organizationId, userId, deviceId, signingKeyId, role: 'owner', publicKey: trustedKey }
  assert.deepEqual(await verifyRevocationPage({ ...head, organizationId }, received, () => authority),
    { ...nextHead, organizationId })
  const complete = await fetch(historyUrl, { headers })
  assert.deepEqual(await verifyRevocationPage(null, await complete.json(), () => authority),
    { ...nextHead, organizationId })
  const staffId = randomUUID()
  const staffDevice = randomUUID()
  await php.runPhp(String.raw`
    require 'src/autoload.php';
    [$org, $user, $device] = json_decode(stream_get_contents(STDIN), true);
    $db = new KeyVault\XServer\Database(KeyVault\XServer\Config::load());
    $db->pdo->prepare("INSERT INTO users
        (user_id,organization_id,email,display_name,role,status,created_at) VALUES (?,?,?,?,'member','active',?)")
        ->execute([$user, $org, 'staff@example.test', 'Staff', '2026-12-10T00:00:00Z']);
    $db->pdo->prepare("INSERT INTO devices (device_id,user_id,token_hash,name,created_at) VALUES (?,?,?,?,?)")
        ->execute([$device, $user, random_bytes(32), 'Staff', '2026-12-10T00:00:00Z']);
    $hash = hash('sha256', json_encode(['user_revocation_state', 1, $org, $user, 0, 0, '2026-12-10T00:00:00Z']));
    $db->pdo->prepare("INSERT INTO user_revocation_state
        (organization_id,user_id,revision,minimum_epoch,updated_at,row_sha256) VALUES (?,?,0,0,?,?)")
        ->execute([$org, $user, '2026-12-10T00:00:00Z', $hash]);
  `, [organizationId, staffId, staffDevice])
  const staffHead = createHash('sha256').update(next).digest('hex')
  const suspend = (signature) => fetch(`${php.baseUrl}/v1/owner/users/${staffId}/suspend`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, ...(signature ? { 'Content-Type': 'application/json' } : {}) },
    ...(signature ? { body: JSON.stringify({ history: { previousRevision: 2, previousHash: staffHead, signature } }) } : {}),
  })
  const staffPayload = (devices) => JSON.stringify(['key-vault/revocation-history/v1', organizationId, 2, staffHead, 3,
    userId, deviceId, signingKeyId, 'owner', 'staff-suspend', staffId, devices, []])
  const unsignedStaff = await suspend()
  assert.equal(unsignedStaff.status, 409, await unsignedStaff.text())
  const wrongStaff = await suspend(proof(staffPayload([])))
  assert.equal(wrongStaff.status, 403, await wrongStaff.text())
  assert.match(await php.execute(`SELECT status FROM users WHERE user_id = '${staffId}'`), /active/u)
  const staffRecord = staffPayload([staffDevice])
  const suspended = await suspend(proof(staffRecord))
  assert.equal(suspended.status, 200, await suspended.text())
  assert.match(await php.execute(`SELECT status FROM users WHERE user_id = '${staffId}'`), /suspended/u)
  assert.ok((await php.execute('SELECT payload_json FROM revocation_history WHERE revision = 3')).includes(staffRecord))
  const recoveryPair = generateKeyPairSync('ed25519')
  const recoveryKey = recoveryPair.publicKey
    .export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64url')
  const staffHash = createHash('sha256').update(staffRecord).digest('hex')
  const recoveryRegistration = JSON.stringify(['key-vault/revocation-history/v1', organizationId, 3, staffHash, 4,
    userId, deviceId, signingKeyId, 'owner', 'owner-recovery-key', userId, [], [], [recoveryKey]])
  const registerRecoveryKey = signature => fetch(`${php.baseUrl}/v1/owner/revocation-history/recovery-key`, {
    method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ publicKey: recoveryKey, history: { previousRevision: 3, previousHash: staffHash, signature } }),
  })
  const badRecoveryKey = await registerRecoveryKey(proof(recoveryRegistration.replace(recoveryKey, trustedKey)))
  assert.equal(badRecoveryKey.status, 403, await badRecoveryKey.text())
  const recoveryKeyRegistered = await registerRecoveryKey(proof(recoveryRegistration))
  assert.equal(recoveryKeyRegistered.status, 201, await recoveryKeyRegistered.text())
  const repeatedRecoveryKey = await registerRecoveryKey(proof(recoveryRegistration))
  assert.equal(repeatedRecoveryKey.status, 409, await repeatedRecoveryKey.text())
  const snapshotResponse = await fetch(`${php.baseUrl}/v1/devices/signing-state`, {
    headers: { Authorization: `Bearer ${token}` },
  })
  assert.equal(snapshotResponse.status, 200)
  const snapshot = await snapshotResponse.json()
  const replacementKey = generateKeyPairSync('ed25519').publicKey
    .export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64url')
  const unsignedRotation = await fetch(`${php.baseUrl}/v1/devices/${deviceId}/signing-key`, {
    method: 'PUT',
    headers: { ...headers, 'Content-Type': 'application/json', 'If-Match': String(snapshot.revision) },
    body: JSON.stringify({ operation_id: randomUUID(), signing_key_id: randomUUID(), key_generation: 2,
      algorithm: 'Ed25519', public_key_base64url: replacementKey, minimum_unlock_epoch: 2 }),
  })
  assert.equal(unsignedRotation.status, 409, await unsignedRotation.text())
  assert.match(await php.execute('SELECT signing_key_id FROM device_signing_keys'), new RegExp(signingKeyId, 'u'))
  assert.match(await php.execute('SELECT COUNT(*) FROM signing_key_revocations'), /\b0\s*$/u)
  const keyHead = createHash('sha256').update(recoveryRegistration).digest('hex')
  const revokeKey = (minimumEpoch, signature) => fetch(
    `${php.baseUrl}/v1/devices/${deviceId}?signing_key_id=${signingKeyId}&minimum_epoch=${minimumEpoch}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${token}`, 'If-Match': String(snapshot.revision),
        ...(signature ? { 'Content-Type': 'application/json' } : {}) },
      ...(signature ? { body: JSON.stringify({ history: { previousRevision: 4, previousHash: keyHead, signature } }) } : {}),
    })
  const signedKeyRevocation = JSON.stringify(['key-vault/revocation-history/v1', organizationId, 4, keyHead, 5,
    userId, deviceId, signingKeyId, 'owner', 'signing-key-revoke', userId, [], [signingKeyId], [deviceId, 7]])
  const keyUnsigned = await revokeKey(7)
  assert.equal(keyUnsigned.status, 409, await keyUnsigned.text())
  const altered = await revokeKey(8, proof(signedKeyRevocation))
  assert.equal(altered.status, 403, await altered.text())
  assert.match(await php.execute('SELECT COUNT(*) FROM signing_key_revocations'), /\b0\s*$/u)
  const keyRevoked = await revokeKey(7, proof(signedKeyRevocation))
  assert.equal(keyRevoked.status, 204, await keyRevoked.text())
  assert.ok((await php.execute('SELECT payload_json FROM revocation_history WHERE revision = 5')).includes(signedKeyRevocation))
  await php.execute(`UPDATE devices SET revoked_at = CURRENT_TIMESTAMP, self_recovery_allowed = 1 WHERE device_id = '${deviceId}'`)
  const newDeviceId = randomUUID()
  const newKeyId = randomUUID()
  const newToken = randomBytes(32).toString('base64url')
  const newPublicKey = generateKeyPairSync('ed25519').publicKey
    .export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64url')
  const previousHash = createHash('sha256').update(signedKeyRevocation).digest('hex')
  const ownerRecovered = JSON.stringify(['key-vault/revocation-history/v1', organizationId, 5, previousHash, 6,
    userId, deviceId, signingKeyId, 'owner', 'owner-recover', userId, [deviceId], [signingKeyId],
    [newDeviceId, newKeyId, newPublicKey]])
  const recover = signature => fetch(`${php.baseUrl}/v1/devices/recover-current`, {
    method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ deviceId: newDeviceId, deviceToken: newToken, ownerRecovery: {
      signingKeyId: newKeyId, publicKey: newPublicKey, previousRevision: 5, previousHash, signature,
    } }),
  })
  const invalidRecovery = await recover(proof(ownerRecovered))
  assert.equal(invalidRecovery.status, 403, await invalidRecovery.text())
  const recoverySignature = sign(null, Buffer.from(ownerRecovered), recoveryPair.privateKey).toString('base64url')
  const recovered = await recover(recoverySignature)
  assert.equal(recovered.status, 200, await recovered.text())
  const oldDevice = await fetch(historyUrl, { headers })
  assert.equal(oldDevice.status, 401)
  const recoveredHistory = await fetch(`${historyUrl}?after=5`, { headers: { Authorization: `Bearer ${newToken}` } })
  assert.equal(recoveredHistory.status, 200)
  assert.deepEqual((await recoveredHistory.json()).records, [{ payload: ownerRecovered, signature: recoverySignature }])
  assert.match(await php.execute('SELECT device_id, signing_key_id FROM owner_signing_roots'), new RegExp(`${newDeviceId}\\s+${newKeyId}`, 'u'))

})
