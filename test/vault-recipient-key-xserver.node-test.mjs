import assert from 'node:assert/strict'
import { createECDH, createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto'
import { test } from 'node:test'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

test('PHP readiness requires recipient key storage and migration restores it', { timeout: 120_000 }, async (t) => {
  if (!await xserverPhpAvailable()) {
    t.skip('PHP and MariaDB are required')
    return
  }
  const php = await startXServerPhp(t, { allowedOrigins: ['https://key-vault.test'] })
  const readiness = () => fetch(`${php.baseUrl}/v1/readiness`)
  assert.equal((await readiness()).status, 200)
  await php.execute('ALTER TABLE vault_recipient_keys DROP COLUMN signature')
  assert.equal((await readiness()).status, 503)
  await php.execute('DROP TABLE vault_recipient_keys')
  assert.equal((await readiness()).status, 503)
  await php.execute('DROP TABLE owner_signing_roots')
  assert.equal((await readiness()).status, 503)
  await php.migrate()
  await php.migrate()
  assert.equal((await readiness()).status, 200)
})

test('PHP fixes the initial Owner signing key in the bootstrap transaction', { timeout: 120_000 }, async (t) => {
  if (!await xserverPhpAvailable()) { t.skip('PHP and MariaDB are required'); return }
  const php = await startXServerPhp(t, { allowedOrigins: ['https://key-vault.test'] })
  const [organizationId, ownerUserId, ownerDeviceId, signingKeyId] = Array.from({ length: 4 }, () => randomUUID())
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const signingPublicKey = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64url')
  const ownerDeviceToken = randomBytes(32).toString('base64url')
  const setup = { format: 'key-vault-xserver-bootstrap', version: 1, bootstrap: {
    organizationId, organizationName: 'Recipient test', ownerUserId, ownerDeviceId, ownerEmail: 'owner@example.test',
    ownerDisplayName: 'Owner', ownerDeviceName: 'Owner device', ownerDeviceToken, encryptedManagementKey: {},
    ownerSigningKey: { signingKeyId, publicKey: signingPublicKey, generation: 1 },
  } }
  await assert.rejects(php.install({ ...setup, bootstrap: { ...setup.bootstrap,
    ownerSigningKey: { ...setup.bootstrap.ownerSigningKey, generation: 2 } } }), /Owner signing key is invalid/)
  assert.equal((await php.execute('SELECT COUNT(*) FROM organizations')).trim().split('\n').at(-1), '0')
  await php.install(setup)
  const call = (name, payload, headers = {}) => fetch(`${php.baseUrl}/v1/devices/${ownerDeviceId}/${name}`, {
    method: 'PUT', headers: { Authorization: `Bearer ${ownerDeviceToken}`, 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(payload),
  })
  const registered = await call('signing-key', {
    operation_id: randomUUID(), signing_key_id: signingKeyId, key_generation: 1, algorithm: 'Ed25519',
    public_key_base64url: signingPublicKey, minimum_unlock_epoch: 1,
  }, { 'If-Match': '0' })
  assert.equal(registered.status, 200, await registered.text())
  const recipient = createECDH('prime256v1')
  recipient.generateKeys()
  const recipientPublicKey = recipient.getPublicKey('base64url')
  const claim = { organizationId, userId: ownerUserId, deviceId: ownerDeviceId, signingKeyId, signingGeneration: 1,
    recipientGeneration: 1, recipientPublicKey }
  const proof = JSON.stringify(['key-vault/vault-recipient-key/v1', organizationId, ownerUserId, ownerDeviceId,
    signingKeyId, 1, 1, recipientPublicKey])
  const signature = sign(null, Buffer.from(proof), privateKey).toString('base64url')
  const accepted = await call('vault-recipient-key', { claim, signature })
  assert.equal(accepted.status, 200, await accepted.text())
  await php.execute(`UPDATE users SET role = 'member' WHERE user_id = '${ownerUserId}'`)
  const formerOwner = await call('vault-recipient-key', { claim, signature })
  assert.equal(formerOwner.status, 403, await formerOwner.text())
})

test('PHP registers a recipient key for a confirmed staff device', { timeout: 120_000 }, async (t) => {
  if (!await xserverPhpAvailable()) {
    t.skip('PHP and MariaDB are required')
    return
  }
  const php = await startXServerPhp(t, { allowedOrigins: ['https://key-vault.test'] })
  const [organizationId, ownerUserId, ownerDeviceId, userId, deviceId, invitationId, signingKeyId] =
    Array.from({ length: 7 }, () => randomUUID())
  const bytes = size => randomBytes(size).toString('base64url')
  const token = bytes(32)
  const ownerToken = bytes(32)
  const tokenHash = createHash('sha256').update(token).digest('hex')
  const now = new Date().toISOString()
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const signingPublicKey = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64url')
  const receiver = createECDH('prime256v1')
  receiver.generateKeys()
  const recipientPublicKey = receiver.getPublicKey('base64url')
  await php.install({
    format: 'key-vault-xserver-bootstrap', version: 1,
    bootstrap: {
      organizationId, organizationName: 'Recipient test', ownerUserId, ownerDeviceId,
      ownerEmail: 'owner@example.test', ownerDisplayName: 'Owner', ownerDeviceName: 'Owner device',
      ownerDeviceToken: ownerToken, encryptedManagementKey: {
        recipientType: 'user', recipientId: ownerUserId, algorithm: 'AES-GCM', iv: bytes(12), ciphertext: bytes(48),
      },
    },
  })
  const ownerSigningKeyId = randomUUID()
  const ownerSigningPair = generateKeyPairSync('ed25519')
  const ownerSigningPublicKey = ownerSigningPair.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64url')
  const putOwner = (suffix, body, extraHeaders = {}) => fetch(`${php.baseUrl}/v1/devices/${ownerDeviceId}/${suffix}`, {
    method: 'PUT',
    headers: { Authorization: `Bearer ${ownerToken}`, 'Content-Type': 'application/json', ...extraHeaders },
    body: JSON.stringify(body),
  })
  const ownerSigner = await putOwner('signing-key', {
    operation_id: randomUUID(), signing_key_id: ownerSigningKeyId, key_generation: 1, algorithm: 'Ed25519',
    public_key_base64url: ownerSigningPublicKey, minimum_unlock_epoch: 1,
  }, { 'If-Match': '0' })
  assert.equal(ownerSigner.status, 200, await ownerSigner.text())
  const ownerClaim = { organizationId, userId: ownerUserId, deviceId: ownerDeviceId, signingKeyId: ownerSigningKeyId,
    signingGeneration: 1, recipientGeneration: 1, recipientPublicKey }
  const ownerProof = JSON.stringify(['key-vault/vault-recipient-key/v1', organizationId, ownerUserId, ownerDeviceId,
    ownerSigningKeyId, 1, 1, recipientPublicKey])
  const ownerRegistration = await putOwner('vault-recipient-key', {
    claim: ownerClaim, signature: sign(null, Buffer.from(ownerProof), ownerSigningPair.privateKey).toString('base64url'),
  })
  assert.equal(ownerRegistration.status, 403, await ownerRegistration.text())
  assert.equal((await php.execute(`SELECT device_id FROM vault_recipient_keys WHERE device_id = '${ownerDeviceId}'`)).trim(), '')
  const fingerprint = createHash('sha256').update(Buffer.from(ownerSigningPublicKey, 'base64url'))
    .digest('hex').slice(0, 32).match(/.{4}/gu).join('-')
  await assert.rejects(php.bindOwnerSigningKey('0000-0000-0000-0000-0000-0000-0000-0000'), /No unique active Owner signing key/)
  await php.bindOwnerSigningKey(fingerprint)
  await assert.rejects(php.bindOwnerSigningKey(fingerprint), /already bound/)
  const repeatOwnerRegistration = () => putOwner('vault-recipient-key', {
    claim: ownerClaim, signature: sign(null, Buffer.from(ownerProof), ownerSigningPair.privateKey).toString('base64url'),
  })
  assert.equal((await repeatOwnerRegistration()).status, 200)
  assert.equal((await repeatOwnerRegistration()).status, 200)
  await php.execute(`
    INSERT INTO users(user_id,organization_id,email,display_name,role,status,created_at)
      VALUES('${userId}','${organizationId}','staff@example.test','Staff','member','active','${now}');
    INSERT INTO devices(device_id,user_id,token_hash,name,scope,client_type,created_at)
      VALUES('${deviceId}','${userId}',UNHEX('${tokenHash}'),'Notebook','full','browser','${now}');
    INSERT INTO invitations(invitation_id,organization_id,user_id,code_hash,staff_protocol_version,expires_at,created_at)
      VALUES('${invitationId}','${organizationId}','${userId}',UNHEX('${tokenHash}'),2,'${now}','${now}');
    INSERT INTO staff_provisionings(invitation_id,organization_id,user_id,state,device_id,device_name,client_type,
      staff_public_key,staff_signing_public_key,recipient_confirmation,sender_confirmation,
      provisioning_token_hash,expires_at,created_at,activated_at)
      VALUES('${invitationId}','${organizationId}','${userId}','activated','${deviceId}','Notebook','browser',
      '${recipientPublicKey}','${signingPublicKey}','${bytes(32)}','${bytes(32)}',UNHEX('${tokenHash}'),'${now}','${now}','${now}');
  `)
  await php.migrate()
  const put = (suffix, body, extraHeaders = {}) => fetch(`${php.baseUrl}/v1/devices/${deviceId}/${suffix}`, {
    method: 'PUT',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...extraHeaders },
    body: JSON.stringify(body),
  })
  const signer = await put('signing-key', {
    operation_id: randomUUID(), signing_key_id: signingKeyId, key_generation: 1, algorithm: 'Ed25519',
    public_key_base64url: signingPublicKey, minimum_unlock_epoch: 1,
  }, { 'If-Match': '0' })
  assert.equal(signer.status, 200, await signer.text())
  const register = (generation, publicKeyValue) => {
    const claim = { organizationId, userId, deviceId, signingKeyId, signingGeneration: 1,
      recipientGeneration: generation, recipientPublicKey: publicKeyValue }
    const signed = JSON.stringify(['key-vault/vault-recipient-key/v1', organizationId, userId, deviceId,
      signingKeyId, 1, generation, publicKeyValue])
    return put('vault-recipient-key', { claim, signature: sign(null, Buffer.from(signed), privateKey).toString('base64url') })
  }
  const first = await register(1, recipientPublicKey)
  assert.equal(first.status, 200, await first.text())
  const post = (path, bearer, body) => fetch(`${php.baseUrl}/v1${path}`, {
    method: 'POST', headers: { Authorization: `Bearer ${bearer}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  const started = await post('/owner/transfer', ownerToken, { targetUserId: userId, ownerPublicKey: recipientPublicKey })
  assert.equal(started.status, 201, await started.clone().text())
  const { transferId: ownerTransferId, transferCode } = await started.json()
  const targetSigningKey = { keyId: signingKeyId, generation: 1, publicKey: signingPublicKey }
  const recipientConfirmation = bytes(32)
  const join = (key, targetDeviceId = deviceId) => post(`/owner-transfer/${ownerTransferId}/join`, token, {
    transferCode, targetPublicKey: recipientPublicKey, targetDeviceId, targetDeviceName: 'Notebook',
    recipientConfirmation, targetSigningKey: key,
  })
  assert.equal((await join(targetSigningKey, randomUUID())).status, 400)
  assert.equal((await join({ ...targetSigningKey, keyId: randomUUID() })).status, 403)
  const joined = await join(targetSigningKey)
  assert.equal(joined.status, 200, await joined.clone().text())
  assert.deepEqual((await joined.json()).targetSigningKey, targetSigningKey)
  const ownerTransfer = await fetch(`${php.baseUrl}/v1/owner/transfer/${ownerTransferId}`, {
    headers: { Authorization: `Bearer ${ownerToken}` },
  })
  assert.deepEqual((await ownerTransfer.json()).targetSigningKey, targetSigningKey)
  assert.equal((await register(1, recipientPublicKey)).status, 200)
  assert.equal((await register(2, recipientPublicKey)).status, 409)
  receiver.generateKeys()
  const replacement = receiver.getPublicKey('base64url')
  assert.equal((await register(1, replacement)).status, 409)
  assert.equal((await register(3, replacement)).status, 409)
  assert.equal((await register(2, replacement)).status, 200)
  assert.equal((await register(1, recipientPublicKey)).status, 409)
  const stored = await php.execute(`SELECT recipient_generation, recipient_public_key FROM vault_recipient_keys WHERE device_id = '${deviceId}'`)
  assert.ok(stored.includes(`2\t${replacement}`))
  await php.execute(`UPDATE staff_provisionings SET staff_signing_public_key = '${bytes(32)}' WHERE invitation_id = '${invitationId}'`)
  assert.equal((await register(2, replacement)).status, 403)
  await php.execute(`UPDATE staff_provisionings SET staff_signing_public_key = '${signingPublicKey}' WHERE invitation_id = '${invitationId}'`)
  const pairedId = randomUUID(), transferId = randomUUID(), pairedSigningId = randomUUID()
  const pairedToken = bytes(32)
  const pairedHash = createHash('sha256').update(pairedToken).digest('hex')
  const pairedSigner = generateKeyPairSync('ed25519')
  const pairedSigningKey = pairedSigner.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64url')
  const certificateBytes = Buffer.from(JSON.stringify(['key-vault/use-only-device-certificate/v1',
    organizationId, userId, transferId, deviceId, 1, pairedId, 1, pairedSigningKey]))
  const certificate = sign(null, certificateBytes, privateKey).toString('base64url')
  await php.execute(`
    INSERT INTO devices(device_id,user_id,token_hash,name,scope,client_type,created_at)
      VALUES('${pairedId}','${userId}',UNHEX('${pairedHash}'),'Second device','full','browser','${now}');
    INSERT INTO device_pairings(pairing_id,organization_id,user_id,initiated_by_device_id,code_hash,state,new_device_id,
      new_device_signing_public_key,device_certificate_json,recipient_confirmation,sender_confirmation,expires_at,created_at,completed_at)
      VALUES('${transferId}','${organizationId}','${userId}','${deviceId}',UNHEX('${pairedHash}'),'completed','${pairedId}',
      '${pairedSigningKey}','${JSON.stringify({ issuerSigningGeneration: 1, signature: certificate })}','${bytes(32)}',
      '${bytes(32)}','${now}','${now}','${now}');
  `)
  const pairedPut = (suffix, body, extraHeaders = {}) => fetch(`${php.baseUrl}/v1/devices/${pairedId}/${suffix}`, {
    method: 'PUT', headers: { Authorization: `Bearer ${pairedToken}`, 'Content-Type': 'application/json', ...extraHeaders },
    body: JSON.stringify(body),
  })
  const authority = await fetch(`${php.baseUrl}/v1/devices/signing-state`, { headers: { Authorization: `Bearer ${token}` } })
  const { revision } = await authority.json()
  const pairedRegistration = await pairedPut('signing-key', {
    operation_id: randomUUID(), signing_key_id: pairedSigningId, key_generation: 1, algorithm: 'Ed25519',
    public_key_base64url: pairedSigningKey, minimum_unlock_epoch: 1,
  }, { 'If-Match': String(revision) })
  assert.equal(pairedRegistration.status, 200, await pairedRegistration.text())
  const pairedClaim = { organizationId, userId, deviceId: pairedId, signingKeyId: pairedSigningId, signingGeneration: 1,
    recipientGeneration: 1, recipientPublicKey }
  const pairedBytes = Buffer.from(JSON.stringify(['key-vault/vault-recipient-key/v1', organizationId, userId, pairedId,
    pairedSigningId, 1, 1, recipientPublicKey]))
  const registerPaired = () => pairedPut('vault-recipient-key', {
    claim: pairedClaim, signature: sign(null, pairedBytes, pairedSigner.privateKey).toString('base64url'),
  })
  assert.equal((await registerPaired()).status, 200)
  const replaceCertificate = signature => php.execute(`UPDATE device_pairings SET device_certificate_json =
    '${JSON.stringify({ issuerSigningGeneration: 1, signature })}' WHERE pairing_id = '${transferId}'`)
  await replaceCertificate(bytes(64))
  assert.equal((await registerPaired()).status, 403)
  await replaceCertificate(certificate)
  await php.execute(`UPDATE devices SET revoked_at = '${now}' WHERE device_id = '${deviceId}'`)
  assert.equal((await registerPaired()).status, 403)
  await php.execute(`UPDATE devices SET revoked_at = NULL WHERE device_id = '${deviceId}'`)
  assert.equal((await registerPaired()).status, 200)
  const beforeRotation = await fetch(`${php.baseUrl}/v1/devices/signing-state`, { headers: { Authorization: `Bearer ${token}` } })
  const latest = await beforeRotation.json()
  const rotated = await put('signing-key', {
    operation_id: randomUUID(), signing_key_id: randomUUID(), key_generation: 2, algorithm: 'Ed25519',
    public_key_base64url: bytes(32), minimum_unlock_epoch: 2,
  }, { 'If-Match': String(latest.revision) })
  assert.equal(rotated.status, 200, await rotated.text())
  assert.equal((await registerPaired()).status, 403)
})
