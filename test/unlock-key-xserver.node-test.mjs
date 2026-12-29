import assert from 'node:assert/strict'
import { randomBytes, randomUUID, webcrypto } from 'node:crypto'
import test from 'node:test'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

const base64url = value => Buffer.from(value).toString('base64url')

async function encryptBytes(keyBytes, plaintext) {
  const iv = randomBytes(12)
  const key = await webcrypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt'])
  const ciphertext = new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext))
  return { algorithm: 'AES-GCM', iv: base64url(iv), ciphertext: base64url(ciphertext) }
}

async function wrappedKey(recipientType, recipientId, wrappingKey, generation, kdf) {
  return {
    recipientType,
    recipientId,
    ...await encryptBytes(wrappingKey, randomBytes(32)),
    ...(generation === undefined ? {} : { generation }),
    ...(kdf === undefined ? {} : { kdf }),
    // Rewrapped wraps carry a DEK-derived tag; the server only checks its shape.
    ...(generation === undefined ? {} : { rewrapTag: base64url(randomBytes(32)) }),
  }
}

async function encryptedEnvelope(spaceId, userId, organizationId, userKek) {
  const kdf = {
    name: 'argon2id', salt: base64url(randomBytes(16)), userKekSalt: base64url(randomBytes(32)),
    memoryKiB: 65 * 1024, iterations: 3, parallelism: 1,
  }
  const payload = await encryptBytes(randomBytes(32), new TextEncoder().encode(JSON.stringify({ spaceId, value: randomUUID() })))
  const payloadHash = base64url(await webcrypto.subtle.digest('SHA-256', Buffer.concat([
    Buffer.from(payload.iv, 'base64url'), Buffer.from(payload.ciphertext, 'base64url'),
  ])))
  return {
    format: 'key-vault-envelope', formatVersion: 1, vaultId: randomUUID(), spaceId, kdf,
    wrappedKeys: [
      await wrappedKey('user', userId, userKek),
      await wrappedKey('organization-management', organizationId, randomBytes(32)),
    ],
    payload, payloadHash,
  }
}

async function request(baseUrl, path, token, init = {}) {
  return fetch(`${baseUrl}/v1${path}`, {
    ...init,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...init.headers },
  })
}

test('実PHPと実MariaDBで共有・個人・管理者管理鍵の包みを一取引で世代順に更新する', { timeout: 180_000 }, async t => {
  if (!await xserverPhpAvailable()) {
    t.skip('WSL に PHP 8（pdo_mysql）と MariaDB を入れてください。')
    return
  }
  const php = await startXServerPhp(t, { allowedOrigins: ['http://127.0.0.1'] })
  const organizationId = randomUUID(), userId = randomUUID(), deviceId = randomUUID()
  const token = base64url(randomBytes(32)), userKek = randomBytes(32)
  const managementWrap = await wrappedKey('user', userId, userKek)
  const email = [`owner-${randomUUID().slice(0, 8)}`, 'example.test'].join('@')
  await php.install({
    format: 'key-vault-xserver-bootstrap', version: 1,
    bootstrap: {
      organizationId, organizationName: '鍵変更試験', ownerUserId: userId, ownerEmail: email,
      ownerDisplayName: 'Owner', ownerDeviceId: deviceId, ownerDeviceName: '試験端末',
      ownerDeviceToken: token, encryptedManagementKey: managementWrap,
    },
  })

  const spaces = {}
  const nextKdf = {
    name: 'argon2id', salt: base64url(randomBytes(16)), userKekSalt: base64url(randomBytes(32)),
    memoryKiB: 65 * 1024, iterations: 3, parallelism: 1,
  }
  for (const kind of ['shared', 'personal']) {
    const spaceId = randomUUID()
    const original = await encryptedEnvelope(spaceId, userId, organizationId, userKek)
    const created = await request(php.baseUrl, '/spaces', token, {
      method: 'POST', body: JSON.stringify({ id: spaceId, kind, envelope: original }),
    })
    assert.equal(created.status, 201)

    const replacement = await wrappedKey('user', userId, randomBytes(32), 1, nextKdf)
    if (kind === 'shared') replacement.recipientProof = base64url(randomBytes(32))
    const changed = {
      ...original,
      wrappedKeys: original.wrappedKeys.map(item => item.recipientType === 'user' ? replacement : item),
    }
    spaces[kind] = { spaceId, original, replacement }

    const normalUpdate = await request(php.baseUrl, `/spaces/${spaceId}`, token, {
      method: 'PUT', headers: { 'If-Match': '"1"' }, body: JSON.stringify({ envelope: changed }),
    })
    assert.equal(normalUpdate.status, 400)
  }

  const replacementManagement = await wrappedKey('user', userId, randomBytes(32), 1, nextKdf)

  const body = (personalExpected = 0, overrides = {}) => ({
    shared: { spaceId: spaces.shared.spaceId, expectedGeneration: 0, wrappedKey: spaces.shared.replacement },
    personal: { spaceId: spaces.personal.spaceId, expectedGeneration: personalExpected, wrappedKey: spaces.personal.replacement },
    management: { expectedGeneration: 0, wrappedKey: replacementManagement },
    ...overrides,
  })

  const withoutTag = ({ rewrapTag: _tag, ...rest }) => rest
  const untagged = await request(php.baseUrl, '/unlock-key', token, {
    method: 'PUT', body: JSON.stringify(body(0, {
      shared: { spaceId: spaces.shared.spaceId, expectedGeneration: 0, wrappedKey: withoutTag(spaces.shared.replacement) },
    })),
  })
  assert.equal(untagged.status, 400)
  const shortTag = await request(php.baseUrl, '/unlock-key', token, {
    method: 'PUT', body: JSON.stringify(body(0, {
      management: { expectedGeneration: 0, wrappedKey: { ...replacementManagement, rewrapTag: base64url(randomBytes(31)) } },
    })),
  })
  assert.equal(shortTag.status, 400)

  const inconsistent = await request(php.baseUrl, '/unlock-key', token, {
    method: 'PUT', body: JSON.stringify(body(1)),
  })
  assert.equal(inconsistent.status, 409)
  for (const kind of ['shared', 'personal']) {
    const pulled = await (await request(php.baseUrl, `/spaces/${spaces[kind].spaceId}`, token)).json()
    assert.equal(pulled.envelope.wrappedKeys.find(item => item.recipientType === 'user').generation, undefined)
    assert.deepEqual(pulled.envelope.payload, spaces[kind].original.payload)
  }
  const managementAfterFailure = await (await request(php.baseUrl, '/unlock-key/management-wrap', token)).json()
  assert.equal(managementAfterFailure.wrappedManagementKey.generation, undefined)

  const changed = await request(php.baseUrl, '/unlock-key', token, {
    method: 'PUT', body: JSON.stringify(body()),
  })
  assert.equal(changed.status, 200, await changed.clone().text())
  const changedBody = await changed.json()
  assert.deepEqual(changedBody, {
    spaces: { shared: { revision: 2, generation: 1 }, personal: { revision: 2, generation: 1 } },
    managementGeneration: 1,
  })
  for (const kind of ['shared', 'personal']) {
    const pulled = await (await request(php.baseUrl, `/spaces/${spaces[kind].spaceId}`, token)).json()
    assert.deepEqual(pulled.envelope.wrappedKeys.find(item => item.recipientType === 'user'), spaces[kind].replacement)
    assert.deepEqual(pulled.envelope.payload, spaces[kind].original.payload)
  }
  const managementAfterChange = await (await request(php.baseUrl, '/unlock-key/management-wrap', token)).json()
  assert.deepEqual(managementAfterChange.wrappedManagementKey, replacementManagement)

  const oldSharedWrap = await wrappedKey('user', userId, randomBytes(32), 2, nextKdf)
  const oldClient = await request(php.baseUrl, '/unlock-key', token, {
    method: 'PUT', body: JSON.stringify({
      shared: { spaceId: spaces.shared.spaceId, expectedGeneration: 1, wrappedKey: oldSharedWrap },
      personal: { spaceId: spaces.personal.spaceId, expectedGeneration: 1,
        wrappedKey: await wrappedKey('user', userId, randomBytes(32), 2, nextKdf) },
      management: { expectedGeneration: 1, wrappedKey: await wrappedKey('user', userId, randomBytes(32), 2, nextKdf) },
    }),
  })
  assert.equal(oldClient.status, 426, await oldClient.clone().text())
  assert.equal((await oldClient.json()).error.message, 'Key Vault: このアプリを新しい版にしてください')
  const sharedAfterOldClient = await (await request(php.baseUrl, `/spaces/${spaces.shared.spaceId}`, token)).json()
  assert.equal(sharedAfterOldClient.revision, 2)
  assert.deepEqual(sharedAfterOldClient.envelope.wrappedKeys.find(item => item.recipientType === 'user'), spaces.shared.replacement)

  const stale = await request(php.baseUrl, '/unlock-key', token, { method: 'PUT', body: JSON.stringify(body()) })
  assert.equal(stale.status, 409)

  const rivalShared = await wrappedKey('user', userId, randomBytes(32), 1, spaces.shared.replacement.kdf)
  rivalShared.recipientProof = base64url(randomBytes(32))
  const sameGeneration = await request(php.baseUrl, '/unlock-key', token, {
    method: 'PUT', body: JSON.stringify(body(1, {
      shared: { spaceId: spaces.shared.spaceId, expectedGeneration: 1, wrappedKey: rivalShared },
      management: { expectedGeneration: 1, wrappedKey: replacementManagement },
    })),
  })
  assert.equal(sameGeneration.status, 400)

  const jumpedShared = await wrappedKey('user', userId, randomBytes(32), 3, spaces.shared.replacement.kdf)
  jumpedShared.recipientProof = base64url(randomBytes(32))
  const jumped = await request(php.baseUrl, '/unlock-key', token, {
    method: 'PUT', body: JSON.stringify(body(1, {
      shared: { spaceId: spaces.shared.spaceId, expectedGeneration: 1, wrappedKey: jumpedShared },
      management: { expectedGeneration: 1, wrappedKey: await wrappedKey('user', userId, randomBytes(32), 2, replacementManagement.kdf) },
    })),
  })
  assert.equal(jumped.status, 400)
})

test('実PHPと実MariaDBで、共有の空間を読むだけの員も自分の包みだけを差し替えられる', { timeout: 180_000 }, async t => {
  if (!await xserverPhpAvailable()) {
    t.skip('WSL に PHP 8（pdo_mysql）と MariaDB を入れてください。')
    return
  }
  const php = await startXServerPhp(t, { allowedOrigins: ['http://127.0.0.1'] })
  const organizationId = randomUUID(), ownerId = randomUUID()
  const ownerToken = base64url(randomBytes(32)), ownerKek = randomBytes(32)
  await php.install({
    format: 'key-vault-xserver-bootstrap', version: 1,
    bootstrap: {
      organizationId, organizationName: '読むだけの員の鍵変更', ownerUserId: ownerId,
      ownerEmail: [`owner-${randomUUID().slice(0, 8)}`, 'example.test'].join('@'), ownerDisplayName: 'Owner',
      ownerDeviceId: randomUUID(), ownerDeviceName: '試験端末', ownerDeviceToken: ownerToken,
      encryptedManagementKey: await wrappedKey('user', ownerId, ownerKek),
    },
  })
  const json = async (response, status) => {
    const text = await response.text()
    assert.equal(response.status, status, text)
    return text ? JSON.parse(text) : undefined
  }
  const publicKey = async () => {
    const pair = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
    return base64url(new Uint8Array(await webcrypto.subtle.exportKey('raw', pair.publicKey)))
  }

  // The member is made through the real invitation and provisioning routes.
  const invite = await json(await request(php.baseUrl, '/owner/invitations', ownerToken, { method: 'POST',
    body: JSON.stringify({ email: [`reader-${randomUUID().slice(0, 8)}`, 'example.test'].join('@'), displayName: 'Reader', role: 'member' }) }), 201)
  const staffPublicKey = await publicKey(), ownerPublicKey = await publicKey()
  const claimed = await json(await fetch(`${php.baseUrl}/v1/invitations/${invite.code}/claim`, { method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ invitationId: invite.id, deviceId: randomUUID(), deviceName: 'Reader device', clientType: 'browser', staffPublicKey }) }), 202)
  const sharedSpaceId = randomUUID(), personalSpaceId = randomUUID()
  const baseShared = await encryptedEnvelope(sharedSpaceId, ownerId, organizationId, ownerKek)
  await json(await request(php.baseUrl, '/spaces', ownerToken, { method: 'POST',
    body: JSON.stringify({ id: sharedSpaceId, kind: 'shared', envelope: baseShared }) }), 201)
  const personalManagementWrappedKey = await wrappedKey('organization-management', organizationId, randomBytes(32))
  await json(await request(php.baseUrl, `/owner/staff-provisioning/${invite.id}/provision`, ownerToken, { method: 'POST',
    body: JSON.stringify({ ownerPublicKey, sharedSpaceId, expectedSharedRevision: 1, personalSpaceId, personalManagementWrappedKey,
      encryptedOwnerBundle: { format: 'key-vault-staff-provisioning', version: 1, algorithm: 'ECDH-P256+HKDF-SHA256+AES-256-GCM',
        senderPublicKey: ownerPublicKey, recipientPublicKey: staffPublicKey, salt: base64url(randomBytes(32)),
        iv: base64url(randomBytes(12)), ciphertext: base64url(randomBytes(256)) } }) }), 200)
  const readerKek = randomBytes(32)
  const personal = await encryptedEnvelope(personalSpaceId, claimed.userId, organizationId, readerKek)
  await json(await fetch(`${php.baseUrl}/v1/staff-provisioning/${invite.id}/wrapped`, { method: 'POST',
    headers: { Authorization: `Provisioning ${claimed.provisioningToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      sharedEnvelope: { ...baseShared, wrappedKeys: [...baseShared.wrappedKeys, await wrappedKey('user', claimed.userId, readerKek)] },
      personalEnvelope: { ...personal, wrappedKeys: [personalManagementWrappedKey, personal.wrappedKeys[0]] },
    }) }), 200)
  await json(await request(php.baseUrl, `/owner/staff-provisioning/${invite.id}/finalize`, ownerToken, { method: 'POST', body: '{}' }), 200)
  // No route lowers a membership to read, so this one row is changed in the test's own database.
  await php.execute(`UPDATE space_members SET permission = 'read' WHERE space_id = '${sharedSpaceId}' AND user_id = '${claimed.userId}';`)

  const before = await json(await request(php.baseUrl, `/spaces/${sharedSpaceId}`, ownerToken), 200)
  const nextKdf = { name: 'argon2id', salt: base64url(randomBytes(16)), userKekSalt: base64url(randomBytes(32)),
    memoryKiB: 65 * 1024, iterations: 3, parallelism: 1 }
  const sharedRewrap = await wrappedKey('user', claimed.userId, randomBytes(32), 1, nextKdf)
  const personalRewrap = await wrappedKey('user', claimed.userId, randomBytes(32), 1, nextKdf)
  await json(await request(php.baseUrl, '/unlock-key', claimed.provisioningToken, { method: 'PUT', body: JSON.stringify({
    shared: { spaceId: sharedSpaceId, expectedGeneration: 0, wrappedKey: sharedRewrap },
    personal: { spaceId: personalSpaceId, expectedGeneration: 0, wrappedKey: personalRewrap },
  }) }), 200)
  const after = await json(await request(php.baseUrl, `/spaces/${sharedSpaceId}`, ownerToken), 200)
  const others = value => value.envelope.wrappedKeys.filter(item => item.recipientId !== claimed.userId)
  assert.deepEqual(others(after), others(before))
  assert.deepEqual(after.envelope.payload, before.envelope.payload)
  assert.deepEqual(after.envelope.wrappedKeys.find(item => item.recipientId === claimed.userId), sharedRewrap)
  const write = await request(php.baseUrl, `/spaces/${sharedSpaceId}`, claimed.provisioningToken, {
    method: 'PUT', headers: { 'If-Match': `"${after.revision}"` }, body: JSON.stringify({ envelope: after.envelope }) })
  assert.equal(write.status, 404)
})
