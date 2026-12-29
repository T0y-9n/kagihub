import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto'
import test from 'node:test'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

const bytes = size => randomBytes(size).toString('base64url')
const wrap = id => ({ recipientType: 'user', recipientId: id, algorithm: 'AES-GCM', iv: bytes(12), ciphertext: bytes(48) })
const person = () => ({ userId: randomUUID(), deviceId: randomUUID(), token: bytes(32) })
const locks = new Map()
/** An encrypted Vault. Its key wrapping stays the same from one save to the next, as the server requires. */
const envelope = (spaceId, ciphertext = bytes(32)) => {
  if (!locks.has(spaceId)) locks.set(spaceId, {
    kdf: { name: 'argon2id', salt: bytes(16), memoryKiB: 65536, iterations: 3, parallelism: 1 }, wrappedKeys: [wrap(randomUUID())],
  })
  return { format: 'key-vault-envelope', formatVersion: 1, spaceId, vaultId: spaceId, ...locks.get(spaceId),
    payload: { algorithm: 'AES-GCM', iv: bytes(12), ciphertext }, payloadHash: bytes(32) }
}

/** One organization with an Owner and staff, a second organization, and the Vaults each of them keeps. */
async function organization(t, options = {}) {
  const php = await startXServerPhp(t, { allowedOrigins: ['http://127.0.0.1'], ...options })
  const organizationId = randomUUID(), otherOrganizationId = randomUUID()
  const owner = person(), staff = person(), colleague = person(), reader = person(), outsider = person()
  const mirror = { deviceId: randomUUID(), token: bytes(32) }, spare = { deviceId: randomUUID(), token: bytes(32) }
  await php.install({
    format: 'key-vault-xserver-bootstrap', version: 1,
    bootstrap: {
      organizationId, organizationName: '権限の試験', ownerUserId: owner.userId,
      ownerEmail: 'owner@example.test', ownerDisplayName: 'Owner', ownerDeviceId: owner.deviceId,
      ownerDeviceName: 'Owner device', ownerDeviceToken: owner.token, encryptedManagementKey: wrap(owner.userId),
      ownerSigningKey: { signingKeyId: randomUUID(), generation: 1, publicKey: generateKeyPairSync('ed25519').publicKey
        .export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64url') },
    },
  })
  const now = new Date().toISOString()
  const hash = token => `UNHEX('${createHash('sha256').update(token).digest('hex')}')`
  const user = (who, name, organization, role) =>
    `('${who.userId}','${organization}','${name}@example.test','${name}','${role}','active','${now}')`
  const device = (deviceId, userId, token, scope = 'full') =>
    `('${deviceId}','${userId}',${hash(token)},'Device','${scope}','browser','${now}')`
  const spaces = { shared: randomUUID(), staff: randomUUID(), colleague: randomUUID(), outsider: randomUUID() }
  const space = (spaceId, organization, kind, ownerUserId, deviceId) => {
    const stored = envelope(spaceId), json = JSON.stringify(stored)
    return `('${spaceId}','${organization}','${kind}',${ownerUserId ? `'${ownerUserId}'` : 'NULL'},1,
      '${json}','${stored.payloadHash}','${createHash('sha256').update(json).digest('base64url')}','${now}','${now}','${deviceId}')`
  }
  const rows = [
    space(spaces.shared, organizationId, 'shared', null, owner.deviceId),
    space(spaces.staff, organizationId, 'personal', staff.userId, staff.deviceId),
    space(spaces.colleague, organizationId, 'personal', colleague.userId, colleague.deviceId),
    space(spaces.outsider, otherOrganizationId, 'personal', outsider.userId, outsider.deviceId),
  ]
  await php.execute(`INSERT INTO organizations(organization_id,name,owner_user_id,encrypted_management_key_json,created_at)
      VALUES('${otherOrganizationId}','別の組織','${outsider.userId}','{}','${now}');
    INSERT INTO users(user_id,organization_id,email,display_name,role,status,created_at) VALUES
      ${user(staff, 'staff', organizationId, 'member')},${user(colleague, 'colleague', organizationId, 'member')},
      ${user(reader, 'reader', organizationId, 'member')},${user(outsider, 'outsider', otherOrganizationId, 'owner')};
    INSERT INTO devices(device_id,user_id,token_hash,name,scope,client_type,created_at) VALUES
      ${device(staff.deviceId, staff.userId, staff.token)},${device(spare.deviceId, staff.userId, spare.token)},
      ${device(colleague.deviceId, colleague.userId, colleague.token)},${device(reader.deviceId, reader.userId, reader.token)},
      ${device(outsider.deviceId, outsider.userId, outsider.token)},
      ${device(mirror.deviceId, owner.userId, mirror.token, 'mirror-read')};
    INSERT INTO spaces(space_id,organization_id,kind,owner_user_id,revision,envelope_json,payload_hash,
      envelope_hash,created_at,updated_at,updated_by_device_id) VALUES ${rows.join(',')};
    INSERT INTO space_members(space_id,user_id,permission) VALUES('${spaces.shared}','${owner.userId}','write'),
      ('${spaces.shared}','${staff.userId}','write'),('${spaces.shared}','${reader.userId}','read');`)
  await php.migrate()

  const request = (who, method, path, body, headers = {}) => fetch(`${php.baseUrl}/v1${path}`, {
    method, headers: { ...(who ? { Authorization: `Bearer ${who.token}` } : {}), 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const status = async (...args) => { const response = await request(...args); await response.arrayBuffer(); return response.status }
  /** What the server answers when `who` reads and writes one Vault. */
  const attempt = async (who, spaceId, revision = 1) => ({
    head: await status(who, 'HEAD', `/spaces/${spaceId}`),
    read: await status(who, 'GET', `/spaces/${spaceId}`),
    history: await status(who, 'GET', `/spaces/${spaceId}/revisions`),
    write: await status(who, 'PUT', `/spaces/${spaceId}`, { envelope: envelope(spaceId) }, { 'If-Match': `"${revision}"` }),
  })
  const listed = async who => (await (await request(who, 'GET', '/spaces')).json()).spaces.map(item => item.id).sort()
  return { php, owner, staff, colleague, reader, outsider, mirror, spare, spaces, request, status, attempt, listed }
}

const refused = { head: 404, read: 404, history: 404, write: 404 }
const unknown = { head: 401, read: 401, history: 401, write: 401 }
const allowed = { head: 200, read: 200, history: 200, write: 200 }

test('XServer opens a Vault only to the people it belongs to', { timeout: 180_000 }, async t => {
  if (!await xserverPhpAvailable()) { t.skip('WSL に PHP 8（pdo_mysql）と MariaDB が必要です。'); return }
  const { owner, staff, colleague, reader, outsider, mirror, spaces, status, attempt, listed } = await organization(t)

  await t.test("another person's Vault", async () => {
    assert.deepEqual(await attempt(staff, spaces.colleague), refused)
    assert.deepEqual(await attempt(colleague, spaces.staff), refused)
    assert.deepEqual(await attempt(colleague, spaces.shared), refused, 'not a member of the shared Vault')
  })
  await t.test('a Vault of another organization, even for an Owner', async () => {
    assert.deepEqual(await attempt(owner, spaces.outsider), refused)
    assert.deepEqual(await attempt(outsider, spaces.staff), refused)
    assert.deepEqual(await attempt(outsider, spaces.shared), refused)
  })
  await t.test('nobody without a valid device', async () => {
    assert.deepEqual(await attempt(null, spaces.shared), unknown)
    assert.deepEqual(await attempt({ token: bytes(32) }, spaces.shared), unknown)
  })
  await t.test('a reader and a mirror device cannot write', async () => {
    assert.deepEqual(await attempt(reader, spaces.shared), { ...allowed, write: 404 })
    const mirrored = await attempt(mirror, spaces.shared)
    assert.deepEqual([mirrored.read, mirrored.history, mirrored.write], [200, 403, 403])
  })
  await t.test('the list names only what the person may open', async () => {
    assert.deepEqual(await listed(staff), [spaces.shared, spaces.staff].sort())
    assert.deepEqual(await listed(colleague), [spaces.colleague])
    assert.deepEqual(await listed(reader), [spaces.shared])
    assert.deepEqual(await listed(outsider), [spaces.outsider])
  })
  await t.test('staff cannot use the routes of the Owner', async () => {
    for (const [method, path, body] of [
      ['GET', '/owner/users'], ['GET', '/owner/mirror-devices'], ['POST', '/owner/mirror-devices', {}], ['POST', '/owner/invitations', {}],
      ['GET', `/owner/users/${colleague.userId}/personal-space`], ['POST', `/owner/users/${colleague.userId}/suspend`, {}],
      ['GET', `/owner/users/${colleague.userId}/status-events`], ['POST', '/owner/transfer', {}], ['DELETE', `/devices/${colleague.deviceId}`],
    ]) assert.equal(await status(staff, method, path, body), 404, `${method} ${path}`)
    assert.equal(await status(outsider, 'POST', `/owner/users/${staff.userId}/suspend`, {}), 404)
    assert.equal(await status(outsider, 'DELETE', `/devices/${staff.deviceId}`), 404)
  })
  await t.test('the right people still get in after all of that', async () => {
    assert.deepEqual(await attempt(staff, spaces.staff), allowed)
    assert.deepEqual(await attempt(colleague, spaces.colleague), allowed)
    assert.deepEqual(await attempt(staff, spaces.shared), allowed)
    assert.deepEqual(await attempt(owner, spaces.shared, 2), allowed)
  })
})

test('XServer shuts out a revoked device and a suspended person', { timeout: 180_000 }, async t => {
  if (!await xserverPhpAvailable()) { t.skip('WSL に PHP 8（pdo_mysql）と MariaDB が必要です。'); return }
  const { php, owner, staff, colleague, spare, spaces, status, attempt } = await organization(t)

  await t.test('only the revoked device stops', async () => {
    assert.equal((await attempt(spare, spaces.staff)).read, 200)
    assert.equal(await status(owner, 'DELETE', `/devices/${spare.deviceId}`), 204)
    assert.deepEqual(await attempt(spare, spaces.staff, 2), unknown)
    assert.deepEqual(await attempt(spare, spaces.shared), unknown)
    assert.equal(await status(spare, 'GET', '/spaces'), 401)
    assert.deepEqual(await attempt(staff, spaces.staff, 2), allowed)
  })
  await t.test('a suspended person stops on every device, and others go on', async () => {
    assert.equal(await status(owner, 'POST', `/owner/users/${staff.userId}/suspend`, {}), 200)
    assert.deepEqual(await attempt(staff, spaces.staff, 3), unknown)
    assert.deepEqual(await attempt(staff, spaces.shared), unknown)
    assert.deepEqual(await attempt(colleague, spaces.colleague), allowed)
    // Suspension also revokes the devices. The account itself has to be enough to keep a device out.
    await php.execute(`UPDATE devices SET revoked_at = NULL WHERE device_id = '${staff.deviceId}';`)
    assert.deepEqual(await attempt(staff, spaces.staff, 3), unknown)
  })
  await t.test('coming back does not revive the old devices', async () => {
    // The person who shared a Vault can return only once its key has been changed.
    assert.equal(await status(owner, 'POST', `/owner/users/${staff.userId}/reactivate`, {}), 409)
    assert.deepEqual(await attempt(staff, spaces.staff, 3), unknown)
    assert.equal(await status(owner, 'POST', `/owner/users/${colleague.userId}/suspend`, {}), 200)
    assert.equal(await status(owner, 'POST', `/owner/users/${colleague.userId}/reactivate`, {}), 200)
    assert.deepEqual(await attempt(colleague, spaces.colleague, 2), unknown)
  })
})

test('XServer refuses a Vault over its own limit and takes one under it', { timeout: 180_000 }, async t => {
  if (!await xserverPhpAvailable()) { t.skip('WSL に PHP 8（pdo_mysql）と MariaDB が必要です。'); return }
  const put = ({ staff, spaces, request }, size) => request(staff, 'PUT', `/spaces/${spaces.staff}`,
    { envelope: envelope(spaces.staff, bytes(size)) }, { 'If-Match': '"1"' })
  await t.test('over 10 MiB', async inner => {
    const server = await organization(inner)
    const response = await put(server, 8 * 1024 * 1024)
    assert.equal(response.status, 413, await response.text())
    assert.equal((await put(server, 7 * 1024 * 1024)).status, 200)
  })
  await t.test('a small post_max_size of the rented server does not cut a save (PHP applies it to POST only)', async inner => {
    const response = await put(await organization(inner, { postMaxSize: '1M' }), 1024 * 1024)
    assert.equal(response.status, 200, await response.text())
  })
})
