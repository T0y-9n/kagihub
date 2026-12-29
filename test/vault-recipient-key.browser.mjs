import assert from 'node:assert/strict'
import { createECDH, createHash, createPublicKey, randomBytes, randomUUID, verify } from 'node:crypto'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createServer } from 'vite'
import { tsImport } from 'tsx/esm/api'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

async function checkRecipientKey() {
  const { ensureVaultRecipientPublicKey } = await import('/src/storage/vaultRecipientKey.ts')
  const organizationId = crypto.randomUUID()
  const deviceId = crypto.randomUUID()
  const keys = await Promise.all(Array.from({ length: 4 }, () => ensureVaultRecipientPublicKey(organizationId, deviceId)))
  window.recipientKeyTestBeforeReload = true
  sessionStorage.setItem('recipientKeyTest', JSON.stringify({ organizationId, deviceId, key: keys[0] }))
  return {
    singleKey: new Set(keys).size === 1,
    publicKey: keys[0],
    differentDevice: await ensureVaultRecipientPublicKey(organizationId, crypto.randomUUID()) !== keys[0],
    differentOrganization: await ensureVaultRecipientPublicKey(crypto.randomUUID(), deviceId) !== keys[0],
  }
}

async function checkAfterReload() {
  const { ensureVaultRecipientPublicKey } = await import('/src/storage/vaultRecipientKey.ts')
  const { organizationId, deviceId, key } = JSON.parse(sessionStorage.getItem('recipientKeyTest'))
  const sameKey = await ensureVaultRecipientPublicKey(organizationId, deviceId) === key
  const row = await new Promise((resolve, reject) => {
    const open = indexedDB.open('key-vault-recipient-keys')
    open.onerror = () => reject(open.error)
    open.onsuccess = () => {
      const database = open.result
      const transaction = database.transaction('recipient_keys')
      const read = transaction.objectStore('recipient_keys').get([organizationId, deviceId])
      transaction.oncomplete = () => { database.close(); resolve(read.result) }
      transaction.onabort = () => { database.close(); reject(transaction.error) }
    }
  })
  const privateExportDenied = await crypto.subtle.exportKey('pkcs8', row.privateKey).then(
    () => false, error => error.name === 'InvalidAccessError',
  )
  return { sameKey, privateExportDenied }
}

async function prepareOwnerRegistration(baseUrl) {
  const { createLocalVault } = await import('/src/storage/vaultPersistence.ts')
  const { generateKeyFile } = await import('/src/core/index.ts')
  const { createInitialSetupPackage } = await import('/src/sync/bootstrapPackage.ts')
  const credentials = { passphrase: crypto.randomUUID(), keyFile: await generateKeyFile() }
  const vault = await createLocalVault(credentials.passphrase, credentials.keyFile)
  const setup = await createInitialSetupPackage({
    organizationName: '受取鍵の試験',
    ownerEmail: 'owner@example.test',
    ownerDisplayName: 'Owner',
    ownerDeviceName: '試験ブラウザー',
    syncBaseUrl: baseUrl,
    allowedOrigin: location.origin,
  }, vault, () => true)
  window.ownerRegistration = { vault, setup }
  window.rotationPersistenceCredentials = credentials
  return setup
}

async function checkRotationPersistence(deviceId, ownerSigningKey, anotherOwnerDevice = false) {
  const { clearVaultSession, deriveVerifiedLocalUserKek, saveLocalVault, unlockLocalVaultWithUserKek } =
    await import('/src/storage/vaultPersistence.ts')
  const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
  const { signWithEnrolledDeviceKey } = await import('/src/core/deviceSigningKey.ts')
  const { ensureVaultRecipientPublicKey } = await import('/src/storage/vaultRecipientKey.ts')
  const { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, wrapOrganizationManagementKey, wrapSpaceKey } = await import('/src/core/crypto.ts')
  const { constantTimeEqual, utf8 } = await import('/src/core/encoding.ts')
  const { canonicalJson, withSyncRevision } = await import('/src/core/syncRevision.ts')
  const { managementRewrapContext, withRewrapTag } = await import('/src/core/rewrapTag.ts')
  const { deriveUseOnlyTrustKey } = await import('/src/core/useOnlyTrustRegistry.ts')
  const { indexedDbEncryptedVaultStore } = await import('/src/storage/encryptedVaultStore.ts')
  const { sealVaultRotationEnvelope } = await import('/src/core/vaultRotationEnvelope.ts')
  const { vaultRotationBodyHash, vaultRotationEnvelopeHash, vaultRotationHash, vaultRotationRecordBytes } =
    await import('/src/core/vaultRotationRecord.ts')
  const { confirmOwnerRotationSigner, readVaultSyncConfig, saveReceivedOrganizationRotation } = await import('/src/sync/vaultSync.ts')
  const { ownerSigningFingerprint } = await import('/src/sync/bootstrapPackage.ts')
  const { passphrase, keyFile } = window.rotationPersistenceCredentials
  const { userKek } = await deriveVerifiedLocalUserKek(passphrase, keyFile)
  const { session, entries } = await unlockLocalVaultWithUserKek(userKek)
  const config = await readVaultSyncConfig(session)
  const { organizationId, userId } = session.identity
  const recipientDeviceId = anotherOwnerDevice ? crypto.randomUUID() : deviceId
  const nextUserKek = anotherOwnerDevice ? generateSpaceDek() : userKek
  const management = generateSpaceDek()
  const signer = { deviceId, keyId: ownerSigningKey.signingKeyId, generation: ownerSigningKey.generation }
  const record = { organizationId, operationId: crypto.randomUUID(), signer, management: [0, 1, ''], trust: null, spaces: [] }
  const keys = {}
  const spaces = {}
  const kinds = ['shared', 'personal']
  const signal = new AbortController().signal
  try {
    const recipientPublicKey = await ensureVaultRecipientPublicKey(organizationId, recipientDeviceId)
    for (const kind of kinds) {
      const previous = session[kind]
      const { spaceId, wrappedKeys, kdf } = previous.envelope
      const revision = config.spaces[kind].remoteRevision + 1
      const dek = keys[kind] = generateSpaceDek()
      const document = await decryptVaultEnvelope(previous.envelope, previous.dek)
      const rotatedDocument = { ...document, settings: { ...document.settings, rotationTestRemoteEdit: kind } }
      const wraps = wrappedKeys.filter(wrap => wrap.recipientType !== 'user')
      if (anotherOwnerDevice) {
        wraps.push(await wrapSpaceKey(dek, nextUserKek, 'user', userId, previous.envelope.vaultId))
      }
      const body = await withSyncRevision(dek, await encryptVaultDocument(rotatedDocument, dek,
        wraps, kdf, 2), revision)
      const destination = { organizationId, spaceId, userId, deviceId: recipientDeviceId, recipientGeneration: 1, revision }
      const delivery = await sealVaultRotationEnvelope(dek, destination, recipientPublicKey)
      spaces[kind] = { revision, body, delivery }
      record.spaces.push({ spaceId, body: [revision - 1, revision, await vaultRotationBodyHash(body)],
        deliveries: [[userId, recipientDeviceId, 1, await vaultRotationEnvelopeHash(delivery)]], excludedDeviceIds: [] })
    }
    const formerManagement = (await indexedDbEncryptedVaultStore.getMetadata()).wrappedManagementKey
    const previousGeneration = formerManagement.generation ?? 1
    const wrappedManagementKey = await withRewrapTag(keys.personal, managementRewrapContext(organizationId), {
      ...await wrapOrganizationManagementKey(management, nextUserKek, userId, organizationId),
      generation: previousGeneration + 1,
    })
    record.management = [previousGeneration, previousGeneration + 1, await vaultRotationHash(utf8(canonicalJson(wrappedManagementKey)))]
    const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek,
      deviceId, vaultRotationRecordBytes(record))
    const trustedSigner = { ...signer, publicKey: ownerSigningKey.publicKey }
    const update = { deviceId: recipientDeviceId, recipientGeneration: 1, signed: { record, signature }, trustedSigner, spaces, wrappedManagementKey }
    const edited = await saveLocalVault(entries, session, undefined, { rotationTestPendingEdit: true })
    if (!config.ownerRotationSigner) {
      const unpinnedRefused = await saveReceivedOrganizationRotation(edited, userKek, update, signal, nextUserKek)
        .then(() => false, error => error.message === 'VAULT_ROTATION_OWNER_SIGNER_UNVERIFIED')
      if (!unpinnedRefused) throw new Error('A rotation response was accepted without a locally verified Owner key')
      const candidate = { ...trustedSigner, organizationId, ownerUserId: session.identity.ownerUserId }
      const fingerprintMismatchRefused = await confirmOwnerRotationSigner(edited, candidate, '0000')
        .then(() => false, error => error.message === 'VAULT_ROTATION_OWNER_SIGNER_UNVERIFIED')
      if (!fingerprintMismatchRefused) throw new Error('An incorrect Owner key fingerprint was accepted')
      await confirmOwnerRotationSigner(edited, candidate, await ownerSigningFingerprint(ownerSigningKey.publicKey))
    }
    const differentSigner = { ...update, trustedSigner: { ...trustedSigner, deviceId: crypto.randomUUID() } }
    const signerMismatchRefused = await saveReceivedOrganizationRotation(edited, userKek, differentSigner, signal, nextUserKek)
      .then(() => false, error => error.message === 'VAULT_ROTATION_OWNER_SIGNER_MISMATCH')
    const tampered = structuredClone(update)
    tampered.spaces.personal.delivery.ciphertext = 'A'.repeat(64)
    const rejected = await saveReceivedOrganizationRotation(edited, userKek, tampered, signal, nextUserKek).then(() => false, () => true)
    const tamperedManagement = { ...update, wrappedManagementKey: { ...wrappedManagementKey, ciphertext: 'A'.repeat(64) } }
    const wrongManagementRefused = await saveReceivedOrganizationRotation(edited, userKek, tamperedManagement, signal, nextUserKek)
      .then(() => false, error => error.message === 'VAULT_ROTATION_MANAGEMENT_WRAP_INVALID')
    const unchanged = (await unlockLocalVaultWithUserKek(userKek)).session
    const retainedBoth = kinds.every(kind => constantTimeEqual(unchanged[kind].dek, session[kind].dek)) &&
      (await indexedDbEncryptedVaultStore.getMetadata()).wrappedManagementKey.ciphertext === formerManagement.ciphertext
    clearVaultSession(unchanged)

    const wrongWrapRefused = anotherOwnerDevice
      ? await saveReceivedOrganizationRotation(edited, userKek, update, signal).then(() => false, () => true)
      : true
    const saved = await saveReceivedOrganizationRotation(edited, userKek, update, signal, nextUserKek)
    clearVaultSession(saved)
    const reopened = (await unlockLocalVaultWithUserKek(nextUserKek)).session
    try {
      const resumed = await readVaultSyncConfig(reopened)
      const signatureAfter = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, reopened.personal.dek, deviceId, utf8('after rotation'))
      const documents = await Promise.all(kinds.map(kind => decryptVaultEnvelope(reopened[kind].envelope, reopened[kind].dek)))
      const pendingEditKept = documents[1].settings.rotationTestPendingEdit === true
      const remoteEditsKept = documents.every((document, index) => document.settings.rotationTestRemoteEdit === kinds[index])
      const reusesNewKeys = kinds.every(kind => constantTimeEqual(reopened[kind].dek, keys[kind]))
      const validUserWraps = kinds.every(kind => {
        const own = reopened[kind].envelope.wrappedKeys.filter(wrap => wrap.recipientType === 'user' && wrap.recipientId === userId)
        return own.length === 1 && (!anotherOwnerDevice ||
          own[0].ciphertext === spaces[kind].body.wrappedKeys.find(wrap => wrap.recipientType === 'user').ciphertext)
      })
      return { rejected, retainedBoth, reusesNewKeys, remoteEditsKept, pendingEditKept, validUserWraps, wrongWrapRefused, signerMismatchRefused,
        signingWorks: Boolean(signatureAfter), wrongManagementRefused,
        managementReopened: constantTimeEqual(reopened.useOnlyTrustKey, await deriveUseOnlyTrustKey(organizationId, management)),
        checkpoints: resumed.ownerRotationSigner?.publicKey === ownerSigningKey.publicKey &&
          kinds.every(kind => resumed.spaces[kind].remoteRevision === spaces[kind].revision &&
          resumed.spaces[kind].baseEnvelope.syncRevision.mac === spaces[kind].body.syncRevision.mac) }
    } finally {
      clearVaultSession(reopened)
    }
  } finally {
    clearVaultSession(session)
    userKek.fill(0)
    nextUserKek.fill(0)
    management.fill(0)
    for (const key of Object.values(keys)) key.fill(0)
    if (anotherOwnerDevice) delete window.rotationPersistenceCredentials
  }
}

async function registerOwnerRecipientKey(serverRunsSigningService = true) {
  const { clearVaultSession } = await import('/src/storage/vaultPersistence.ts')
  const { VaultSignerHolder } = await import('/src/core/deviceIdentity.ts')
  const { prepareDeviceSigner } = await import('/src/core/deviceSigningKey.ts')
  const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
  const { ensureVaultRecipientPublicKey } = await import('/src/storage/vaultRecipientKey.ts')
  const { configureVaultSync } = await import('/src/sync/vaultSync.ts')
  const { ensureSigningState } = await import('/src/sync/signingState.ts')
  const { SyncHttpError } = await import('/src/sync/syncClient.ts')
  const { registerVaultRecipientKey } = await import('/src/sync/vaultRecipientKeyRegistration.ts')
  const { vault, setup } = window.ownerRegistration
  const { ownerDeviceId, ownerDeviceToken } = setup.bootstrap
  const signer = new VaultSignerHolder()
  let session = vault
  try {
    const configured = await configureVaultSync(setup.syncBaseUrl, ownerDeviceToken, vault)
    session = configured.session
    const prepared = await prepareDeviceSigner(signer, indexedDbDeviceLocalStore, session.personal.dek, ownerDeviceId)
    try { await ensureSigningState(session, prepared) }
    catch (error) {
      if (serverRunsSigningService || !(error instanceof SyncHttpError) || error.status !== 404) throw error
    }
    await registerVaultRecipientKey(session, prepared, new AbortController().signal)
    window.rotationSigning = { prepared, personalDek: new Uint8Array(session.personal.dek) }
    return {
      spaceIds: session.identity.spaceIds,
      recipientPublicKey: await ensureVaultRecipientPublicKey(session.identity.organizationId, ownerDeviceId),
    }
  } finally {
    signer.clear()
    if (session !== vault) clearVaultSession(session)
    clearVaultSession(vault)
    delete window.ownerRegistration
  }
}

async function receiveAndResendRealRotation(deviceId, ownerSigningKey) {
  const { clearVaultSession, deriveVerifiedLocalUserKek, saveLocalVault, unlockLocalVaultWithUserKek } =
    await import('/src/storage/vaultPersistence.ts')
  const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
  const { indexedDbEncryptedVaultStore } = await import('/src/storage/encryptedVaultStore.ts')
  const { signWithEnrolledDeviceKey } = await import('/src/core/deviceSigningKey.ts')
  const { decryptVaultEnvelope } = await import('/src/core/crypto.ts')
  const { confirmOwnerRotationSigner, readVaultSyncConfig, receiveOrganizationRotation, synchronizeVault } =
    await import('/src/sync/vaultSync.ts')
  const { ownerSigningFingerprint } = await import('/src/sync/bootstrapPackage.ts')
  const { HttpEncryptedSyncTransport } = await import('/src/sync/syncClient.ts')
  const { prepareOrganizationKeyRotation } = await import('/src/sync/organizationKeyRotation.ts')
  const { vaultRotationRecordBytes } = await import('/src/core/vaultRotationRecord.ts')
  const { passphrase, keyFile } = window.rotationPersistenceCredentials
  const { userKek } = await deriveVerifiedLocalUserKek(passphrase, keyFile)
  const { session, entries } = await unlockLocalVaultWithUserKek(userKek)
  let received
  let reopened
  let synchronized
  try {
    const { organizationId, ownerUserId, spaceIds } = session.identity
    const config = await readVaultSyncConfig(session)
    const transport = new HttpEncryptedSyncTransport(config.baseUrl)
    const headers = { Authorization: `Bearer ${config.deviceToken}`, 'Content-Type': 'application/json' }
    const query = new URLSearchParams(spaceIds)
    const eligibility = await fetch(`${config.baseUrl}/v1/unlock-key/recipients?${query}`, { headers })
    if (!eligibility.ok) throw new Error(`Recipients HTTP ${eligibility.status}`)
    const recipients = await eligibility.json()
    const signer = { deviceId, keyId: ownerSigningKey.signingKeyId, generation: ownerSigningKey.generation }
    await confirmOwnerRotationSigner(session, { organizationId, ownerUserId, ...signer, publicKey: ownerSigningKey.publicKey },
      await ownerSigningFingerprint(ownerSigningKey.publicKey))
    const spaces = await Promise.all(['shared', 'personal'].map(async kind => ({
      ...recipients[kind], kind, ownerUserId: kind === 'personal' ? ownerUserId : null,
      envelope: (await transport.pull(spaceIds[kind], config.deviceToken)).envelope, excludedDeviceIds: [],
    })))
    const operationId = crypto.randomUUID()
    const signal = AbortSignal.timeout(15_000)
    // This page made every listed device, so the listed keys are the known ones.
    const confirmedDevices = new Map(spaces.flatMap(space => space.devices).filter(device => device.recipientKey)
      .map(device => [device.deviceId, { userId: device.userId, signingPublicKey: device.recipientKey.signingPublicKey }]))
    const { request, record } = await prepareOrganizationKeyRotation({
      confirmedDevices,
      operationId, organizationId, ownerUserId, signer, spaces,
      management: (await indexedDbEncryptedVaultStore.getMetadata()).wrappedManagementKey,
      oldUserKek: userKek, nextUserKek: userKek, nextKdf: session.shared.envelope.kdf, signal,
    })
    const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, deviceId,
      vaultRotationRecordBytes(record))
    const edited = await saveLocalVault(entries, session, undefined, { realRotationPendingEdit: true })
    const commit = await fetch(`${config.baseUrl}/v1/owner/key-rotation`, {
      method: 'PUT', headers, body: JSON.stringify({ ...request, operationId, signature }), signal,
    })
    if (!commit.ok) throw new Error(`Signed commit HTTP ${commit.status}: ${(await commit.json()).error?.message}`)
    received = await receiveOrganizationRotation(edited, userKek, signal)
    if (!received) throw new Error('The server rotation delivery was not installed')
    reopened = (await unlockLocalVaultWithUserKek(userKek)).session
    synchronized = await synchronizeVault(reopened)
    if (synchronized.state !== 'synced') throw new Error(`Resend failed: ${synchronized.label}`)
    const published = await transport.pull(spaceIds.personal, config.deviceToken)
    const document = await decryptVaultEnvelope(published.envelope, reopened.personal.dek)
    return {
      replayed: document.settings.realRotationPendingEdit === true,
      nextRevision: published.revision === recipients.personal.revision + 2,
      managementReopened: Boolean(reopened.useOnlyTrustKey),
      revisionKept: !await receiveOrganizationRotation(synchronized.session, userKek, signal),
    }
  } finally {
    clearVaultSession(session)
    clearVaultSession(received)
    clearVaultSession(reopened)
    clearVaultSession(synchronized?.session)
    userKek.fill(0)
  }
}

function openStaffSuspensionTestApp() {
  const { passphrase, keyFile } = window.rotationPersistenceCredentials
  localStorage.setItem('key-vault:language', 'ja')
  document.body.style.margin = '0'
  const frame = document.createElement('iframe')
  frame.src = '/'
  frame.style.cssText = 'display:block;border:0;width:100%;height:100vh'
  document.body.replaceChildren(frame)
  window.staffSuspensionApp = {
    doc: () => frame.contentDocument,
    unlock() {
      const form = frame.contentDocument.querySelector('.unlock-card')
      const { HTMLInputElement, Event, DataTransfer, File } = frame.contentWindow
      const password = form.querySelector('[type=password]')
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(password, passphrase)
      password.dispatchEvent(new Event('input', { bubbles: true }))
      const transfer = new DataTransfer()
      transfer.items.add(new File([JSON.stringify(keyFile)], 'test.kvkey', { type: 'application/json' }))
      const file = form.querySelector('[type=file]')
      file.files = transfer.files
      file.dispatchEvent(new Event('change', { bubbles: true }))
    },
  }
}

async function startStaffSuspensionRotationCheck() {
  const { deriveVerifiedLocalUserKek, unlockLocalVaultWithUserKek, clearVaultSession } =
    await import('/src/storage/vaultPersistence.ts')
  const { readVaultSyncConfig, receiveStaffSharedKeyRotation } =
    await import('/src/sync/vaultSync.ts')
  const { HttpEncryptedSyncTransport } = await import('/src/sync/syncClient.ts')
  const { constantTimeEqual } = await import('/src/core/encoding.ts')
  const { passphrase, keyFile } = window.rotationPersistenceCredentials
  const { userKek } = await deriveVerifiedLocalUserKek(passphrase, keyFile)
  const { session } = await unlockLocalVaultWithUserKek(userKek)
  try {
    const config = await readVaultSyncConfig(session)
    const transport = new HttpEncryptedSyncTransport(config.baseUrl)
    const token = config.deviceToken
    const signal = AbortSignal.timeout(12_000)
    const { shared, personal } = session.identity.spaceIds
    const [previousShared, previousPersonal, management] = await Promise.all([
      transport.pull(shared, token), transport.pull(personal, token), transport.pullManagementWrap(token, signal),
    ])
    const [sharedKeyHash, personalKeyHash] = await Promise.all([
      crypto.subtle.digest('SHA-256', session.shared.dek), crypto.subtle.digest('SHA-256', session.personal.dek),
    ])
    window.finishStaffSuspensionRotationCheck = async () => {
      const { userKek } = await deriveVerifiedLocalUserKek(passphrase, keyFile)
      let reopened
      const checkSignal = AbortSignal.timeout(12_000)
      try {
        reopened = (await unlockLocalVaultWithUserKek(userKek)).session
        const [currentShared, currentPersonal, currentManagement, currentSharedHash, currentPersonalHash] = await Promise.all([
          transport.pull(shared, token), transport.pull(personal, token), transport.pullManagementWrap(token, checkSignal),
          crypto.subtle.digest('SHA-256', reopened.shared.dek), crypto.subtle.digest('SHA-256', reopened.personal.dek),
        ])
        return {
          sharedAdvanced: currentShared.revision === previousShared.revision + 1,
          sharedKeyChanged: !constantTimeEqual(new Uint8Array(sharedKeyHash), new Uint8Array(currentSharedHash)),
          personalUnchanged: currentPersonal.payloadHash === previousPersonal.payloadHash &&
            currentPersonal.revision === previousPersonal.revision &&
            constantTimeEqual(new Uint8Array(personalKeyHash), new Uint8Array(currentPersonalHash)),
          managementUnchanged: currentManagement.ciphertext === management.ciphertext,
          rotationConsumed: !await receiveStaffSharedKeyRotation(reopened, userKek, checkSignal),
        }
      } finally {
        userKek.fill(0)
        clearVaultSession(reopened)
      }
    }
  } finally {
    userKek.fill(0)
    clearVaultSession(session)
  }
}

async function prepareRotationDelivery(organizationId, userId, deviceId, recipientPublicKey, ownerSigningKey, request) {
  const { sealVaultRotationEnvelope } = await import('/src/core/vaultRotationEnvelope.ts')
  const { vaultRotationBodyHash, vaultRotationEnvelopeHash, vaultRotationHash } = await import('/src/core/vaultRotationRecord.ts')
  const { randomBytes, utf8 } = await import('/src/core/encoding.ts')
  const { signVaultRotationRecord } = await import('/src/sync/vaultRotationSigning.ts')
  const { encryptVaultDocument } = await import('/src/core/crypto.ts')
  const { withSyncRevision } = await import('/src/core/syncRevision.ts')
  const signer = { deviceId, keyId: ownerSigningKey.signingKeyId, generation: 1 }
  const record = {
    operationId: crypto.randomUUID(), organizationId, signer,
    management: [request.management.expectedGeneration, request.management.wrappedKey.generation,
      await vaultRotationHash(utf8(JSON.stringify(request.management.wrappedKey)))],
    trust: [request.trust.revision - 1, request.trust.revision, await vaultRotationHash(utf8(JSON.stringify(request.trust)))],
    spaces: [],
  }
  const sealed = []
  const testKeys = new Map()
  for (const space of request.spaces) {
    const destination = { organizationId, spaceId: space.spaceId, revision: space.revision + 1,
      userId, deviceId, recipientGeneration: 1 }
    let body = space.envelope
    const deliveries = []
    if (space.deliveries.length) {
      const dek = randomBytes(32)
      const envelope = await sealVaultRotationEnvelope(dek, destination, recipientPublicKey)
      const at = new Date().toISOString()
      const document = { schemaVersion: 1, vaultId: body.vaultId, spaceId: body.spaceId, name: 'rotation fixture',
        createdAt: at, updatedAt: at, entries: [], tombstones: [], changes: [], settings: {} }
      body = await withSyncRevision(dek, await encryptVaultDocument(document, dek, body.wrappedKeys, body.kdf, 2),
        destination.revision)
      sealed.push({ spaceId: space.spaceId, body, delivery: { deviceId, recipientGeneration: 1, ...envelope } })
      testKeys.set(space.spaceId, { destination, dek })
      deliveries.push([userId, deviceId, 1, await vaultRotationEnvelopeHash(envelope)])
    }
    record.spaces.push({ spaceId: space.spaceId, body: [space.revision, destination.revision, await vaultRotationBodyHash(body)],
      deliveries, excludedDeviceIds: space.excludedDeviceIds })
  }
  const { prepared, personalDek } = window.rotationSigning
  try {
    const signed = await signVaultRotationRecord(record, prepared, personalDek, new AbortController().signal)
    window.rotationDeliveryTest = { signed, trusted: { ...signer, publicKey: ownerSigningKey.publicKey }, testKeys }
  } finally {
    personalDek.fill(0)
    delete window.rotationSigning
  }
  return sealed
}

async function verifyRotationDelivery(spaceId, delivery, otherDelivery, body) {
  const { receiveStoredVaultRotationKey } = await import('/src/storage/vaultRecipientKey.ts')
  const { constantTimeEqual } = await import('/src/core/encoding.ts')
  const { decryptVaultEnvelope } = await import('/src/core/crypto.ts')
  const { signed, trusted, testKeys } = window.rotationDeliveryTest
  const { destination, dek } = testKeys.get(spaceId)
  const modified = { ...body, payload: { ...body.payload, iv: 'A'.repeat(16) } }
  const receive = (expected, envelope, bytes, proof = signed, signer = trusted) =>
    receiveStoredVaultRotationKey(expected, envelope, bytes, proof, signer)
  const refuses = promise => promise.then(() => false, () => true)
  const reordered = { ...signed, record: { ...signed.record, spaces: [...signed.record.spaces].reverse() } }
  const opened = await receive(destination, delivery, body, reordered)
  return {
    opened: constantTimeEqual(opened, dek),
    document: (await decryptVaultEnvelope(body, opened)).name,
    modifiedBody: await refuses(receive(destination, delivery, modified)),
    wrongSpace: await refuses(receive(destination, otherDelivery, body)),
    wrongDevice: await refuses(receive({ ...destination, deviceId: crypto.randomUUID() }, delivery, body)),
    staleGeneration: await refuses(receive({ ...destination, recipientGeneration: 2 }, delivery, body)),
    staleRevision: await refuses(receive({ ...destination, revision: destination.revision + 1 }, delivery, body)),
    unsigned: await refuses(receive(destination, delivery, body, { ...signed, signature: '' })),
    changedSigner: await refuses(receive(destination, delivery, body, signed, { ...trusted, generation: 2 })),
  }
}

async function prepareOrganizationPlan(organizationId, ownerUserId, ownerDeviceId, staffUserId, ownerSigningKey, source) {
  const { prepareOrganizationKeyRotation, wrapReceivedVaultRotation } = await import('/src/sync/organizationKeyRotation.ts')
  const { encryptVaultDocument, decryptVaultEnvelope, wrapSpaceKey, unwrapSpaceKey,
    wrapOrganizationManagementKey, unwrapOrganizationManagementKey } = await import('/src/core/crypto.ts')
  const { openUseOnlyTrustRegistry, sealUseOnlyTrustRegistry } = await import('/src/core/useOnlyTrustRegistry.ts')
  const { randomBytes } = await import('/src/core/encoding.ts')
  const { withSyncRevision } = await import('/src/core/syncRevision.ts')
  const oldManagement = randomBytes(32)
  const oldUserKek = randomBytes(32)
  const nextUserKek = randomBytes(32)
  const staffKek = randomBytes(32)
  const currentManagement = await wrapOrganizationManagementKey(oldManagement, oldUserKek, ownerUserId, organizationId)
  const trustRecord = { revision: source.trust.revision, roots: [], devices: [{
    deviceId: ownerDeviceId, minimumSigningGeneration: 1, minimumFillKeyGeneration: 1, revoked: true,
  }] }
  const currentTrust = await sealUseOnlyTrustRegistry(organizationId, oldManagement, trustRecord)
  const snapshots = []
  let staffSnapshot
  for (const item of source.spaces) {
    const staff = item.deliveries.length === 0
    const { vaultId, spaceId, kdf } = item.envelope
    const currentKey = randomBytes(32)
    const wraps = [
      await wrapSpaceKey(currentKey, oldManagement, 'organization-management', organizationId, vaultId),
      await wrapSpaceKey(currentKey, staff ? staffKek : oldUserKek, 'user', staff ? staffUserId : ownerUserId, vaultId),
    ]
    const at = new Date().toISOString()
    const document = { schemaVersion: 1, vaultId, spaceId, name: 'organization rotation fixture',
      createdAt: at, updatedAt: at, entries: [], tombstones: [], changes: [], settings: {} }
    const revision = item.revision + 1
    const envelope = await withSyncRevision(currentKey, await encryptVaultDocument(document, currentKey, wraps, kdf, 2), revision)
    const kind = item.spaceId === source.spaces[0].spaceId ? 'shared' : 'personal'
    const snapshot = { spaceId, kind, ownerUserId: staff ? staffUserId : kind === 'shared' ? null : ownerUserId,
      revision, envelope, devices: item.devices, excludedDeviceIds: item.excludedDeviceIds }
    snapshots.push(snapshot)
    if (staff) staffSnapshot = snapshot
  }

  // This page made every listed device, so the listed keys are the known ones.
  const confirmedDevices = new Map(snapshots.flatMap(space => space.devices).filter(device => device.recipientKey)
    .map(device => [device.deviceId, { userId: device.userId, signingPublicKey: device.recipientKey.signingPublicKey }]))
  const input = { organizationId, ownerUserId, operationId: crypto.randomUUID(), confirmedDevices,
    signer: { deviceId: ownerDeviceId, keyId: ownerSigningKey.signingKeyId, generation: 1 },
    spaces: snapshots, management: currentManagement, trust: currentTrust, oldUserKek, nextUserKek,
    nextKdf: snapshots[0].envelope.kdf, signal: new AbortController().signal }
  const prepared = await prepareOrganizationKeyRotation(input)
  const { request } = prepared
  const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
  const { signWithEnrolledDeviceKey } = await import('/src/core/deviceSigningKey.ts')
  const { vaultRotationRecordBytes } = await import('/src/core/vaultRotationRecord.ts')
  const { clearVaultSession, unlockLocalVault } = await import('/src/storage/vaultPersistence.ts')
  const { passphrase, keyFile } = window.rotationPersistenceCredentials
  const { session } = await unlockLocalVault(passphrase, keyFile)
  let signature
  try {
    signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, ownerDeviceId,
      vaultRotationRecordBytes(prepared.record))
  } finally {
    clearVaultSession(session)
  }
  const newManagement = await unwrapOrganizationManagementKey(request.management.wrappedKey, nextUserKek, organizationId)
  const refuses = promise => promise.then(() => false, () => true)
  const staff = request.spaces.find(space => space.spaceId === staffSnapshot.spaceId)
  const adminWrap = staff.envelope.wrappedKeys[0]
  const staffDek = await unwrapSpaceKey(adminWrap, newManagement, staff.envelope.vaultId)
  const staffWrap = await wrapReceivedVaultRotation(staff.envelope, staffDek, staffSnapshot.envelope, staffUserId, staffKek)
  const opened = await unwrapSpaceKey(staffWrap, staffKek, staff.envelope.vaultId)
  const staffDocument = await decryptVaultEnvelope(staff.envelope, opened)
  const oldRegistryRefused = await refuses(openUseOnlyTrustRegistry(organizationId, oldManagement, request.trust))
  const newRegistry = await openUseOnlyTrustRegistry(organizationId, newManagement, request.trust)
  const oldManagementRefused = await refuses(unwrapSpaceKey(adminWrap, oldManagement, staff.envelope.vaultId))
  const oldOwnerKekRefused = await refuses(unwrapOrganizationManagementKey(request.management.wrappedKey, oldUserKek, organizationId))
  const unregistered = snapshots.map(space => space === staffSnapshot ? { ...space, excludedDeviceIds: [] } : space)
  const missingRecipientRefused = await refuses(prepareOrganizationKeyRotation({ ...input, spaces: unregistered }))
  const successor = { oldOwnerUserId: ownerUserId, oldManagementKey: oldManagement, managementGeneration: 0 }
  const successorInput = { organizationId, ownerUserId: staffUserId, operationId: crypto.randomUUID(),
    signer: { deviceId: crypto.randomUUID(), keyId: crypto.randomUUID(), generation: 1 },
    confirmedDevices, successor, trust: currentTrust, nextUserKek: staffKek, nextKdf: input.nextKdf, signal: input.signal,
    spaces: snapshots.map(space => {
      const removed = new Set(space.devices.filter(device => device.userId === ownerUserId).map(device => device.deviceId))
      return { ...space, devices: space.devices.filter(device => !removed.has(device.deviceId)),
        excludedDeviceIds: space.excludedDeviceIds.filter(id => !removed.has(id)) }
    }),
  }
  const formerDeviceRefused = await refuses(prepareOrganizationKeyRotation({ ...successorInput, spaces: snapshots }))
  const nextOwner = await prepareOrganizationKeyRotation(successorInput)
  const nextOwnerManagement = await unwrapOrganizationManagementKey(nextOwner.request.management.wrappedKey, staffKek, organizationId)
  const successorShared = nextOwner.request.spaces.find(space => space.spaceId === snapshots[0].spaceId).envelope
  const successorSharedWrap = successorShared.wrappedKeys.find(wrap => wrap.recipientType === 'user' && wrap.recipientId === staffUserId)
  const successorSharedKey = await unwrapSpaceKey(successorSharedWrap, staffKek, successorShared.vaultId)
  const successorSharedDocument = await decryptVaultEnvelope(successorShared, successorSharedKey)
  const successorOldManagementRefused = await refuses(unwrapSpaceKey(
    successorShared.wrappedKeys.find(wrap => wrap.recipientType === 'organization-management'), oldManagement, successorShared.vaultId,
  ))
  const successorTrust = await openUseOnlyTrustRegistry(organizationId, nextOwnerManagement, nextOwner.request.trust)
  for (const bytes of [oldManagement, oldUserKek, nextUserKek, staffKek, newManagement, staffDek, opened,
    nextOwnerManagement, successorSharedKey]) bytes.fill(0)
  return { request, operationId: input.operationId, signature,
    before: { management: currentManagement, trust: currentTrust, spaces: snapshots },
    checked: { staffDocument: staffDocument.name, wraps: staff.envelope.wrappedKeys.length, staffWrapGeneration: staffWrap.generation,
      oldRegistryRefused, newRegistryPreservesRevocation: newRegistry.registry.devices[0].revoked,
      oldManagementRefused, oldOwnerKekRefused, missingRecipientRefused, formerDeviceRefused, successorOldManagementRefused,
      successorSharedDocument: successorSharedDocument.name, successorTrustRevision: successorTrust.registry.revision } }
}

test('web recipient keys survive reload and can be registered by an Owner', { timeout: 120_000 }, async (t) => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-recipient-key-test-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, 'about:blank'), clients, ['Runtime', 'Page'])
    const run = expression => evaluate(page, expression)
    const url = `http://127.0.0.1:${port}/robots.txt`
    const navigation = await page.send('Page.navigate', { url })
    assert.equal(navigation.errorText, undefined)
    const ready = () => retry(() => run(`location.href === ${JSON.stringify(url)} && document.readyState === 'complete'`), 'test origin ready', 30_000)
    await ready()
    const initial = await run(`(${checkRecipientKey.toString()})()`)
    assert.equal(initial.singleKey, true)
    assert.equal(Buffer.from(initial.publicKey, 'base64url').length, 65)
    assert.equal(initial.differentDevice, true)
    assert.equal(initial.differentOrganization, true)
    await page.send('Page.reload')
    await ready()
    await retry(() => run('!window.recipientKeyTestBeforeReload'), 'test page reloaded', 10_000)
    assert.deepEqual(await run(`(${checkAfterReload.toString()})()`), { sameKey: true, privateExportDenied: true })
    await t.test('PHP stores the signed Owner recipient key in MariaDB', async (registration) => {
      if (!await xserverPhpAvailable()) {
        registration.skip('PHP and MariaDB are required')
        return
      }
      const php = await startXServerPhp(registration, { allowedOrigins: [new URL(url).origin] })
      const setup = await run(`(${prepareOwnerRegistration.toString()})(${JSON.stringify(php.baseUrl)})`)
      await php.install(setup)
      const { recipientPublicKey, spaceIds } = await run(`(${registerOwnerRecipientKey.toString()})()`)
      const { organizationId, ownerUserId, ownerDeviceId, ownerDeviceToken, ownerSigningKey } = setup.bootstrap
      const stored = await php.execute(`SELECT organization_id, user_id, device_id, signing_key_id, signing_generation,
        recipient_generation, recipient_public_key, signature FROM vault_recipient_keys`)
      const [, ...rows] = stored.trim().split(/\r?\n/u)
      assert.equal(rows.length, 1, 'PHP must store one recipient key')
      const columns = rows[0].split('\t')
      const signature = columns.pop()
      assert.deepEqual(columns, [organizationId, ownerUserId, ownerDeviceId, ownerSigningKey.signingKeyId,
        '1', '1', recipientPublicKey])
      const signedClaim = Buffer.from(JSON.stringify(['key-vault/vault-recipient-key/v1', organizationId, ownerUserId,
        ownerDeviceId, ownerSigningKey.signingKeyId, 1, 1, recipientPublicKey]))
      const signingKey = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: ownerSigningKey.publicKey }, format: 'jwk' })
      assert.equal(verify(null, signedClaim, signingKey, Buffer.from(signature, 'base64url')), true)

      const query = new URLSearchParams({ shared: spaceIds.shared, personal: spaceIds.personal })
      const response = await fetch(`${php.baseUrl}/v1/unlock-key/recipients?${query}`,
        { headers: { Authorization: `Bearer ${ownerDeviceToken}` } })
      assert.equal(response.status, 200)
      const claimed = { organizationId, userId: ownerUserId, deviceId: ownerDeviceId,
        signingKeyId: ownerSigningKey.signingKeyId, signingGeneration: 1, recipientGeneration: 1, recipientPublicKey }
      const devices = [{ deviceId: ownerDeviceId, userId: ownerUserId, deviceName: '試験ブラウザー',
        recipientKey: { claim: claimed, signingPublicKey: ownerSigningKey.publicKey, signature } }]
      assert.deepEqual(await response.json(), {
        shared: { spaceId: spaceIds.shared, revision: 1, devices },
        personal: { spaceId: spaceIds.personal, revision: 1, devices },
      })
      const outsideUser = randomUUID()
      const suspendedUser = randomUUID()
      const currentUser = randomUUID()
      const outsideDevice = randomUUID()
      const suspendedDevice = randomUUID()
      const revokedDevice = randomUUID()
      const unregisteredDevice = randomUUID()
      const now = new Date().toISOString()
      const deviceRow = (deviceId, userId, name, revokedAt) =>
        `('${deviceId}','${userId}',UNHEX('${randomBytes(32).toString('hex')}'),'${name}','full','browser','${now}',${revokedAt})`
      await php.execute(`
        INSERT INTO users (user_id,organization_id,email,display_name,role,status,created_at) VALUES
          ('${outsideUser}','${organizationId}','outside@example.test','Outside','member','active','${now}'),
          ('${suspendedUser}','${organizationId}','suspended@example.test','Suspended','member','suspended','${now}'),
          ('${currentUser}','${organizationId}','current@example.test','Current','member','active','${now}');
        INSERT INTO space_members (space_id,user_id,permission) VALUES
          ('${spaceIds.shared}','${suspendedUser}','read'), ('${spaceIds.shared}','${currentUser}','read');
        INSERT INTO devices (device_id,user_id,token_hash,name,scope,client_type,created_at,revoked_at) VALUES
          ${deviceRow(outsideDevice, outsideUser, 'Outside device', 'NULL')},
          ${deviceRow(suspendedDevice, suspendedUser, 'Suspended device', 'NULL')},
          ${deviceRow(revokedDevice, currentUser, 'Revoked device', `'${now}'`)},
          ${deviceRow(unregisteredDevice, currentUser, 'Unregistered device', 'NULL')};
      `)
      const filtered = await fetch(`${php.baseUrl}/v1/unlock-key/recipients?${query}`,
        { headers: { Authorization: `Bearer ${ownerDeviceToken}` } })
      assert.equal(filtered.status, 200)
      const recipients = await filtered.json()
      const sharedDevices = new Map(recipients.shared.devices.map(device => [device.deviceId, device]))
      assert.equal(sharedDevices.has(outsideDevice), false, 'a non-member device must not appear')
      assert.equal(sharedDevices.has(suspendedDevice), false, 'a suspended member device must not appear')
      assert.equal(sharedDevices.has(revokedDevice), false, 'a revoked device must not appear')
      assert.deepEqual(sharedDevices.get(unregisteredDevice),
        { deviceId: unregisteredDevice, userId: currentUser, deviceName: 'Unregistered device', recipientKey: null })
      assert.deepEqual(sharedDevices.get(ownerDeviceId), devices[0])
      assert.equal(sharedDevices.size, 2)
      assert.deepEqual(recipients.personal.devices, devices)

      const wrongSpace = new URLSearchParams({ shared: spaceIds.shared, personal: spaceIds.shared })
      const rejected = await fetch(`${php.baseUrl}/v1/unlock-key/recipients?${wrongSpace}`,
        { headers: { Authorization: `Bearer ${ownerDeviceToken}` } })
      assert.equal(rejected.status, 404)

      await php.execute('DROP TABLE vault_rotation_exclusions; DROP TABLE vault_rotation_deliveries')
      await php.migrate()
      await php.migrate()
      const owner = { organizationId, userId: ownerUserId, deviceId: ownerDeviceId }
      const readSpaces = async () => Object.fromEntries(await Promise.all(Object.entries(spaceIds)
        .filter(([kind]) => kind === 'shared' || kind === 'personal')
        .map(async ([kind, spaceId]) => {
          const response = await fetch(`${php.baseUrl}/v1/spaces/${spaceId}`,
            { headers: { Authorization: `Bearer ${ownerDeviceToken}` } })
          assert.equal(response.status, 200)
          return [kind, await response.json()]
        })))
      const before = await readSpaces()
      const b64 = length => randomBytes(length).toString('base64url')
      const delivery = () => ({ deviceId: ownerDeviceId, recipientGeneration: 1,
        senderPublicKey: createECDH('prime256v1').generateKeys().toString('base64url'),
        salt: b64(32), iv: b64(12), ciphertext: b64(48) })
      const rotation = Object.fromEntries(Object.entries(recipients).map(([kind, snapshot]) => [kind, {
        ...snapshot,
        excludedDeviceIds: [],
        deliveries: [delivery()],
        envelope: { ...before[kind].envelope, formatVersion: 2, syncRevision: { revision: 2, mac: b64(32) },
          wrappedKeys: before[kind].envelope.wrappedKeys.map(key => ({ ...key, iv: b64(12), ciphertext: b64(48) })),
          payload: { algorithm: 'AES-GCM', iv: b64(12), ciphertext: b64(64) }, payloadHash: b64(32) },
      }]))
      const commit = async () => JSON.parse(await php.runPhp(`
        require 'src/autoload.php';
        $config = KeyVault\\XServer\\Config::load();
        $app = new KeyVault\\XServer\\Application($config, new KeyVault\\XServer\\Database($config));
        [$owner, $rotation] = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
        try {
          echo json_encode($app->commitOwnerSpaceRotation($owner, $rotation), JSON_THROW_ON_ERROR);
        } catch (KeyVault\\XServer\\ApiException $error) {
          echo json_encode(['status' => $error->status], JSON_THROW_ON_ERROR);
        } catch (PDOException $error) {
          if ($error->getCode() !== '45000') throw $error;
          echo json_encode(['writeFailed' => true], JSON_THROW_ON_ERROR);
        }
      `, [owner, rotation]))
      const rejectWithoutWrites = async () => {
        assert.deepEqual(await commit(), { status: 409 })
        assert.deepEqual(await readSpaces(), before)
      }
      await rejectWithoutWrites()
      rotation.shared.excludedDeviceIds = [unregisteredDevice]
      rotation.personal.revision = 2
      await rejectWithoutWrites()
      rotation.personal.revision = 1
      await php.execute('UPDATE vault_recipient_keys SET recipient_generation = 2')
      await rejectWithoutWrites()
      await php.execute('UPDATE vault_recipient_keys SET recipient_generation = 1')
      await php.execute(`DELETE FROM space_members WHERE space_id = '${spaceIds.shared}' AND user_id = '${currentUser}'`)
      await rejectWithoutWrites()
      await php.execute(`INSERT INTO space_members VALUES ('${spaceIds.shared}','${currentUser}','read')`)
      await php.execute(`UPDATE devices SET revoked_at = '${now}' WHERE device_id = '${unregisteredDevice}'`)
      await rejectWithoutWrites()
      await php.execute(`UPDATE devices SET revoked_at = NULL WHERE device_id = '${unregisteredDevice}'`)
      const delivered = rotation.personal.deliveries
      rotation.personal.deliveries = []
      assert.deepEqual(await commit(), { status: 400 })
      rotation.personal.deliveries = [...delivered, ...delivered]
      assert.deepEqual(await commit(), { status: 400 })
      rotation.personal.deliveries = delivered
      rotation.shared.deliveries.push({ ...delivery(), deviceId: unregisteredDevice })
      assert.deepEqual(await commit(), { status: 400 })
      rotation.shared.deliveries.pop()
      delivered[0].recipientGeneration = 2
      assert.deepEqual(await commit(), { status: 400 })
      delivered[0].recipientGeneration = 1
      assert.deepEqual(await readSpaces(), before)
      await php.execute(`DELIMITER //
CREATE TRIGGER reject_personal_rotation BEFORE UPDATE ON spaces FOR EACH ROW
        BEGIN IF OLD.kind = 'personal' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'forced late write failure'; END IF; END//
DELIMITER ;`)
      assert.deepEqual(await commit(), { writeFailed: true })
      assert.deepEqual(await readSpaces(), before)
      assert.equal((await php.execute('SELECT COUNT(*) FROM vault_rotation_exclusions')).trim().split(/\r?\n/u)[1], '0')
      assert.equal((await php.execute('SELECT COUNT(*) FROM space_revisions')).trim().split(/\r?\n/u)[1], '2')
      assert.equal((await php.execute('SELECT COUNT(*) FROM vault_rotation_deliveries')).trim().split(/\r?\n/u)[1], '0')
      await php.execute('DROP TRIGGER reject_personal_rotation')
      assert.deepEqual(await commit(), { shared: 2, personal: 2 })
      const deliveries = await php.execute('SELECT space_id, revision, device_id FROM vault_rotation_deliveries ORDER BY space_id')
      assert.deepEqual(deliveries.trim().split(/\r?\n/u).slice(1),
        [spaceIds.personal, spaceIds.shared].sort().map(spaceId => `${spaceId}\t2\t${ownerDeviceId}`))
      const after = await readSpaces()
      for (const kind of ['shared', 'personal']) {
        assert.equal(after[kind].revision, 2)
        assert.deepEqual(after[kind].envelope, rotation[kind].envelope)
      }
      assert.equal((await php.execute('SELECT device_id FROM vault_rotation_exclusions')).trim().split(/\r?\n/u)[1],
        unregisteredDevice)

      const staffSpace = randomUUID()
      const staffEnvelope = { ...before.personal.envelope, formatVersion: 1, vaultId: randomUUID(), spaceId: staffSpace,
        wrappedKeys: before.personal.envelope.wrappedKeys.map(wrap =>
          wrap.recipientType === 'user' ? { ...wrap, recipientId: currentUser } : wrap) }
      delete staffEnvelope.syncRevision
      const hex = value => Buffer.from(value).toString('hex')
      const trustBefore = { revision: 1, iv: b64(12), ciphertext: b64(64) }
      await php.execute(`
        INSERT INTO spaces (space_id, organization_id, kind, owner_user_id, revision, envelope_json, payload_hash,
          envelope_hash, created_at, updated_at, updated_by_device_id)
        VALUES ('${staffSpace}','${organizationId}','personal','${currentUser}',1,
          CONVERT(UNHEX('${hex(JSON.stringify(staffEnvelope))}') USING utf8mb4),
          '${staffEnvelope.payloadHash}','${b64(32)}','${now}','${now}','${ownerDeviceId}');
        INSERT INTO use_only_trust_registries VALUES ('${organizationId}',1,'${trustBefore.iv}','${trustBefore.ciphertext}');
      `)
      const rotated = (snapshot, oldEnvelope) => ({
        ...snapshot,
        envelope: { ...oldEnvelope, formatVersion: 2, syncRevision: { revision: snapshot.revision + 1, mac: b64(32) },
          wrappedKeys: oldEnvelope.wrappedKeys.map(key => ({ ...key, iv: b64(12), ciphertext: b64(48) })),
          payload: { algorithm: 'AES-GCM', iv: b64(12), ciphertext: b64(64) }, payloadHash: b64(32) },
      })
      const personalForStaff = rotated({ spaceId: staffSpace, revision: 1,
        devices: [sharedDevices.get(unregisteredDevice)], excludedDeviceIds: [unregisteredDevice], deliveries: [] },
      { ...staffEnvelope, wrappedKeys: staffEnvelope.wrappedKeys.filter(key => key.recipientType === 'organization-management') })
      const managementResponse = await fetch(`${php.baseUrl}/v1/unlock-key/management-wrap`,
        { headers: { Authorization: `Bearer ${ownerDeviceToken}` } })
      assert.equal(managementResponse.status, 200)
      const { wrappedManagementKey } = await managementResponse.json()
      const management = { expectedGeneration: wrappedManagementKey.generation ?? 0, wrappedKey: {
        ...wrappedManagementKey, generation: (wrappedManagementKey.generation ?? 0) + 1, iv: b64(12), ciphertext: b64(48),
      } }
      const trust = { revision: 2, iv: b64(12), ciphertext: b64(64) }
      const request = { spaces: [
        rotated({ ...rotation.shared, revision: 2, deliveries: [delivery()] }, after.shared.envelope),
        rotated({ ...rotation.personal, revision: 2, deliveries: [delivery()] }, after.personal.envelope),
        personalForStaff,
      ], management, trust }
      const sealed = await run(`(${prepareRotationDelivery.toString()})(${[organizationId, ownerUserId,
        ownerDeviceId, recipientPublicKey, ownerSigningKey, request].map(value => JSON.stringify(value)).join(',')})`)
      for (const { spaceId, body, delivery } of sealed) {
        const space = request.spaces.find(space => space.spaceId === spaceId)
        space.deliveries = [delivery]
        space.envelope = body
      }
      const commitOrganization = async () => JSON.parse(await php.runPhp(`
        require 'src/autoload.php';
        $config = KeyVault\\XServer\\Config::load();
        $app = new KeyVault\\XServer\\Application($config, new KeyVault\\XServer\\Database($config));
        [$owner, $request] = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
        try {
          echo json_encode($app->commitOrganizationKeyRotation($owner, $request), JSON_THROW_ON_ERROR);
        } catch (KeyVault\\XServer\\ApiException $error) {
          echo json_encode(['status' => $error->status], JSON_THROW_ON_ERROR);
        } catch (PDOException $error) {
          if ($error->getCode() !== '45000') throw $error;
          echo json_encode(['writeFailed' => true], JSON_THROW_ON_ERROR);
        }
      `, [owner, request]))
      const storedRotation = () => php.execute(`
        SELECT space_id, revision, SHA2(envelope_json,256) FROM spaces ORDER BY space_id;
        SELECT SHA2(encrypted_management_key_json,256) FROM organizations;
        SELECT revision, iv, ciphertext FROM use_only_trust_registries;
        SELECT * FROM vault_rotation_deliveries ORDER BY space_id, device_id;
        SELECT * FROM vault_rotation_exclusions ORDER BY space_id, revision, device_id;
        SELECT * FROM vault_rotation_operations ORDER BY operation_id;
      `)
      const storedBefore = await storedRotation()
      request.spaces.pop()
      assert.deepEqual(await commitOrganization(), { status: 409 })
      request.spaces.push(personalForStaff)
      management.expectedGeneration += 1
      assert.deepEqual(await commitOrganization(), { status: 409 })
      management.expectedGeneration -= 1
      trust.revision = 3
      assert.deepEqual(await commitOrganization(), { status: 409 })
      trust.revision = 2
      await php.execute("CREATE TRIGGER reject_trust_rotation BEFORE UPDATE ON use_only_trust_registries FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'forced late write failure'")
      assert.deepEqual(await commitOrganization(), { writeFailed: true })
      await php.execute('DROP TRIGGER reject_trust_rotation')
      assert.equal(await storedRotation(), storedBefore)
      assert.deepEqual(await commitOrganization(), {
        [spaceIds.shared]: 3, [spaceIds.personal]: 3, [staffSpace]: 2,
      })
      const persisted = await php.execute(`SELECT d.space_id, d.encrypted_json, s.envelope_json
        FROM vault_rotation_deliveries d INNER JOIN spaces s ON s.space_id = d.space_id
        WHERE device_id = '${ownerDeviceId}' AND d.revision = 3 ORDER BY d.space_id`)
      const encryptedDeliveries = persisted.trim().split(/\r?\n/u).slice(1).map(row => {
        const [id, encrypted, body] = row.split('\t')
        return [id, JSON.parse(encrypted), JSON.parse(body)]
      })
      assert.equal(encryptedDeliveries.length, 2)
      const [[firstSpace, firstDelivery, firstBody], [, otherDelivery]] = encryptedDeliveries
      assert.deepEqual(await run(`(${verifyRotationDelivery.toString()})(${[firstSpace, firstDelivery,
        otherDelivery, firstBody].map(value => JSON.stringify(value)).join(',')})`), {
        opened: true, document: 'rotation fixture', modifiedBody: true, wrongSpace: true, wrongDevice: true, staleGeneration: true,
        staleRevision: true, unsigned: true, changedSigner: true,
      })
      const staffUpdated = await php.execute(`SELECT revision, SHA2(envelope_json,256) FROM spaces WHERE space_id = '${staffSpace}'`)
      assert.match(staffUpdated, /\n2\t/u)
      const registryUpdated = await php.execute('SELECT revision, iv, ciphertext FROM use_only_trust_registries')
      assert.ok(registryUpdated.includes(`2\t${trust.iv}\t${trust.ciphertext}`))
      const updatedManagement = await fetch(`${php.baseUrl}/v1/unlock-key/management-wrap`,
        { headers: { Authorization: `Bearer ${ownerDeviceToken}` } })
      assert.deepEqual((await updatedManagement.json()).wrappedManagementKey, management.wrappedKey)
      const plan = await run(`(${prepareOrganizationPlan.toString()})(${[organizationId, ownerUserId,
        ownerDeviceId, currentUser, ownerSigningKey, request].map(value => JSON.stringify(value)).join(',')})`)
      assert.deepEqual(plan.checked, {
        staffDocument: 'organization rotation fixture', wraps: 1, staffWrapGeneration: 1,
        oldRegistryRefused: true, newRegistryPreservesRevocation: true, oldManagementRefused: true,
        oldOwnerKekRefused: true, missingRecipientRefused: true,
        formerDeviceRefused: true, successorOldManagementRefused: true,
        successorSharedDocument: 'organization rotation fixture', successorTrustRevision: request.trust.revision + 1,
      })
      for (const { envelope, spaceId } of plan.before.spaces) {
        await php.execute(`UPDATE spaces SET envelope_json = CONVERT(UNHEX('${hex(JSON.stringify(envelope))}') USING utf8mb4)
          WHERE space_id = '${spaceId}'`)
      }
      await php.execute(`UPDATE organizations
        SET encrypted_management_key_json = CONVERT(UNHEX('${hex(JSON.stringify(plan.before.management))}') USING utf8mb4)
        WHERE organization_id = '${organizationId}';
        UPDATE use_only_trust_registries SET iv = '${plan.before.trust.iv}', ciphertext = '${plan.before.trust.ciphertext}'
        WHERE organization_id = '${organizationId}'`)
      Object.assign(request, plan.request)
      const proof = { operationId: plan.operationId, signature: plan.signature }
      const rotationUrl = `${php.baseUrl}/v1/owner/key-rotation`
      const headers = { Authorization: `Bearer ${ownerDeviceToken}`, 'Content-Type': 'application/json' }
      const submit = proof => fetch(rotationUrl, { method: 'PUT', headers, body: JSON.stringify({ ...request, ...proof }) })
      const beforeSigned = await storedRotation()
      assert.equal((await submit({ ...proof, signature: b64(64) })).status, 403)
      assert.equal(await storedRotation(), beforeSigned)
      const revisions = {
        [spaceIds.shared]: 4, [spaceIds.personal]: 4, [staffSpace]: 3,
      }
      const committed = await submit(proof)
      assert.equal(committed.status, 200)
      assert.deepEqual(await committed.json(), revisions)
      const savedProof = await php.execute(`SELECT operation_id, signature FROM vault_rotation_operations
        WHERE organization_id = '${organizationId}'`)
      assert.deepEqual(savedProof.trim().split(/\r?\n/u).slice(1), [`${proof.operationId}\t${proof.signature}`])
      const afterSigned = await storedRotation()
      const replayed = await submit(proof)
      assert.equal(replayed.status, 200)
      assert.deepEqual(await replayed.json(), revisions)
      assert.equal((await submit({ ...proof, signature: b64(64) })).status, 409)
      assert.equal(await storedRotation(), afterSigned)
      const fetchDelivery = spaceId => fetch(`${php.baseUrl}/v1/spaces/${spaceId}/key-rotation`, { headers })
      const received = await fetchDelivery(spaceIds.shared)
      assert.equal(received.status, 200)
      const deliveryResult = await received.json()
      assert.equal(deliveryResult.revision, revisions[spaceIds.shared])
      assert.equal(deliveryResult.signed.record.operationId, proof.operationId)
      assert.equal(deliveryResult.signed.signature, proof.signature)
      assert.deepEqual(deliveryResult.trustedSigner, { deviceId: ownerDeviceId, keyId: ownerSigningKey.signingKeyId,
        generation: 1, publicKey: ownerSigningKey.publicKey })
      assert.deepEqual(deliveryResult.body, request.spaces.find(space => space.spaceId === spaceIds.shared).envelope)
      const pullDelivery = async (baseUrl, spaceId, token) => {
        const { HttpEncryptedSyncTransport } = await import('/src/sync/syncClient.ts')
        return new HttpEncryptedSyncTransport(baseUrl).pullVaultRotationDelivery(spaceId, token, AbortSignal.timeout(5_000))
      }
      const pullFromBrowser = spaceId => run(`(${pullDelivery.toString()})(${JSON.stringify(php.baseUrl)},${JSON.stringify(spaceId)},${JSON.stringify(ownerDeviceToken)})`)
      assert.deepEqual(await pullFromBrowser(spaceIds.shared), deliveryResult)
      assert.equal((await pullFromBrowser(spaceIds.personal)).signed.record.operationId, proof.operationId)
      assert.equal(await pullFromBrowser(staffSpace), null)
      assert.equal((await fetchDelivery(staffSpace)).status, 404)
      await php.execute('UPDATE vault_recipient_keys SET recipient_generation = 2')
      assert.equal((await fetchDelivery(spaceIds.shared)).status, 404)
      await php.execute('UPDATE vault_recipient_keys SET recipient_generation = 1')
      const expectedPersistence = {
        rejected: true, retainedBoth: true, reusesNewKeys: true, remoteEditsKept: true,
        pendingEditKept: true, signingWorks: true, checkpoints: true, validUserWraps: true, wrongWrapRefused: true,
        signerMismatchRefused: true, managementReopened: true, wrongManagementRefused: true,
      }
      for (const anotherOwnerDevice of [false, true]) {
        assert.deepEqual(await run(`(${checkRotationPersistence.toString()})(${JSON.stringify(ownerDeviceId)},${JSON.stringify(ownerSigningKey)},${anotherOwnerDevice})`),
          expectedPersistence)
      }
    })
    async function checkLiveRotation(baseUrl, install, seed, migrateStaffState) {
      const serverRunsSigningService = Boolean(migrateStaffState)
      const recipient = await launchChromium({ profilePrefix: 'kv-receive-rotation-', clients, headless: true, withExtension: false })
      try {
        const recipientPage = await attach(await openTarget(recipient.debugPort, url), clients, ['Runtime', 'Page'])
        const execute = expression => evaluate(recipientPage, expression)
        await retry(() => execute(`location.href === ${JSON.stringify(url)} && document.readyState === 'complete'`),
          'rotation test origin ready', 30_000)
        const setup = await execute(`(${prepareOwnerRegistration.toString()})(${JSON.stringify(baseUrl)})`)
        await install(setup)
        const { spaceIds } = await execute(`(${registerOwnerRecipientKey.toString()})(${serverRunsSigningService})`)
        assert.deepEqual(await execute(`(${receiveAndResendRealRotation.toString()})(${JSON.stringify(setup.bootstrap.ownerDeviceId)},${JSON.stringify(setup.bootstrap.ownerSigningKey)})`),
          { replayed: true, nextRevision: true, managementReopened: true, revisionKept: true })
        const { organizationId } = setup.bootstrap
        const seedStaff = async (name) => {
          const staff = randomUUID()
          const token = randomBytes(32).toString('base64url')
          const hash = createHash('sha256').update(token).digest('hex')
          const createdAt = new Date().toISOString()
          await seed(`INSERT INTO users (user_id, organization_id, email, display_name, role, status, created_at)
            VALUES ('${staff}', '${organizationId}', '${staff}@example.test', '${name}', 'member', 'active', '${createdAt}');
            INSERT INTO devices (device_id, user_id, token_hash, name, client_type, created_at)
              VALUES ('${randomUUID()}', '${staff}', X'${hash}', '試験端末', 'browser', '${createdAt}');
            INSERT INTO space_members (space_id, user_id, permission)
              SELECT space_id, '${staff}', 'write' FROM spaces WHERE organization_id = '${organizationId}' AND kind = 'shared';`)
          await migrateStaffState?.()
          return { staff, token }
        }
        const stopped = await seedStaff('試験スタッフ')
        const readShared = token => fetch(`${baseUrl}/v1/spaces/${spaceIds.shared}`, {
          headers: { Authorization: `Bearer ${token}` },
        })
        assert.equal((await readShared(stopped.token)).status, 200)
        const screenshotDirectory = process.env.KV_STAFF_SUSPENSION_SCREENSHOTS
        const pendingScreenshotDirectory = process.env.KV_STAFF_SUSPENSION_PENDING_SCREENSHOTS ?? screenshotDirectory
        await execute(`(${openStaffSuspensionTestApp.toString()})()`)
        const doc = 'staffSuspensionApp.doc()'
        const wait = (expression, message) => retry(() => execute(expression), message, 30_000)
        const unlock = async () => {
          await wait(`!!${doc}.querySelector('.unlock-card input[type=file]')`, '施錠画面')
          await execute('staffSuspensionApp.unlock()')
          await wait(`${doc}.querySelector('.unlock-card [type=submit]')?.disabled === false`, '解錠の入力')
          await execute(`${doc}.querySelector('.unlock-card [type=submit]').click()`)
          await wait(`!!${doc}.querySelector('[aria-controls=quick-sharing-menu]')`, '共有のメニュー')
        }
        await unlock()
        const dialog = `${doc}.querySelector('.staff-suspension-dialog')`
        const notice = `${dialog}?.querySelector('.suspension-result p')`
        const suspend = async (staff) => {
          await execute(`${doc}.querySelector('[aria-controls=quick-sharing-menu]').click()`)
          await execute(`[...${doc}.querySelectorAll('#quick-sharing-menu button')].find(button => button.textContent.trim() === '退職・利用停止').click()`)
          await wait(`!!${dialog}?.querySelector('option[value="${staff}"]')`, 'スタッフを取得')
          await execute(`(() => { const select = ${dialog}.querySelector('select'); select.value = '${staff}'; select.dispatchEvent(new (${doc}.defaultView.Event)('change', { bubbles: true })); })()`)
          await wait(`!!${dialog}?.querySelector('input[type=checkbox]')`, 'スタッフの停止確認')
          await execute(`${dialog}.querySelector('input[type=checkbox]').click()`)
          await execute(`${dialog}.querySelector('button.danger-action').click()`)
        }
        const capture = async (directory, name, width, height) => {
          await mkdir(directory, { recursive: true })
          await recipientPage.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
          await wait(`${doc}.defaultView.innerWidth === ${width}`, `${width} 幅へ切り替える`)
          const { data } = await recipientPage.send('Page.captureScreenshot', { format: 'png' })
          await writeFile(join(directory, `${name}-${width}.png`), Buffer.from(data, 'base64'))
        }
        await execute(`(${startStaffSuspensionRotationCheck.toString()})()`)
        await suspend(stopped.staff)
        await wait(`!!${notice} && ${notice}.textContent !== '共有の鍵を切り替えています。'`, '停止後の共有鍵切り替えの案内')
        assert.equal(await execute(`${notice}.textContent`), '共有の鍵を切り替えました（1 件の共有）')
        assert.equal((await readShared(stopped.token)).status, 401)
        assert.equal(await execute(`${dialog}.querySelector('.suspension-result').textContent.includes('1台の端末を失効しました')`), true)
        assert.equal(await execute(`!!${dialog}.querySelector('.danger-callout, .suspension-impact')`), false)
        if (screenshotDirectory && serverRunsSigningService) {
          for (const [width, height] of [[1366, 768], [1180, 820], [830, 700], [390, 844]]) {
            await capture(screenshotDirectory, 'owner-staff-suspended', width, height)
          }
        }
        assert.deepEqual(await execute('finishStaffSuspensionRotationCheck()'), {
          sharedAdvanced: true, sharedKeyChanged: true, personalUnchanged: true, managementUnchanged: true, rotationConsumed: true,
        })
        await recipientPage.send('Emulation.clearDeviceMetricsOverride')
        await execute(`${dialog}.querySelector('.icon-button').click()`)
        const pendingStaff = await seedStaff('停止対象のスタッフ')
        const remainingStaff = await seedStaff('受取鍵を登録していないスタッフ')
        await suspend(pendingStaff.staff)
        const pendingNotice = `${dialog}?.querySelector('.staff-rotation-pending')`
        await wait(`!!${dialog}?.querySelector('.suspension-result p') || !!${pendingNotice}`, '受取鍵を待つ案内')
        const pendingText = await execute(`${pendingNotice}?.textContent`)
        assert.match(pendingText ?? '', /受取鍵を登録していないスタッフさんが端末を解錠/)
        assert.match(pendingText, /その間、この共有への書き込みは止まります/)
        assert.equal(await execute(`!!${dialog}.querySelector('.suspension-result .staff-rotation-pending')`), false)
        assert.equal((await readShared(remainingStaff.token)).status, 200)
        if (pendingScreenshotDirectory && serverRunsSigningService) {
          await capture(pendingScreenshotDirectory, 'owner-staff-rotation-pending', 1180, 820)
        }
      } finally {
        await recipient.shutdown()
      }
    }
    const allowedOrigins = [new URL(url).origin]
    await t.test('the browser receives the signed PHP rotation and resends pending edits', async (rotation) => {
      if (!await xserverPhpAvailable()) {
        rotation.skip('PHP and MariaDB are required')
        return
      }
      const php = await startXServerPhp(rotation, { allowedOrigins })
      await checkLiveRotation(php.baseUrl, async setup => {
        await php.install(setup)
        // Remove only the newly installed, empty tables from this isolated database to reproduce a pre-upgrade install.
        await php.execute('DROP TABLE staff_key_rotation_deliveries, staff_key_rotation_snapshots, pending_shared_key_rotations;')
        await php.migrate()
        await php.migrate()
      }, sql => php.execute(sql), () => php.migrate())
    })
    await t.test('the browser receives the signed Fastify rotation and resends pending edits', async (rotation) => {
      const { buildServer } = await tsImport('../server/src/app.ts', import.meta.url)
      const host = '127.0.0.1'
      const apiPort = await freePort()
      const directory = await mkdtemp(join(tmpdir(), 'key-vault-staff-browser-'))
      const databasePath = join(directory, 'vault.sqlite')
      let app
      rotation.after(async () => {
        await app?.close()
        await rm(directory, { recursive: true, force: true })
      })
      await checkLiveRotation(`http://${host}:${apiPort}/api`, async ({ bootstrap }) => {
        app = await buildServer({ port: apiPort, host, databasePath, allowedOrigins,
          revisionRetention: 3, maxEnvelopeBytes: 64 * 1024, trustProxy: false, bootstrap })
        await app.listen({ host, port: apiPort })
      }, sql => {
        const database = new DatabaseSync(databasePath)
        try { database.exec(sql) } finally { database.close() }
      })
    })
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
