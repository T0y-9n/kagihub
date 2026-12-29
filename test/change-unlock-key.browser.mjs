import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, closeTarget, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

async function exerciseUnlockKeyChange() {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const encrypted = await import('/src/storage/encryptedVaultStore.ts')
  const { createAttachment } = await import('/src/features/vault/attachments.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const { changeUnlockKey, validateUnlockKeyChangeRecord } = await import('/src/features/security/changeUnlockKey.ts')
  const { adoptChangedUnlockKeySession } = await import('/src/features/security/unlockKeySession.ts')

  const eraseDb = databaseName => new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(databaseName)
    request.onsuccess = () => resolve()
    request.onerror = () => reject(request.error)
    request.onblocked = () => reject(new Error('試験用の金庫を消せませんでした。'))
  })
  const eraseVault = () => eraseDb('key-vault-encrypted')
  const credentials = () => ({ phrase: `${crypto.randomUUID()}-${crypto.randomUUID()}`, key: null })
  const entry = (space, title) => draftToEntry({
    kind: 'login', title, space, parentId: null, url: '', username: crypto.randomUUID(),
    ['password']: crypto.randomUUID(), tags: '', description: '', environment: 'other', ownerLabel: '', favorite: false,
  })
  const snapshot = async session => {
    const records = {}
    for (const space of ['shared', 'personal']) {
      records[space] = await encrypted.indexedDbEncryptedVaultStore.get(session.identity.spaceIds[space])
    }
    return records
  }
  const payloadsMatch = (before, after) => ['shared', 'personal'].every(space =>
    JSON.stringify(before[space].envelope.payload) === JSON.stringify(after[space].envelope.payload)
      && before[space].envelope.payloadHash === after[space].envelope.payloadHash)
  const userWrap = (record, userId) => record.envelope.wrappedKeys.find(item =>
    item.recipientType === 'user' && item.recipientId === userId)
  const managementWrap = record => record.envelope.wrappedKeys.find(item => item.recipientType === 'organization-management')
  const canOpen = async (phrase, key) => {
    try {
      const opened = await storage.unlockLocalVault(phrase, key)
      const titles = opened.entries.map(item => `${item.space}:${item.title}`).sort()
      storage.clearVaultSession(opened.session)
      return { opened: true, titles }
    } catch {
      return { opened: false, titles: [] }
    }
  }
  const verifiesUnlockTarget = async (phrase, key, session) => {
    const { userKek, target } = await storage.deriveVerifiedLocalUserKek(phrase, key)
    userKek.fill(0)
    return target.vaultId === session.shared.envelope.vaultId && target.userId === session.identity.userId
  }
  const createVault = async () => {
    const current = credentials()
    current.key = await core.generateKeyFile()
    const created = await storage.createLocalVault(current.phrase, current.key)
    const entries = [entry('shared', '共有の項目'), entry('personal', '個人の項目')]
    const bytes = core.utf8('添付ファイルの試験')
    const { attachment, blob } = await createAttachment({ name: 'test.txt', type: 'text/plain', bytes })
    const session = await storage.saveLocalVault(entries, created)
    const previousPersonal = { ...entries[1], attachments: [attachment] }
    const withAttachment = await storage.saveLocalEntry([entries[0], previousPersonal], session, previousPersonal, [blob])
    const personalWithHistory = { ...previousPersonal, description: '履歴を残す変更' }
    const withHistory = await storage.saveLocalEntry([entries[0], personalWithHistory], withAttachment, personalWithHistory)
    const before = await snapshot(withHistory)
    return { current, session: withHistory, before, personal: personalWithHistory, attachment, bytes }
  }

  const results = {}

  await eraseVault()
  localStorage.clear()
  {
    const state = await createVault()
    const record = structuredClone(state.before.shared)
    const ciphertext = record.envelope.payload.ciphertext
    record.envelope.payload.ciphertext = `${ciphertext.slice(0, -1)}${ciphertext.endsWith('A') ? 'B' : 'A'}`
    const decryptedKey = state.session.shared.dek.slice()
    try { await validateUnlockKeyChangeRecord(record, decryptedKey) } catch { /* expected authenticated decryption failure */ }
    results.failedValidationClearedDek = decryptedKey.every(byte => byte === 0)
    storage.clearVaultSession(state.session)
  }

  try {
    await changeUnlockKey({
      currentPassphrase: credentials().phrase,
      currentKeyFile: await core.generateKeyFile(),
      newPassphrase: 'x'.repeat(1025),
      newKeyFile: await core.generateKeyFile(),
    })
  } catch (caught) { results.tooLongError = caught instanceof Error ? caught.message : String(caught) }

  await eraseVault()
  localStorage.clear()
  {
    const state = await createVault()
    const nextPhrase = credentials().phrase
    const concurrent = await storage.unlockLocalVault(state.current.phrase, state.current.key)
    localStorage.setItem('key-vault.windows-hello.v1.first', crypto.randomUUID())
    localStorage.setItem('key-vault.windows-hello.v1.second', crypto.randomUUID())
    localStorage.setItem('key-vault.unrelated', 'kept')
    const changed = await changeUnlockKey({
      currentPassphrase: state.current.phrase,
      currentKeyFile: state.current.key,
      newPassphrase: nextPhrase,
      newKeyFile: state.current.key,
    })
    const adopted = adoptChangedUnlockKeySession(state.session, concurrent.session, changed.session)
    const after = await snapshot(changed.session)
    const metadata = await encrypted.indexedDbEncryptedVaultStore.getMetadata()
    const omk = await storage.unlockLocalManagementKey(nextPhrase, state.current.key)
    const managementOpensBoth = await Promise.all(['shared', 'personal'].map(async space => {
      const envelope = after[space].envelope
      const dek = await core.unwrapSpaceKey(managementWrap(after[space]), omk, envelope.vaultId)
      try {
        await core.decryptVaultEnvelope(envelope, dek)
        return core.constantTimeEqual(dek, changed.session[space].dek)
      } finally { dek.fill(0) }
    }))
    omk.fill(0)
    results.keep = {
      payloadsMatch: payloadsMatch(state.before, after),
      revisionsAdvanced: ['shared', 'personal'].every(space => after[space].revision === state.before[space].revision + 1),
      newOpened: await canOpen(nextPhrase, state.current.key),
      newCredentialsVerified: await verifiesUnlockTarget(nextPhrase, state.current.key, changed.session),
      oldOpened: await canOpen(state.current.phrase, state.current.key),
      generations: ['shared', 'personal'].map(space => userWrap(after[space], changed.session.identity.userId)?.generation),
      hasOwnKdf: ['shared', 'personal'].every(space => Boolean(userWrap(after[space], changed.session.identity.userId)?.kdf)),
      managementRewrapped: ['shared', 'personal'].every(space =>
        JSON.stringify(managementWrap(after[space])) !== JSON.stringify(managementWrap(state.before[space]))),
      managementGeneration: metadata?.wrappedManagementKey?.generation,
      managementOpensBoth,
      invalidated: changed.invalidatedDeviceUnlocks,
      changedSessionAdopted: adopted === changed.session,
      supersededSessionsCleared: [state.session, concurrent.session].every(value =>
        ['shared', 'personal'].every(space => value[space].dek.every(byte => byte === 0))),
      helloGone: localStorage.getItem('key-vault.windows-hello.v1.first') === null
        && localStorage.getItem('key-vault.windows-hello.v1.second') === null,
      unrelatedKept: localStorage.getItem('key-vault.unrelated'),
    }
    storage.clearVaultSession(state.session)
    storage.clearVaultSession(changed.session)
  }

  await eraseVault()
  localStorage.clear()
  {
    const state = await createVault()
    const nextPhrase = credentials().phrase
    const nextKey = await core.generateKeyFile()
    const { VaultSignerHolder } = await import('/src/core/deviceIdentity.ts')
    const { prepareDeviceSigner } = await import('/src/core/deviceSigningKey.ts')
    const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
    const deviceId = crypto.randomUUID()
    const previousSigner = new VaultSignerHolder()
    const previousIdentity = await prepareDeviceSigner(
      previousSigner, indexedDbDeviceLocalStore, state.session.personal.dek, deviceId)
    previousSigner.clear()
    const changed = await changeUnlockKey({
      currentPassphrase: state.current.phrase,
      currentKeyFile: state.current.key,
      newPassphrase: nextPhrase,
      newKeyFile: nextKey,
    })
    const after = await snapshot(changed.session)
    const priorKeysReject = await Promise.all(['shared', 'personal'].map(async space => {
      try {
        await core.decryptVaultEnvelope(after[space].envelope, state.session[space].dek)
        return false
      } catch { return true }
    }))
    const reopened = await storage.unlockLocalVault(nextPhrase, nextKey)
    const history = await storage.readLocalEntryHistory('personal', state.personal.id, reopened.session)
    const beforeHistory = await storage.readLocalEntryHistory('personal', state.personal.id, state.session)
    const attachmentBytes = await storage.readLocalAttachment('personal', state.attachment, reopened.session)
    const reopenedSigner = new VaultSignerHolder()
    const identity = await prepareDeviceSigner(reopenedSigner, indexedDbDeviceLocalStore, reopened.session.personal.dek, deviceId)
    const bytes = core.utf8('署名鍵を保持できたかの試験')
    const signing = await reopenedSigner.sign(bytes, identity.unlockEpoch, deviceId, identity.signingKeyId, {
      revokedDeviceIds: new Set(), revokedSigningKeyIds: new Set(), minimumEpoch: 0,
    })
    const publicKey = await crypto.subtle.importKey('spki', core.fromBase64Url(previousIdentity.publicKeyBase64Url),
      { name: 'Ed25519' }, false, ['verify'])
    const signatureValid = 'signature' in signing && await crypto.subtle.verify('Ed25519', publicKey, signing.signature, bytes)
    reopenedSigner.clear()
    storage.clearVaultSession(reopened.session)
    await eraseDb('key-vault-device-local-v1')
    const lockedAdopted = adoptChangedUnlockKeySession(state.session, null, changed.session)
    results.replace = {
      priorKeysReject,
      signingKeyKept: identity.signingKeyId === previousIdentity.signingKeyId
        && identity.keyGeneration === previousIdentity.keyGeneration
        && identity.publicKeyBase64Url === previousIdentity.publicKeyBase64Url && signatureValid,
      attachmentKept: core.constantTimeEqual(attachmentBytes, state.bytes),
      historyKept: history.length > 0 && JSON.stringify(history) === JSON.stringify(beforeHistory),
      payloadsMatch: payloadsMatch(state.before, after),
      newOpened: await canOpen(nextPhrase, nextKey),
      newCredentialsVerified: await verifiesUnlockTarget(nextPhrase, nextKey, changed.session),
      newPhraseOldKeyOpened: await canOpen(nextPhrase, state.current.key),
      oldPhraseNewKeyOpened: await canOpen(state.current.phrase, nextKey),
      lockedStayedLocked: lockedAdopted === null,
      committedSessionCleared: ['shared', 'personal'].every(space =>
        changed.session[space].dek.every(byte => byte === 0)),
    }
    storage.clearVaultSession(state.session)
    storage.clearVaultSession(changed.session)
  }

  await eraseVault()
  localStorage.clear()
  {
    const state = await createVault()
    let error = ''
    try {
      await changeUnlockKey({
        currentPassphrase: state.current.phrase,
        currentKeyFile: state.current.key,
        newPassphrase: state.current.phrase,
        newKeyFile: state.current.key,
      })
    } catch (caught) { error = caught instanceof Error ? caught.message : String(caught) }
    const after = await snapshot(state.session)
    results.same = {
      error,
      unchanged: ['shared', 'personal'].every(space =>
        JSON.stringify(after[space]) === JSON.stringify(state.before[space])),
      oldOpened: await canOpen(state.current.phrase, state.current.key),
    }
    storage.clearVaultSession(state.session)
  }

  await eraseVault()
  localStorage.clear()
  {
    const state = await createVault()
    const controller = new AbortController()
    queueMicrotask(() => controller.abort(new DOMException('書込み前に中止しました。', 'AbortError')))
    let error = ''
    try {
      await changeUnlockKey({
        currentPassphrase: state.current.phrase,
        currentKeyFile: state.current.key,
        newPassphrase: credentials().phrase,
        newKeyFile: state.current.key,
        signal: controller.signal,
      })
    } catch (caught) { error = caught instanceof Error ? caught.name : String(caught) }
    const after = await snapshot(state.session)
    results.abort = {
      error,
      unchanged: ['shared', 'personal'].every(space =>
        JSON.stringify(after[space]) === JSON.stringify(state.before[space])),
      oldOpened: await canOpen(state.current.phrase, state.current.key),
    }
    storage.clearVaultSession(state.session)
  }

  window.unlockKeyChangeResults = results
}

async function setupInterruptedRotation(boundary) {
  const { generateKeyFile } = await import('/src/core/index.ts')
  const { VaultSignerHolder } = await import('/src/core/deviceIdentity.ts')
  const { prepareDeviceSigner } = await import('/src/core/deviceSigningKey.ts')
  const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
  const { createLocalVault, clearVaultSession } = await import('/src/storage/vaultPersistence.ts')
  const { changeUnlockKey } = await import('/src/features/security/changeUnlockKey.ts')
  for (const name of ['key-vault-encrypted', 'key-vault-device-local-v1']) {
    await new Promise((resolve, reject) => {
      const request = indexedDB.deleteDatabase(name)
      request.onsuccess = resolve
      request.onerror = () => reject(request.error)
      request.onblocked = () => reject(new Error('試験用データベースを閉じられませんでした。'))
    })
  }
  const oldPhrase = crypto.randomUUID()
  const newPhrase = crypto.randomUUID()
  const keyFile = await generateKeyFile()
  const deviceId = crypto.randomUUID()
  const vault = await createLocalVault(oldPhrase, keyFile)
  const signer = new VaultSignerHolder()
  const identity = await prepareDeviceSigner(signer, indexedDbDeviceLocalStore, vault.personal.dek, deviceId)
  signer.clear()
  clearVaultSession(vault)

  // Pause actual browser transactions at the required boundaries. Closing the tab
  // at the debugger stop discards the JavaScript context and leaves the real databases.
  window.onRotationBoundary = () => {}
  const put = IDBObjectStore.prototype.put
  IDBObjectStore.prototype.put = function (value, ...args) {
    const signingRow = this.name === 'signing_keys'
    const promoting = this.name === 'metadata' && this.transaction.objectStoreNames.contains('unlock-key-stages')
    if (boundary === 'before-cleanup' && signingRow && !value.pending_rewrap) {
      window.onRotationBoundary()
    }
    const request = put.call(this, value, ...args)
    if ((boundary === 'before-commit' && signingRow && value.pending_rewrap) ||
        (boundary === 'after-commit' && promoting)) {
      this.transaction.addEventListener('complete', window.onRotationBoundary, { once: true })
    }
    return request
  }
  window.rotateTestVault = () => changeUnlockKey({
    currentPassphrase: oldPhrase, currentKeyFile: keyFile, newPassphrase: newPhrase, newKeyFile: keyFile,
  })
  return { keyFile, oldPhrase, newPhrase, deviceId, identity }
}

async function verifyInterruptedRotation(state, committed, prepareSignerFirst = false) {
  const core = await import('/src/core/index.ts')
  const { VaultSignerHolder } = await import('/src/core/deviceIdentity.ts')
  const { prepareDeviceSigner, signWithEnrolledDeviceKey, readDeviceSigningPublicKey } = await import('/src/core/deviceSigningKey.ts')
  const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
  const { indexedDbEncryptedVaultStore } = await import('/src/storage/encryptedVaultStore.ts')
  const { deriveVerifiedLocalUserKek, unlockLocalVault, clearVaultSession } = await import('/src/storage/vaultPersistence.ts')
  const [rowBefore] = await indexedDbDeviceLocalStore.listSigningKeys()
  let selectedAfterSignerPreparation
  if (prepareSignerFirst) {
    const metadata = await indexedDbEncryptedVaultStore.getMetadata()
    const { envelope } = await indexedDbEncryptedVaultStore.get(metadata.spaceIds.personal)
    const ownWrap = envelope.wrappedKeys.find(wrap => wrap.recipientType === 'user' && wrap.recipientId === metadata.userId)
    const { userKek } = await deriveVerifiedLocalUserKek(state.newPhrase, state.keyFile)
    const signer = new VaultSignerHolder()
    let dek
    try {
      dek = await core.unwrapSpaceKey(ownWrap, userKek, envelope.vaultId)
      await prepareDeviceSigner(signer, indexedDbDeviceLocalStore, dek, state.deviceId)
      const [afterPrepare] = await indexedDbDeviceLocalStore.listSigningKeys()
      selectedAfterSignerPreparation = !afterPrepare.pending_rewrap &&
        afterPrepare.row_sha256 === rowBefore.pending_rewrap?.row_sha256
    } finally {
      signer.clear()
      dek?.fill(0)
      userKek.fill(0)
    }
  }
  const { session } = await unlockLocalVault(committed ? state.newPhrase : state.oldPhrase, state.keyFile)
  const identity = await readDeviceSigningPublicKey(indexedDbDeviceLocalStore, state.deviceId)
  const bytes = core.utf8('中断後の署名')
  const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, state.deviceId, bytes)
  const publicKey = await crypto.subtle.importKey('spki', core.fromBase64Url(state.identity.publicKeyBase64Url),
    { name: 'Ed25519' }, false, ['verify'])
  const signatureValid = await crypto.subtle.verify('Ed25519', publicKey, core.fromBase64Url(signature), bytes)
  clearVaultSession(session)
  let otherRejected = false
  try {
    const other = await unlockLocalVault(committed ? state.oldPhrase : state.newPhrase, state.keyFile)
    clearVaultSession(other.session)
  } catch { otherRejected = true }
  const [rowAfter] = await indexedDbDeviceLocalStore.listSigningKeys()
  return {
    staged: Boolean(rowBefore.pending_rewrap),
    pendingAfterUnlock: Boolean(rowAfter.pending_rewrap),
    selectedExpectedWrap: rowAfter.row_sha256 === (committed && rowBefore.pending_rewrap
      ? rowBefore.pending_rewrap.row_sha256 : rowBefore.row_sha256),
    sameKey: identity.deviceId === state.deviceId && identity.signingKeyId === state.identity.signingKeyId &&
      identity.keyGeneration === state.identity.keyGeneration && identity.publicKeyBase64Url === state.identity.publicKeyBase64Url,
    signatureValid,
    otherRejected,
    ...(prepareSignerFirst ? { selectedAfterSignerPreparation } : {}),
  }
}

async function attemptTabRotation(state) {
  const { changeUnlockKey } = await import('/src/features/security/changeUnlockKey.ts')
  const { clearVaultSession } = await import('/src/storage/vaultPersistence.ts')
  try {
    const changed = await changeUnlockKey({
      currentPassphrase: state.oldPhrase, currentKeyFile: state.keyFile,
      newPassphrase: state.newPhrase, newKeyFile: state.keyFile,
    })
    clearVaultSession(changed.session)
    return true
  } catch {
    return false
  }
}

async function checkStaleTabWrites(state) {
  const storage = await import('/src/storage/vaultPersistence.ts')
  const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
  const { VaultSignerHolder } = await import('/src/core/deviceIdentity.ts')
  const { rotateDeviceSigner } = await import('/src/core/deviceSigningKey.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const { session } = window.staleVault
  const entry = draftToEntry({
    kind: 'login', title: '旧いタブからの保存', space: 'personal', parentId: null, url: '', username: '',
    password: crypto.randomUUID(), tags: '', description: '', environment: 'other', ownerLabel: '', favorite: false,
  })
  const holder = new VaultSignerHolder()
  try {
    const writes = await Promise.allSettled([
      storage.saveLocalEntry([entry], session, entry),
      rotateDeviceSigner(holder, indexedDbDeviceLocalStore, session.personal.dek, state.identity, state.identity.keyGeneration + 1),
    ])
    return writes.map(write => write.status)
  } finally {
    holder.clear()
    storage.clearVaultSession(session)
  }
}

test('同期なしの金庫で解錠鍵と金庫鍵を替え、本文・添付・履歴・署名鍵を保つ', { timeout: 240_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-change-unlock-key-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    await retry(() => run("location.pathname === '/robots.txt' && document.readyState === 'complete'"), '試験ページ', 30_000)
    await run(`void (${exerciseUnlockKeyChange.toString()})().catch(error => { window.unlockKeyChangeFailure = String(error?.stack || error) })`)
    await retry(() => run('window.unlockKeyChangeFailure || window.unlockKeyChangeResults'), '主鍵変更の実行', 220_000)
    assert.equal(await run('window.unlockKeyChangeFailure || null'), null)
    const results = await run('window.unlockKeyChangeResults')
    assert.deepEqual(results.keep, {
      payloadsMatch: false,
      revisionsAdvanced: true,
      newOpened: { opened: true, titles: ['personal:個人の項目', 'shared:共有の項目'] },
      newCredentialsVerified: true,
      oldOpened: { opened: false, titles: [] },
      generations: [1, 1],
      hasOwnKdf: true,
      managementRewrapped: true,
      managementGeneration: 1,
      managementOpensBoth: [true, true],
      invalidated: 2,
      changedSessionAdopted: true,
      supersededSessionsCleared: true,
      helloGone: true,
      unrelatedKept: 'kept',
    })
    assert.deepEqual(results.replace, {
      priorKeysReject: [true, true],
      signingKeyKept: true,
      attachmentKept: true,
      historyKept: true,
      payloadsMatch: false,
      newOpened: { opened: true, titles: ['personal:個人の項目', 'shared:共有の項目'] },
      newCredentialsVerified: true,
      newPhraseOldKeyOpened: { opened: false, titles: [] },
      oldPhraseNewKeyOpened: { opened: false, titles: [] },
      lockedStayedLocked: true,
      committedSessionCleared: true,
    })
    assert.equal(results.same.unchanged, true)
    assert.equal(results.same.oldOpened.opened, true)
    assert.equal(results.failedValidationClearedDek, true)
    assert.match(results.same.error, /同じ/u)
    assert.match(results.tooLongError, /長すぎ/u)
    assert.deepEqual(results.abort, { error: 'AbortError', unchanged: true, oldOpened: { opened: true, titles: ['personal:個人の項目', 'shared:共有の項目'] } })
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})

test('金庫確定前・確定後・旧包みの削除直前にタブを閉じても同じ端末署名鍵を使える', { timeout: 180_000 }, async t => {
  const port = await freePort()
  const url = `http://127.0.0.1:${port}/robots.txt`
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-change-unlock-interrupt-', clients, headless: true, withExtension: false })
    for (const boundary of ['before-commit', 'after-commit', 'before-cleanup']) {
      await t.test(boundary, { timeout: 50_000 }, async () => {
        const target = await openTarget(browser.debugPort, url)
        const active = await attach(target, clients, ['Runtime', 'Debugger'])
        await retry(() => evaluate(active, "location.pathname === '/robots.txt' && document.readyState === 'complete'"), '試験ページ')
        const state = await evaluate(active, `(${setupInterruptedRotation})(${JSON.stringify(boundary)})`)
        const callback = await active.send('Runtime.evaluate', { expression: 'window.onRotationBoundary' })
        await active.send('Debugger.setBreakpointOnFunctionCall', { objectId: callback.result.objectId })
        let timer
        const stopped = new Promise((resolve, reject) => {
          active.on('Debugger.paused', resolve)
          timer = setTimeout(() => reject(new Error('指定した保存境界で停止しませんでした。')), 25000)
        })
        try {
          await Promise.all([stopped, evaluate(active, 'void rotateTestVault()')])
        } finally { clearTimeout(timer) }
        await closeTarget(browser.debugPort, target.id)
        const restarted = await attach(await openTarget(browser.debugPort, url), clients)
        await retry(() => evaluate(restarted, "location.pathname === '/robots.txt' && document.readyState === 'complete'"), '再起動後の試験ページ')
        const committed = boundary !== 'before-commit'
        const prepareSignerFirst = boundary === 'before-cleanup'
        const recovered = await evaluate(restarted, `(${verifyInterruptedRotation})(${JSON.stringify(state)}, ${committed}, ${prepareSignerFirst})`)
        assert.deepEqual(recovered, {
          staged: true, pendingAfterUnlock: !committed, selectedExpectedWrap: true,
          sameKey: true, signatureValid: true, otherRejected: true,
          ...(prepareSignerFirst ? { selectedAfterSignerPreparation: true } : {}),
        })
      })
    }
    await t.test('二つのタブで同じ旧鍵から同時に更新すると片方だけが確定する', async () => {
      const first = await attach(await openTarget(browser.debugPort, url), clients)
      const second = await attach(await openTarget(browser.debugPort, url), clients)
      for (const page of [first, second]) {
        await retry(() => evaluate(page, "location.pathname === '/robots.txt' && document.readyState === 'complete'"), '同時更新の試験ページ')
      }
      const state = await evaluate(first, `(${setupInterruptedRotation})('parallel')`)
      await evaluate(second, `import('/src/storage/vaultPersistence.ts').then(async storage => {
        window.staleVault = await storage.unlockLocalVault(${JSON.stringify(state.oldPhrase)}, ${JSON.stringify(state.keyFile)})
      })`)
      const other = await evaluate(second, 'crypto.randomUUID()')
      const rotations = [state, { ...state, newPhrase: other }]
      const results = await Promise.all([first, second].map((page, index) =>
        evaluate(page, `(${attemptTabRotation})(${JSON.stringify(rotations[index])})`)))
      assert.equal(results.filter(Boolean).length, 1)
      assert.deepEqual(await evaluate(second, `(${checkStaleTabWrites})(${JSON.stringify(state)})`), ['rejected', 'rejected'])
      const winner = rotations[results.indexOf(true)]
      const recovered = await evaluate(first, `(${verifyInterruptedRotation})(${JSON.stringify(winner)}, true)`)
      assert.deepEqual(recovered, {
        staged: false, pendingAfterUnlock: false, selectedExpectedWrap: true,
        sameKey: true, signatureValid: true, otherRejected: true,
      })
    })
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
