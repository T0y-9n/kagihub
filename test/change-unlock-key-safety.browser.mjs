import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

// Runs in the page: creates the Owner vault, then exposes the helpers the scenarios share.
async function prepareSynchronizedVault(baseUrl) {
  const core = await import('/src/core/index.ts')
  const { withSyncRevision } = await import('/src/core/syncRevision.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const encrypted = await import('/src/storage/encryptedVaultStore.ts')
  const bootstrap = await import('/src/sync/bootstrapPackage.ts')
  const currentPhrase = `${crypto.randomUUID()}-${crypto.randomUUID()}`
  const nextPhrase = `${crypto.randomUUID()}-${crypto.randomUUID()}`
  const keyFile = await core.generateKeyFile()
  const session = await storage.createLocalVault(currentPhrase, keyFile)
  const metadata = await encrypted.indexedDbEncryptedVaultStore.getMetadata()
  const setup = bootstrap.buildInitialSetupPackage(metadata, {
    organizationName: '鍵変更の安全の試験', ownerEmail: [`owner-${crypto.randomUUID().slice(0, 8)}`, 'example.test'].join('@'),
    ownerDisplayName: 'Owner', ownerDeviceName: '試験ブラウザ', syncBaseUrl: baseUrl, allowedOrigin: location.origin,
  })

  const api = (token, path, init = {}) => fetch(`${baseUrl}/v1${path}`, {
    ...init, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...init.headers },
  })
  const freshKdf = () => ({ name: 'argon2id', salt: core.toBase64Url(core.randomBytes(16)),
    userKekSalt: core.toBase64Url(core.randomBytes(32)), memoryKiB: 64 * 1024, iterations: 3, parallelism: 1 })
  const helpers = {
    /** Registers a second full device with the same confirmation flow as the UI. */
    async pairSecondDevice() {
      const { startDevicePairingInvitation } = await import('/src/sync/pairingInvitation.ts')
      const pairing = await import('/src/sync/pairingOnboarding.ts')
      const { HttpDevicePairingClient } = await import('/src/sync/syncClient.ts')
      const owner = window.unlockSafety.session
      const active = await startDevicePairingInvitation(owner)
      const pending = await pairing.joinNewDevicePairing({ invitation: active.invitation, secret: active.secret,
        deviceName: '二台目', clientType: 'browser' })
      const approval = await pairing.prepareCurrentUserPairingApproval(owner, active)
      if (approval.comparisonCode !== pending.comparisonCode) throw new Error('端末間の照合番号が一致しません')
      await pairing.approveCurrentUserPairing(approval, owner, true)
      const { transfer } = await pairing.receiveNewDeviceTransfer(pending)
      const acknowledged = await new HttpDevicePairingClient(baseUrl).acknowledge(
        pending.pairingId, pending.pairingCode, transfer.deviceToken)
      if (acknowledged.deviceId !== pending.deviceId) throw new Error('端末追加の結果が一致しません')
      return { token: transfer.deviceToken }
    },
    /** Reads the server's current per-user wraps through the given device token. */
    async remoteWraps(token, identity) {
      const result = {}
      for (const kind of ['shared', 'personal']) {
        const remote = await (await api(token, `/spaces/${identity.spaceIds[kind]}`)).json()
        result[kind] = { envelope: remote.envelope, revision: remote.revision, own: remote.envelope.wrappedKeys.find(item =>
          item.recipientType === 'user' && item.recipientId === identity.userId) }
      }
      result.management = (await (await api(token, '/unlock-key/management-wrap')).json()).wrappedManagementKey
      return result
    },
    /**
     * Sends a whole unlock-key replacement as another device would. `honest` devices hold the DEKs and
     * tag the wraps; a stolen token alone can only send random ciphertext with a random tag.
     */
    async replaceWrapsAs(token, session, managementKey, honest) {
      const remote = await helpers.remoteWraps(token, session.identity)
      const kdf = freshKdf()
      const kek = core.randomBytes(32)
      const body = {}
      for (const kind of ['shared', 'personal']) {
        const generation = (remote[kind].own.generation ?? 0) + 1
        let wrapped = honest
          ? { ...await core.wrapSpaceKey(session[kind].dek, kek, 'user', session.identity.userId, remote[kind].envelope.vaultId), kdf, generation }
          : { recipientType: 'user', recipientId: session.identity.userId, algorithm: 'AES-GCM',
              iv: core.toBase64Url(core.randomBytes(12)), ciphertext: core.toBase64Url(core.randomBytes(48)), kdf, generation }
        wrapped.rewrapTag = honest
          ? await core.rewrapTag(session[kind].dek, { vaultId: remote[kind].envelope.vaultId, spaceId: remote[kind].envelope.spaceId }, wrapped)
          : core.toBase64Url(core.randomBytes(32))
        if (honest && kind === 'shared') {
          wrapped = await core.withRecipientProof(session.personal.dek, {
            organizationId: session.identity.organizationId,
            vaultId: remote.shared.envelope.vaultId, spaceId: remote.shared.envelope.spaceId,
          }, wrapped)
        }
        body[kind] = { spaceId: session.identity.spaceIds[kind], expectedGeneration: generation - 1, wrappedKey: wrapped }
        if (honest) {
          const { envelope, revision, own } = remote[kind]
          const updated = await withSyncRevision(session[kind].dek, {
            ...envelope, wrappedKeys: envelope.wrappedKeys.map(key => key === own ? wrapped : key),
          }, revision + 1)
          body[kind].expectedRevision = revision
          body[kind].syncRevision = updated.syncRevision
        }
      }
      const managementGeneration = (remote.management.generation ?? 0) + 1
      const management = honest
        ? { ...await core.wrapOrganizationManagementKey(managementKey, kek, session.identity.userId, session.identity.organizationId), kdf, generation: managementGeneration }
        : { recipientType: 'user', recipientId: session.identity.userId, algorithm: 'AES-GCM',
            iv: core.toBase64Url(core.randomBytes(12)), ciphertext: core.toBase64Url(core.randomBytes(48)), kdf, generation: managementGeneration }
      management.rewrapTag = honest
        ? await core.rewrapTag(session.personal.dek, core.managementRewrapContext(session.identity.organizationId), management)
        : core.toBase64Url(core.randomBytes(32))
      body.management = { expectedGeneration: managementGeneration - 1, wrappedKey: management }
      const response = await api(token, '/unlock-key', { method: 'PUT', body: JSON.stringify(body) })
      return response.status
    },
    /** Opens the local vault with a passphrase without keeping the session. */
    async canOpen(phrase) {
      try { const opened = await storage.unlockLocalVault(phrase, keyFile); storage.clearVaultSession(opened.session); return true }
      catch { return false }
    },
    /** The Owner management key, unwrapped with the current local key, as the user's other devices hold it. */
    async managementKey(phrase) {
      const stored = await encrypted.indexedDbEncryptedVaultStore.getMetadata()
      const secret = await core.readKeyFileSecret(keyFile)
      const record = await encrypted.indexedDbEncryptedVaultStore.get(stored.spaceIds.shared)
      const kek = await core.deriveUserKekFromMetadata(phrase, secret, core.userKdfForEnvelope(record.envelope, stored.userId))
      try { return await core.unwrapOrganizationManagementKey(stored.wrappedManagementKey, kek, stored.organizationId) }
      finally { secret.fill(0); kek.fill(0) }
    },
  }
  window.unlockSafety = { currentPhrase, nextPhrase, keyFile, session, setup, helpers }
  return setup
}

/** Starts PHP + MariaDB, Vite and Chromium, prepares a synchronized Owner vault, then runs `scenario` in the page. */
async function runScenario(t, scenario, prepareRemoteData) {
  if (!await xserverPhpAvailable()) {
    t.skip('WSL に PHP 8（pdo_mysql）と MariaDB を入れてください。')
    return undefined
  }
  const port = await freePort()
  const origin = `http://127.0.0.1:${port}`
  const php = await startXServerPhp(t, { allowedOrigins: [origin] })
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-change-unlock-safety-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `${origin}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    await retry(() => run("location.pathname === '/robots.txt' && document.readyState === 'complete'"), '試験ページ', 30_000)
    const setup = await run(`(${prepareSynchronizedVault.toString()})(${JSON.stringify(php.baseUrl)})`)
    await php.install(setup)
    await run(`(async () => {
      const state = window.unlockSafety
      const sync = await import('/src/sync/vaultSync.ts')
      const configured = await sync.configureVaultSync(state.setup.syncBaseUrl, state.setup.bootstrap.ownerDeviceToken, state.session)
      state.session = configured.session
      return true
    })()`)
    if (prepareRemoteData) await prepareRemoteData(php, run, page)
    return await run(`(${scenario.toString()})()`)
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
}

test('旧形式の鍵変更をサーバーが拒み、現在の正規の鍵変更は反映される', { timeout: 240_000 }, async t => {
  const result = await runScenario(t, async () => {
    const state = window.unlockSafety
    const { helpers } = state
    const sync = await import('/src/sync/vaultSync.ts')
    const encrypted = await import('/src/storage/encryptedVaultStore.ts')
    const token = state.setup.bootstrap.ownerDeviceToken
    const before = await encrypted.indexedDbEncryptedVaultStore.getMetadata()
    const attackStatus = await helpers.replaceWrapsAs(token, state.session, null, false)
    const synchronized = await sync.synchronizeVault(state.session)
    const after = await encrypted.indexedDbEncryptedVaultStore.getMetadata()
    const localOwn = {}
    for (const kind of ['shared', 'personal']) {
      const record = await encrypted.indexedDbEncryptedVaultStore.get(state.session.identity.spaceIds[kind])
      localOwn[kind] = record.envelope.wrappedKeys.find(item =>
        item.recipientType === 'user' && item.recipientId === state.session.identity.userId).generation ?? 0
    }
    const oldKeyStillOpens = await helpers.canOpen(state.currentPhrase)
    const { changeUnlockKey } = await import('/src/features/security/changeUnlockKey.ts')
    const migrated = await helpers.remoteWraps(token, state.session.identity)
    const changed = await changeUnlockKey({ currentPassphrase: state.currentPhrase, currentKeyFile: state.keyFile,
      newPassphrase: state.nextPhrase, newKeyFile: state.keyFile })
    const remote = await helpers.remoteWraps(token, changed.session.identity)
    return {
      attackStatus, migrated: typeof migrated.shared.own.recipientProof === 'string', state: synchronized.state,
      validGenerations: [remote.shared.own.generation, remote.personal.own.generation, remote.management.generation],
      oldKeyStillOpens, nextOpens: await helpers.canOpen(state.nextPhrase),
      localGenerations: [localOwn.shared, localOwn.personal],
      managementKept: JSON.stringify(after.wrappedManagementKey) === JSON.stringify(before.wrappedManagementKey),
      currentOpens: await helpers.canOpen(state.currentPhrase),
    }
  })
  if (!result) return
  assert.deepEqual(result, {
    attackStatus: 426, migrated: true, state: 'synced', localGenerations: [0, 0], managementKept: true, currentOpens: false,
    oldKeyStillOpens: true, nextOpens: true, validGenerations: [1, 1, 1],
  })
})

test('共有鍵で認証した別人の差し替えでも本人の包みを保ち、照合失敗を知らせる', { timeout: 240_000 }, async t => {
  const result = await runScenario(t, async () => {
    const { helpers, currentPhrase, keyFile } = window.unlockSafety
    // The app in the frame saved and synchronized since, so this page has to open the stored vault again.
    const { unlockLocalVault } = await import('/src/storage/vaultPersistence.ts')
    const { session } = await unlockLocalVault(currentPhrase, keyFile)
    const { synchronizeVault } = await import('/src/sync/vaultSync.ts')
    const { indexedDbEncryptedVaultStore: store } = await import('/src/storage/encryptedVaultStore.ts')
    const { shared, personal } = session.identity.spaceIds
    const snapshot = async () => {
      const [sharedRecord, personalRecord, metadata] = await Promise.all([
        store.get(shared), store.get(personal), store.getMetadata(),
      ])
      return JSON.stringify({
        shared: sharedRecord.envelope.wrappedKeys,
        personal: personalRecord.envelope.wrappedKeys,
        management: metadata.wrappedManagementKey,
      })
    }
    const before = await snapshot()
    const synchronized = await synchronizeVault(session)
    return {
      state: synchronized.state, notified: synchronized.label.includes('この端末の物を使い続けています'),
      wrapsKept: await snapshot() === before, currentOpens: await helpers.canOpen(currentPhrase),
    }
  }, async (php, run, page) => {
    const candidate = await run(`(async () => {
      const { session, setup, helpers } = window.unlockSafety
      const { withSyncRevision } = await import('/src/core/syncRevision.ts')
      const { randomBytes, wrapSpaceKey, withRewrapTag } = await import('/src/core/index.ts')
      const { shared } = await helpers.remoteWraps(setup.bootstrap.ownerDeviceToken, session.identity)
      const revision = shared.revision + 1
      const context = { vaultId: shared.envelope.vaultId, spaceId: shared.envelope.spaceId }
      const replacement = await withRewrapTag(session.shared.dek, context, {
        ...shared.own,
        ...await wrapSpaceKey(session.shared.dek, randomBytes(32), 'user', shared.own.recipientId, context.vaultId),
        generation: (shared.own.generation ?? 0) + 1,
      })
      const envelope = await withSyncRevision(session.shared.dek, {
        ...shared.envelope,
        wrappedKeys: shared.envelope.wrappedKeys.map(key => key === shared.own ? replacement : key),
      }, revision)
      return { envelope, revision }
    })()`)
    const { envelope, revision } = candidate
    const envelopeBytes = Buffer.from(JSON.stringify(envelope))
    assert.match(envelope.spaceId, /^[0-9a-f-]{36}$/)
    assert.ok(Number.isSafeInteger(revision) && revision > 0)
    const envelopeHash = createHash('sha256').update(envelopeBytes).digest('base64url')
    // Put the corrupt fixture only in the isolated MariaDB. PHP returns it through the real read API.
    await php.execute(`UPDATE spaces SET revision = ${revision}, envelope_json = CONVERT(X'${envelopeBytes.toString('hex')}' USING utf8mb4),
      envelope_hash = '${envelopeHash}' WHERE space_id = '${envelope.spaceId}'`)
    await run(`(() => {
      const frame = document.createElement('iframe')
      frame.src = '/'
      frame.style.cssText = 'display:block;border:0;width:100%;height:100vh'
      document.body.style.margin = '0'
      document.body.replaceChildren(frame)
    })()`)
    const lookup = "document.querySelector('iframe').contentDocument"
    await retry(() => run(`Boolean(${lookup}?.querySelector('.unlock-card'))`), '解錠画面', 30_000)
    await run(`(() => {
      const { currentPhrase, keyFile } = window.unlockSafety
      const frame = document.querySelector('iframe')
      const form = frame.contentDocument.querySelector('.unlock-card')
      const passphrase = form.querySelector('input[type=password]')
      Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(passphrase, currentPhrase)
      passphrase.dispatchEvent(new Event('input', { bubbles: true }))
      const file = form.querySelector('input[type=file]')
      const transfer = new DataTransfer()
      transfer.items.add(new File([JSON.stringify(keyFile)], 'isolated-test.json', { type: 'application/json' }))
      file.files = transfer.files
      file.dispatchEvent(new Event('change', { bubbles: true }))
    })()`)
    await retry(() => run(`${lookup}?.querySelector('.unlock-card [type=submit]:enabled') !== null`), '解錠入力', 10_000)
    await run(`${lookup}.querySelector('.unlock-card [type=submit]').click()`)
    await retry(() => run(`Boolean(${lookup}?.querySelector('.sync-chip'))`), '金庫画面', 30_000)
    const warning = ".context-row .signing-error-banner [role=alert]"
    const sawWarning = () => run(`${lookup}?.querySelector(${JSON.stringify(warning)})?.textContent?.includes('この端末の物を使い続けています')`)
    try { await retry(sawWarning, '解錠後の包み照合注意', 12_000) }
    catch (error) {
      const chip = await run(`${lookup}?.querySelector('.sync-chip')?.getAttribute('aria-label')`)
      throw new Error(`${error.message}（同期表示: ${chip}）`)
    }
    await retry(() => run(`(async () => {
      const { session } = window.unlockSafety
      const { readLocalActivityLog } = await import('/src/storage/vaultPersistence.ts')
      const { indexedDbEncryptedVaultStore } = await import('/src/storage/encryptedVaultStore.ts')
      const stored = await indexedDbEncryptedVaultStore.get(session.identity.spaceIds.personal)
      if (!stored) return false
      const rows = await readLocalActivityLog({ ...session, personal: { ...session.personal, envelope: stored.envelope } })
      return rows.some(row => row.kind === 'recipient-proof-failed' && row.space === 'shared')
    })()`), '個人の金庫に暗号化された監査記録', 15_000)
    const directory = process.env.KV_RECIPIENT_PROOF_SCREENSHOTS
    if (directory) {
      await mkdir(directory, { recursive: true })
      for (const width of [1366, 1180, 1000, 390]) {
        await page.send('Emulation.setDeviceMetricsOverride', { width, height: 768, deviceScaleFactor: 1, mobile: false })
        await run('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))')
        const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(directory, `recipient-proof-warning-${width}.png`), Buffer.from(data, 'base64'))
      }
    }
  })
  if (!result) return
  assert.deepEqual(result, { state: 'error', notified: true, wrapsKept: true, currentOpens: true })
})

test('別の端末が先に鍵を変えていても、この端末の鍵の変更は取り込んでから一つ上の世代で通り、同期が止まらない', { timeout: 240_000 }, async t => {
  const result = await runScenario(t, async () => {
    const state = window.unlockSafety
    const { helpers } = state
    const sync = await import('/src/sync/vaultSync.ts')
    const security = await import('/src/features/security/changeUnlockKey.ts')
    const ownerToken = state.setup.bootstrap.ownerDeviceToken
    const second = await helpers.pairSecondDevice()
    const managementKey = await helpers.managementKey(state.currentPhrase)
    const otherStatus = await helpers.replaceWrapsAs(second.token, state.session, managementKey, true)
    managementKey.fill(0)
    let changeError = ''
    try {
      const changed = await security.changeUnlockKey({ currentPassphrase: state.currentPhrase, currentKeyFile: state.keyFile,
        newPassphrase: state.nextPhrase, newKeyFile: state.keyFile })
      state.session = changed.session
    } catch (caught) { changeError = caught instanceof Error ? caught.message : String(caught) }
    const synchronized = await sync.synchronizeVault(state.session)
    if (synchronized.state === 'synced') state.session = synchronized.session
    const remote = await helpers.remoteWraps(ownerToken, state.session.identity)
    return {
      otherStatus, changeError, state: synchronized.state, label: synchronized.state === 'synced' ? '' : synchronized.label,
      generations: [remote.shared.own.generation, remote.personal.own.generation, remote.management.generation],
      nextOpens: await helpers.canOpen(state.nextPhrase), currentOpens: await helpers.canOpen(state.currentPhrase),
    }
  })
  if (!result) return
  assert.deepEqual(result, {
    otherStatus: 200, changeError: '', state: 'synced', label: '', generations: [2, 2, 2], nextOpens: true, currentOpens: false,
  })
})

test('鍵を変えた後、同期の前に別の端末も鍵を変えたら、包みを確かめて受け入れ、この端末の新しい鍵で一つ上の世代に包み直して知らせる', { timeout: 240_000 }, async t => {
  const result = await runScenario(t, async () => {
    const state = window.unlockSafety
    const { helpers } = state
    const sync = await import('/src/sync/vaultSync.ts')
    const security = await import('/src/features/security/changeUnlockKey.ts')
    const encrypted = await import('/src/storage/encryptedVaultStore.ts')
    const ownerToken = state.setup.bootstrap.ownerDeviceToken
    const second = await helpers.pairSecondDevice()
    const managementKey = await helpers.managementKey(state.currentPhrase)
    const changed = await security.changeUnlockKey({ currentPassphrase: state.currentPhrase, currentKeyFile: state.keyFile,
      newPassphrase: state.nextPhrase, newKeyFile: state.keyFile })
    state.session = changed.session
    const otherStatus = await helpers.replaceWrapsAs(second.token, state.session, managementKey, true)
    managementKey.fill(0)
    const synchronized = await sync.synchronizeVault(state.session)
    if (synchronized.state === 'synced') state.session = synchronized.session
    const remote = await helpers.remoteWraps(ownerToken, state.session.identity)
    const metadata = await encrypted.indexedDbEncryptedVaultStore.getMetadata()
    const again = await sync.synchronizeVault(state.session)
    return {
      otherStatus, state: synchronized.state, notified: synchronized.label.includes('別の端末'),
      generations: [remote.shared.own.generation, remote.personal.own.generation, remote.management.generation],
      pendingCleared: metadata.pendingUnlockKeyChange !== true, secondSync: again.state,
      nextOpens: await helpers.canOpen(state.nextPhrase), currentOpens: await helpers.canOpen(state.currentPhrase),
    }
  })
  if (!result) return
  assert.deepEqual(result, {
    otherStatus: 200, state: 'synced', notified: true, generations: [3, 3, 3], pendingCleared: true, secondSync: 'synced',
    nextOpens: true, currentOpens: false,
  })
})
