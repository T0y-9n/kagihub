import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer as createViteServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, workspaceDirectory } from '../extension/e2e/harness.mjs'
import { waitFor } from './password-capture-pwa.environment.mjs'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

async function startApp(t, port) {
  const cacheDir = await mkdtemp(join(workspaceDirectory, 'node_modules', '.kv-xserver-vite-'))
  let server
  t.after(async () => {
    try { await server?.close() } finally { await rm(cacheDir, { recursive: true, force: true }) }
  })
  server = await createViteServer({
    root: workspaceDirectory, cacheDir, logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true },
    optimizeDeps: { noDiscovery: true, include: [
      '@tauri-apps/api/core', '@tauri-apps/api/event', '@tauri-apps/plugin-process', '@tauri-apps/plugin-updater',
      'hash-wasm', 'kdbxweb', 'lucide-react', 'react', 'react-dom', 'react-dom/client',
    ] },
  })
  await server.listen()
  const optimizer = server.environments.client.depsOptimizer
  await optimizer?.scanProcessing
  await Promise.all(Object.values(optimizer?.metadata.optimized ?? {}).map(dependency => dependency.processing))
  return `http://127.0.0.1:${port}`
}

async function openPage(browser, clients, url) {
  const page = await attach(await openTarget(browser.debugPort, url), clients, ['Page', 'Runtime'])
  await waitFor(page, `location.href.startsWith(${JSON.stringify(url)}) && document.readyState === 'complete'`, 'ページの読み込み')
  return page
}

const run = evaluate

test('XServer で管理者を同じ利用者に戻し、確定前の再送と確定直後の再読み込みから再開できる', { timeout: 240_000 }, async t => {
  assert.equal(await xserverPhpAvailable(), true, 'WSL に PHP 8 と MariaDB が必要です。')
  const ports = [await freePort(), await freePort(), await freePort()]
  const origins = await Promise.all(ports.map(port => startApp(t, port)))
  const php = await startXServerPhp(t, { allowedOrigins: origins })
  const clients = []
  const browser = await launchChromium({ profilePrefix: 'kv-owner-roundtrip-', clients, headless: true, withExtension: false })
  t.after(async () => {
    for (const client of clients) client.close()
    await browser.shutdown()
  })
  const [owner, staffSetup, originalRecovered] = await Promise.all(origins.map(url => openPage(browser, clients, url + '/')))
  const base = JSON.stringify(php.baseUrl)

  // The Owner's vault, a login only the Owner can read (personal space), and the one-time server setup made from it.
  const setupPackage = await run(owner, `(async () => {
    const { generateKeyFile } = await import('/src/core/key-file.ts')
    const persistence = await import('/src/storage/vaultPersistence.ts')
    const boot = await import('/src/sync/bootstrapPackage.ts')
    const pass = crypto.randomUUID(), key = await generateKeyFile()
    const created = await persistence.createLocalVault(pass, key)
    const entry = { id: crypto.randomUUID(), parentId: null, kind: 'login', title: '往復試験用の個人項目', description: '',
      environment: 'cloud', ownerLabel: '', url: 'https://example.test', tags: [], favorite: false,
      updatedAt: new Date().toISOString(), space: 'personal', fields: [
        { id: 'user', label: 'ID', purpose: 'username', value: 'test-user', sensitive: false, autofill: true },
        { id: 'password', label: 'パスワード', purpose: 'password', value: 'test-value', sensitive: true, autofill: true },
      ] }
    const session = await persistence.saveLocalVault([entry], created)
    window.__kv = { pass, key, session, entries: [entry] }
    return boot.createInitialSetupPackage({ organizationName: '試験の会社', ownerEmail: 'owner@example.test',
      ownerDisplayName: 'Owner', ownerDeviceName: 'Owner browser', syncBaseUrl: ${base}, allowedOrigin: location.origin },
      session, () => window.__kv?.session === session)
  })()`)
  await php.install(setupPackage)
  await run(owner, `(async () => {
    const sync = await import('/src/sync/vaultSync.ts')
    const { localBootstrapRotationSigner } = await import('/src/sync/bootstrapPackage.ts')
    const setup = ${JSON.stringify(setupPackage)}
    const session = window.__kv.session
    const signer = await localBootstrapRotationSigner(setup, session)
    if (!signer) throw new Error('初回設定の管理者署名鍵を照合できません。')
    const result = await sync.configureVaultSync(${base}, setup.bootstrap.ownerDeviceToken, session, signer)
    window.__kv.session = result.session
    const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
    const { VaultSignerHolder } = await import('/src/core/deviceIdentity.ts')
    const { prepareDeviceSigner } = await import('/src/core/deviceSigningKey.ts')
    const { ensureSigningState } = await import('/src/sync/signingState.ts')
    const holder = new VaultSignerHolder()
    try {
      const prepared = await prepareDeviceSigner(holder, indexedDbDeviceLocalStore, result.session.personal.dek, signer.deviceId)
      await ensureSigningState(result.session, prepared)
      await sync.ensureOwnerRevocationCheckpoint(result.session, AbortSignal.timeout(10_000))
    } finally { holder.clear() }
  })()`)

  // The staff member joins through the normal invitation: claim, Owner seals, staff wraps, Owner finalizes.
  const staffInvite = await run(owner, `(async () => {
    const sp = await import('/src/sync/staffProvisioning.ts')
    const active = await sp.startStaffProvisioning(window.__kv.session,
      { email: 'staff@example.test', displayName: 'スタッフ', role: 'member' })
    window.__kv.activeStaff = active
    return { invitation: active.invitation, secret: Array.from(active.inviteSecret) }
  })()`)
  const staffConfirmation = await run(staffSetup, `(async () => {
    const sp = await import('/src/sync/staffProvisioning.ts')
    const { invitation, secret } = ${JSON.stringify(staffInvite)}
    const attempt = await sp.createStaffClaimAttempt()
    const pending = await sp.claimStaffProvisioning(invitation, Uint8Array.from(secret),
      { deviceName: 'Staff browser', clientType: 'browser' }, attempt)
    window.__kv = { pending }
    return pending.confirmationCode
  })()`)
  await run(owner, `(async () => {
    const sp = await import('/src/sync/staffProvisioning.ts')
    const { session, activeStaff, pass, key } = window.__kv
    const prepared = await sp.prepareOwnerStaffProvisioning(session, activeStaff)
    if (prepared.confirmationCode !== ${JSON.stringify(staffConfirmation)}) throw new Error('登録の照合番号が一致しません。')
    await sp.approveStaffProvisioning(prepared, session, activeStaff, true, pass, key)
  })()`)
  const staff = await run(staffSetup, `(async () => {
    const sp = await import('/src/sync/staffProvisioning.ts')
    const { generateKeyFile } = await import('/src/core/key-file.ts')
    const pass = crypto.randomUUID(), key = await generateKeyFile()
    const received = await sp.receiveStaffProvisioning(window.__kv.pending)
    window.__kv.awaiting = await sp.returnStaffWrappedProvisioning(received, pass, key, true)
    Object.assign(window.__kv, { pass, key })
    return { pass, key, userId: window.__kv.pending.invitation.userId, deviceId: window.__kv.pending.deviceId }
  })()`)
  await run(owner, `(async () => {
    const sp = await import('/src/sync/staffProvisioning.ts')
    await sp.finalizeStaffProvisioning(window.__kv.session, window.__kv.activeStaff.invitationId)
  })()`)
  const installedIdentity = await run(staffSetup, `(async () => {
    const sp = await import('/src/sync/staffProvisioning.ts')
    const result = await sp.activateStaffProvisioning(window.__kv.awaiting, window.__kv.pass, window.__kv.key)
    const { organizationId, userId, ownerUserId, role } = result.session.identity
    result.session.shared.dek.fill(0); result.session.personal.dek.fill(0)
    return { organizationId, userId, ownerUserId, role }
  })()`)
  const { organizationId, userId, ownerUserId, role } = staffInvite.invitation
  assert.deepEqual(installedIdentity, { organizationId, userId, ownerUserId, role })

  const register = (page, deviceId) => run(page, `(async () => {
    const { VaultSignerHolder } = await import('/src/core/deviceIdentity.ts')
    const { prepareDeviceSigner } = await import('/src/core/deviceSigningKey.ts')
    const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
    const { ensureSigningState } = await import('/src/sync/signingState.ts')
    const { registerVaultRecipientKey } = await import('/src/sync/vaultRecipientKeyRegistration.ts')
    const { unlockLocalVault } = await import('/src/storage/vaultPersistence.ts')
    const { session } = await unlockLocalVault(window.__kv.pass, window.__kv.key)
    window.__kv.session = session
    const holder = new VaultSignerHolder()
    try {
      const signer = await prepareDeviceSigner(holder, indexedDbDeviceLocalStore, session.personal.dek,
        ${JSON.stringify(deviceId)})
      await ensureSigningState(session, signer)
      await registerVaultRecipientKey(session, signer, AbortSignal.timeout(15_000))
    } finally { holder.clear() }
  })()`)

  const localSession = `(await (await import('/src/storage/vaultPersistence.ts')).unlockLocalVault(window.__kv.pass, window.__kv.key)).session`
  const transferOwnership = async (current, next) => {
    const transfer = await run(current, `(async () => {
      const flow = await import('/src/sync/ownerTransfer.ts')
      const { toBase64Url } = await import('/src/core/index.ts')
      const active = await flow.startOwnerTransfer(window.__kv.session, ${JSON.stringify(next.userId)})
      window.__kv.activeTransfer = active
      return { ...active.transfer, inviteSecret: toBase64Url(active.secret) }
    })()`)
    await run(next.page, `(async () => {
      const flow = await import('/src/sync/ownerTransfer.ts')
      window.__kv.transfer = await flow.joinOwnerTransfer(${JSON.stringify(transfer)}, ${localSession})
    })()`)
    await run(current, `(async () => {
      const flow = await import('/src/sync/ownerTransfer.ts')
      const prepared = await flow.prepareOwnerTransfer(window.__kv.session, window.__kv.activeTransfer)
      await flow.approveOwnerTransfer(prepared, window.__kv.session, true, window.__kv.pass, window.__kv.key)
      window.__kv.preparedTransfer = prepared
    })()`)
    const submit = rebuild => run(next.page, `(async () => {
      const flow = await import('/src/sync/ownerTransfer.ts')
      const session = ${localSession}
      window.__kv.received ??= await flow.receiveOwnerTransfer(window.__kv.transfer, session)
      window.__kv.awaitingOwner = await flow.returnOwnerManagementWrap(window.__kv.received, session,
        window.__kv.pass, window.__kv.key, true, ${rebuild})
      return window.__kv.received.candidate.digest
    })()`)
    const finalize = () => run(current, `(async () => {
      const flow = await import('/src/sync/ownerTransfer.ts')
      const session = window.__kv.session
      const prepared = window.__kv.preparedTransfer
      const status = await flow.getOwnerTransferStatus(session, prepared.active.transfer.transferId)
      return await flow.finalizeOwnerTransfer(session, prepared, status.rotationCandidate)
        .then(result => result.state, error => error.status ?? error.message)
    })()`)
    const digest = await submit(false)
    assert.equal(await ownerAccess(current), 200, '確定前に旧管理者の権限が失われました')
    assert.equal(await submit(false), digest, '確定前の再開で候補が変わりました')
    assert.equal(await finalize(), 'completed', 'PHP で移譲を一括確定できません')
    assert.equal(await run(current, `(async () => {
      const api = await import('/src/sync/useOnlySync.ts')
      return await api.readOwnerUseOnlyTrustRegistry(window.__kv.session).then(() => 200, error => error.status)
    })()`), 401, '移譲前の管理者端末がまだ有効です')
  }
  const receiveRotation = async (page, historyLength) => {
    const credentials = await run(page, `(async () => {
      const flow = await import('/src/sync/ownerTransfer.ts')
      const { awaitingOwner, pass, key } = window.__kv
      await flow.activateTransferredOwnership(awaitingOwner, ${localSession})
      return { pass, key }
    })()`)
    await page.send('Page.reload')
    await waitFor(page, "document.readyState === 'complete' && !window.__kv", '移譲確定後の再読み込み')
    return run(page, `(async () => {
      window.__kv = ${JSON.stringify(credentials)}
      const persistence = await import('/src/storage/vaultPersistence.ts')
      const { HttpEncryptedSyncTransport } = await import('/src/sync/syncClient.ts')
      const { receiveOrganizationRotation, readVaultSyncConfig } = await import('/src/sync/vaultSync.ts')
      const { pass, key } = window.__kv
      const session = ${localSession}
      const config = await readVaultSyncConfig(session)
      const transport = new HttpEncryptedSyncTransport(config.baseUrl)
      const delivery = await transport.pullVaultRotationDelivery(session.identity.spaceIds.shared,
        config.deviceToken, AbortSignal.timeout(15_000))
      if (delivery?.ownerApprovals?.length !== ${historyLength}) throw new Error('移譲の承認履歴が揃っていません。')
      const { userKek } = await persistence.deriveVerifiedLocalUserKek(pass, key)
      try {
        const rotated = await receiveOrganizationRotation(session, userKek, AbortSignal.timeout(15_000))
        if (!rotated) throw new Error('署名付きの金庫鍵更新を受け取れません。')
        persistence.clearVaultSession(rotated)
      } finally { userKek.fill(0); persistence.clearVaultSession(session) }
      const reopened = ${localSession}
      window.__kv.session = reopened
      const { ownerRotationSigner } = await readVaultSyncConfig(reopened)
      return { role: reopened.identity.role, ownerId: reopened.identity.ownerUserId, pinned: ownerRotationSigner.ownerUserId }
    })()`)
  }

  const ownerAccess = page => run(page, `(async () => {
    const api = await import('/src/sync/useOnlySync.ts')
    return api.readOwnerUseOnlyTrustRegistry(window.__kv.session).then(() => 200, error => error.status)
  })()`)

  const managedPersonal = (page, userId) => run(page, `(async () => {
    const { unlockManagedPersonalSpace } = await import('/src/sync/ownerRecovery.ts')
    const { pass, key, session } = window.__kv
    try {
      const { entries } = await unlockManagedPersonalSpace(session, ${JSON.stringify(userId)}, pass, key)
      return { titles: entries.map(entry => entry.title) }
    } catch (error) { return { denied: error.message } }
  })()`)

  await register(owner, setupPackage.bootstrap.ownerDeviceId)
  await register(staffSetup, staff.deviceId)
  assert.deepEqual(await managedPersonal(staffSetup, ownerUserId), { denied: '管理者端末でのみ操作できます。' })
  await transferOwnership(owner, { page: staffSetup, userId: staff.userId })
  t.diagnostic('往路を確定、旧管理者の端末は拒否')
  assert.deepEqual(await receiveRotation(staffSetup, 1), { role: 'owner', ownerId: staff.userId, pinned: staff.userId })

  assert.deepEqual(await managedPersonal(staffSetup, ownerUserId), { titles: ['往復試験用の個人項目'] })
  assert.deepEqual(await managedPersonal(owner, ownerUserId), { denied: '管理者端末の認証に失敗しました。' })

  const invite = await run(staffSetup, `(async () => {
    const flow = await import('/src/sync/pairingInvitation.ts')
    const active = await flow.startDevicePairingInvitation(window.__kv.session, 'new-device',
      { id: ${JSON.stringify(ownerUserId)}, role: 'member' })
    window.__kv.staffRecovery = active
    return { invitation: active.invitation, secret: Array.from(active.secret) }
  })()`)
  const credentials = await run(owner, '({ pass: window.__kv.pass, key: window.__kv.key })')
  const recovered = await run(originalRecovered, `(async () => {
    const flow = await import('/src/sync/pairingOnboarding.ts')
    const { invitation, secret } = ${JSON.stringify(invite)}
    const pending = await flow.joinNewDevicePairing({ invitation, secret: Uint8Array.from(secret),
      deviceName: '元管理者の復旧端末', clientType: 'browser' })
    window.__kv = { ...${JSON.stringify(credentials)}, pending }
    return { deviceId: pending.deviceId, comparisonCode: pending.comparisonCode }
  })()`)
  await run(staffSetup, `(async () => {
    const flow = await import('/src/sync/pairingOnboarding.ts')
    const persistence = await import('/src/storage/vaultPersistence.ts')
    const { session, pass, key, staffRecovery } = window.__kv
    const prepared = await flow.prepareCurrentUserPairingApproval(session, staffRecovery)
    if (prepared.comparisonCode !== ${JSON.stringify(recovered.comparisonCode)}) throw new Error('復旧の照合番号が一致しません')
    // The browser test uses the test Owner's real two-key unlock. Windows Hello is a hardware check.
    await flow.approveCurrentUserPairing(prepared, session, true, undefined, async check => {
      const { userKek } = await persistence.deriveVerifiedLocalUserKek(pass, key)
      try { return await check(userKek) } finally { userKek.fill(0) }
    })
  })()`)
  assert.deepEqual(await run(originalRecovered, `(async () => {
    const flow = await import('/src/sync/pairingOnboarding.ts')
    const { pending, pass, key } = window.__kv
    const transfer = await flow.receiveNewDeviceTransfer(pending)
    const { generateKeyFile } = await import('/src/core/key-file.ts')
    for (const [candidatePass, candidateKey] of [[crypto.randomUUID(), key], [pass, await generateKeyFile()]]) {
      try {
        await flow.activateReceivedDeviceTransfer(transfer, candidatePass, candidateKey, true)
      } catch (error) {
        if (!error.message.includes('個人領域の利用者鍵を復号できません')) throw error
        continue
      }
      throw new Error('元の二重鍵の一方を変えても復旧できました')
    }
    const { session, entries } = await flow.activateReceivedDeviceTransfer(transfer, pass, key, true)
    window.__kv.session = session
    return { userId: session.identity.userId, role: session.identity.role, titles: entries.map(entry => entry.title) }
  })()`), { userId: ownerUserId, role: 'member', titles: ['往復試験用の個人項目'] })
  await register(originalRecovered, recovered.deviceId)
  t.diagnostic('旧管理者を別の端末資格で同じスタッフとして復旧')

  await transferOwnership(staffSetup, { page: originalRecovered, userId: ownerUserId })
  assert.deepEqual(await receiveRotation(originalRecovered, 2), { role: 'owner', ownerId: ownerUserId, pinned: ownerUserId })
  assert.equal(await ownerAccess(originalRecovered), 200)
  assert.equal(await ownerAccess(staffSetup), 401)
  assert.deepEqual(await managedPersonal(staffSetup, ownerUserId), { denied: '管理者端末の認証に失敗しました。' })
  assert.equal(await run(originalRecovered, `(async () => {
    const { refreshOwnerRevocationTrust, readVaultSyncConfig } = await import('/src/sync/vaultSync.ts')
    const { session } = window.__kv
    if (await refreshOwnerRevocationTrust(session, AbortSignal.timeout(15_000))) throw new Error('復路の失効履歴を検証できません。')
    return (await readVaultSyncConfig(session)).ownerRevocationTrust.owner.userId
  })()`), ownerUserId)

  assert.deepEqual(await run(originalRecovered, `(async () => {
    const { unlockLocalVault } = await import('/src/storage/vaultPersistence.ts')
    const { pass, key } = window.__kv
    const { entries } = await unlockLocalVault(pass, key)
    return entries.map(entry => entry.title)
  })()`), ['往復試験用の個人項目'])
})
