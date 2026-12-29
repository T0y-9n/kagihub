import assert from 'node:assert/strict'
import { createServer } from 'node:https'
import { randomUUID } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createServer as createViteServer } from 'vite'
import { attach, evaluate, freePort, openActionPopup, openTarget, retry, workspaceDirectory } from '../extension/e2e/harness.mjs'
import { captureTestBrowser, captureTestSite, launchCaptureBrowser, openTestSite } from '../extension/e2e/capture-test-site.mjs'
import { startLoopbackTestProxy } from '../extension/e2e/loopback-test-proxy.mjs'
import { connectVault, fill, listen, waitFor } from './password-capture-pwa.environment.mjs'
import { extensionWithTestHostAccess } from './password-capture-pwa.https.mjs'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

process.env.KV_E2E_TARGET_TIMEOUT_MS ??= '120000'

// §25.10.14 end to end on the real XServer API (xserver/, PHP + MariaDB, started for this test in WSL).
// The Owner's vault and the staff member's vault are two origins in one browser; the staff member is added
// through the normal invitation. The staff vault hands the extension what it collected from the PHP server,
// and the popup fills the page without showing the value. Then a new fill key is sealed for by the Owner's
// "send again", and revoking the share stops it.
async function startApp(t, port) {
  const cacheDir = await mkdtemp(join(tmpdir(), 'kv-xserver-vite-'))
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

async function unlockInApp(page, pass, key) {
  try {
    await fill(page, '.unlock-card input[type=password]', pass)
  } catch (cause) {
    const screen = await evaluate(page, `({
      ready: document.readyState, booting: Boolean(document.querySelector('.boot-screen')),
      setup: Boolean(document.querySelector('.setup-card')), locked: Boolean(document.querySelector('.unlock-card')),
      unlocked: Boolean(document.querySelector('.topbar')),
      rootMounted: Boolean(document.getElementById('root')?.childElementCount)
    })`).catch(() => null)
    throw new Error(`解錠の入力欄を表示できません。画面の状態 ${JSON.stringify(screen)}`, { cause })
  }
  await evaluate(page, `(() => {
    const input = document.querySelector('.unlock-card input[type=file]')
    const transfer = new DataTransfer()
    transfer.items.add(new File([${JSON.stringify(JSON.stringify(key))}], 'staff.kvkey', {type:'application/json'}))
    input.files = transfer.files
    input.dispatchEvent(new Event('change', { bubbles:true }))
  })()`)
  await waitFor(page, "Boolean(document.querySelector('.unlock-card .keyfile-drop.has-file') && document.querySelector('.unlock-card button[type=submit]:enabled'))", '鍵の選択と解錠ボタンの有効化')
  await evaluate(page, "document.querySelector('.unlock-card button[type=submit]').click()")
  await waitFor(page, "Boolean(document.querySelector('.topbar'))", '二つの鍵での解錠')
}

test('XServer の PHP の口を通して、管理者が自動入力専用で共有した項目をスタッフの拡張が入力し、送り直しと解除が効く', { timeout: 480_000 }, async t => {
  if (!await xserverPhpAvailable()) {
    t.skip('WSL に PHP 8（pdo_mysql）と MariaDB を入れてください。')
    return
  }
  const tls = await captureTestSite()
  if (tls.protocol !== 'https') {
    t.skip('ChromeまたはEdgeが信頼する試験サイトの証明書と秘密鍵を KV_E2E_TLS_CERT と KV_E2E_TLS_KEY に設定してください。')
    return
  }
  const ownerPort = await freePort(), staffPort = await freePort(), formPort = await freePort(), secondPort = await freePort()
  const staffSecondPort = await freePort(), successorPort = await freePort()
  const laterSuccessorPort = await freePort(), offlinePort = await freePort()
  const ownerOrigin = `http://127.0.0.1:${ownerPort}`, staffOrigin = `http://127.0.0.1:${staffPort}`
  const secondOrigin = `http://127.0.0.1:${secondPort}`
  const staffSecondOrigin = `http://127.0.0.1:${staffSecondPort}`
  const transferPorts = [successorPort, laterSuccessorPort, offlinePort]
  const php = await startXServerPhp(t, { allowedOrigins: [
    ownerOrigin, staffOrigin, secondOrigin, staffSecondOrigin, ...transferPorts.map(port => `http://127.0.0.1:${port}`),
  ] })
  await php.execute('ALTER TABLE device_pairings DROP COLUMN new_device_signing_public_key, DROP COLUMN device_certificate_json;'
    + 'ALTER TABLE staff_provisionings DROP COLUMN staff_signing_public_key;'
    + 'ALTER TABLE device_fill_keys DROP COLUMN signature; DROP TABLE use_only_trust_registries;'
    + 'ALTER TABLE use_only_credential_capsules DROP COLUMN catalog_envelope_json;'
    + 'ALTER TABLE use_only_catalog_entries ALTER COLUMN display_title DROP DEFAULT,'
    + ' ALTER COLUMN category_path DROP DEFAULT, ALTER COLUMN allowed_origins_json DROP DEFAULT;')
  await php.migrate()
  await php.migrate()
  const extensionPath = await extensionWithTestHostAccess(t, tls)
  const proxy = await startLoopbackTestProxy([ownerPort, staffPort, formPort, secondPort, staffSecondPort, ...transferPorts, php.port],
    ['localhost', '127.0.0.1'].includes(tls.host) ? {} : { mappedHost: tls.host })
  t.after(() => proxy.close())
  const formServer = createServer(tls.tls, (req, res) => {
    res.setHeader('Cache-Control', 'no-store')
    res.setHeader('Content-Type', 'text/html; charset=utf-8')
    if (req.method === 'GET' && req.url === '/login') {
      res.end('<!doctype html><title>勤怠ログイン</title><form action="/login" method="post"><label>ID<input name="account" autocomplete="username"></label><label>パスワード<input name="password" type="password" autocomplete="current-password"></label><button>ログイン</button></form>')
    } else res.writeHead(404).end()
  })
  await listen(formServer, formPort)
  t.after(() => new Promise(resolve => formServer.close(resolve)))
  const siteOrigin = `https://${tls.host}:${formPort}`
  const loginUrl = siteOrigin + '/login'

  const clients = []
  const browser = await launchCaptureBrowser(tls, loginUrl, { executable: captureTestBrowser(), clients, headless: true,
    profilePrefix: 'kv-use-only-xserver-', loopbackProxy: proxy, extensionPath })
  t.after(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  await startApp(t, ownerPort)
  await startApp(t, staffPort)
  await startApp(t, secondPort)
  await startApp(t, staffSecondPort)
  const owner = await openPage(browser, clients, ownerOrigin + '/')
  const staffSetup = await openPage(browser, clients, staffOrigin + '/')
  const secret = { username: `staff-${randomUUID()}`, password: `Pw-${randomUUID()}` }
  const base = JSON.stringify(php.baseUrl)

  // The Owner's vault, a login only the Owner can read (personal space), and the one-time server setup made from it.
  const setupPackage = await run(owner, `(async () => {
    const { generateKeyFile } = await import('/src/core/key-file.ts')
    const persistence = await import('/src/storage/vaultPersistence.ts')
    const boot = await import('/src/sync/bootstrapPackage.ts')
    const pass = crypto.randomUUID(), key = await generateKeyFile()
    const created = await persistence.createLocalVault(pass, key)
    const entry = { id: crypto.randomUUID(), parentId: null, kind: 'login', title: '管理者だけの勤怠', description: '',
      environment: 'cloud', ownerLabel: '', url: ${JSON.stringify(loginUrl)}, tags: [], favorite: false,
      updatedAt: new Date().toISOString(), space: 'personal', fields: [
        { id: 'user', label: 'ID', purpose: 'username', value: ${JSON.stringify(secret.username)}, sensitive: false, autofill: true },
        { id: 'password', label: 'パスワード', purpose: 'password', value: ${JSON.stringify(secret.password)}, sensitive: true, autofill: true },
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

  // The staff vault opens in the app and connects the extension.
  const staffApp = await openPage(browser, clients, staffOrigin + '/')
  const readVaultRecipients = async () => (await php.execute(`SELECT recipient.device_id, recipient.user_id, recipient.recipient_generation,
      recipient.signing_generation, CHAR_LENGTH(recipient.recipient_public_key)
    FROM vault_recipient_keys recipient JOIN device_signing_keys signer
      ON signer.device_id = recipient.device_id AND signer.user_id = recipient.user_id
      AND signer.organization_id = recipient.organization_id AND signer.signing_key_id = recipient.signing_key_id
      AND signer.key_generation = recipient.signing_generation`)).trim().split(/\r?\n/u).slice(1)
  const expectedVaultRecipient = deviceId => `${deviceId}\t${staff.userId}\t1\t1\t87`
  const firstVaultRecipient = expectedVaultRecipient(staff.deviceId)
  assert.deepEqual(await readVaultRecipients(), [], '解錠前に金庫の受取鍵が登録されています')
  await unlockInApp(staffApp, staff.pass, staff.key)
  await retry(async () => {
    const registered = await readVaultRecipients()
    if (registered.length === 0) return null
    assert.deepEqual(registered, [firstVaultRecipient])
    return registered
  }, '通常解錠でスタッフの署名鍵に結び付いた金庫の受取鍵が登録されること', 30_000)
  const staffGrant = await run(owner, `(async () => {
    const sync = await import('/src/sync/vaultSync.ts')
    const session = window.__kv.session
    await sync.publishStaffRevocationKeys(session, AbortSignal.timeout(10_000))
    await sync.refreshOwnerRevocationTrust(session, AbortSignal.timeout(10_000))
    return (await sync.readVaultSyncConfig(session)).ownerRevocationTrust?.staff?.[${JSON.stringify(staff.deviceId)}]
  })()`)
  assert.equal(staffGrant?.userId, staff.userId)
  assert.equal(staffGrant?.role, 'member')
  const options = await connectVault(browser, { page: staffApp, appOrigin: staffOrigin }, clients)
  const recipientKeys = () => evaluate(owner, `(async () => {
    const sync = await import('/src/sync/vaultSync.ts')
    const config = await sync.readVaultSyncConfig(window.__kv.session)
    const response = await fetch(${JSON.stringify(`${php.baseUrl}/v1/use-only-fill/recipient-keys?user_id=${staff.userId}`)},
      { headers: { Authorization: 'Bearer ' + config.deviceToken } })
    if (!response.ok) throw new Error('受け手の鍵一覧に応答がありません。')
    return (await response.json()).fill_keys
  })()`)
  // Connecting the extension also signs the public fill key with the enrolled device key.
  const registered = await retry(async () => {
    const keys = await recipientKeys()
    return keys.length === 1 ? keys : null
  }, '拡張を繋いだだけで、受け手の端末の鍵が PHP の口に登録されること', 30_000)
  assert.match(registered[0].signature ?? '', /^[A-Za-z0-9_-]{86}$/u, '端末の署名が受取鍵一覧にありません')
  const extensionKey = await run(staffApp, `new Promise(resolve => chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)}, { type: 'KV_USE_ONLY_FILL_KEY_PUBLIC' }, resolve))`)
  assert.equal(registered[0].device_fill_key_id, extensionKey.device_fill_key_id, '登録された鍵が拡張の鍵ではありません')
  assert.equal(registered[0].public_key_base64url, extensionKey.public_key_base64url)

  const unsignedDevice = randomUUID()
  const unsignedFillKey = randomUUID()
  await php.execute(`INSERT INTO devices (device_id,user_id,token_hash,name,scope,client_type,created_at)
    SELECT '${unsignedDevice}',user_id,UNHEX(SHA2('${unsignedDevice}',256)),'Unenrolled test device','full','browser',created_at
    FROM devices WHERE device_id = '${registered[0].device_id}'`)
  await php.execute(`INSERT INTO device_fill_keys (device_id,user_id,organization_id,device_fill_key_id,key_generation,algorithm,
    public_key_base64url,operation_id,created_at,updated_at)
    SELECT '${unsignedDevice}',user_id,organization_id,'${unsignedFillKey}',1,algorithm,public_key_base64url,
      '${randomUUID()}',created_at,updated_at FROM device_fill_keys WHERE device_id = '${registered[0].device_id}'`)
  assert.equal((await recipientKeys()).length, 2, '試験用の未照合端末が鍵一覧にありません')

  const shared = await run(owner, `(async () => {
    const ui = await import('/src/components/UseOnlyShareDialog.tsx')
    const flow = await import('/src/sync/useOnlyShareFlow.ts')
    const storage = await import('/src/storage/vaultPersistence.ts')
    const { pass, key, entries } = window.__kv
    const { session } = await storage.unlockLocalVault(pass, key)
    const entry = entries[0]
    const request = {
      recipientUserId: ${JSON.stringify(staff.userId)}, scopeKind: 'entry', scopeRootId: entry.id,
      drafts: ui.collectUseOnlyDrafts(entries, 'entry', entry.id) }
    const saved = await flow.shareUseOnly({ session, entries, request })
    const record = saved.records[0]
    window.__kv.record = record
    window.__kv.session = saved.session
    return { publishState: record.publishState, shareId: record.id, entryRef: record.catalog[0].entry_ref }
  })()`)
  assert.equal(shared.publishState, 'published')

  // The staff vault stays open; within a minute the app collects the new share from the PHP server and hands the
  // extension the capsule, without the staff member locking and unlocking.
  await retry(() => evaluate(options, `chrome.storage.session.get('useOnlyItems').then(s => (s.useOnlyItems ?? []).length === 1)`),
    '開いたままの保管庫が、届いた共有を 1 分のうちに拡張へ渡すこと', 60_000)
  const stored = await evaluate(options, 'chrome.storage.session.get(null).then(s => JSON.stringify(s))')
  assert.equal(stored.includes(secret.password) || stored.includes(secret.username), false, '拡張の保管に値が平文で残っています')

  // A capsule already delivered stays usable while new sealing waits for enrollment.
  await run(owner, `(async () => {
    const flow = await import('/src/sync/useOnlyShareFlow.ts')
    const { session, entries, record } = window.__kv
    const result = await flow.resealUseOnlyShare({
      session: { ...session, useOnlyTrustKey: undefined }, entries, record,
    }).then(() => null, error => error.message)
    if (!result?.includes('登録待ち')) throw new Error('既存共有の再封入が端末照合を待ちませんでした。')
  })()`)

  const { page: form } = await openTestSite(browser, loginUrl, clients, '自動入力専用のログイン', tls.tls.spkiPin)
  await waitFor(form, "document.title === '勤怠ログイン'", 'ログインページ')
  await form.send('Page.bringToFront')
  const popup = await attach(await openActionPopup(browser.worker, browser.debugPort, browser.extensionId), clients)
  const candidate = "document.querySelector('.candidate.use-only')"
  await waitFor(popup, `Boolean(${candidate})`, '自動入力専用の候補').catch(async error => {
    throw new Error(`${error.message}: ${await evaluate(popup, "document.querySelector('#status')?.textContent")}`)
  })
  assert.equal(await evaluate(popup, `${candidate}.querySelector('strong').textContent`), '管理者だけの勤怠')
  const shown = await evaluate(popup, 'document.documentElement.outerHTML')
  assert.equal(shown.includes(secret.password) || shown.includes(secret.username), false, 'ポップアップに値が出ています')
  await evaluate(popup, `${candidate}.click()`)
  await waitFor(form, `document.querySelector('[name=password]').value === ${JSON.stringify(secret.password)}`, 'パスワード欄への入力')
  assert.equal(await evaluate(form, "document.querySelector('[name=account]').value"), secret.username)
  const dump = await php.databaseDump()
  assert.equal(dump.includes(secret.password) || dump.includes(secret.username), false, 'サーバーの DB に値が平文で入っています')
  for (const value of ['管理者だけの勤怠', siteOrigin]) {
    assert.equal(dump.includes(value), false, 'サーバーの DB に共有目録が平文で入っています')
  }

  // A new fill key on the staff device (the extension installed again): nothing to open until the Owner sends again.
  const staffApi = (body) => evaluate(staffSetup, `(async () => {
    const persistence = await import('/src/storage/vaultPersistence.ts')
    const api = await import('/src/sync/useOnlySync.ts')
    const admin = await import('/src/sync/ownerAdministration.ts')
    const { session } = await persistence.unlockLocalVault(window.__kv.pass, window.__kv.key)
    // The body must await its calls: the finally below wipes the keys they still use.
    try { ${body} } finally { session.shared.dek.fill(0); session.personal.dek.fill(0) }
  })()`)
  const ids = `${JSON.stringify(shared.shareId)}, ${JSON.stringify(shared.entryRef)}`
  const catalogUrl = `${php.baseUrl}/v1/use-only-shares`
  const readStaffCatalog = () => staffApi(`
    const config = await (await import('/src/sync/vaultSync.ts')).readVaultSyncConfig(session)
    const response = await fetch(${JSON.stringify(catalogUrl)}, {
      headers: { Authorization: 'Bearer ' + config.deviceToken },
    })
    if (!response.ok) throw new Error('共有一覧を取得できません: ' + response.status)
    return (await response.json()).received.find(row => row.catalog.entry_ref === ${JSON.stringify(shared.entryRef)})
  `)
  const protectedCatalog = await readStaffCatalog()
  assert.equal(protectedCatalog.catalog.schema_version, 2)
  assert.ok(protectedCatalog.catalog_envelope)
  assert.match(await php.execute('SELECT @@SESSION.sql_mode'), /STRICT_(TRANS|ALL)_TABLES/u)
  assert.match(await php.execute(`SELECT COUNT(*) FROM use_only_catalog_entries
    WHERE share_id = '${shared.shareId}' AND display_title = '' AND category_path = '' AND allowed_origins_json = '[]'`), /\n1\s*$/u)
  // The previous version's INSERT into the encrypted catalog names three columns. Check the same table
  // accepts it.
  const priorEntryRef = randomUUID()
  assert.match(await php.execute(`START TRANSACTION;
    INSERT INTO use_only_catalog_entries (share_id, entry_ref, schema_version, display_title, category_path,
      allowed_origins_json, access_mode, usable, revision)
    VALUES ('${shared.shareId}', '${priorEntryRef}', 2, '', '', '[]', 'use_only', 1, 1);
    SELECT COUNT(*) FROM use_only_catalog_entries WHERE share_id = '${shared.shareId}' AND entry_ref = '${priorEntryRef}';
    ROLLBACK;`), /\n1\s*$/u)
  assert.doesNotMatch(JSON.stringify(protectedCatalog), /管理者だけの勤怠/u)
  assert.equal(JSON.stringify(protectedCatalog).includes(siteOrigin), false)
  const wrongDeviceResponse = await fetch(catalogUrl, { headers: { Authorization: `Bearer ${unsignedDevice}` } })
  assert.equal(wrongDeviceResponse.status, 200)
  const wrongDeviceRow = (await wrongDeviceResponse.json()).received.find(row => row.catalog.entry_ref === shared.entryRef)
  assert.equal(wrongDeviceRow.catalog.schema_version, 2)
  assert.equal('catalog_envelope' in wrongDeviceRow, false)
  const legacyCatalog = await run(owner, 'window.__kv.record.catalog[0]')
  assert.equal('category_path' in protectedCatalog.catalog, false)
  if (legacyCatalog.category_path) assert.equal(dump.includes(legacyCatalog.category_path), false)

  // Restore the pre-upgrade representation in the isolated database while keeping the actual credential capsule.
  await php.execute(`UPDATE use_only_catalog_entries
    SET schema_version = 1, display_title = '管理者だけの勤怠',
        category_path = '${legacyCatalog.category_path.replaceAll("'", "''")}',
        allowed_origins_json = '${JSON.stringify([siteOrigin])}'
    WHERE share_id = '${shared.shareId}'`)
  await php.execute(`UPDATE use_only_credential_capsules SET catalog_envelope_json = NULL WHERE share_id = '${shared.shareId}'`)
  const legacy = await readStaffCatalog()
  assert.equal(legacy.catalog.schema_version, 1)
  assert.equal(legacy.catalog.usable, false)
  for (const key of ['display_title', 'category_path', 'allowed_origins']) assert.equal(key in legacy.catalog, false)
  assert.equal((await staffApi(`return await api.getUseOnlyFillStatus(session, ${ids})`)).result_code, 'CAPSULE_NOT_READY')
  const readLegacyColumns = () => php.execute(`SELECT display_title, category_path, allowed_origins_json
    FROM use_only_catalog_entries WHERE share_id = '${shared.shareId}'`)
  const preservedColumns = await readLegacyColumns()
  await php.migrate()
  assert.equal(await readLegacyColumns(), preservedColumns)
  const migrateAsOwner = () => run(owner, `(async () => {
    const api = await import('/src/sync/useOnlySync.ts')
    const { sealUseOnlyCatalogForDevices } = await import('/src/sync/useOnlyProjection.ts')
    const { session, record } = window.__kv
    const keys = await api.listRecipientFillKeys(session, record.share.recipient_user_id)
    await api.migrateUseOnlyCatalog(session, record.share, await sealUseOnlyCatalogForDevices(record.catalog, keys))
  })()`)
  await migrateAsOwner()
  const migrated = await readStaffCatalog()
  assert.equal(migrated.catalog.schema_version, 2)
  assert.equal(migrated.catalog.revision, 1)
  assert.ok(migrated.catalog_envelope)
  await migrateAsOwner()
  assert.deepEqual(await readStaffCatalog(), migrated)
  const legacyWriteStatus = await run(owner, `(async () => {
    const { readVaultSyncConfig } = await import('/src/sync/vaultSync.ts')
    const { session, record } = window.__kv
    const config = await readVaultSyncConfig(session)
    const keys = await (await import('/src/sync/useOnlySync.ts')).listRecipientFillKeys(session, record.share.recipient_user_id)
    const { sealUseOnlyCatalogCapsules } = await import('/src/sync/useOnlyProjection.ts')
    const capsules = await sealUseOnlyCatalogCapsules({
      shareId: record.share.share_id, catalogs: record.catalog, bindings: record.bindings,
      entries: window.__kv.entries, keys, capsuleRevision: 2,
    })
    const response = await fetch(${JSON.stringify(catalogUrl)} + '/' + record.id + '/capsules', {
      method: 'PUT', headers: { Authorization: 'Bearer ' + config.deviceToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({ catalog: record.catalog, capsules }),
    })
    return response.status
  })()`)
  assert.equal(legacyWriteStatus, 409)
  assert.deepEqual(await readStaffCatalog(), migrated)
  await t.test('控えを別のデータベースに復元し、旧3列がない状態でも暗号化目録を読める', async () => {
    await php.restoreIntoSeparateDatabase()
    await php.execute('ALTER TABLE use_only_catalog_entries DROP COLUMN display_title,'
      + ' DROP COLUMN category_path, DROP COLUMN allowed_origins_json')
    await php.migrate()
    assert.deepEqual(await readStaffCatalog(), migrated)
    assert.deepEqual(await staffApi(`return await api.getUseOnlyFillStatus(session, ${ids})`),
      { result_code: 'OK', revision: 1 })
  })

  const rotatedKey = await staffApi(`
    const { generateFillKeyPair } = await import('/extension/use-only.js')
    const pair = await generateFillKeyPair()
    window.__kv.fillKey = pair
    const current = (await admin.listOwnDevices(session)).find(device => device.current)
    const existing = await api.getOwnDeviceFillKey(session)
    const key = { device_id: current.id, device_fill_key_id: pair.deviceFillKeyId,
      key_generation: existing.key_generation + 1, public_key_base64url: pair.publicKeyBase64url }
    await api.registerDeviceFillKey(session, current.id, { operation_id: crypto.randomUUID(), device_fill_key_id: key.device_fill_key_id,
      key_generation: key.key_generation, algorithm: 'ECDH-P256', public_key_base64url: key.public_key_base64url })
    return key`)
  assert.equal((await staffApi(`return await api.getUseOnlyFillStatus(session, ${ids})`)).result_code, 'CAPSULE_NOT_READY')
  assert.deepEqual((await recipientKeys()).filter(key => key.device_id !== unsignedDevice), [rotatedKey])
  await run(owner, `(async () => {
    const flow = await import('/src/sync/useOnlyShareFlow.ts')
    const { session, entries, record } = window.__kv
    const before = await flow.resealUseOnlyShare({ session, entries, record }).then(() => null, error => error.message)
    if (!before?.includes('登録待ち')) throw new Error('署名を待たず再送しました。')
  })()`)
  await staffApi(`
    const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
    const { signWithEnrolledDeviceKey } = await import('/src/core/deviceSigningKey.ts')
    const { recipientFillKeyProofBytes } = await import('/src/core/useOnlyRecipientTrust.ts')
    const key = ${JSON.stringify(rotatedKey)}
    const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, key.device_id,
      recipientFillKeyProofBytes(session.identity.organizationId, session.identity.userId, key))
    await api.registerDeviceFillKey(session, key.device_id, { operation_id: crypto.randomUUID(),
      device_fill_key_id: key.device_fill_key_id, key_generation: key.key_generation,
      algorithm: 'ECDH-P256', public_key_base64url: key.public_key_base64url, signature })`)
  const resealed = await run(owner, `(async () => {
    const flow = await import('/src/sync/useOnlyShareFlow.ts')
    const { session, entries, record } = window.__kv
    const saved = await flow.resealUseOnlyShare({ session, entries, record })
    window.__kv.session = saved.session
    window.__kv.record = saved.records[0]
    return saved.records[0].share.revision
  })()`)
  assert.equal(resealed, 2)
  assert.equal((await php.execute(`SELECT COUNT(*) FROM use_only_credential_capsules
    WHERE share_id = '${shared.shareId}' AND recipient_device_id = '${unsignedDevice}'`)).trim().split(/\s+/u).at(-1), '0')
  assert.deepEqual(await staffApi(`return await api.getUseOnlyFillStatus(session, ${ids})`), { result_code: 'OK', revision: 2 })
  const prior = registered[0]
  const currentSigned = (await recipientKeys()).find(key => key.device_id === prior.device_id)
  await php.execute(`UPDATE device_fill_keys SET device_fill_key_id = '${prior.device_fill_key_id}',
    key_generation = ${prior.key_generation}, public_key_base64url = '${prior.public_key_base64url}', signature = '${prior.signature}'
    WHERE device_id = '${prior.device_id}'`)
  const currentAfterReplay = await run(owner, `(async () => {
    const api = await import('/src/sync/useOnlySync.ts')
    const storage = await import('/src/storage/vaultPersistence.ts')
    const { pass, key } = window.__kv
    const { session } = await storage.unlockLocalVault(pass, key)
    try { return (await api.listRecipientFillKeys(session, ${JSON.stringify(staff.userId)})).length }
    finally { storage.clearVaultSession(session) }
  })()`)
  assert.equal(currentAfterReplay, 0, '既に新世代を確認した端末が古い受取鍵を採用しました')
  await php.execute(`UPDATE device_fill_keys SET device_fill_key_id = '${rotatedKey.device_fill_key_id}',
    key_generation = ${rotatedKey.key_generation}, public_key_base64url = '${rotatedKey.public_key_base64url}',
    signature = '${currentSigned.signature}' WHERE device_id = '${prior.device_id}'`)
  const opened = await staffApi(`
    const { openUseOnlyCapsuleWeb } = await import('/extension/use-only.js')
    const capsule = await api.getUseOnlyFillCapsule(session, ${ids})
    const body = await openUseOnlyCapsuleWeb(capsule, window.__kv.fillKey.privateKey, [${JSON.stringify(siteOrigin)}])
    return { key: capsule.device_fill_key_id === window.__kv.fillKey.deviceFillKeyId, revision: capsule.capsule_revision,
      password: body.fields.find(field => field.purpose === 'password')?.value === ${JSON.stringify(secret.password)} }`)
  assert.deepEqual(opened, { key: true, revision: 2, password: true }, '送り直した封が新しい鍵で開けません')

  // Revoking stops it on the server: the staff device is told the share was revoked and the app hands over nothing.
  await run(owner, `(async () => {
    const flow = await import('/src/sync/useOnlyShareFlow.ts')
    const result = await flow.revokeOwnedUseOnlyShare({ session: window.__kv.session, entries: window.__kv.entries, record: window.__kv.record })
    window.__kv.session = result.session
  })()`)
  assert.equal((await staffApi(`return await api.getUseOnlyFillStatus(session, ${ids})`)).result_code, 'SHARE_REVOKED')
  assert.equal('catalog_envelope' in await readStaffCatalog(), false)
  assert.equal(await staffApi(`
    const fill = await import('/src/sync/useOnlyBrowserFill.ts')
    return (await fill.collectUseOnlyBrowserItems(session)).length`), 0, '解除した共有を拡張へ渡そうとしています')

  await php.execute("CREATE TRIGGER reject_share_insert BEFORE INSERT ON use_only_shares FOR EACH ROW SIGNAL SQLSTATE '45000'")
  try {
    await run(owner, `(async () => {
    const ui = await import('/src/components/UseOnlyShareDialog.tsx')
    const flow = await import('/src/sync/useOnlyShareFlow.ts')
    const { entries } = window.__kv
    const request = { recipientUserId: ${JSON.stringify(staff.userId)}, scopeKind: 'entry', scopeRootId: entries[0].id,
      drafts: ui.collectUseOnlyDrafts(entries, 'entry', entries[0].id) }
    const status = await flow.shareUseOnly({ session: window.__kv.session, entries, request })
      .then(() => 200, error => error.status)
    if (status !== 500) throw new Error('送信失敗を再現できません。')
    })()`)
  } finally {
    await php.execute('DROP TRIGGER reject_share_insert')
  }
  const retried = await run(owner, `(async () => {
    const flow = await import('/src/sync/useOnlyShareFlow.ts')
    const api = await import('/src/sync/useOnlySync.ts')
    const storage = await import('/src/storage/vaultPersistence.ts')
    const { entries, pass, key } = window.__kv
    const { session } = await storage.unlockLocalVault(pass, key)
    const record = (await api.readOwnedUseOnlyLedger(session)).find(record => record.publishState === 'pending')
    if (!record) throw new Error('送信待ちの共有が保存されませんでした。')
    const waiting = await flow.retryUseOnlyShare({ session: { ...session, useOnlyTrustKey: undefined }, entries, record })
      .then(() => false, error => error.message.includes('登録待ち'))
    if (!waiting) throw new Error('端末を照合できないのに再送しました。')
    const sent = await flow.retryUseOnlyShare({ session, entries, record })
    window.__kv.session = sent.session
    window.__kv.retryRecord = sent.records.find(row => row.id === record.id)
    return { shareId: record.id, ref: record.catalog[0].entry_ref, state: window.__kv.retryRecord.publishState }
  })()`)
  assert.equal(retried.state, 'published')
  assert.deepEqual(await staffApi(`return await api.getUseOnlyFillStatus(session, ${JSON.stringify(retried.shareId)}, ${JSON.stringify(retried.ref)})`),
    { result_code: 'OK', revision: 1 })
  assert.equal((await php.execute(`SELECT COUNT(*) FROM use_only_credential_capsules
    WHERE share_id = '${retried.shareId}' AND recipient_device_id = '${unsignedDevice}'`)).trim().split(/\s+/u).at(-1), '0')
  await run(owner, `(async () => {
    const flow = await import('/src/sync/useOnlyShareFlow.ts')
    const { session, entries, retryRecord } = window.__kv
    const result = await flow.revokeOwnedUseOnlyShare({ session, entries, record: retryRecord })
    window.__kv.session = result.session
  })()`)
  const added = await run(owner, `(async () => {
    const flow = await import('/src/sync/useOnlyShareFlow.ts')
    const ui = await import('/src/components/UseOnlyShareDialog.tsx')
    const { session, entries } = window.__kv
    const request = { recipientUserId: ${JSON.stringify(staff.userId)}, scopeKind: 'space', scopeRootId: 'personal',
      drafts: ui.collectUseOnlyDrafts(entries, 'space', 'personal') }
    const shared = await flow.shareUseOnly({ session, entries, request })
    const record = shared.records.at(-1)
    const additional = { ...entries[0], id: crypto.randomUUID(), title: '追加した目録の題名' }
    const result = await flow.resealUseOnlyShare({ session: shared.session, entries, sourceEntries: [...entries, additional], record })
    const updated = result.records.find(row => row.id === record.id)
    const entry = updated.catalog.find(row => row.display_title === additional.title)
    window.__kv.session = result.session
    return { shareId: record.id, ref: entry.entry_ref, revision: updated.share.revision }
  })()`)
  assert.equal(added.revision, 2)
  assert.deepEqual(await staffApi(`return await api.getUseOnlyFillStatus(session, ${JSON.stringify(added.shareId)}, ${JSON.stringify(added.ref)})`),
    { result_code: 'OK', revision: 2 })
  assert.equal((await php.databaseDump()).includes('追加した目録の題名'), false)

  const registeredStaffKey = await staffApi(`
    const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
    const { projectVerifiedEd25519Raw32 } = await import('/src/core/deviceSigningKey.ts')
    const [row] = await indexedDbDeviceLocalStore.listSigningKeys()
    return { deviceId: row.device_id, signingPublicKey: projectVerifiedEd25519Raw32(row.public_key_base64url),
      userId: session.identity.userId }`)
  const staffSecond = await openPage(browser, clients, staffSecondOrigin + '/')
  const invitationForSecondStaff = await staffApi(`
    const flow = await import('/src/sync/pairingInvitation.ts')
    const active = await flow.startDevicePairingInvitation(session)
    window.__kv.activePairing = active
    return { invitation: active.invitation, secret: [...active.secret] }`)
  const secondStaffJoin = await run(staffSecond, `(async () => {
    const pairing = await import('/src/sync/pairingOnboarding.ts')
    const input = ${JSON.stringify(invitationForSecondStaff)}
    const pending = await pairing.joinNewDevicePairing({ invitation: input.invitation, secret: Uint8Array.from(input.secret),
      deviceName: 'スタッフの2台目', clientType: 'browser' })
    window.__kv = { pending }
    return { comparisonCode: pending.comparisonCode, deviceId: pending.deviceId }
  })()`)
  await staffApi(`
    const pairing = await import('/src/sync/pairingOnboarding.ts')
    const synced = await (await import('/src/sync/vaultSync.ts')).synchronizeVault(session)
    if (synced.state !== 'synced') throw new Error('スタッフ端末が同期できません。' + synced.state)
    const prepared = await pairing.prepareCurrentUserPairingApproval(synced.session, window.__kv.activePairing)
    if (prepared.comparisonCode !== ${JSON.stringify(secondStaffJoin.comparisonCode)}) throw new Error('端末追加の番号が一致しません。')
    await pairing.approveCurrentUserPairing(prepared, synced.session, true)`)
  await run(staffSecond, `(async () => {
    const pairing = await import('/src/sync/pairingOnboarding.ts')
    const api = await import('/src/sync/useOnlySync.ts')
    const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
    const { signWithEnrolledDeviceKey } = await import('/src/core/deviceSigningKey.ts')
    const { recipientFillKeyProofBytes } = await import('/src/core/useOnlyRecipientTrust.ts')
    const { generateFillKeyPair } = await import('/extension/use-only.js')
    const { pending } = window.__kv
    const received = await pairing.receiveNewDeviceTransfer(pending)
    const { session } = await pairing.activateReceivedDeviceTransfer(received, ${JSON.stringify(staff.pass)}, ${JSON.stringify(staff.key)}, true)
    window.__kv.session = session
    const pair = await generateFillKeyPair()
    const key = { device_id: pending.deviceId, device_fill_key_id: pair.deviceFillKeyId, key_generation: 1,
      public_key_base64url: pair.publicKeyBase64url }
    const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, pending.deviceId,
      recipientFillKeyProofBytes(session.identity.organizationId, session.identity.userId, key))
    await api.registerDeviceFillKey(session, pending.deviceId, { operation_id: crypto.randomUUID(),
      device_fill_key_id: key.device_fill_key_id, key_generation: 1, algorithm: 'ECDH-P256',
      public_key_base64url: key.public_key_base64url, signature })
  })()`)
  const ownerTrustedDevices = () => run(owner, `(async () => {
    const api = await import('/src/sync/useOnlySync.ts')
    const devices = await api.listRecipientFillKeys(window.__kv.session, ${JSON.stringify(staff.userId)})
    return devices.map(device => device.device_id).sort()
  })()`)
  assert.deepEqual(await ownerTrustedDevices(), [prior.device_id, secondStaffJoin.deviceId].sort(),
    '管理者がスタッフの照合済み追加端末を信頼できません')
  assert.deepEqual(await readVaultRecipients(), [firstVaultRecipient], '解錠前に追加端末の金庫の受取鍵が登録されています')
  const staffSecondApp = await openPage(browser, clients, staffSecondOrigin + '/')
  await unlockInApp(staffSecondApp, staff.pass, staff.key)
  await retry(async () => {
    const registered = await readVaultRecipients()
    if (registered.length < 2) return null
    assert.deepEqual(registered.sort(), [firstVaultRecipient, expectedVaultRecipient(secondStaffJoin.deviceId)].sort())
    return registered
  }, '承認済みの追加端末が通常解錠で自分の金庫の受取鍵を登録すること', 30_000)
  await php.execute(`UPDATE device_pairings SET device_certificate_json = NULL WHERE new_device_id = '${secondStaffJoin.deviceId}'`)
  assert.deepEqual(await ownerTrustedDevices(), [prior.device_id], '照合履歴のない既存端末が受取先に入りました')
  const qrEnrollment = await run(staffSecond, `(async () => {
    const enrollment = await import('/src/sync/useOnlyDeviceEnrollment.ts')
    return enrollment.createUseOnlyDeviceEnrollment(window.__kv.session)
  })()`)
  const inspected = await run(owner, `(async () => {
    const enrollment = await import('/src/sync/useOnlyDeviceEnrollment.ts')
    return enrollment.inspectUseOnlyDeviceEnrollment(window.__kv.session, ${JSON.stringify(qrEnrollment.qr)})
  })()`)
  assert.equal(inspected.deviceName, 'スタッフの2台目')
  assert.equal(inspected.comparisonCode, qrEnrollment.comparisonCode)
  assert.deepEqual(await ownerTrustedDevices(), [prior.device_id], '一致を押す前に既存端末が受取先に入りました')
  await run(owner, `(async () => {
    const enrollment = await import('/src/sync/useOnlyDeviceEnrollment.ts')
    await enrollment.confirmUseOnlyDeviceEnrollment(window.__kv.session, ${JSON.stringify(qrEnrollment.qr)})
    await enrollment.confirmUseOnlyDeviceEnrollment(window.__kv.session, ${JSON.stringify(qrEnrollment.qr)})
  })()`)
  assert.deepEqual(await ownerTrustedDevices(), [prior.device_id, secondStaffJoin.deviceId].sort(),
    'QR で照合した既存端末が受取先に入りません')
  await assert.rejects(staffApi(`await admin.revokeOwnDevice(session, ${JSON.stringify(secondStaffJoin.deviceId)})`),
    /スタッフの署名鍵の確認を待っています/u)
  await run(owner, `(async () => {
    const sync = await import('/src/sync/vaultSync.ts')
    await sync.publishStaffRevocationKeys(window.__kv.session, AbortSignal.timeout(10_000))
  })()`)
  await staffApi(`await admin.revokeOwnDevice(session, ${JSON.stringify(secondStaffJoin.deviceId)})`)
  assert.deepEqual(await ownerTrustedDevices(), [prior.device_id], '取り消した追加端末が配布先に残っています')

  let registry = await run(owner, `(async () => {
    const api = await import('/src/sync/useOnlySync.ts')
    const storage = await import('/src/storage/vaultPersistence.ts')
    const cryptoRegistry = await import('/src/core/useOnlyTrustRegistry.ts')
    const { session, pass, key } = window.__kv
    const omk = await storage.unlockLocalManagementKey(pass, key)
    try {
      const { useOnlyTrustCheckpoint } = await import('/src/storage/encryptedVaultStore.ts')
      const organizationId = session.identity.organizationId
      const checkpoint = await useOnlyTrustCheckpoint(organizationId)
      const initial = await api.readOwnerUseOnlyTrustRegistry(session)
      if (!checkpoint || checkpoint.revision !== initial?.revision) throw new Error('信頼記録の世代が一致しません。')
      const { registry: current } = await cryptoRegistry.openUseOnlyTrustRegistry(organizationId, omk, initial, checkpoint)
      if (!current.devices.some(device => device.deviceId === ${JSON.stringify(secondStaffJoin.deviceId)} && device.revoked)) {
        throw new Error('取消しが会社の信頼記録にありません。')
      }
      const enrolled = ${JSON.stringify(registeredStaffKey)}
      if (!current.roots.some(root => root.deviceId === enrolled.deviceId && root.userId === enrolled.userId &&
          root.signingPublicKey === enrolled.signingPublicKey)) throw new Error('照合した鍵と端末に保存された鍵が一致しません。')
      const proof = await import('/src/core/useOnlyRecipientTrust.ts')
      const candidate = ${JSON.stringify(registered[0])}
      if (!await proof.verifyUseOnlyDeviceSignature(enrolled.signingPublicKey,
          proof.recipientFillKeyProofBytes(organizationId, enrolled.userId, candidate), candidate.signature)) {
        throw new Error('照合した署名鍵で受取鍵の署名を確認できません。')
      }
      const data = { ...current, revision: current.revision + 1, devices: [...current.devices, { deviceId: crypto.randomUUID(),
        minimumSigningGeneration: 2, minimumFillKeyGeneration: 3, revoked: true }] }
      const sealed = await cryptoRegistry.sealUseOnlyTrustRegistry(session.identity.organizationId, omk, data)
      await api.writeOwnerUseOnlyTrustRegistry(session, sealed, current.revision)
      await api.writeOwnerUseOnlyTrustRegistry(session, sealed, current.revision)
      const conflict = await cryptoRegistry.sealUseOnlyTrustRegistry(session.identity.organizationId, omk,
        { ...data, devices: [] })
      const conflictStatus = await api.writeOwnerUseOnlyTrustRegistry(session, conflict, current.revision).then(() => 200, error => error.status)
      if (conflictStatus !== 409) throw new Error('競合した信頼記録を拒否できませんでした。')
      return data
    } finally { omk.fill(0) }
  })()`)
  assert.equal(await staffApi(`return await api.readOwnerUseOnlyTrustRegistry(session).then(() => 200, error => error.status)`), 403)

  const registryOnOwner = `(async () => {
    const api = await import('/src/sync/useOnlySync.ts')
    const storage = await import('/src/storage/vaultPersistence.ts')
    const registry = await import('/src/core/useOnlyTrustRegistry.ts')
    const { pass, key } = window.__kv
    const { session } = await storage.unlockLocalVault(pass, key)
    const omk = await storage.unlockLocalManagementKey(pass, key)
    try {
      const sealed = await api.readOwnerUseOnlyTrustRegistry(session)
      return (await registry.openUseOnlyTrustRegistry(session.identity.organizationId, omk, sealed)).registry
    } finally { omk.fill(0); storage.clearVaultSession(session) }
  })()`


  const bindExtensionFillKey = () => staffApi(`
    const { bindUseOnlyFillOnUnlock } = await import('/src/sync/useOnlyFillBind.ts')
    await bindUseOnlyFillOnUnlock(session)
    return await api.getOwnDeviceFillKey(session)
  `)
  const currentExtensionFillKey = await bindExtensionFillKey()
  assert.equal(currentExtensionFillKey.device_fill_key_id, extensionKey.device_fill_key_id)
  const replacementQr = await staffApi(`
    const { prepareDeviceSigner, rotateDeviceSigner } = await import('/src/core/deviceSigningKey.ts')
    const { VaultSignerHolder } = await import('/src/core/deviceIdentity.ts')
    const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
    const current = (await admin.listOwnDevices(session)).find(device => device.current)
    const holder = new VaultSignerHolder()
    try {
      const prepared = await prepareDeviceSigner(holder, indexedDbDeviceLocalStore, session.personal.dek, current.id)
      await rotateDeviceSigner(holder, indexedDbDeviceLocalStore, session.personal.dek, prepared, prepared.keyGeneration + 1)
    } finally { holder.clear() }
    const enrollment = await import('/src/sync/useOnlyDeviceEnrollment.ts')
    return await enrollment.createUseOnlyDeviceEnrollment(session)
  `)
  const republished = await bindExtensionFillKey()
  assert.equal(republished.device_fill_key_id, currentExtensionFillKey.device_fill_key_id)
  assert.equal(republished.key_generation, currentExtensionFillKey.key_generation + 1)
  assert.notEqual(republished.signature, currentExtensionFillKey.signature)
  assert.deepEqual(await bindExtensionFillKey(), republished, '同じ署名鍵で再登録すると世代が進みました')
  assert.deepEqual(await ownerTrustedDevices(), [], '再照合前の新しい端末署名鍵を信頼しました')
  await run(owner, `(async () => {
    const enrollment = await import('/src/sync/useOnlyDeviceEnrollment.ts')
    const { session } = window.__kv
    const qr = ${JSON.stringify(replacementQr.qr)}
    const inspected = await enrollment.inspectUseOnlyDeviceEnrollment(session, qr)
    if (inspected.comparisonCode !== ${JSON.stringify(replacementQr.comparisonCode)}) throw new Error('再照合の番号が一致しません。')
    await enrollment.confirmUseOnlyDeviceEnrollment(session, qr)
    await enrollment.confirmUseOnlyDeviceEnrollment(session, qr)
  })()`)
  assert.deepEqual(await ownerTrustedDevices(), [prior.device_id], '再照合した端末が配布先に復帰しません')
  const updatedRegistry = await run(owner, registryOnOwner)
  assert.equal(updatedRegistry.revision, registry.revision + 2, '再照合と自動入力鍵の世代更新の回数が一致しません')
  assert.equal(updatedRegistry.devices.find(device => device.deviceId === prior.device_id).minimumFillKeyGeneration,
    republished.key_generation, '再登録した自動入力鍵の世代が信頼記録に残りません')
  assert.equal(updatedRegistry.devices.find(device => device.deviceId === prior.device_id).minimumSigningGeneration, 2)
  registry = updatedRegistry

  // The Owner adds a second device of their own through the PHP pairing endpoints; it opens with the same two keys.
  const second = await openPage(browser, clients, secondOrigin + '/')
  const start = await run(owner, `(async () => {
    const pairing = await import('/src/sync/pairingInvitation.ts')
    const active = await pairing.startDevicePairingInvitation(window.__kv.session)
    window.__kv.activePairing = active
    return { invitation: active.invitation, secret: [...active.secret] }
  })()`)
  await run(second, `(async () => {
    const pairing = await import('/src/sync/pairingOnboarding.ts')
    window.__kv = { pending: await pairing.joinNewDevicePairing({
      invitation: ${JSON.stringify(start.invitation)}, secret: Uint8Array.from(${JSON.stringify(start.secret)}),
      deviceName: '管理者の 2 台目', clientType: 'browser' }) }
  })()`)
  const issuedCertificate = await run(owner, `(async () => {
    const pairing = await import('/src/sync/pairingOnboarding.ts')
    // Approving needs the vault on the server first, as the app asks; the Owner syncs once.
    const synced = await (await import('/src/sync/vaultSync.ts')).synchronizeVault(window.__kv.session)
    if (synced.state !== 'synced') throw new Error('同期できません: ' + synced.state + ' ' + synced.label)
    window.__kv.session = synced.session
    const { listOwnDevices } = await import('/src/sync/ownerAdministration.ts')
    const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
    const { prepareDeviceSigner, projectVerifiedEd25519Raw32 } = await import('/src/core/deviceSigningKey.ts')
    const { VaultSignerHolder } = await import('/src/core/deviceIdentity.ts')
    const { verifyUseOnlyDeviceChain } = await import('/src/core/useOnlyDeviceCertificate.ts')
    const current = (await listOwnDevices(synced.session)).find(device => device.current)
    const holder = new VaultSignerHolder()
    let signer
    try {
      signer = await prepareDeviceSigner(holder, indexedDbDeviceLocalStore, synced.session.personal.dek, current.id)
    } finally { holder.clear() }
    const prepared = await pairing.prepareCurrentUserPairingApproval(window.__kv.session, window.__kv.activePairing)
    await pairing.approveCurrentUserPairing(prepared, window.__kv.session, true)
    const { organizationId, userId, pairingId, newDevice } = prepared
    const proof = prepared.submission.deviceCertificate
    const root = { organizationId, userId, deviceId: current.id, signingGeneration: signer.keyGeneration,
      signingPublicKey: projectVerifiedEd25519Raw32(signer.publicKeyBase64Url) }
    const certificate = { organizationId, userId, transferId: pairingId, issuerDeviceId: current.id, ...proof,
      deviceId: newDevice.deviceId, signingGeneration: 1, signingPublicKey: newDevice.signingPublicKey }
    if (!(await verifyUseOnlyDeviceChain({ root, certificates: [certificate], deviceState: new Map() }))) {
      throw new Error('追加端末の証明を発行元の署名公開鍵で検証できません。')
    }
    return proof
  })()`)
  assert.match(await php.execute('SELECT COUNT(*) AS cert_count FROM device_pairings WHERE state = "approved"'
    + ' AND device_certificate_json IS NOT NULL'), /cert_count\r?\n1\s*$/u)
  assert.equal(issuedCertificate.issuerSigningGeneration, 1)
  const readCertificates = `(async () => {
    const { session } = window.__kv
    const sync = await (await import('/src/sync/vaultSync.ts')).readVaultSyncConfig(session)
    const base = sync.baseUrl.endsWith('/api') ? sync.baseUrl : sync.baseUrl + '/api'
    const response = await fetch(base + '/v1/owner/use-only-device-certificates?user_id=' + session.identity.userId,
      { headers: { Authorization: 'Bearer ' + sync.deviceToken } })
    if (!response.ok) throw new Error('端末の証明を読み出せません。' + response.status)
    return (await response.json()).certificates
  })()`
  assert.deepEqual(await run(owner, readCertificates), [], '承認段階の端末の証明が公開されました')
  const ownerKeys = await evaluate(owner, 'JSON.stringify({ pass: window.__kv.pass, key: window.__kv.key })')
  const paired = await run(second, `(async () => {
    const pairing = await import('/src/sync/pairingOnboarding.ts')
    const keys = ${ownerKeys}
    const received = await pairing.receiveNewDeviceTransfer(window.__kv.pending)
    const expectedSigningKey = received.pending.transcript.recipientSigningKey
    const { session, entries } = await pairing.activateReceivedDeviceTransfer(received, keys.pass, keys.key, true)
    const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
    const { projectVerifiedEd25519Raw32 } = await import('/src/core/deviceSigningKey.ts')
    const [storedKey] = await indexedDbDeviceLocalStore.listSigningKeys()
    if (!expectedSigningKey || !storedKey || storedKey.device_id !== received.pending.deviceId ||
        storedKey.key_generation !== expectedSigningKey.generation ||
        projectVerifiedEd25519Raw32(storedKey.public_key_base64url) !== expectedSigningKey.publicKey) {
      throw new Error('照合した端末の署名鍵が保存されませんでした。')
    }
    Object.assign(window.__kv, keys)
    const api = await import('/src/sync/useOnlySync.ts')
    const cryptoRegistry = await import('/src/core/useOnlyTrustRegistry.ts')
    const sealed = await api.readOwnerUseOnlyTrustRegistry(session)
    const { registry } = await cryptoRegistry.openUseOnlyTrustRegistryWithKey(
      session.identity.organizationId, session.useOnlyTrustKey, sealed)
    return { role: session.identity.role, titles: entries.map(entry => entry.title), registry }
  })()`)
  assert.deepEqual(paired, { role: 'owner', titles: ['管理者だけの勤怠'], registry },
    '管理者の 2 台目で端末追加直後に信頼記録を引き継げません')
  const completedCertificates = await run(owner, readCertificates)
  assert.equal(completedCertificates.length, 1, '受領が済んだ端末の証明がありません')
  assert.equal(completedCertificates[0].signature, issuedCertificate.signature)
  assert.deepEqual(await run(second, registryOnOwner), registry, '管理者の2台目に信頼記録が引き継がれません')

  // Enrollment through the app binds each device's recipient key independently of the transfer.
  const unlockAndRegister = async (page, origin, deviceId) => {
    const credentials = await run(page, '({ pass: window.__kv.pass, key: window.__kv.key })')
    const app = await openPage(browser, clients, origin + '/')
    await unlockInApp(app, credentials.pass, credentials.key)
    await retry(async () => {
      const recipients = await readVaultRecipients()
      return recipients.some(row => row.startsWith(deviceId + '\t'))
    }, '移譲に参加する端末の受取鍵登録', 20_000)
  }
  const inviteStaff = async (port, name) => {
    const origin = await startApp(t, port)
    const page = await openPage(browser, clients, origin + '/')
    const invite = await run(owner, `(async () => {
      const sp = await import('/src/sync/staffProvisioning.ts')
      const name = ${JSON.stringify(name)}
      const active = await sp.startStaffProvisioning(window.__kv.session,
        { email: name + '@example.test', displayName: name, role: 'member' })
      window.__kv.currentInvite = active
      return { invitation: active.invitation, secret: Array.from(active.inviteSecret) }
    })()`)
    const deviceId = await run(page, `(async () => {
      const sp = await import('/src/sync/staffProvisioning.ts')
      const { invitation, secret } = ${JSON.stringify(invite)}
      const pending = await sp.claimStaffProvisioning(invitation, Uint8Array.from(secret),
        { deviceName: ${JSON.stringify(name)}, clientType: 'browser' }, await sp.createStaffClaimAttempt())
      window.__kv = { pending }
      return pending.deviceId
    })()`)
    await run(owner, `(async () => {
      const sp = await import('/src/sync/staffProvisioning.ts')
      const { synchronizeVault } = await import('/src/sync/vaultSync.ts')
      const { currentInvite: active, pass, key } = window.__kv
      const sync = await synchronizeVault(window.__kv.session)
      if (sync.state !== 'synced') throw new Error(sync.label)
      const { session } = sync
      window.__kv.session = session
      const prepared = await sp.prepareOwnerStaffProvisioning(session, active)
      await sp.approveStaffProvisioning(prepared, session, active, true, pass, key)
    })()`)
    await run(page, `(async () => {
      const sp = await import('/src/sync/staffProvisioning.ts')
      const { generateKeyFile } = await import('/src/core/key-file.ts')
      const pass = crypto.randomUUID(), key = await generateKeyFile()
      const received = await sp.receiveStaffProvisioning(window.__kv.pending)
      window.__kv.awaiting = await sp.returnStaffWrappedProvisioning(received, pass, key, true)
      Object.assign(window.__kv, { pass, key })
    })()`)
    await run(owner, `(async () => {
      const sp = await import('/src/sync/staffProvisioning.ts')
      await sp.finalizeStaffProvisioning(window.__kv.session, window.__kv.currentInvite.invitationId)
    })()`)
    await run(page, `(async () => {
      const sp = await import('/src/sync/staffProvisioning.ts')
      const { clearVaultSession } = await import('/src/storage/vaultPersistence.ts')
      const result = await sp.activateStaffProvisioning(window.__kv.awaiting, window.__kv.pass, window.__kv.key)
      clearVaultSession(result.session)
    })()`)
    await unlockAndRegister(page, origin, deviceId)
    return { page, userId: invite.invitation.userId }
  }
  const successor = await inviteStaff(successorPort, 'successor')
  const laterSuccessor = await inviteStaff(laterSuccessorPort, 'next-owner')
  const offline = await inviteStaff(offlinePort, 'offline-staff')
  const transferRegistry = await run(owner, registryOnOwner)
  // The initial Owner is marked as a desktop device by the bootstrap schema.
  await run(owner, `(async () => {
    const { VaultSignerHolder } = await import('/src/core/deviceIdentity.ts')
    const { prepareDeviceSigner } = await import('/src/core/deviceSigningKey.ts')
    const { indexedDbDeviceLocalStore } = await import('/src/storage/deviceLocalStore.ts')
    const { ensureSigningState } = await import('/src/sync/signingState.ts')
    const { registerVaultRecipientKey } = await import('/src/sync/vaultRecipientKeyRegistration.ts')
    const session = window.__kv.session
    const holder = new VaultSignerHolder()
    try {
      const signer = await prepareDeviceSigner(holder, indexedDbDeviceLocalStore, session.personal.dek,
        ${JSON.stringify(setupPackage.bootstrap.ownerDeviceId)})
      await ensureSigningState(session, signer)
      await registerVaultRecipientKey(session, signer, AbortSignal.timeout(15_000))
    } finally { holder.clear() }
  })()`)

  const localSession = `(await (await import('/src/storage/vaultPersistence.ts')).unlockLocalVault(window.__kv.pass, window.__kv.key)).session`
  const transferOwnership = async (current, next, compete = false) => {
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
    assert.equal(await submit(false), digest, '応答が失われた場合に同じ候補を再送できません')
    if (compete) {
      // Publish a valid newer trust registry before finalization so the whole write must roll back.
      await run(current, `(async () => {
        const api = await import('/src/sync/useOnlySync.ts')
        const persistence = await import('/src/storage/vaultPersistence.ts')
        const trust = await import('/src/core/useOnlyTrustRegistry.ts')
        const { session, pass, key } = window.__kv
        const management = await persistence.unlockLocalManagementKey(pass, key)
        try {
          const sealed = await api.readOwnerUseOnlyTrustRegistry(session)
          const { registry } = await trust.openUseOnlyTrustRegistry(session.identity.organizationId, management, sealed)
          const next = await trust.sealUseOnlyTrustRegistry(session.identity.organizationId, management,
            { ...registry, revision: registry.revision + 1 })
          await api.writeOwnerUseOnlyTrustRegistry(session, next, registry.revision)
        } finally { management.fill(0) }
      })()`)
      assert.equal(await finalize(), 409, '信頼記録の版が動いた後に候補が確定されました')
      assert.notEqual(await submit(true), digest, '競合後の候補を作り直せません')
    }
    assert.equal(await finalize(), 'completed', 'PHP で移譲を一括確定できません')
    assert.equal(await run(current, `(async () => {
      const api = await import('/src/sync/useOnlySync.ts')
      return await api.readOwnerUseOnlyTrustRegistry(window.__kv.session).then(() => 200, error => error.status)
    })()`), 401, '移譲前の管理者端末がまだ有効です')
  }
  const receiveRotation = (page, historyLength) => run(page, `(async () => {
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
    if (window.__kv.awaitingOwner) {
      const flow = await import('/src/sync/ownerTransfer.ts')
      await flow.activateTransferredOwnership(window.__kv.awaitingOwner, session)
    }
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

  await transferOwnership(owner, successor, true)
  assert.deepEqual(await receiveRotation(successor.page, 1), { role: 'owner', ownerId: successor.userId, pinned: successor.userId })
  assert.deepEqual(await run(successor.page, registryOnOwner), { ...transferRegistry, revision: transferRegistry.revision + 2 })
  assert.deepEqual(await receiveRotation(laterSuccessor.page, 1), { role: 'member', ownerId: successor.userId, pinned: successor.userId })
  await transferOwnership(successor.page, laterSuccessor)
  assert.deepEqual(await receiveRotation(laterSuccessor.page, 2),
    { role: 'owner', ownerId: laterSuccessor.userId, pinned: laterSuccessor.userId })
  assert.deepEqual(await run(laterSuccessor.page, registryOnOwner), { ...transferRegistry, revision: transferRegistry.revision + 3 })
  assert.deepEqual(await receiveRotation(offline.page, 2),
    { role: 'member', ownerId: laterSuccessor.userId, pinned: laterSuccessor.userId })
})
