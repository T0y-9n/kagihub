import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openActionPopup, openTarget, retry, workspaceDirectory } from '../extension/e2e/harness.mjs'
import { startLoopbackTestProxy } from '../extension/e2e/loopback-test-proxy.mjs'

test('an isolated extension retains uncommitted records and releases only the committed snapshot', async t => {
  const port = await freePort()
  const origin = 'http://127.0.0.1:' + port
  const server = await createServer({ root: workspaceDirectory, logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  await server.listen()
  t.after(() => server.close())
  const proxy = await startLoopbackTestProxy([port])
  t.after(() => proxy.close())
  const clients = []
  const browser = await launchChromium({ profilePrefix: 'kv-extension-queue-', clients, headless: true, loopbackProxy: proxy.url })
  t.after(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  const page = await attach(await openTarget(browser.debugPort, origin + '/extension/options.css'), clients)
  const ext = await attach(await openTarget(browser.debugPort, 'chrome-extension://' + browser.extensionId + '/options.html'), clients)
  await retry(() => evaluate(ext, "typeof chrome !== 'undefined' && Boolean(chrome.storage?.local)"),
    'Extension settings page did not finish loading')
  const id = JSON.stringify(browser.extensionId)
  const logCount = () => evaluate(ext, "chrome.storage.local.get('appDeliveryLogs').then(x => x.appDeliveryLogs.length)")
  await evaluate(ext, `(async () => {
    await chrome.storage.local.set({ keyVaultSettings: { appOrigin: ${JSON.stringify(origin)}, aiBrokerEnabled: false } })
    globalThis.makeLog = () => ({ id: crypto.randomUUID(), at: new Date().toISOString(), deviceId: '',
      appId: 'trial', appLabel: 'Trial', entryId: '', entryPath: '', auto: false, result: 'DENIED' })
    globalThis.logs = Array.from({ length: 50 }, makeLog)
    await chrome.storage.local.set({ appDeliveryLogs: logs })
    await chrome.storage.session.set({ appHandoffPending: [{ handoffId: 'trial', appId: 'trial', displayName: 'Trial' }] })
    return true
  })()`)

  // Refusing a handoff and saving a recording are accepted only from the toolbar popup, so the real popup asks.
  const popup = await attach(await openActionPopup(browser.worker, browser.debugPort, browser.extensionId), clients)
  await retry(() => evaluate(popup, "typeof chrome !== 'undefined' && document.readyState === 'complete'"), 'The extension popup did not load')

  await t.test('at capacity a new operation cannot displace unacknowledged history', async () => {
    const result = await evaluate(popup, "chrome.runtime.sendMessage({ type: 'KV_APP_HANDOFF_DENY', handoffId: 'trial' })")
    assert.deepEqual(result, { ok: false, error: 'EXTENSION_QUEUE_FULL' })
    assert.equal(await evaluate(ext, "chrome.storage.local.get('appDeliveryLogs').then(x => logs.every((l, i) => x.appDeliveryLogs[i]?.id === l.id))"), true)
  })

  await t.test('a full macro queue leaves both the waiting proposals and the new recording intact', async () => {
    await evaluate(ext, `(async () => {
      const proposal = {scopeUrl:'https://trial.example/login',scopeMode:'exact',sequence:'{USERNAME}{TAB}{PASSWORD}',idpOrigins:[]}
      globalThis.macroIds = Array.from({length:20}, () => crypto.randomUUID())
      await chrome.storage.local.set({macroProposals:macroIds.map(proposalId => ({...proposal,proposalId,entryId:null,title:'Trial',recordedAt:Date.now()}))})
      await chrome.storage.session.set({autoTypeRecording:{ recordId:'fresh', startedAt:Date.now(), phase:'proposed', proposal }})
    })()`)
    const result = await evaluate(popup, "chrome.runtime.sendMessage({type:'KV_RECORD_SAVE',recordId:'fresh',title:'Trial'})")
    assert.equal(result.error, 'EXTENSION_QUEUE_FULL')
    assert.equal(await evaluate(ext, "chrome.storage.local.get('macroProposals').then(x => macroIds.every((id,i) => x.macroProposals[i]?.proposalId === id))"), true)
    assert.equal(await evaluate(ext, "chrome.storage.session.get('autoTypeRecording').then(x => x.autoTypeRecording?.recordId)"), 'fresh')
  })

  await t.test('a staged rotation receipt cannot discard an outcome which arrived after the read', async () => {
    const rotationId = 'R'.repeat(43)
    await evaluate(ext, `chrome.storage.session.set({ rotationStaged:[{ handoffId:${JSON.stringify(rotationId)},
      credentialId:'trial', credentialPath:'', newPassword:crypto.randomUUID(), stagedAt:Date.now(), outcome:'promote' }] })`)
    await evaluate(page, `chrome.runtime.sendMessage(${id}, {type:'KV_ROTATION_ACK', handoffIds:[${JSON.stringify(rotationId)}],
      records:[{handoffId:${JSON.stringify(rotationId)}, outcome:null}]})`)
    assert.equal(await evaluate(ext, "chrome.storage.session.get('rotationStaged').then(x => x.rotationStaged.length)"), 1)
    await evaluate(ext, "chrome.storage.session.remove('rotationStaged')")
  })

  await t.test('a failed encrypted write and a lost acknowledgement can both be retried', async () => {
    await evaluate(ext, `(async () => {
      const proposalId = crypto.randomUUID(), entryId = 'entry-rec-' + proposalId
      await chrome.storage.local.set({ appDeliveryLogs:[logs[0]],
        macroProposals:[{proposalId,entryId:null,title:'Trial',scopeUrl:'https://trial.example/login',
          scopeMode:'exact',sequence:'{USERNAME}{TAB}{PASSWORD}',idpOrigins:[],recordedAt:Date.now()}],
        appGrantProposals:[{proposalId:crypto.randomUUID(),appId:'trial',appLabel:'Trial',entryId,purpose:'mail_account',
          binaryPath:null,binarySha256:null,createdAt:new Date().toISOString()}] })
      await chrome.storage.session.set({rotationStaged:[{handoffId:'S'.repeat(43),credentialId:entryId,credentialPath:'',
        newPassword:crypto.randomUUID(),stagedAt:Date.now(),outcome:null}]})
    })()`)
    const queues = () => evaluate(ext, `(async () => {
      const { appDeliveryLogs, macroProposals, appGrantProposals } = await chrome.storage.local.get(null)
      const { rotationStaged } = await chrome.storage.session.get('rotationStaged')
      return [appDeliveryLogs.length, macroProposals.length, appGrantProposals.length, rotationStaged.length]
    })()`)
    assert.equal(await evaluate(page, `import('/src/integrations/browserExtension.ts').then(async api => (await api.pullAppGrantRecords(${id})).logs.length)`), 1)
    assert.equal(await evaluate(page, `chrome.runtime.sendMessage(${id}, {type:'KV_APP_GRANT_RECORDS', consume:true}).then(result => result.ok)`), false)
    assert.equal(await logCount(), 1, 'reading is not a receipt')
    await evaluate(page, `(async () => {
      const vault = await import('/src/storage/vaultPersistence.ts')
      const { generateKeyFile } = await import('/src/core/key-file.ts')
      const { persistExtensionQueue } = await import('/src/integrations/extensionQueue.ts')
      const phrase = crypto.randomUUID(), key = await generateKeyFile()
      const first = await vault.createLocalVault(phrase, key)
      await vault.saveLocalVault([], first, undefined, { trial: true })
      globalThis.reopen = () => vault.unlockLocalVault(phrase, key)
      globalThis.persist = async view => persistExtensionQueue(view, 'personal', ${id})
      const { LocalVaultWriteConflict } = await import('/src/storage/encryptedVaultStore.ts')
      globalThis.conflicted = false
      try { await persist({session:first, entries:[]}) } catch (err) { conflicted = err instanceof LocalVaultWriteConflict }
      return true
    })()`)
    assert.equal(await evaluate(page, 'conflicted'), true)
    assert.deepEqual(await queues(), [1, 1, 1, 1])
    assert.equal(await evaluate(page, '(async () => { globalThis.saved = await persist(await reopen()); return Boolean(saved) })()'), true)
    assert.equal(await logCount(), 1)
    assert.equal(await evaluate(page, '(async () => { globalThis.saved = await persist(await reopen()); return (await reopen()).entries.length })()'), 1)
    await evaluate(ext, "chrome.storage.local.set({ appDeliveryLogs:[logs[0], logs[1]] })")
    await evaluate(page, 'saved.acknowledge()')
    assert.deepEqual(await queues(), [1, 0, 0, 0], 'an append during the save survives its acknowledgement')
    await evaluate(ext, "chrome.storage.local.set({ appDeliveryLogs:[logs[0], logs[1]] })")
    await evaluate(page, '(async () => { const next = await persist(await reopen()); await next.acknowledge() })()')
    assert.equal(await logCount(), 0)
    assert.deepEqual(await evaluate(page, `(async () => {
      const {readLocalAppAccess} = await import('/src/storage/vaultPersistence.ts')
      const view = await reopen()
      const access = await readLocalAppAccess(view.session)
      return [view.entries.length, access.logs.length, access.grants.length,
        view.entries[0].fields.filter(field => field.id.startsWith('rotation-pending-')).length]
    })()`), [1, 2, 1, 1])

    const oldIds = await evaluate(page, `(async () => {
      const vault = await import('/src/storage/vaultPersistence.ts')
      const current = await reopen()
      const recent = Array.from({length:500}, (_, index) => ({ id:crypto.randomUUID(), at:new Date(Date.now()-index*1000).toISOString(),
        deviceId:'', appId:'trial', appLabel:'Trial', entryId:'', entryPath:'', auto:false, result:'DENIED' }))
      await vault.saveLocalVault(current.entries, current.session, { grants:(await vault.readLocalAppAccess(current.session)).grants, logs:recent })
      return Array.from({length:50}, (_, index) => '20000000-0000-4000-8000-' + String(index).padStart(12,'0'))
    })()`)
    await evaluate(ext, `(async () => {
      globalThis.oldBatch = ${JSON.stringify(oldIds)}.map((id,index) => ({ id, at:new Date(Date.UTC(2020,0,1,index)).toISOString(),
        deviceId:'', appId:'trial', appLabel:'Trial', entryId:'', entryPath:'', auto:false, result:'DENIED' }))
      await chrome.storage.local.set({ appDeliveryLogs:oldBatch })
    })()`)
    assert.deepEqual(await evaluate(page, `(async () => {
      const view = await reopen(); const next = await persist(view)
      const savedIds = new Set(next.appAccess.logs.map(log => log.id))
      const allSaved = ${JSON.stringify(oldIds)}.every(id => savedIds.has(id))
      await next.acknowledge()
      return [allSaved, next.appAccess.logs.length]
    })()`), [true, 550], 'one old offline batch is encrypted before its receipt releases extension capacity')
    assert.equal(await logCount(), 0)
  })
})
