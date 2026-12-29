import assert from 'node:assert/strict'
import test from 'node:test'
import { evaluate } from './e2e/harness.mjs'
import { button, checkLocalExtension, click, waitFor } from '../test/password-capture-pwa.environment.mjs'
import { startLockedCapture } from '../test/password-capture-pwa.https.mjs'

test('所有元では古い接続、別タブでは使用中として実PWAが区別する', { timeout: 300_000 }, async t => {
  const { options, page, extensionId, openSibling } = await checkLocalExtension(t)
  const sibling = await openSibling()
  await waitFor(sibling, "Boolean(document.querySelector('.unlock-card'))", '同じ金庫の別タブ')
  const sessionId = await evaluate(options, "chrome.storage.session.get('passwordCaptureSession').then(s => s.passwordCaptureSession.id)")
  const binding = await evaluate(options, "chrome.storage.local.get('passwordCaptureVaultBinding').then(s => s.passwordCaptureVaultBinding)")
  const check = (tab, operation) => evaluate(tab, `(async () => {
    const api = await import('/src/integrations/browserExtension.ts')
    const extensionId = ${JSON.stringify(extensionId)}
    try {
      ${operation}
      return 'accepted'
    } catch (error) {
      if (error instanceof api.PasswordCaptureSessionBusyError) return 'busy'
      if (error instanceof api.PasswordCaptureSessionLostError) return 'lost'
      throw error
    }
  })()`)
  assert.equal(await check(page, `await api.listPasswordCaptureNotices(extensionId, ${JSON.stringify(sessionId)})`), 'accepted')
  assert.equal(await check(page, 'await api.listPasswordCaptureNotices(extensionId, crypto.randomUUID())'), 'lost')
  assert.equal(await check(sibling, `await api.listPasswordCaptureNotices(extensionId, ${JSON.stringify(sessionId)})`), 'busy')
  const register = `const { createPasswordCaptureSession } = await import('/src/features/vault/passwordCaptureCrypto.ts')
    const key = await createPasswordCaptureSession()
    await api.registerPasswordCaptureKey(extensionId, key, ${JSON.stringify(binding)})`
  assert.equal(await check(sibling, register), 'busy')
  await click(page, button('ロック'), '所有元の金庫を施錠')
  await waitFor(options, "chrome.storage.session.get('unlockedVaultSession').then(s => !s.unlockedVaultSession)", '拡張の施錠')
  assert.equal(await check(sibling, register), 'lost')
})

test('施錠中のログインが同じ金庫で一度だけ現れ、保存の再通知で他の候補を消さない', { timeout: 420_000 }, async t => {
  const scenario = await startLockedCapture(t)
  if (!scenario) return
  const { run, lockedId } = scenario
  await run.unlock()
  const sessionId = await waitFor(run.options, `chrome.storage.session.get(['passwordCaptureSession','passwordCaptureQueue','passwordCaptureLockedQueue']).then(s =>
    !(s.passwordCaptureLockedQueue?.length) && s.passwordCaptureQueue?.length === 1 && s.passwordCaptureQueue[0].id === ${JSON.stringify(lockedId)} && s.passwordCaptureSession?.id)`, '同じ金庫への候補の引き継ぎ')
  await run.submitLogin('discard')
  await run.expectPending(2)

  const inspect = await evaluate(run.page, `(async () => {
    const api = await import('/src/integrations/browserExtension.ts')
    const extensionId = ${JSON.stringify(run.extensionId)}, sessionId = ${JSON.stringify(sessionId)}
    const raw = await chrome.runtime.sendMessage(extensionId, {type:'KV_PASSWORD_CAPTURE_LIST', sessionId})
    const notices = await api.listPasswordCaptureNotices(extensionId, sessionId)
    const onlyPublic = rows => rows.length === 2 && rows.every(row =>
      Object.keys(row).sort().join(',') === 'expiresAt,id,origin,sessionId' &&
      row.sessionId === sessionId && row.origin === ${JSON.stringify(run.origin)})
    const promoted = notices.find(item => item.id === ${JSON.stringify(lockedId)})
    const other = notices.find(item => item.id !== ${JSON.stringify(lockedId)})
    if (!promoted || !other || !onlyPublic(notices) || !raw.ok || !onlyPublic(raw.candidates)) return null
    async function refused(notice) {
      try { await api.openPasswordCapture(extensionId, notice); return false }
      catch (error) { return error.message === '候補が失効しました。' }
    }
    return { otherId:other.id, wrongId:await refused({...promoted,id:crypto.randomUUID()}),
      wrongSite:await refused({...promoted,origin:'https://unrelated.invalid'}),
      wrongExpiry:await refused({...promoted,expiresAt:promoted.expiresAt + 1}) }
  })()`)
  assert.ok(inspect, '公開一覧の項目または引き継いだ候補が一致しません')
  assert.equal(inspect.wrongId, true)
  assert.equal(inspect.wrongSite, true)
  assert.equal(inspect.wrongExpiry, true)
  await run.reviewFirst('save', 2)
  await run.chooseDestination()
  await run.save()
  await run.expectPending(1)
  const remaining = await evaluate(run.page, `(async () => {
    const api = await import('/src/integrations/browserExtension.ts')
    const extensionId = ${JSON.stringify(run.extensionId)}, sessionId = ${JSON.stringify(sessionId)}
    const ids = async () => (await api.listPasswordCaptureNotices(extensionId, sessionId)).map(row => row.id)
    const before = await ids()
    await api.acknowledgePasswordCapture(extensionId, sessionId, ${JSON.stringify(lockedId)})
    return {before, after:await ids()}
  })()`)
  assert.deepEqual(remaining, { before:[inspect.otherId], after:[inspect.otherId] })
  await run.lockAndUnlock()
  assert.equal((await run.disk()).matchesSavedLogin, true)
})
