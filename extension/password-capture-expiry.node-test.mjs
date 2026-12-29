import assert from 'node:assert/strict'
import test from 'node:test'
import { button, checkLocalExtension, click, openExtensionDialog, vaultContents, waitFor } from '../test/password-capture-pwa.environment.mjs'
import { captureTestSite } from './e2e/capture-test-site.mjs'
import { evaluate } from './e2e/harness.mjs'
import { extensionWithTestHostAccess, startCaptureAcceptance } from '../test/password-capture-pwa.https.mjs'

test('a real locked PWA removes its active browser-capture session', { timeout: 300_000 }, async t => {
  const { options, page } = await checkLocalExtension(t)
  const active = await evaluate(options, `chrome.storage.session.get(['unlockedVaultSession','passwordCaptureSession']).then(state => ({
    unlocked:state.unlockedVaultSession?.expiresAt > Date.now(),
    captureSession:typeof state.passwordCaptureSession?.id === 'string'
  }))`)
  assert.deepEqual(active, { unlocked: true, captureSession: true })

  await click(page, button('ロック'), '金庫をロック')
  await waitFor(page, "Boolean(document.querySelector('.unlock-card')) && !document.querySelector('.topbar')", 'ロック済み画面')
  await waitFor(options, `chrome.storage.session.get(['unlockedVaultSession','passwordCaptureSession','passwordCaptureQueue','passwordCaptureLockedQueue']).then(state =>
    !state.unlockedVaultSession && !state.passwordCaptureSession &&
    (state.passwordCaptureQueue ?? []).length === 0 && (state.passwordCaptureLockedQueue ?? []).length === 0)`,
  '実拡張の解錠・保存候補セッション消去')
  const status = await evaluate(options, `new Promise(resolve => chrome.runtime.sendMessage({type:'KV_STATUS'}, resolve))`)
  assert.equal(status.unlocked, false)
  assert.equal(status.expiresAt, null)
})

test('a lock pressed before the vault is sent again is not undone by that send', { timeout: 300_000 }, async t => {
  const { options, page } = await checkLocalExtension(t, { connect: openExtensionDialog })
  // Connecting sends the vault, and the screen that shows it connected sends it once more after it is painted.
  // The lock is pressed in between: a mutation callback runs after the paint's DOM change and before that send.
  await evaluate(page, `(() => {
    new MutationObserver((_, observer) => {
      if (!document.querySelector('.extension-dialog .form-success')) return
      observer.disconnect()
      const lock = ${button('ロック')}
      lock.click()
    }).observe(document.body, { childList: true, subtree: true })
  })()`)
  await click(page, button('接続する'), '拡張への接続')
  await waitFor(page, "Boolean(document.querySelector('.unlock-card')) && !document.querySelector('.topbar')", 'ロック済み画面')
  // A send that follows the lock reaches the extension within milliseconds.
  await new Promise(resolve => setTimeout(resolve, 1_000))
  assert.equal(await evaluate(options, "chrome.storage.session.get('unlockedVaultSession').then(s => s.unlockedVaultSession?.credentials.length ?? null)"), null)
  const status = await evaluate(options, `new Promise(resolve => chrome.runtime.sendMessage({type:'KV_STATUS'}, resolve))`)
  assert.equal(status.unlocked, false)
})

test('a real HTTPS form candidate is acknowledged only after the user discards it', { timeout: 300_000 }, async t => {
  const tls = await captureTestSite()
  if (tls.protocol !== 'https') {
    t.skip('試験用Chrome/Edgeが信頼する証明書と鍵を KV_E2E_TLS_CERT と KV_E2E_TLS_KEY に設定してください。')
    return
  }
  // A popup opened over CDP gets no activeTab, so load the copy that already holds access to the test host (as the
  // PWA capture tests do). Until 12-04 this test skipped without a certificate and never ran this far.
  const run = await startCaptureAcceptance(t, tls, { extensionPath: await extensionWithTestHostAccess(t, tls) })
  await run.connectVault()
  await run.setSiteConsent(true)
  // Compare the items, not the personal revision: the activity log write after connecting moves it (12-04 11:4x).
  const before = vaultContents(await run.disk())

  await run.submitAndReview('discard')
  await run.expectPending(1)
  assert.deepEqual(vaultContents(await run.disk()), before, '確認画面を表示しただけで金庫が変化しました')
  await run.discard()
  await run.expectPending(0)
  assert.deepEqual(vaultContents(await run.disk()), before, '破棄した候補が金庫に保存されました')
})