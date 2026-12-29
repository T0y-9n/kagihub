import assert from 'node:assert/strict'
import test from 'node:test'

process.env.KV_E2E_TARGET_TIMEOUT_MS ??= '120000'

// What the vault holds, without the personal revision: the app also writes its activity log into the
// personal document shortly after an unlock or another noted action, which moves that revision.
const contents = disk => ({ items: disk.items, shared: disk.shared, atOrigin: disk.atOrigin, matchesSavedLogin: disk.matchesSavedLogin })

test('localhostの実PWAで手動登録し、二つの鍵で再解錠して保存内容を照合する', { timeout: 300_000 }, async t => {
  const { startLocalVault } = await import('./password-capture-pwa.environment.mjs')
  const vault = await startLocalVault(t)
  const before = await vault.disk()
  await vault.manualSave()
  await vault.lockAndUnlock()
  const after = await vault.disk()
  assert.equal(after.personalItems, before.personalItems + 1)
  assert.equal(after.shared, before.shared)
  assert.equal(after.atOrigin, 1)
  assert.equal(after.matchesSavedLogin, true)
})

test('対象Spaceだけを更新し、IndexedDB取引中の失効で保存を取り消す', { timeout: 300_000 }, async t => {
  const { startLocalVault } = await import('./password-capture-pwa.environment.mjs')
  const vault = await startLocalVault(t)
  const saved = await vault.saveGeneratedPersonalEntry()
  assert.equal(saved.after.personal, saved.before.personal + 1)
  assert.equal(saved.after.shared, saved.before.shared)
  assert.equal(saved.verifiedAfterReunlock, true, '再解錠した実データに保存項目がありません')

  const committed = await vault.abortAfterGeneratedPersonalEntry()
  assert.equal(committed.outcome, 'resolved')
  assert.equal(committed.abortAfterCommit, true)
  assert.equal(committed.verifiedAfterReunlock, true, '確定後の中断で保存済み項目が失われました')

  const aborted = await vault.abortGeneratedPersonalEntry()
  assert.equal(aborted.injected, true, '実IndexedDBの確定取引で中断を発火できませんでした')
  assert.equal(aborted.outcome, 'AbortError')
  assert.equal(aborted.after.personal, aborted.before.personal)
  assert.equal(aborted.after.shared, aborted.before.shared)
  assert.equal(aborted.present, false)
})

test('許可したHTTPSフォームの送信を実PWAで確認し、承認した1件だけが再解錠後も残る', { timeout: process.env.KV_E2E_INTERACTIVE === '1' ? 600_000 : 240_000 }, async t => {
  const { captureTestSite } = await import('../extension/e2e/capture-test-site.mjs')
  const tls = await captureTestSite()
  if (tls.protocol !== 'https') {
    t.skip('ChromeまたはEdgeが信頼する試験サイトの証明書と秘密鍵を KV_E2E_TLS_CERT と KV_E2E_TLS_KEY に設定してください。')
    return
  }
  const { startCaptureAcceptance, extensionWithTestHostAccess } = await import('./password-capture-pwa.https.mjs')
  const run = await startCaptureAcceptance(t, tls, process.env.KV_E2E_INTERACTIVE === '1' ? {} : { extensionPath: await extensionWithTestHostAccess(t, tls) })
  if (!run) return

  await run.connectVault()
  await run.setSiteConsent(true)
  const original = await run.disk()
  assert.equal(original.atOrigin, 0)

  await run.submitAndReview('discard')
  assert.deepEqual(contents(await run.disk()), contents(original), '候補を表示しただけで金庫が更新されました')
  await run.discard()
  await run.expectPending(0)
  assert.deepEqual(contents(await run.disk()), contents(original), '破棄した候補で金庫が更新されました')

  await run.submitAndReview('revoke')
  await run.chooseDestination()
  await run.setSiteConsent(false)
  await run.expectRevokedSaveRejected()
  await run.expectPending(0)
  assert.deepEqual(contents(await run.disk()), contents(original), '許可取消後に金庫が更新されました')

  await run.setSiteConsent(true)
  await run.submitAndReview('save')
  await run.chooseDestination()
  await run.save()
  await run.expectPending(0)
  await run.lockAndUnlock()
  const persisted = await run.disk()
  assert.equal(persisted.shared, original.shared)
  assert.equal(persisted.personalItems, original.personalItems + 1)
  assert.equal(persisted.atOrigin, 1)
  assert.equal(persisted.matchesSavedLogin, true, '再解錠した金庫の項目と、承認したフォームの入力が一致しません')
})

// PR4 acceptance 4 and 5: while the user is choosing where to save, another client of the same vault
// writes first. Saving must not overwrite that write; the candidate stays, the user is told, and a fresh
// review saves it on top of the other client's entry.
test('保存確認の間に別のクライアントが金庫を更新すると、上書きせず候補を残し、選び直して保存できる', { timeout: 240_000 }, async t => {
  const { captureTestSite } = await import('../extension/e2e/capture-test-site.mjs')
  const tls = await captureTestSite()
  if (tls.protocol !== 'https') {
    t.skip('ChromeまたはEdgeが信頼する試験サイトの証明書と秘密鍵を KV_E2E_TLS_CERT と KV_E2E_TLS_KEY に設定してください。')
    return
  }
  const { startCaptureAcceptance, extensionWithTestHostAccess } = await import('./password-capture-pwa.https.mjs')
  const { button, click, waitFor } = await import('./password-capture-pwa.environment.mjs')
  const { evaluate } = await import('../extension/e2e/harness.mjs')
  const run = await startCaptureAcceptance(t, tls, { extensionPath: await extensionWithTestHostAccess(t, tls) })
  if (!run) return

  await run.connectVault()
  await run.setSiteConsent(true)
  const original = await run.disk()
  await run.submitAndReview('save')
  await run.chooseDestination()

  const other = await run.saveGeneratedPersonalEntry()
  assert.equal(other.after.personal, other.before.personal + 1, '別のクライアントの書き込みが金庫に入りませんでした')

  await click(run.page, button('この場所に保存', "document.querySelector('[aria-labelledby=capture-review-heading]')"), '古い版のままの保存確定')
  await waitFor(run.page, "document.querySelector('.notice-toast')?.textContent === '別の操作で金庫が更新されました。最新の項目から保存先を選び直してください。'",
    '競合で保存しなかったことの案内')
  await run.expectPending(1)
  const afterConflict = await run.disk()
  assert.equal(afterConflict.personalItems, original.personalItems + 1, '競合した保存が別のクライアントの書き込みを上書きしたか、二重に書きました')
  assert.equal(afterConflict.atOrigin, 0, '競合した候補が金庫に書かれました')
  assert.equal(await evaluate(run.page, "Boolean(document.querySelector('.notice-toast')?.textContent.includes('端末内の金庫に保存しました'))"), false)

  await run.reviewFirst('save', 1)
  await run.chooseDestination()
  await run.save()
  await run.expectPending(0)
  await run.lockAndUnlock()
  const persisted = await run.disk()
  assert.equal(persisted.personalItems, original.personalItems + 2, '別のクライアントの項目と選び直した候補の両方が残っていません')
  assert.equal(persisted.atOrigin, 1)
  assert.equal(persisted.matchesSavedLogin, true, '選び直して保存した項目がフォームの入力と一致しません')
})

test('localhostの実PWAが解錠期限切れ後に候補鍵を自動再登録しない', { timeout: 300_000 }, async t => {
  const { checkLocalExtension, waitFor, button, click, fill } = await import('./password-capture-pwa.environment.mjs')
  const { evaluate, retry } = await import('../extension/e2e/harness.mjs')
  const { options, page, extensionId } = await checkLocalExtension(t)
  const originalId = await evaluate(options, "chrome.storage.session.get('passwordCaptureSession').then(s => s.passwordCaptureSession?.id)")
  assert.equal(typeof originalId, 'string')
  const expired = await evaluate(options, `(async () => {
    const { unlockedVaultSession } = await chrome.storage.session.get('unlockedVaultSession')
    if (!unlockedVaultSession || unlockedVaultSession.expiresAt <= Date.now()) return false
    globalThis.generatedUnlockedSession = unlockedVaultSession
    globalThis.expiredAt = Date.now() - 1
    await chrome.storage.session.set({unlockedVaultSession:{...unlockedVaultSession, expiresAt:globalThis.expiredAt}})
    return true
  })()`)
  assert.equal(expired, true)
  // The expired session must go and take the capture key with it. While the PWA stays unlocked it also
  // re-sends a fresh fill session (every 10 minutes and whenever its list changes), so a new
  // unlockedVaultSession may already be there; what must never come back without the person is the capture key.
  await waitFor(options, `chrome.storage.session.get(['unlockedVaultSession','passwordCaptureSession']).then(s =>
    !s.passwordCaptureSession && (!s.unlockedVaultSession || s.unlockedVaultSession.expiresAt !== globalThis.expiredAt))`, '拡張の解錠期限切れ後に候補鍵が消えること')
  await evaluate(options, `chrome.storage.session.set({unlockedVaultSession:{...globalThis.generatedUnlockedSession, expiresAt:Date.now()+300000}})`)
  await new Promise(resolve => setTimeout(resolve, 7000))
  const recaptured = await evaluate(options, "chrome.storage.session.get('passwordCaptureSession').then(s => Boolean(s.passwordCaptureSession))")
  assert.equal(recaptured, false, '期限切れ通知後、再解錠なしで候補鍵が自動登録されました')

  await waitFor(page, "[...document.querySelectorAll('button')].some(button => button.textContent.includes('再接続'))",
    '候補がない状態でも、期限切れと再接続方法が表示されること')

  await click(page, button('接続切れ・再接続'), '失効案内から拡張の再接続画面')
  await waitFor(page, "Boolean(document.querySelector('.extension-dialog'))", '再接続画面')
  await fill(page, '.extension-dialog input', extensionId)
  await click(page, button('接続する'), '利用者が選んだ拡張の再同期')
  await waitFor(page, "Boolean(document.querySelector('.extension-dialog .form-success'))", '明示的な拡張再同期')
  await click(page, button('閉じる', "document.querySelector('.extension-dialog')"), '再接続画面を閉じる')
  await waitFor(page, "![...document.querySelectorAll('button')].some(button => button.textContent.includes('再接続'))",
    '再接続成功後に期限切れ案内が消えること')
  await retry(() => evaluate(options, "chrome.storage.session.get('passwordCaptureSession').then(s => s.passwordCaptureSession?.expiresAt > Date.now())"),
    '明示的な再同期後の候補鍵登録', 8_000)
  const resumedId = await evaluate(options, "chrome.storage.session.get('passwordCaptureSession').then(s => s.passwordCaptureSession.id)")
  assert.notEqual(resumedId, originalId)
})
