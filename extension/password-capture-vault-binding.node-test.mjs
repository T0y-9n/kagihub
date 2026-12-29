import assert from 'node:assert/strict'
import test from 'node:test'
import { evaluate } from './e2e/harness.mjs'
import { vaultContents } from '../test/password-capture-pwa.environment.mjs'
import { startLockedCapture } from '../test/password-capture-pwa.https.mjs'

test('施錠中に送信したログイン候補は別の金庫へ接続しても表示・保存されない', { timeout: 420_000 }, async t => {
  const scenario = await startLockedCapture(t, { secondVault:true })
  if (!scenario) return
  const { run, lockedId } = scenario
  const binding = () => evaluate(run.options, "chrome.storage.local.get('passwordCaptureVaultBinding').then(s => s.passwordCaptureVaultBinding)")
  const oldBinding = await binding()
  assert.match(oldBinding, /^[A-Za-z0-9_-]{43}$/u)
  const before = await run.otherVault.disk()
  const expiresAt = await evaluate(run.options, `chrome.storage.session.get(['passwordCaptureSession','passwordCaptureLockedQueue']).then(s => {
    const rows = s.passwordCaptureLockedQueue ?? []
    return !s.passwordCaptureSession && rows.length === 1 && rows[0].id === ${JSON.stringify(lockedId)} &&
      rows[0].vaultBinding === ${JSON.stringify(oldBinding)} && rows[0].expiresAt
  })`)
  assert.ok(expiresAt > Date.now(), '切り替える直前に元の金庫の候補が有効ではありません')
  await run.connectOtherVault()
  const nextBinding = await binding()
  assert.match(nextBinding, /^[A-Za-z0-9_-]{43}$/u)
  assert.notEqual(nextBinding, oldBinding)
  // Since #301 (11-27) the candidate stays in the locked queue, still bound to the vault it was
  // submitted for, so that vault can show it after its next unlock. It must not move to the new
  // vault's session queue. Until #639 this test skipped without a certificate and still expected
  // the candidate to be dropped.
  const sessionId = await evaluate(run.options, `chrome.storage.session.get(['passwordCaptureSession','passwordCaptureLockedQueue','passwordCaptureQueue']).then(s => {
    const locked = s.passwordCaptureLockedQueue ?? []
    return locked.length === 1 && locked[0].id === ${JSON.stringify(lockedId)} && locked[0].vaultBinding === ${JSON.stringify(oldBinding)} &&
      !(s.passwordCaptureQueue?.length) &&
      s.passwordCaptureSession?.ownerOrigin === ${JSON.stringify(run.otherVault.appOrigin)} &&
      s.passwordCaptureSession?.vaultBinding === ${JSON.stringify(nextBinding)} && s.passwordCaptureSession.id
  })`)
  assert.equal(typeof sessionId, 'string', '新しい金庫の所有権と、元の金庫に結んだままの候補を確認できません')
  const count = await evaluate(run.otherVault.page, `(async () => {
    const api = await import('/src/integrations/browserExtension.ts')
    return (await api.listPasswordCaptureNotices(${JSON.stringify(run.extensionId)}, ${JSON.stringify(sessionId)})).length
  })()`)
  assert.equal(count, 0)
  await run.otherVault.lockAndUnlock()
  // The unlock writes the activity log about 1.5 s later and moves the personal revision; compare the items.
  assert.deepEqual(vaultContents(await run.otherVault.disk()), vaultContents(before))
})
