import assert from 'node:assert/strict'
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { attach, evaluate, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'
import { captureTestBrowser } from '../extension/e2e/capture-test-site.mjs'

process.env.KV_E2E_TARGET_TIMEOUT_MS ??= '60000'

// PR4 acceptance 6 in a real Chrome or Edge profile. The privacy permission is optional and asked for on the
// first press; a permission window cannot be answered over CDP, so the run gives the permission to a copy of
// the extension up front. Everything after that (what the options page shows, what it sets and clears) is the
// shipped code against the browser's own setting.
async function extensionWithPrivacy(t) {
  const path = await mkdtemp(join(tmpdir(), 'kv-pr4-saving-'))
  t.after(() => rm(path, { recursive: true, force: true }))
  await cp(fileURLToPath(new URL('../extension/', import.meta.url)), path, { recursive: true })
  const file = join(path, 'manifest.json'), manifest = JSON.parse(await readFile(file, 'utf8'))
  manifest.permissions.push('privacy')
  await writeFile(file, JSON.stringify(manifest))
  return path
}

// Another extension that turns the browser's own save prompt off as soon as it starts.
async function otherSavingExtension(t) {
  const path = await mkdtemp(join(tmpdir(), 'kv-pr4-other-'))
  t.after(() => rm(path, { recursive: true, force: true }))
  await writeFile(join(path, 'manifest.json'), JSON.stringify({ manifest_version: 3, name: '試験用の別の拡張', version: '1.0',
    permissions: ['privacy'], background: { service_worker: 'worker.js' } }))
  await writeFile(join(path, 'worker.js'), 'chrome.privacy.services.passwordSavingEnabled.set({ value: false })\n')
  return path
}

async function openOptions(t, extensionPath, preferences, alongside) {
  const clients = []
  const browser = await launchChromium({ executable: captureTestBrowser(), clients, headless: true,
    profilePrefix: 'kv-pr4-saving-profile-', extensionPath, preferences, alongside })
  t.after(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  const options = await attach(await openTarget(browser.debugPort, `chrome-extension://${browser.extensionId}/options.html`), clients)
  return { options }
}

const status = "document.querySelector('#password-saving-status').textContent"
const waitStatus = (page, text, label) => retry(async () => (await evaluate(page, status)) === text, label)
  .catch(async error => { throw new Error(`${error.message}: ${await evaluate(page, status)}`) })
const disabled = (page, id) => evaluate(page, `document.querySelector('#${id}').disabled`)
const setting = page => evaluate(page, 'chrome.privacy.services.passwordSavingEnabled.get({})')
async function press(page, id) {
  const result = await page.send('Runtime.evaluate', { expression: `document.querySelector('#${id}').click()`, userGesture: true })
  if (result.exceptionDetails) throw new Error(`#${id} を押せませんでした`)
}

test('保存案内を止めると鍵ハブが管理していると示し、解除するとブラウザの設定に戻る', { timeout: 180_000 }, async t => {
  const { options } = await openOptions(t, await extensionWithPrivacy(t))
  await waitStatus(options, 'ブラウザの保存案内は有効です。', '止める前の表示')
  assert.equal(await disabled(options, 'stop-password-saving'), false)
  assert.equal(await disabled(options, 'release-password-saving'), true, '鍵ハブが設定していないのに解除できます')

  await press(options, 'stop-password-saving')
  await waitStatus(options, '鍵ハブが設定を管理しています。保存案内は無効です。', '止めた後の表示')
  assert.deepEqual(await setting(options), { levelOfControl: 'controlled_by_this_extension', value: false })
  assert.equal(await disabled(options, 'stop-password-saving'), true, '止めた後にもう一度止められます')
  assert.equal(await disabled(options, 'release-password-saving'), false)

  await press(options, 'release-password-saving')
  await waitStatus(options, 'ブラウザの保存案内は有効です。', '解除した後の表示')
  assert.deepEqual(await setting(options), { levelOfControl: 'controllable_by_this_extension', value: true })
  assert.equal(await disabled(options, 'release-password-saving'), true)
})

test('ほかの拡張が保存案内を管理しているときは、止めた・解除できたと見せず、ボタンも押せない', { timeout: 180_000 }, async t => {
  const { options } = await openOptions(t, await extensionWithPrivacy(t), undefined, [await otherSavingExtension(t)])
  await waitStatus(options, 'ほかの拡張が設定を管理しています。保存案内は無効です。', 'ほかの拡張が管理していることの表示')
  assert.equal(await disabled(options, 'stop-password-saving'), true)
  assert.equal(await disabled(options, 'release-password-saving'), true)
  assert.equal((await setting(options)).levelOfControl, 'controlled_by_other_extensions')
})

test('利用者がブラウザで既に保存案内を切っているときは、無効と示すだけで止める・解除を出さず、設定を握らない', { timeout: 180_000 }, async t => {
  // credentials_enable_service is the browser's own "offer to save passwords" setting, turned off by the user.
  const { options } = await openOptions(t, await extensionWithPrivacy(t), { credentials_enable_service: false })
  await waitStatus(options, 'ブラウザの保存案内は無効です。', '既に無効なときの表示')
  assert.equal(await disabled(options, 'stop-password-saving'), true, '既に無効なのに止めるを押せます')
  assert.equal(await disabled(options, 'release-password-saving'), true, '鍵ハブが設定していないのに解除できます')
  assert.deepEqual(await setting(options), { levelOfControl: 'controllable_by_this_extension', value: false })
})
