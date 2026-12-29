import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import test from 'node:test'
import { attach, evaluate, launchChromium, openTarget, retry } from './harness.mjs'

// PR4: when an administrator's policy fixes the browser's own password saving, Key Vault's options must say
// that it cannot change the setting and must offer neither "stop" nor "release". The same browser without the
// policy is the control: there the stop button must be offered, or this test could not tell the two apart.
//
// The policy is a real Windows policy value. It is written under the "Chrome for Testing" brand only, which
// Chrome for Testing (for example Playwright's chromium download) reads and Google Chrome (Google\Chrome) and
// Microsoft Edge (Microsoft\Edge) do not, so the person's everyday browsers are untouched. The brand's key was
// read out of chrome.dll; an open-source "Chromium" key is ignored by Chrome for Testing. The test refuses to
// run when the value already exists, and removes it again when it finishes.
const execFileAsync = promisify(execFile)
const POLICY_KEY = 'HKCU\\Software\\Policies\\Google\\Chrome for Testing'
const POLICY_VALUE = 'PasswordManagerEnabled'
const executable = process.env.KV_E2E_POLICY_BROWSER?.trim()

async function policyValueExists() {
  try {
    await execFileAsync('reg.exe', ['query', POLICY_KEY, '/v', POLICY_VALUE], { windowsHide: true })
    return true
  } catch { return false }
}

/**
 * A standard user cannot write under Software\Policies (Windows keeps policy out of the user's own hands),
 * so reg.exe runs elevated. Each call shows one UAC prompt that a person answers.
 */
async function elevatedReg(args) {
  // Start-Process joins its arguments with spaces, so an argument with a space (the brand) is wrapped in quotes.
  const line = args.map(arg => /\s/u.test(arg) ? `"${arg}"` : arg).join(' ').replaceAll("'", "''")
  await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
    `$p = Start-Process reg.exe -ArgumentList '${line}' -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode`], { windowsHide: true })
}

async function productName(path) {
  const script = `(Get-Item -LiteralPath '${path.replaceAll("'", "''")}').VersionInfo.ProductName`
  return (await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true })).stdout.trim()
}

const skip = process.platform !== 'win32' ? 'Windows のポリシーの置き場で確かめる試験'
  : process.env.KV_E2E_POLICY_LOCK !== '1' ? 'KV_E2E_POLICY_LOCK=1 のときだけ、利用者のポリシーの置き場へ書く'
  : !executable ? 'KV_E2E_POLICY_BROWSER に Chrome for Testing（Playwright の chromium など）の chrome.exe を指す'
  : false

test('管理ポリシーが保存案内を固定すると、設定画面は変えられないと言い、止める・戻すを出さない', { skip }, async t => {
  assert.equal(await productName(executable), 'Google Chrome for Testing', 'この置き場を読むのは Chrome for Testing だけ。別のブラウザーではポリシーが効かず、試験が何も見分けられない')
  assert.equal(await policyValueExists(), false, `${POLICY_KEY}\\${POLICY_VALUE} が既に在る。人が入れた値を上書きしない`)
  const cleanup = []
  t.after(async () => { for (const finish of cleanup.reverse()) await finish() })

  // Chrome's own permission dialog cannot be answered by the test, so this copy of the extension already
  // holds the optional "privacy" permission, as in password-saving-prompt.mjs.
  const extensionPath = await mkdtemp(join(tmpdir(), 'kv-pr4-policy-unpacked-'))
  cleanup.push(() => rm(extensionPath, { recursive: true, force: true }))
  await cp(fileURLToPath(new URL('../', import.meta.url)), extensionPath, { recursive: true })
  const manifestFile = join(extensionPath, 'manifest.json'), manifest = JSON.parse(await readFile(manifestFile, 'utf8'))
  manifest.optional_permissions = (manifest.optional_permissions ?? []).filter(permission => permission !== 'privacy')
  manifest.permissions = [...new Set([...(manifest.permissions ?? []), 'privacy'])]
  await writeFile(manifestFile, JSON.stringify(manifest))

  async function optionsState() {
    const clients = []
    const browser = await launchChromium({ profilePrefix: 'kv-pr4-policy-profile-', clients, headless: true, executable, extensionPath })
    try {
      const options = await attach(await openTarget(browser.debugPort, `chrome-extension://${browser.extensionId}/options.html`), clients)
      const read = () => evaluate(options, `(() => ({
        status: document.querySelector('#password-saving-status')?.textContent ?? '',
        stop: document.querySelector('#stop-password-saving')?.disabled === false,
        release: document.querySelector('#release-password-saving')?.disabled === false,
      }))()`)
      await retry(async () => (await read()).status.includes('保存案内は'), 'Options did not report the browser save prompt state')
      return await read()
    } finally {
      for (const client of clients) client.close()
      await browser.shutdown()
    }
  }

  const control = await optionsState()
  assert.ok(control.status.includes('ブラウザの保存案内は有効です'), `対照の回の表示: ${control.status}`)
  assert.equal(control.stop, true, 'ポリシーが無ければ、止めるボタンを出すはず（出なければこの試験は何も見分けられない）')

  const keyExisted = await execFileAsync('reg.exe', ['query', POLICY_KEY], { windowsHide: true }).then(() => true, () => false)
  await elevatedReg(['add', POLICY_KEY, '/v', POLICY_VALUE, '/t', 'REG_DWORD', '/d', '0', '/f'])
  // Put things back as they were: only the value when the key was already there, the key the test made otherwise.
  cleanup.push(async () => {
    await elevatedReg(keyExisted ? ['delete', POLICY_KEY, '/v', POLICY_VALUE, '/f'] : ['delete', POLICY_KEY, '/f']).catch(() => undefined)
    assert.equal(await policyValueExists(), false, `${POLICY_KEY}\\${POLICY_VALUE} を消せなかった。手で消すこと`)
  })
  assert.equal(await policyValueExists(), true, 'ポリシーの値が入らなかった（UAC を断ったか）')
  const locked = await optionsState()
  t.diagnostic(`対照: ${control.status} / ポリシーあり: ${locked.status}`)
  assert.ok(locked.status.includes('この拡張では設定を変更できません。保存案内は無効です。管理ポリシーを確認してください。'), `ポリシーの回の表示: ${locked.status}`)
  assert.deepEqual({ stop: locked.stop, release: locked.release }, { stop: false, release: false })
})
