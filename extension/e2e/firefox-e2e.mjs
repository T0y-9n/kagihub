#!/usr/bin/env node
// Real Firefox end-to-end check of the Firefox build of the extension.
//
// Real parts only: the Firefox build from scripts/build-firefox-extension.mjs, a real Firefox (headless,
// driven by geckodriver over WebDriver) on a remote Linux machine, and the real broker daemon (broker/dist)
// on this machine. An SSH tunnel carries the broker's loopback port to the same port on the Firefox machine,
// so Firefox reaches it as http://127.0.0.1:<port> exactly as on a single PC.
//
// What it proves:
// 1. Firefox accepts the manifest as an add-on and the background module finishes initialize()
//    (the broker poll alarm exists; on Firefox initialize() used to stop at storage.session.setAccessLevel).
// 2. The extension's own security.js, running in Firefox, authenticates to the broker: a POST (which the
//    broker refuses without an Origin) creates a session, so Firefox sent its moz-extension Origin and the
//    broker accepted it on a token-signed request.
// 3. Without a native host on that machine, the bootstrap stores no token (nothing half-written).
// 4. The options page and the popup open.
//
// Needs: KV_FIREFOX_SSH_TARGET (the ssh destination of a machine with firefox and geckodriver on PATH),
// optional KV_FIREFOX_SSH_KEY (identity file). Run `npm run build --prefix broker` first.
import { spawn, execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import { createServer as createHttpsServer } from 'node:https'
import { captureTestSite } from './capture-test-site.mjs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { buildFirefoxExtension, FIREFOX_EXTENSION_ID } from '../../scripts/build-firefox-extension.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const target = process.env.KV_FIREFOX_SSH_TARGET
if (!target) throw new Error('KV_FIREFOX_SSH_TARGET (ssh destination with firefox and geckodriver) is required')
const sshBase = ['-o', 'BatchMode=yes', '-o', 'ExitOnForwardFailure=yes', ...(process.env.KV_FIREFOX_SSH_KEY ? ['-i', process.env.KV_FIREFOX_SSH_KEY] : [])]
const ADDON_UUID = '3f2a9c4e-8b1d-4e6f-9a7c-2d5b8e1f0a63'
const CHROMIUM_ORIGIN = 'chrome-extension://ldpehloghmdpjckjofcmliembdjnhmkb'

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const ssh = (command) => execFileSync('ssh', [...sshBase, target, command], { encoding: 'utf8', windowsHide: true })

async function freePort() {
  const server = createServer()
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address()
  await new Promise((resolve) => server.close(resolve))
  return port
}

async function retry(what, check, timeoutMs = 20_000) {
  const started = Date.now()
  let last
  while (Date.now() - started < timeoutMs) {
    try { const value = await check(); if (value) return value } catch (error) { last = error }
    await sleep(250)
  }
  throw new Error(`${what} did not happen in ${timeoutMs} ms${last ? `: ${last.message}` : ''}`)
}

// The probe page exists only in this test's copy of the build; the shipped build has no such page.
const PROBE_HTML = '<!doctype html><meta charset="utf-8"><title>probe</title><body><script type="module" src="e2e-probe.js"></script></body>'
const PROBE_JS = `import { authenticatedBrokerFetch } from "./security.js";
const params = new URLSearchParams(location.search);
const base = params.get("base"); const token = params.get("token");
const extensionUrl = new URL(chrome.runtime.getURL("/"));
const out = { origin: location.origin, runtimeOrigin: extensionUrl.protocol + "//" + extensionUrl.host,
  tracksVisibility: "isVisible" in IntersectionObserverEntry.prototype };
try {
  for (let i = 0; i < 40 && !out.alarm; i++) {
    out.alarm = Boolean(await chrome.alarms.get("keyVaultBrokerPoll"));
    if (!out.alarm) await new Promise((r) => setTimeout(r, 250));
  }
  const stored = (await chrome.storage.local.get("keyVaultSettings")).keyVaultSettings;
  out.storedToken = Boolean(stored && stored.integrationToken);
  const created = await authenticatedBrokerFetch(base, token, "/v1/session", { method: "POST", body: JSON.stringify({
    activeTab: { origin: "https://example.com", tabId: 1, windowId: 2, documentId: "document-1" },
    entries: [{ id: "firefox-e2e-entry", origins: ["https://example.com"] }], expiresAt: Date.now() + 60000 }) });
  out.session = created.status;
  const sessionId = (await created.json()).sessionId;
  out.pending = (await authenticatedBrokerFetch(base, token, "/v1/requests/pending?sessionId=" + encodeURIComponent(sessionId))).status;
  const wrong = "A".repeat(43) === token ? "B".repeat(43) : "A".repeat(43);
  out.wrongToken = await authenticatedBrokerFetch(base, wrong, "/v1/requests/pending?sessionId=" + encodeURIComponent(sessionId)).then((r) => r.status, (e) => String(e.message));
} catch (error) { out.error = String(error && error.message || error); }
document.body.dataset.result = JSON.stringify(out);
`

const cleanup = []
let exitCode = 1
try {
  // --- the real broker on this machine ---
  const port = await freePort()
  const tokenText = randomBytes(32).toString('base64url')
  const workspace = await mkdtemp(join(tmpdir(), 'kv-firefox-e2e-'))
  cleanup.push(() => rm(workspace, { recursive: true, force: true }))
  const broker = spawn(process.execPath, [join(here, '..', '..', 'broker', 'dist', 'daemon.js')], {
    env: { ...process.env, KV_BROKER_TOKEN: tokenText, KV_BROKER_PORT: String(port), KV_BROKER_EXTENSION_ORIGIN: CHROMIUM_ORIGIN,
      KV_BROKER_PAIRING_PATH: join(workspace, 'pairing.json'), KV_BROKER_SIGNING_STATE_PATH: join(workspace, 'signing') },
    stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true,
  })
  cleanup.push(() => broker.kill())
  await retry('broker health', async () => (await fetch(`http://127.0.0.1:${port}/v1/health`)).ok)

  // --- the Firefox build, plus the probe page for this run only ---
  const build = join(workspace, 'firefox-extension')
  await buildFirefoxExtension(build)
  const site = await captureTestSite()
  if (site.protocol !== 'https') throw new Error('The Firefox login test site requires HTTPS')
  const login = createHttpsServer(site.tls, (_request, response) => {
    response.setHeader('Content-Type', 'text/html; charset=utf-8')
    response.end('<!doctype html><title>Login</title><form><label>Account <input id="account" name="username" autocomplete="username"></label><label>Password <input name="password" type="password" autocomplete="current-password"></label><button type="submit">Sign in</button></form>')
  })
  await new Promise((resolve, reject) => login.once('error', reject).listen(0, '127.0.0.1', resolve))
  cleanup.push(() => new Promise(resolve => {
    login.close(resolve)
    login.closeAllConnections()
  }))
  const loginPort = login.address().port
  const manifestPath = join(build, 'manifest.json')
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'))
  manifest.host_permissions.push('https://' + site.host + '/*')
  await writeFile(manifestPath, JSON.stringify(manifest))
  await writeFile(join(build, 'e2e-probe.html'), PROBE_HTML)
  await writeFile(join(build, 'e2e-probe.js'), PROBE_JS)
  const remoteDir = `kv-firefox-e2e/run-${Date.now()}`
  ssh(`mkdir -p ${remoteDir}`)
  cleanup.push(() => ssh(`rm -rf ${remoteDir}`))
  execFileSync('scp', ['-o', 'BatchMode=yes', ...(process.env.KV_FIREFOX_SSH_KEY ? ['-i', process.env.KV_FIREFOX_SSH_KEY] : []),
    '-r', '-q', build, `${target}:${remoteDir}/`], { windowsHide: true })
  const remoteHome = ssh('printf %s "$HOME"')
  const remoteAddon = `${remoteHome}/${remoteDir}/firefox-extension`

  // --- geckodriver on the Firefox machine; tunnel: broker port back here, driver port out there ---
  const driverPort = await freePort()
  const tunnel = spawn('ssh', [...sshBase, '-N', '-R', `${port}:127.0.0.1:${port}`, '-R', `${loginPort}:127.0.0.1:${loginPort}`, '-L', `${driverPort}:127.0.0.1:${driverPort}`, target], { stdio: 'ignore', windowsHide: true })
  cleanup.push(() => tunnel.kill())
  // Killing the local ssh does not stop the remote process, so the remote shell records its pid; `timeout`
  // then passes the TERM on to geckodriver, which closes its Firefox. (--allow-system-access lets the test
  // load extension pages from the browser's own context; see `show` below.)
  const driver = spawn('ssh', [...sshBase, target,
    `echo $$ > ${remoteDir}/geckodriver.pid; exec timeout 600 geckodriver --allow-system-access --port ${driverPort}`], { stdio: 'ignore', windowsHide: true })
  cleanup.push(() => { driver.kill(); try { ssh(`kill "$(cat ${remoteDir}/geckodriver.pid)" 2>/dev/null || true`) } catch { /* already gone */ } })

  const wd = async (method, path, body) => {
    const response = await fetch(`http://127.0.0.1:${driverPort}${path}`, { method, headers: { 'content-type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) })
    const json = await response.json()
    if (!response.ok) throw new Error(`${method} ${path}: ${JSON.stringify(json.value)}`)
    return json.value
  }
  await retry('geckodriver', async () => (await wd('GET', '/status')).ready)
  const created = await wd('POST', '/session', { capabilities: { alwaysMatch: { browserName: 'firefox', acceptInsecureCerts: true, 'moz:firefoxOptions': {
    args: ['-headless'], prefs: { 'extensions.webextensions.uuids': JSON.stringify({ [FIREFOX_EXTENSION_ID]: ADDON_UUID }) } } } } })
  const session = `/session/${created.sessionId}`
  cleanup.push(() => wd('DELETE', session).catch(() => undefined))
  const browserVersion = created.capabilities.browserVersion
  const installed = await wd('POST', `${session}/moz/addon/install`, { path: remoteAddon, temporary: true })
  const base = `moz-extension://${ADDON_UUID}`
  // WebDriver may not navigate a content tab to moz-extension:// ("not allowed in this context"), so the
  // browser itself loads the page with the system principal, as a click in its own UI would.
  const show = async (url) => {
    await wd('POST', `${session}/moz/context`, { context: 'chrome' })
    await wd('POST', `${session}/execute/sync`, { script: `const [url] = arguments;
      gBrowser.selectedBrowser.loadURI(Services.io.newURI(url), { triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal() });`, args: [url] })
    await wd('POST', `${session}/moz/context`, { context: 'content' })
  }

  // --- 1-3: the probe page inside the extension ---
  await show(`${base}/e2e-probe.html?base=${encodeURIComponent(`http://127.0.0.1:${port}`)}&token=${tokenText}`)
  const probe = await retry('probe result', async () => {
    const element = await wd('POST', `${session}/element`, { using: 'css selector', value: 'body[data-result]' })
    return JSON.parse(await wd('GET', `${session}/element/${Object.values(element)[0]}/attribute/data-result`))
  })
  // --- 4: the pages people open ---
  await show(`${base}/options.html`)
  await retry('options page', async () => wd('POST', `${session}/element`, { using: 'css selector', value: '#save' }))
  await show(`${base}/popup.html`)
  // loadURI returns before the page loads, so wait for the popup's own title and its request list.
  const popupTitle = await retry('popup page', async () => {
    await wd('POST', `${session}/element`, { using: 'css selector', value: '#ai-requests' })
    const title = await wd('GET', `${session}/title`)
    return title === '鍵ハブ自動入力' ? title : null
  }).catch(() => null)

  const toolbarGuidance = !probe.tracksVisibility ? await (async () => {
    await wd('POST', session + '/url', { url: 'https://' + site.host + ':' + loginPort + '/login' })
    const field = await retry('login field', () => wd('POST', session + '/element', { using: 'css selector', value: '#account' }))
    await wd('POST', session + '/element/' + Object.values(field)[0] + '/click', {})
    await retry('toolbar guidance on the login page', async () => {
      const host = await wd('POST', session + '/element', { using: 'css selector', value: 'html > div:last-child' })
      const shadow = await wd('GET', session + '/element/' + Object.values(host)[0] + '/shadow')
      const notice = await wd('POST', session + '/shadow/' + Object.values(shadow)[0] + '/element', { using: 'css selector', value: '[role="status"]' })
      const noticeText = await wd('GET', session + '/element/' + Object.values(notice)[0] + '/text')
      return noticeText === '鍵ハブ: ツールバーの鍵ハブから選んでください'
    })
    const evaluate = (script) => wd('POST', session + '/execute/sync', { script, args: [] })
    if (await evaluate('return !!document.querySelector(\'iframe[src*="/page-ui.html"]\')')) {
      throw new Error('The inline menu must stay closed when Firefox cannot verify visibility')
    }
    const screenshotDir = process.env.KV_FIREFOX_INLINE_MENU_SCREENSHOTS
    if (screenshotDir) {
      await mkdir(screenshotDir, { recursive: true })
      const chromeSize = await evaluate('return [outerWidth - innerWidth, outerHeight - innerHeight]')
      for (const [width, height] of [[1366, 768], [830, 700]]) {
        await wd('POST', session + '/window/rect', { width: width + chromeSize[0], height: height + chromeSize[1] })
        await retry('Firefox screenshot viewport', async () => {
          const size = await evaluate('return [innerWidth, innerHeight]')
          return size[0] === width && size[1] === height
        }, 2500)
        const screenshot = await wd('GET', session + '/screenshot')
        await writeFile(join(screenshotDir, 'firefox-toolbar-notice-' + width + '.png'), Buffer.from(screenshot, 'base64'))
      }
    }
    return true
  })() : null
  const checks = {
    installedAs: installed === FIREFOX_EXTENSION_ID,
    origin: probe.origin === base && probe.runtimeOrigin === base,
    backgroundInitialized: probe.alarm === true,
    sessionCreated: probe.session === 201,
    pendingRead: probe.pending === 200,
    wrongTokenRefused: probe.wrongToken !== 200,
    noTokenWithoutNativeHost: probe.storedToken === false,
    toolbarGuidance: probe.tracksVisibility || toolbarGuidance === true,
    popupOpened: popupTitle === '鍵ハブ自動入力',
  }
  process.stdout.write(`${JSON.stringify({ firefox: browserVersion, addon: installed, probe, popupTitle, checks }, null, 2)}\n`)
  exitCode = Object.values(checks).every(Boolean) ? 0 : 1
} catch (error) {
  process.stderr.write(`firefox-e2e failed: ${error instanceof Error ? error.stack : String(error)}\n`)
} finally {
  for (const step of cleanup.reverse()) { try { await step() } catch { /* keep cleaning */ } }
}
process.exit(exitCode)
