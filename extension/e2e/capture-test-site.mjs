import { execFileSync } from 'node:child_process'
import { createHash, createPrivateKey, X509Certificate } from 'node:crypto'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { isIP } from 'node:net'
import { attach, chromeExecutable, ensureTargetClosed, evaluate, freePort, launchChromium, openTarget, retry } from './harness.mjs'

export async function captureTestSite() {
  const certPath = process.env.KV_E2E_TLS_CERT?.trim()
  const keyPath = process.env.KV_E2E_TLS_KEY?.trim()
  const configuredHost = process.env.KV_E2E_TLS_HOST?.trim()
  if (!certPath && !keyPath) {
    const host = (configuredHost || '127.0.0.1').toLowerCase()
    if (host !== '127.0.0.1' && host !== 'localhost') {
      throw new Error('証明書なしの試験ホストは127.0.0.1またはlocalhostに限ります。')
    }
    // KV_E2E_TLS=http keeps the old plain-HTTP run (the HTTPS-only capture tests then skip themselves).
    if (process.env.KV_E2E_TLS?.trim() === 'http') return { host, protocol: 'http' }
    // Otherwise make a throwaway self-signed certificate for this run. The test browsers trust exactly its key
    // (--ignore-certificate-errors-spki-list in launchCaptureBrowser) and openTestSite checks the pin, so nothing
    // is installed into the OS store. Before 2026-12-04 these runs fell back to HTTP and the HTTPS-only capture
    // tests skipped silently unless someone supplied KV_E2E_TLS_CERT/KEY.
    return { host, protocol: 'https', tls: await throwawayTls(host) }
  }
  if (!certPath || !keyPath) throw new Error('試験用の証明書と秘密鍵を両方指定してください。')
  const host = (configuredHost || '127.0.0.1').toLowerCase()
  if (host !== '127.0.0.1' && (isIP(host) || host.length > 253 ||
      !host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ||
      new URL('https://' + host).hostname !== host)) throw new Error('試験ホストにはDNS名または127.0.0.1を指定してください。')
  const [cert, key] = await Promise.all([readFile(certPath), readFile(keyPath)])
  const leaf = new X509Certificate(cert)
  const now = Date.now()
  if (now < Date.parse(leaf.validFrom) || now >= Date.parse(leaf.validTo)) throw new Error('試験用証明書の有効期間外です。')
  const matchesHost = isIP(host) ? leaf.checkIP(host) : leaf.checkHost(host, { subject: 'never' })
  if (!matchesHost) throw new Error('試験ホストと証明書のサブジェクト代替名が一致しません。')
  if (!leaf.checkPrivateKey(createPrivateKey(key))) throw new Error('試験用証明書と秘密鍵が一致しません。')
  const spkiPin = createHash('sha256').update(leaf.publicKey.export({ type: 'spki', format: 'der' })).digest('base64')
  return { host, protocol: 'https', tls: { cert, key, spkiPin } }
}

// A one-day RSA certificate for localhost and 127.0.0.1, made with OpenSSL in a temporary folder that is removed
// at once; the key stays only in this process's memory.
async function throwawayTls(host) {
  const directory = await mkdtemp(join(tmpdir(), 'kv-capture-tls-material-'))
  try {
    const certPath = join(directory, 'cert.pem')
    const keyPath = join(directory, 'key.pem')
    try {
      execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes', '-days', '1',
        '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1', '-keyout', keyPath, '-out', certPath], {
        env: { ...process.env, MSYS_NO_PATHCONV: '1' }, stdio: 'ignore', windowsHide: true,
      })
    } catch (error) {
      throw new Error(`HTTPS の試験サイトの使い捨て証明書を作れませんでした（openssl が要る。HTTP で流すなら KV_E2E_TLS=http）: ${error.message}`)
    }
    const [cert, key] = await Promise.all([readFile(certPath), readFile(keyPath)])
    const leaf = new X509Certificate(cert)
    if (!(isIP(host) ? leaf.checkIP(host) : leaf.checkHost(host, { subject: 'never' }))) {
      throw new Error('使い捨て証明書が試験ホストに合いません。')
    }
    const spkiPin = createHash('sha256').update(leaf.publicKey.export({ type: 'spki', format: 'der' })).digest('base64')
    return { cert, key, spkiPin }
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
}

export function captureTestBrowser() {
  const executable = process.env.KV_E2E_CHROMIUM?.trim() || (process.platform === 'win32' ? chromeExecutable() : 'microsoft-edge')
  process.stdout.write(`[capture-site] ${new Date().toISOString()} 対象ブラウザーの製品名を確認\n`)
  // Inspect Windows version metadata without starting the installed browser or opening a user profile.
  const product = process.platform === 'win32'
    ? execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
        '[Diagnostics.FileVersionInfo]::GetVersionInfo($env:KV_PR4_TEST_EXE).ProductName'], {
        env: { ...process.env, KV_PR4_TEST_EXE: executable }, encoding: 'utf8', windowsHide: true,
      }).trim()
    : execFileSync(executable, ['--version'], { encoding: 'utf8' }).trim()
  if (!/^(Microsoft Edge|Google Chrome(?: for Testing)?)(?:\s|$)/.test(product)) {
    throw new Error('PR4の試験にはMicrosoft EdgeまたはGoogle Chromeを指定してください。')
  }
  process.stdout.write(`[capture-site] ${new Date().toISOString()} 対象ブラウザー確認済み\n`)
  return executable
}

export async function openTestSite(browser, url, clients, stage = '試験サイト', expectedSpkiPin) {
  const { href: target, protocol, hostname } = new URL(url)
  if (!['http:', 'https:'].includes(protocol)) throw new Error('試験サイトはHTTPまたはHTTPSに限ります。')
  if (protocol === 'http:' && !['127.0.0.1', 'localhost'].includes(hostname)) {
    throw new Error('HTTP試験はlocalhost/127.0.0.1に限ります。')
  }
  const pageTarget = await openTarget(browser.debugPort, 'about:blank')
  const page = await attach(pageTarget, clients, ['Page', 'Runtime'])
  let visibleSecurityState
  if (protocol === 'https:') {
    page.on('Security.visibleSecurityStateChanged', event => { visibleSecurityState = event.visibleSecurityState })
    await page.send('Security.enable')
  }
  const navigation = await page.send('Page.navigate', { url: target })
  if (navigation.errorText) throw new Error(`${stage}の試験ページに接続できませんでした（${navigation.errorText}）。`)
  const loaded = await retry(async () => {
    const state = await evaluate(page, `(() => {
      const navigation = performance.getEntriesByType('navigation')[0]
      return {url: location.href, title: document.title, readyState: document.readyState,
        secureContext: isSecureContext, responseStatus: navigation?.responseStatus ?? 0}
    })()`)
    return state.url === target && state.readyState === 'complete' && state.responseStatus === 200 ? state : null
  }, `${stage}の試験ページが読み込まれませんでした。`)
  if (!loaded.secureContext) throw new Error('試験サイトはブラウザーの安全なコンテキストで開く必要があります。')
  if (protocol === 'https:') {
    await retry(() => visibleSecurityState?.securityState === 'secure' &&
      (!expectedSpkiPin || visibleSecurityState.certificateSecurityState?.certificate?.length),
      '試験サイトのHTTPS証明書がブラウザーで信頼されていることを確認できませんでした。')
    if (expectedSpkiPin) {
      const leaf = new X509Certificate(Buffer.from(visibleSecurityState.certificateSecurityState.certificate[0], 'base64'))
      const receivedPin = createHash('sha256').update(leaf.publicKey.export({ type: 'spki', format: 'der' })).digest('base64')
      const matchesHost = isIP(hostname) ? leaf.checkIP(hostname) : leaf.checkHost(hostname, { subject: 'never' })
      if (receivedPin !== expectedSpkiPin || !matchesHost) {
        throw new Error('ブラウザーが受け取った試験証明書の鍵またはホスト名が一致しません。')
      }
    }
  }
  process.stdout.write(`[capture-site] ${new Date().toISOString()} ${stage}: ページ読込済み title=${loaded.title} status=${loaded.responseStatus}\n`)
  return { target: { ...pageTarget, url: loaded.url }, page, state: loaded, security: visibleSecurityState }
}

export async function launchCaptureBrowser(site, url, options) {
  if (site.protocol === 'http') return launchChromium({ ...options, loopbackHost: site.host })
  if (!options.loopbackProxy?.url || typeof options.loopbackProxy.deniedCount !== 'function') {
    throw new Error('HTTPS試験には接続先を限定する専用プロキシが必要です。')
  }
  const clients = []
  process.stdout.write(`[capture-site] ${new Date().toISOString()} 事前確認用ブラウザーを起動\n`)
  // Trust exactly this test key in the throwaway profiles, so a self-signed test certificate
  // works without installing anything into the OS store; openTestSite still checks the pin.
  const browserOptions = { ...options, loopbackProxy: options.loopbackProxy.url,
    certificateSpkiPins: [...(options.certificateSpkiPins ?? []), site.tls.spkiPin] }
  const probe = await launchChromium({ ...browserOptions, clients, profilePrefix: 'kv-capture-tls-', headless: true, visible: false, withExtension: false })
  process.stdout.write(`[capture-site] ${new Date().toISOString()} 事前確認用ブラウザーのCDPに接続\n`)
  let connectionError
  try {
    const blockedPort = await freePort()
    const sentinelTarget = await openTarget(probe.debugPort, 'about:blank')
    const sentinel = await attach(sentinelTarget, clients, ['Page', 'Runtime'])
    await sentinel.send('Page.navigate', { url: `http://127.0.0.1:${blockedPort}/` })
    await retry(() => options.loopbackProxy.deniedCount(blockedPort) > 0, 'ブラウザーがloopback宛通信を試験プロキシへ送ること')
    await ensureTargetClosed(probe.debugPort, sentinelTarget.id)
    const checked = await openTestSite(probe, url, clients, 'HTTPS事前確認', site.tls.spkiPin)
    if (options.loopbackProxy.forwardedCount(new URL(url).port ? Number(new URL(url).port) : 443) === 0) {
      throw new Error('HTTPS事前確認が試験プロキシを通っていません。')
    }
    if (checked.security?.securityState !== 'secure') throw new Error('HTTPS事前確認に失敗しました。')
  } catch (error) {
    connectionError = error
  }
  for (const client of clients) client.close()
  try {
    await probe.shutdown()
  } catch (error) {
    if (!connectionError) throw error
    throw new AggregateError([connectionError, error], connectionError.message + ' 試験プロファイルの終了処理にも失敗しました。')
  }
  if (connectionError) throw connectionError
  process.stdout.write(`[capture-site] ${new Date().toISOString()} 事前確認後に拡張入りブラウザーを起動\n`)
  return launchChromium(browserOptions)
}
