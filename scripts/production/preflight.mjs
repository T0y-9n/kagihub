import { pathToFileURL } from 'node:url'

const REQUIRED_CAPABILITIES = new Set([
  'encrypted-space-sync', 'staff-zero-knowledge-provisioning', 'device-revocation', 'staff-suspension',
  'signer-revocation-snapshot-v1', 'signer-registration-state-v1',
])

export class PreflightFailure extends Error {}

function productionRoot(value) {
  const url = new URL(value)
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || (url.pathname !== '/' && url.pathname !== '')) {
    throw new PreflightFailure('本番URLは認証情報を含まないHTTPS originだけを指定してください。')
  }
  return url
}

function assertApiHeaders(response, label) {
  if (!response.headers.get('cache-control')?.includes('no-store')) throw new PreflightFailure(`${label}: Cache-Control no-storeがありません。`)
  if (response.headers.get('x-content-type-options') !== 'nosniff') throw new PreflightFailure(`${label}: nosniffがありません。`)
  if (!response.headers.get('x-robots-tag')?.includes('noindex')) throw new PreflightFailure(`${label}: noindexがありません。`)
  if (!response.headers.get('content-security-policy')?.includes("default-src 'none'")) throw new PreflightFailure(`${label}: API CSPがありません。`)
  if (response.headers.has('set-cookie')) throw new PreflightFailure(`${label}: APIがCookieを発行しています。`)
}

async function json(response, label) {
  const type = response.headers.get('content-type') ?? ''
  if (!type.includes('application/json')) throw new PreflightFailure(`${label}: JSON応答ではありません。`)
  try { return await response.json() } catch { throw new PreflightFailure(`${label}: JSONを解析できません。`) }
}

async function fetchExact(fetchImpl, url, init = {}) {
  const response = await fetchImpl(url, { ...init, redirect: 'error', headers: { Accept: '*/*', ...init.headers } })
  return response
}

function assetUrls(html, root) {
  const urls = new Set()
  for (const match of html.matchAll(/(?:src|href)=["']([^"']+)["']/giu)) {
    const value = match[1]
    if (!value || value.startsWith('data:') || value.startsWith('#')) continue
    const url = new URL(value, root)
    if (url.origin !== root.origin) throw new PreflightFailure('PWA HTMLが別originのassetを参照しています。')
    if (['http:', 'https:'].includes(url.protocol)) urls.add(url.href)
  }
  return [...urls].slice(0, 32)
}

export async function runProductionPreflight({ baseUrl, expectedOrigin, fetchImpl = fetch }) {
  const root = productionRoot(baseUrl)
  const origin = expectedOrigin ? productionRoot(expectedOrigin).origin : root.origin
  if (origin !== root.origin) throw new PreflightFailure('PWA originと検査対象originが一致しません。')
  const results = []
  const failures = []
  const check = async (name, operation) => {
    try { await operation(); results.push(name) }
    catch (error) { failures.push(`${name}: ${error instanceof Error ? error.message : '検査失敗'}`) }
  }

  await check('pwa-index', async () => {
    const response = await fetchExact(fetchImpl, root.href)
    if (response.status !== 200 || !(response.headers.get('content-type') ?? '').includes('text/html')) {
      throw new PreflightFailure(`PWA index: HTTP ${response.status}`)
    }
    const html = await response.text(); const assets = assetUrls(html, root)
    if (!assets.some((url) => url.endsWith('.webmanifest')) || !assets.some((url) => /\.js(?:$|\?)/u.test(url))) {
      throw new PreflightFailure('PWA manifestまたはJavaScript assetがHTMLにありません。')
    }
    for (const url of assets) {
      const asset = await fetchExact(fetchImpl, url)
      if (asset.status !== 200) throw new PreflightFailure(`PWA asset取得失敗: ${new URL(url).pathname} HTTP ${asset.status}`)
      if (asset.headers.has('set-cookie')) throw new PreflightFailure('PWA assetがCookieを発行しています。')
    }
  })

  const api = (path) => new URL(`/api/v1${path}`, root).href
  await check('health', async () => {
    const response = await fetchExact(fetchImpl, api('/health'), { headers: { Accept: 'application/json' } })
    if (response.status !== 200) throw new PreflightFailure(`health: HTTP ${response.status}`)
    assertApiHeaders(response, 'health'); if ((await json(response, 'health')).status !== 'ok') throw new PreflightFailure('health応答が不正です。')
  })
  await check('schema-readiness', async () => {
    const response = await fetchExact(fetchImpl, api('/readiness'), { headers: { Accept: 'application/json' } })
    if (response.status !== 200) throw new PreflightFailure(`readiness: HTTP ${response.status}`)
    assertApiHeaders(response, 'readiness'); const body = await json(response, 'readiness')
    if (body.status !== 'ready' || body.schemaVersion !== 3 || !Array.isArray(body.capabilities) ||
        [...REQUIRED_CAPABILITIES].some((capability) => !body.capabilities.includes(capability))) {
      throw new PreflightFailure('本番schema/capabilityがスタッフ展開要件を満たしません。')
    }
  })
  await check('meta-and-cors', async () => {
    const allowed = await fetchExact(fetchImpl, api('/meta'), { headers: { Accept: 'application/json', Origin: origin } })
    if (allowed.status !== 200 || allowed.headers.get('access-control-allow-origin') !== origin) {
      throw new PreflightFailure('PWA originのCORS完全一致が確認できません。')
    }
    assertApiHeaders(allowed, 'meta'); const meta = await json(allowed, 'meta')
    if (meta.apiVersion !== 1 || !meta.compatibleClientVersions?.includes(1)) throw new PreflightFailure('API v1互換ではありません。')
    const denied = await fetchExact(fetchImpl, api('/meta'), { headers: { Origin: 'https://preflight-invalid.example' } })
    if (denied.headers.has('access-control-allow-origin')) throw new PreflightFailure('未許可originへCORSを返しています。')
    const options = await fetchExact(fetchImpl, api('/meta'), { method: 'OPTIONS', headers: {
      Origin: origin, 'Access-Control-Request-Method': 'GET', 'Access-Control-Request-Headers': 'authorization,content-type',
    } })
    if (options.status !== 204 || options.headers.get('access-control-allow-origin') !== origin) {
      throw new PreflightFailure('CORS preflightが互換ではありません。')
    }
  })
  await check('unauthenticated-boundary', async () => {
    for (const path of ['/spaces', '/devices', '/owner/users']) {
      const response = await fetchExact(fetchImpl, api(path), { headers: { Accept: 'application/json' } })
      if (response.status !== 401) throw new PreflightFailure(`${path}: 未認証要求がHTTP ${response.status}で拒否されませんでした。`)
      assertApiHeaders(response, path)
      const text = await response.text()
      if (/stack|select\s|insert\s|token|authorization/iu.test(text)) throw new PreflightFailure(`${path}: エラー応答が内部情報を含みます。`)
    }
  })

  if (failures.length > 0) throw new PreflightFailure(`本番preflight失敗:\n- ${failures.join('\n- ')}`)
  return { status: 'ready', targetOrigin: root.origin, checks: results }
}

function argument(name) {
  const index = process.argv.indexOf(name); return index >= 0 ? process.argv[index + 1] : undefined
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const baseUrl = argument('--base-url'); const expectedOrigin = argument('--expected-origin')
  if (!baseUrl || process.argv.includes('--help')) {
    console.error('Usage: node scripts/production/preflight.mjs --base-url https://vault.example.jp [--expected-origin https://vault.example.jp]')
    process.exit(process.argv.includes('--help') ? 0 : 2)
  }
  try { console.log(JSON.stringify(await runProductionPreflight({ baseUrl, expectedOrigin }), null, 2)) }
  catch (error) { console.error(error instanceof Error ? error.message : 'Preflight failed'); process.exit(1) }
}
