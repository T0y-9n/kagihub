import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { createShareRelay } from './relay.mjs'

// The relay alone, on a free loopback port. Bodies are random bytes; nothing is a real secret.
const b64u = bytes => Buffer.from(bytes).toString('base64url')

function body(overrides = {}) {
  return {
    v: 1, iv: b64u(randomBytes(12)), ct: b64u(randomBytes(200)), kdf: null,
    access: b64u(randomBytes(32)), expiresIn: 3600, maxViews: 1, ...overrides,
  }
}

async function withRelay(options, run) {
  const relay = createShareRelay(options)
  const port = await relay.listen(0, '127.0.0.1')
  try { await run(`http://127.0.0.1:${port}`) } finally { await relay.close() }
}

const post = (origin, payload) => fetch(`${origin}/api/shares`, {
  method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload),
})

test('refuses a ciphertext above the size limit', async () => {
  await withRelay({ maxCiphertextBytes: 1024 }, async origin => {
    assert.equal((await post(origin, body({ ct: b64u(randomBytes(1025)) }))).status, 413)
    assert.equal((await post(origin, body({ ct: b64u(randomBytes(1024)) }))).status, 201)
  })
})

test('accepts only the offered lifetimes and view counts', async () => {
  await withRelay({}, async origin => {
    for (const bad of [{ expiresIn: 60 }, { expiresIn: 30 * 86400 }, { maxViews: 0 }, { maxViews: 2 }, { maxViews: 100 }, { iv: b64u(randomBytes(8)) }]) {
      assert.equal((await post(origin, body(bad))).status, 400, JSON.stringify(bad))
    }
    for (const expiresIn of [3600, 86400, 604800]) for (const maxViews of [1, 5, 10]) {
      assert.equal((await post(origin, body({ expiresIn, maxViews }))).status, 201)
    }
  })
})

test('limits how many requests one address may send', async () => {
  await withRelay({ rateLimit: { windowMs: 60_000, max: 5 } }, async origin => {
    const statuses = []
    for (let index = 0; index < 7; index += 1) statuses.push((await post(origin, body())).status)
    assert.deepEqual(statuses, [201, 201, 201, 201, 201, 429, 429])
  })
})

test('behind a front, a sender cannot dodge the limit by writing its own forwarded address', async () => {
  await withRelay({ trustProxy: true, rateLimit: { windowMs: 60_000, max: 2 } }, async origin => {
    const from = forwarded => fetch(`${origin}/api/shares`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': forwarded }, body: JSON.stringify(body()),
    }).then(response => response.status)
    const statuses = []
    for (let index = 0; index < 4; index += 1) statuses.push(await from(`203.0.113.${index}, 198.51.100.7`))
    assert.deepEqual(statuses, [201, 201, 429, 429])
    assert.equal(await from('198.51.100.8'), 201)
  })
})

test('status and revoke need the revoke token that came back at creation', async () => {
  await withRelay({}, async origin => {
    const created = await (await post(origin, body({ maxViews: 5 }))).json()
    assert.match(created.id, /^[A-Za-z0-9_-]{22}$/u)
    const wrong = { 'x-revoke-token': b64u(randomBytes(32)) }
    assert.equal((await fetch(`${origin}/api/shares/${created.id}/status`, { headers: wrong })).status, 404)
    assert.equal((await fetch(`${origin}/api/shares/${created.id}`, { method: 'DELETE', headers: wrong })).status, 404)
    const right = { 'x-revoke-token': created.revokeToken }
    assert.equal((await (await fetch(`${origin}/api/shares/${created.id}/status`, { headers: right })).json()).remaining, 5)
    assert.equal((await fetch(`${origin}/api/shares/${created.id}`, { method: 'DELETE', headers: right })).status, 204)
    assert.equal((await fetch(`${origin}/api/shares/${created.id}/meta`)).status, 404)
  })
})

test('a wrong access token does not use a view, and reaching the limit pauses reception', { timeout: 75_000 }, async () => {
  await withRelay({ maxFailedOpens: 3 }, async origin => {
    const payload = body()
    const created = await (await post(origin, payload)).json()
    const tryOpen = token => fetch(`${origin}/api/shares/${created.id}`, { headers: { 'x-access-token': token } })
    for (let index = 0; index < 2; index += 1) assert.equal((await tryOpen(b64u(randomBytes(32)))).status, 403)
    const status = await (await fetch(`${origin}/api/shares/${created.id}/status`, { headers: { 'x-revoke-token': created.revokeToken } })).json()
    assert.equal(status.remaining, 1)
    const paused = await tryOpen(b64u(randomBytes(32)))
    assert.equal(paused.status, 429)
    assert.equal(paused.headers.get('retry-after'), '60')
    const shareUrl = `${origin}/api/shares/${created.id}`
    const headers = { 'x-revoke-token': created.revokeToken }
    const pausedMeta = await fetch(`${shareUrl}/meta`)
    assert.equal(pausedMeta.status, 429)
    assert.deepEqual(await pausedMeta.json(), { error: 'share-paused', needsPassphrase: false })
    assert.equal((await tryOpen(payload.access)).status, 429)
    assert.deepEqual(await (await fetch(`${shareUrl}/status`, { headers })).json(),
      { remaining: 1, expiresAt: created.expiresAt })

    const revoked = await (await post(origin, payload)).json()
    const revokeUrl = `${origin}/api/shares/${revoked.id}`
    for (let index = 0; index < 3; index += 1) {
      const response = await fetch(revokeUrl, { headers: { 'x-access-token': b64u(randomBytes(32)) } })
      assert.equal(response.status, index === 2 ? 429 : 403)
    }
    assert.equal((await fetch(revokeUrl, { method: 'DELETE', headers: { 'x-revoke-token': revoked.revokeToken } })).status, 204)
    assert.equal((await fetch(`${revokeUrl}/meta`)).status, 404)

    await delay(2_100)
    const stillPaused = await tryOpen(b64u(randomBytes(32)))
    assert.equal(stillPaused.status, 429)
    const remainingSeconds = Number(stillPaused.headers.get('retry-after'))
    assert.ok(remainingSeconds > 0 && remainingSeconds <= 58)
    await delay(remainingSeconds * 1000)
    const resumed = await fetch(`${shareUrl}/meta`)
    assert.equal(resumed.status, 200)
    assert.equal((await resumed.json()).expiresAt, created.expiresAt)
    assert.equal((await tryOpen(payload.access)).status, 200)
    assert.equal((await tryOpen(payload.access)).status, 404)
  })
})

test('serves the receiver page with a strict policy and no outside sources', async () => {
  await withRelay({}, async origin => {
    const page = await fetch(`${origin}/s/${b64u(randomBytes(16))}`)
    assert.equal(page.status, 200)
    const csp = page.headers.get('content-security-policy')
    assert.match(csp, /default-src 'none'/u)
    assert.match(csp, /script-src 'self' 'wasm-unsafe-eval'/u)
    assert.match(csp, /connect-src 'self'/u)
    assert.match(csp, /frame-ancestors 'none'/u)
    assert.match(csp, /form-action 'none'/u)
    assert.equal(page.headers.get('referrer-policy'), 'no-referrer')
    assert.equal(page.headers.get('cache-control'), 'no-store')
    const html = await page.text()
    assert.doesNotMatch(html, /https?:\/\//u, 'no outside address in the page')
    assert.doesNotMatch(html, /<script>(?!<\/script>)|style="/u, 'no inline script or style')
    for (const asset of ['/r/receiver.js', '/r/receiver-text.js', '/r/share-format.js', '/r/receiver.css', '/r/argon2.js']) {
      const response = await fetch(`${origin}${asset}`)
      assert.equal(response.status, 200, asset)
      assert.equal(response.headers.get('x-content-type-options'), 'nosniff')
    }
  })
})

test('answers cross-origin calls from the vault app without cookies', async () => {
  await withRelay({}, async origin => {
    const preflight = await fetch(`${origin}/api/shares`, { method: 'OPTIONS', headers: { origin: 'tauri://localhost', 'access-control-request-method': 'POST' } })
    assert.equal(preflight.status, 204)
    assert.equal(preflight.headers.get('access-control-allow-origin'), '*')
    assert.equal(preflight.headers.get('access-control-allow-credentials'), null)
  })
})

// Card boxes (reading the My Number card with an iPhone): request/answer bodies are random bytes here too.
const sealed = () => ({ v: 1, iv: b64u(randomBytes(12)), ct: b64u(randomBytes(120)) })
const openBox = (origin, access = b64u(randomBytes(32))) => fetch(`${origin}/api/card-boxes`, {
  method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ access, request: sealed() }),
})

test('a card box disappears after ten wrong access tokens', async () => {
  await withRelay({}, async origin => {
    const access = b64u(randomBytes(32))
    const box = await (await openBox(origin, access)).json()
    for (let i = 0; i < 9; i += 1) {
      assert.equal((await fetch(`${origin}/api/card-boxes/${box.id}`, { headers: { 'x-access-token': b64u(randomBytes(32)) } })).status, 403)
    }
    assert.equal((await fetch(`${origin}/api/card-boxes/${box.id}`, { headers: { 'x-access-token': access } })).status, 200)
    assert.equal((await fetch(`${origin}/api/card-boxes/${box.id}`, { headers: { 'x-access-token': b64u(randomBytes(32)) } })).status, 403)
    assert.equal((await fetch(`${origin}/api/card-boxes/${box.id}`, { headers: { 'x-access-token': access } })).status, 404)
  })
})

test('a card box lives three minutes, and the answer can be taken only once', async () => {
  let at = Date.now()
  await withRelay({ now: () => at }, async origin => {
    const access = b64u(randomBytes(32))
    const box = await (await openBox(origin, access)).json()
    const answerUrl = `${origin}/api/card-boxes/${box.id}/answer`
    assert.equal((await fetch(answerUrl, { headers: { 'x-owner-token': box.ownerToken } })).status, 204)
    const put = await fetch(answerUrl, {
      method: 'PUT', headers: { 'content-type': 'application/json', 'x-access-token': access }, body: JSON.stringify(sealed()),
    })
    assert.equal(put.status, 204)
    assert.equal((await fetch(answerUrl, { headers: { 'x-owner-token': box.ownerToken } })).status, 200)
    assert.equal((await fetch(answerUrl, { headers: { 'x-owner-token': box.ownerToken } })).status, 404)

    const late = await (await openBox(origin, access)).json()
    at += 3 * 60 * 1000 - 1
    assert.equal((await fetch(`${origin}/api/card-boxes/${late.id}`, { headers: { 'x-access-token': access } })).status, 200)
    at += 1
    assert.equal((await fetch(`${origin}/api/card-boxes/${late.id}`, { headers: { 'x-access-token': access } })).status, 404)
  })
})

test('refuses a new card box when the relay holds too many', async () => {
  await withRelay({ maxCardBoxes: 2 }, async origin => {
    assert.equal((await openBox(origin)).status, 201)
    assert.equal((await openBox(origin)).status, 201)
    assert.equal((await openBox(origin)).status, 503)
  })
})

test('an IPv6 sender cannot dodge the limit by moving inside its own network', async () => {
  await withRelay({ trustProxy: true, rateLimit: { windowMs: 60_000, max: 2 } }, async origin => {
    const from = address => fetch(`${origin}/api/shares`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': address }, body: JSON.stringify(body()),
    }).then(response => response.status)
    assert.deepEqual([await from('2001:db8:1:2::1'), await from('2001:db8:1:2:a:b:c:d'), await from('2001:0db8:0001:0002::9')], [201, 201, 429])
    assert.equal(await from('2001:db8:1:3::1'), 201)
    assert.deepEqual([await from('::ffff:198.51.100.7'), await from('198.51.100.7'), await from('::ffff:198.51.100.7')], [201, 201, 429])
    assert.equal(await from('::ffff:198.51.100.8'), 201)
  })
})

test('making links has its own limit, and opening them goes on', async () => {
  await withRelay({ createLimit: { windowMs: 3_600_000, max: 2 } }, async origin => {
    const first = await (await post(origin, body())).json()
    assert.equal((await post(origin, body())).status, 201)
    const refused = await post(origin, body())
    assert.equal(refused.status, 429)
    assert.ok(Number(refused.headers.get('retry-after')) > 3500)
    assert.equal((await fetch(`${origin}/api/shares/${first.id}/meta`)).status, 200)
  })
})

test('the relay stops taking links at its total size and takes them again once one is gone', async () => {
  await withRelay({ maxTotalBytes: 3000 }, async origin => {
    const large = () => body({ ct: b64u(randomBytes(1000)) })
    const first = await (await post(origin, large())).json()
    assert.equal((await post(origin, large())).status, 201)
    assert.equal((await post(origin, large())).status, 503)
    assert.equal((await fetch(`${origin}/api/shares/${first.id}`, { method: 'DELETE', headers: { 'x-revoke-token': first.revokeToken } })).status, 204)
    assert.equal((await post(origin, large())).status, 201)
  })
})

test('a body above the limit is answered with 413 instead of a cut connection', async () => {
  await withRelay({ maxCiphertextBytes: 1024 }, async origin => {
    const response = await post(origin, body({ ct: b64u(randomBytes(8000)) }))
    assert.equal(response.status, 413)
    assert.deepEqual(await response.json(), { error: 'too-large' })
  })
})

test('the PC waiting with its own token does not use up the limit the phone needs', async () => {
  await withRelay({ rateLimit: { windowMs: 60_000, max: 3 } }, async origin => {
    const access = b64u(randomBytes(32))
    const box = await (await openBox(origin, access)).json()
    const answerUrl = `${origin}/api/card-boxes/${box.id}/answer`
    for (let index = 0; index < 8; index += 1) {
      assert.equal((await fetch(answerUrl, { headers: { 'x-owner-token': box.ownerToken } })).status, 204)
    }
    assert.equal((await fetch(`${origin}/api/card-boxes/${box.id}`, { headers: { 'x-access-token': access } })).status, 200)
    const wrong = { 'x-owner-token': b64u(randomBytes(32)) }
    assert.equal((await fetch(answerUrl, { headers: wrong })).status, 403)
    assert.equal((await fetch(answerUrl, { headers: wrong })).status, 429)
  })
})

test('card boxes can be switched off', async () => {
  await withRelay({ cardBoxes: false }, async origin => {
    assert.equal((await openBox(origin)).status, 404)
    assert.equal((await post(origin, body())).status, 201)
  })
})

test('a front that is not declared is pointed out once', { timeout: 20_000 }, async () => {
  const child = spawn(process.execPath, [fileURLToPath(new URL('./server.mjs', import.meta.url))], {
    env: { ...process.env, PORT: '0', HOST: '127.0.0.1', TRUST_PROXY: '' }, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
  })
  try {
    let warnings = ''
    child.stderr.setEncoding('utf8').on('data', chunk => { warnings += chunk })
    const origin = await new Promise((resolve, reject) => {
      child.once('error', reject)
      child.stdout.setEncoding('utf8').on('data', chunk => {
        const found = /http:\/\/127\.0\.0\.1:\d+/u.exec(chunk)
        if (found) resolve(found[0])
      })
    })
    for (let index = 0; index < 3; index += 1) {
      await fetch(`${origin}/api/shares`, { method: 'POST', headers: { 'x-forwarded-for': '198.51.100.7' }, body: '{}' })
    }
    await delay(300)
    assert.equal(warnings.match(/TRUST_PROXY/gu)?.length, 1)
  } finally { child.kill() }
})
