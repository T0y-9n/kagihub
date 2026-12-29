// A ready schemaVersion 3 success path requires the real MySQL-backed XServer, which is unavailable here.
// Do not fabricate that response: these tests exercise the real Node server's schemaVersion 2 failure path instead.
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { mkdtemp, readFile, rmdir, stat, unlink } from 'node:fs/promises'
import { createServer, request as requestHttp } from 'node:http'
import { tmpdir } from 'node:os'
import { extname, isAbsolute, join, relative, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { tsImport } from '../../node_modules/tsx/dist/esm/api/index.mjs'
import { runProductionPreflight } from './preflight.mjs'

const productionOrigin = 'https://vault.example.test'
const projectRoot = resolve(import.meta.dirname, '..', '..')
const distRoot = join(projectRoot, 'dist')
const serverRoot = join(projectRoot, 'server')
const { buildServer } = await tsImport(pathToFileURL(join(serverRoot, 'src', 'app.ts')).href,
  { parentURL: import.meta.url })
const { loadConfig } = await tsImport(pathToFileURL(join(serverRoot, 'src', 'config.ts')).href,
  { parentURL: import.meta.url })

function portOf(server) {
  const address = server.address()
  assert.ok(address && typeof address === 'object', 'Loopback server did not expose its selected port.')
  return address.port
}

function listen(server) {
  return new Promise((resolveListen, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject)
      resolveListen()
    })
  })
}

function close(server) {
  if (!server.listening) return Promise.resolve()
  return new Promise((resolveClose, reject) => server.close((error) => error ? reject(error) : resolveClose()))
}

function proxyApi(request, response, backendPort) {
  const upstream = requestHttp({
    hostname: '127.0.0.1',
    port: backendPort,
    method: request.method,
    path: request.url,
    headers: request.headers,
  }, (upstreamResponse) => {
    response.writeHead(upstreamResponse.statusCode ?? 502, upstreamResponse.headers)
    upstreamResponse.pipe(response)
  })
  upstream.on('error', (error) => response.destroy(error))
  request.pipe(upstream)
}

const contentTypes = new Map([
  ['.css', 'text/css; charset=utf-8'],
  ['.html', 'text/html; charset=utf-8'],
  ['.js', 'text/javascript; charset=utf-8'],
  ['.json', 'application/json; charset=utf-8'],
  ['.svg', 'image/svg+xml'],
  ['.webmanifest', 'application/manifest+json; charset=utf-8'],
])

async function serveDist(request, response) {
  const pathname = decodeURIComponent(new URL(request.url ?? '/', 'http://127.0.0.1').pathname)
  const target = resolve(distRoot, pathname === '/' ? 'index.html' : pathname.slice(1))
  const fromDist = relative(distRoot, target)
  if (fromDist.startsWith('..') || isAbsolute(fromDist)) {
    response.writeHead(404)
    response.end()
    return
  }
  try {
    const metadata = await stat(target)
    if (!metadata.isFile()) throw new Error('Not a file')
    const body = await readFile(target)
    response.writeHead(200, { 'Content-Type': contentTypes.get(extname(target)) ?? 'application/octet-stream' })
    response.end(body)
  } catch {
    response.writeHead(404)
    response.end()
  }
}

function createFrontServer(backendPort) {
  return createServer((request, response) => {
    const pathname = new URL(request.url ?? '/', 'http://127.0.0.1').pathname
    if (pathname.startsWith('/api/')) {
      proxyApi(request, response, backendPort)
      return
    }
    void serveDist(request, response)
  })
}

function realFetchThrough(frontPort) {
  return (input, init) => {
    const target = new URL(input instanceof Request ? input.url : input)
    if (target.origin === productionOrigin) {
      target.protocol = 'http:'
      target.hostname = '127.0.0.1'
      target.port = String(frontPort)
    }
    return fetch(target, init)
  }
}

async function removeFile(path) {
  try { await unlink(path) }
  catch (error) { if (error?.code !== 'ENOENT') throw error }
}

async function removeDatabaseDirectory(directory, databasePath) {
  for (const path of [`${databasePath}-wal`, `${databasePath}-shm`, `${databasePath}-journal`, databasePath]) {
    await removeFile(path)
  }
  await rmdir(directory)
}

async function withRunningStack(allowedOrigins, operation) {
  if (!existsSync(join(distRoot, 'index.html')) || !existsSync(join(distRoot, 'manifest.webmanifest'))) {
    throw new Error(`Built PWA files are required at ${distRoot}; run this test only with the existing dist directory.`)
  }
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-preflight-test-'))
  const databasePath = join(directory, 'vault.sqlite')
  const config = loadConfig({
    KV_HOST: '127.0.0.1',
    KV_PORT: '8787',
    KV_DATABASE_PATH: databasePath,
    KV_ALLOWED_ORIGINS: allowedOrigins.join(','),
    KV_REVISION_RETENTION: '2',
    KV_MAX_ENVELOPE_BYTES: String(64 * 1024),
  })
  let backend
  let front
  try {
    backend = await buildServer(config)
    await backend.listen({ host: '127.0.0.1', port: 0 })
    front = createFrontServer(portOf(backend.server))
    await listen(front)
    return await operation({ frontPort: portOf(front) })
  } finally {
    if (front) await close(front)
    if (backend) await backend.close()
    await removeDatabaseDirectory(directory, databasePath)
  }
}

function failureNames(error) {
  assert.ok(error instanceof Error)
  return error.message.split('\n')
    .filter((line) => line.startsWith('- '))
    .map((line) => line.slice(2, line.indexOf(':', 2)))
}

async function captureFailure(action) {
  try { await action() }
  catch (error) { return error }
  assert.fail('Production preflight unexpectedly returned a ready result.')
}

test('real Node readiness leaves schema-readiness as the only production preflight failure', async () => {
  await withRunningStack([productionOrigin], async ({ frontPort }) => {
    const error = await captureFailure(() => runProductionPreflight({
      baseUrl: productionOrigin,
      fetchImpl: realFetchThrough(frontPort),
    }))
    const failed = failureNames(error)
    assert.deepEqual(failed, ['schema-readiness'])
    const checks = ['pwa-index', 'health', 'schema-readiness', 'meta-and-cors', 'unauthenticated-boundary']
    assert.deepEqual(checks.filter((name) => !failed.includes(name)),
      ['pwa-index', 'health', 'meta-and-cors', 'unauthenticated-boundary'])
  })
})

test('real Node CORS adds meta-and-cors when the production origin is not allowed', async () => {
  await withRunningStack(['https://other.example.test'], async ({ frontPort }) => {
    const error = await captureFailure(() => runProductionPreflight({
      baseUrl: productionOrigin,
      fetchImpl: realFetchThrough(frontPort),
    }))
    assert.deepEqual(failureNames(error), ['schema-readiness', 'meta-and-cors'])
  })
})

test('rejects an HTTP production root before making a network request', async () => {
  await assert.rejects(
    () => runProductionPreflight({ baseUrl: 'http://vault.example.test', fetchImpl: realFetchThrough(0) }),
    /本番URLは認証情報を含まないHTTPS originだけを指定してください。/u,
  )
})
