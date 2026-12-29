import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { prepareXserverRelease } from './prepare-xserver-release.mjs'

test('creates an allowlisted secret-free API/PWA release with checksums', () => {
  const outputRoot = mkdtempSync(join(tmpdir(), 'key-vault-release-test-'))
  try {
    const result = prepareXserverRelease({ workspace: resolve('.'), outputRoot, releaseId: 'test-release-0001' })
    assert.equal(result.manifest.containsSecrets, false)
    assert.equal(result.manifest.apiSchemaVersion, 3)
    assert(result.manifest.files.some((entry) => entry.path === 'src/Application.php'))
    assert(result.manifest.files.some((entry) => entry.path === 'tests/static_contract.php'))
    assert(result.manifest.files.some((entry) => entry.path === '.htaccess'))
    assert(!result.manifest.files.some((entry) => /config\.local|bootstrap\.json|\.kvkey|bin\/install\.php/iu.test(entry.path)))
    const sums = readFileSync(join(result.releaseRoot, 'SHA256SUMS'), 'ascii')
    assert.match(sums, /api-runtime\.tar\.gz/u)
    assert.match(sums, /pwa-static\.tar\.gz/u)
    assert.match(sums, /release-manifest\.json/u)
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
})

test('the archives come from the tar of Windows, not from another tar.exe earlier in PATH', { skip: process.platform !== 'win32' }, () => {
  const root = mkdtempSync(join(tmpdir(), 'key-vault-release-tar-'))
  try {
    // A real program that is not tar, under the name tar.exe.
    const other = join(root, 'other')
    mkdirSync(other)
    copyFileSync(join(process.env.SystemRoot, 'System32', 'whoami.exe'), join(other, 'tar.exe'))
    const script = `import { createTarGz } from ${JSON.stringify(new URL('./prepare-xserver-release.mjs', import.meta.url).href)}
      createTarGz(process.argv[1], process.argv[2])`
    const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => name.toUpperCase() !== 'PATH'))
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', script, fileURLToPath(new URL('../../xserver/src', import.meta.url)), join(root, 'src.tar.gz')],
      { encoding: 'utf8', windowsHide: true, env: { ...env, PATH: `${other}${delimiter}${process.env.PATH}` } })
    assert.equal(result.status, 0, result.stderr)
    const listed = spawnSync(join(process.env.SystemRoot, 'System32', 'tar.exe'), ['-tzf', join(root, 'src.tar.gz')], { encoding: 'utf8', windowsHide: true })
    assert.match(listed.stdout, /Application\.php/u)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
