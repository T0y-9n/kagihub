import { createHash } from 'node:crypto'
import { cpSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, relative, resolve, sep } from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'

const API_FILES = [
  'README.md', 'schema.sql',
  'bin/check-schema.php', 'bin/migrate.php', 'bin/verify-release.php',
  'deploy/.htaccess', 'deploy/api-index.php.example',
  'public/index.php',
  'src/ApiException.php', 'src/Application.php', 'src/Config.php', 'src/Database.php',
  'src/Security.php', 'src/Validator.php', 'src/autoload.php',
  'tests/static_contract.php', 'tests/use_only_contract.php',
]
const FORBIDDEN_NAMES = new Set(['config.local.php', 'bootstrap.json', '.env'])

function sha256(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}

function filesUnder(root) {
  const result = []
  const visit = (directory) => {
    for (const name of readdirSync(directory, { withFileTypes: true })) {
      const path = join(directory, name.name)
      if (name.isSymbolicLink()) throw new Error(`Symbolic links are not allowed in release input: ${path}`)
      if (name.isDirectory()) visit(path)
      else if (name.isFile()) result.push(path)
    }
  }
  visit(root)
  return result.sort()
}

function assertSafeFile(path) {
  const name = basename(path).toLowerCase()
  if (FORBIDDEN_NAMES.has(name) || name.endsWith('.kvkey') || name.endsWith('.local')) {
    throw new Error(`A forbidden secret-bearing filename entered the release: ${name}`)
  }
  if (!lstatSync(path).isFile()) throw new Error(`Release input is not a regular file: ${path}`)
}

function copyFile(source, target) {
  assertSafeFile(source)
  mkdirSync(dirname(target), { recursive: true })
  cpSync(source, target, { force: false, errorOnExist: true })
}

export function createTarGz(source, target) {
  const executable = process.platform === 'win32' && process.env.SystemRoot ? join(process.env.SystemRoot, 'System32', 'tar.exe') : 'tar'
  const result = spawnSync(executable, ['-czf', target, '-C', source, '.'], { encoding: 'utf8', windowsHide: true })
  if (result.status !== 0) throw new Error(`tar failed: ${(result.error?.message || result.stderr || result.stdout).trim()}`)
}

function entry(path, root, component) {
  return { component, path: relative(root, path).split(sep).join('/'), bytes: lstatSync(path).size, sha256: sha256(path) }
}

export function prepareXserverRelease({ workspace = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..'),
  outputRoot = join(workspace, 'artifacts', 'production'), releaseId } = {}) {
  const id = releaseId ?? `key-vault-${new Date().toISOString().replace(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}`
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{5,80}$/u.test(id)) throw new Error('releaseId contains unsafe characters')
  const releaseRoot = resolve(outputRoot, id)
  const safeRoot = resolve(outputRoot) + sep
  if (!releaseRoot.startsWith(safeRoot) || existsSync(releaseRoot)) throw new Error('Release output already exists or is outside outputRoot')
  const apiStage = join(releaseRoot, '.stage-api')
  const pwaStage = join(releaseRoot, '.stage-pwa')
  mkdirSync(apiStage, { recursive: true }); mkdirSync(pwaStage, { recursive: true })

  for (const relativePath of API_FILES) {
    const source = join(workspace, 'xserver', relativePath)
    if (!existsSync(source)) throw new Error(`Required API release file is missing: xserver/${relativePath}`)
    copyFile(source, join(apiStage, relativePath))
  }
  const distRoot = join(workspace, 'dist')
  if (!existsSync(join(distRoot, 'index.html')) || !existsSync(join(distRoot, 'sw.js')) ||
      !existsSync(join(distRoot, '.htaccess'))) throw new Error('PWA dist is incomplete; run npm run build first')
  for (const source of filesUnder(distRoot)) copyFile(source, join(pwaStage, relative(distRoot, source)))

  const manifest = {
    format: 'key-vault-xserver-release', version: 1, releaseId: id, createdAt: new Date().toISOString(),
    productionOrigin: 'https://updates.example.com', apiSchemaVersion: 3,
    containsSecrets: false,
    excludedByDesign: ['config.local.php', 'bootstrap.json', '.kvkey', '.env', 'xserver/bin/install.php'],
    deploymentOrder: ['database-backup', 'stage', 'php-lint-static', 'migrate', 'check-schema',
      'atomic-api-wrapper-switch', 'pwa-assets-index-service-worker', 'read-only-preflight'],
    files: [
      ...filesUnder(apiStage).map((path) => entry(path, apiStage, 'api-runtime')),
      ...filesUnder(pwaStage).map((path) => entry(path, pwaStage, 'pwa-static')),
    ],
  }
  const manifestPath = join(releaseRoot, 'release-manifest.json')
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, { encoding: 'utf8', flag: 'wx' })
  const apiArchive = join(releaseRoot, 'api-runtime.tar.gz')
  const pwaArchive = join(releaseRoot, 'pwa-static.tar.gz')
  createTarGz(apiStage, apiArchive); createTarGz(pwaStage, pwaArchive)
  rmSync(apiStage, { recursive: true }); rmSync(pwaStage, { recursive: true })
  const checksumLines = [apiArchive, pwaArchive, manifestPath]
    .map((path) => `${sha256(path)}  ${basename(path)}`)
  writeFileSync(join(releaseRoot, 'SHA256SUMS'), `${checksumLines.join('\n')}\n`, { encoding: 'ascii', flag: 'wx' })
  return { releaseRoot, manifest, archives: [apiArchive, pwaArchive] }
}

function argument(name) {
  const index = process.argv.indexOf(name); return index >= 0 ? process.argv[index + 1] : undefined
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const result = prepareXserverRelease({ releaseId: argument('--release-id') })
    console.log(JSON.stringify({ status: 'prepared', releaseRoot: result.releaseRoot,
      files: result.manifest.files.length, containsSecrets: false }, null, 2))
  } catch (error) {
    console.error(error instanceof Error ? error.message : 'Release preparation failed')
    process.exitCode = 1
  }
}
