import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

// The Node.js that runs the broker, the CLI and the native messaging host. It comes from nodejs.org, and
// every step is checked against the hashes of https://nodejs.org/dist/v<version>/SHASUMS256.txt.
export const NODE_RUNTIME = {
  version: '24.19.0',
  archive: '57f71ab3652e797d84acddc79c81cc9ff1c6ddb2a1974cdb83f00fee9bff4c73',
  node: '3602f2bb1a10f2cbab4c36886218a33c1ab3db87290e73b033c46c77147d0237',
  license: 'd9c4eeda951d6d08f4aa1316b61aafcf67e6da5f79b18f8edeb56fa6abdc038c',
}

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex')

const holds = (path, hash) => existsSync(path) && sha256(readFileSync(path)) === hash

/** Leaves node.exe and NODE-LICENSE.txt in `folder`, and downloads them only when they are not there yet. */
export async function ensureNodeRuntime(folder, runtime = NODE_RUNTIME) {
  const node = join(folder, 'node.exe')
  const license = join(folder, 'NODE-LICENSE.txt')
  if (holds(node, runtime.node) && holds(license, runtime.license)) return { node, license }

  const name = `node-v${runtime.version}-win-x64`
  const archive = join(dirname(folder), `${name}.zip`)
  mkdirSync(folder, { recursive: true })
  if (!holds(archive, runtime.archive)) {
    const response = await fetch(`https://nodejs.org/dist/v${runtime.version}/${name}.zip`)
    if (!response.ok) throw new Error(`nodejs.org answered ${response.status} for ${name}.zip`)
    const bytes = Buffer.from(await response.arrayBuffer())
    if (sha256(bytes) !== runtime.archive) throw new Error(`${name}.zip does not have the pinned hash`)
    writeFileSync(archive, bytes)
  }
  // Windows' own tar reads zip files and drive paths. Git Bash puts GNU tar first on PATH, which reads "C:"
  // as a remote host.
  const tar = process.platform === 'win32' && process.env.SystemRoot ? join(process.env.SystemRoot, 'System32', 'tar.exe') : 'tar'
  const extracted = spawnSync(tar, ['-xf', archive, '-C', folder, '--strip-components=1', `${name}/node.exe`, `${name}/LICENSE`], { stdio: 'inherit' })
  if (extracted.status !== 0) throw new Error(`Could not extract ${name}.zip`)
  renameSync(join(folder, 'LICENSE'), license)
  if (!holds(node, runtime.node) || !holds(license, runtime.license)) throw new Error('The extracted Node.js runtime does not have the pinned hashes')
  return { node, license }
}
