import { spawnSync } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, rmSync } from 'node:fs'
import { dirname, join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { extensionRuntimeFiles } from './extension-runtime.mjs'
import { bundleCli, bundleDedicatedCli } from './cli-runtime.mjs'
import { ensureNodeRuntime } from './node-runtime.mjs'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const staging = join(root, 'artifacts', 'windows', 'native-host-runtime')
const runtimeRoot = join(staging, 'KeyVault-PC', 'runtime')
const brokerSource = join(root, 'broker')
const brokerRuntimeRoot = join(staging, 'KeyVault-PC', 'broker')
const extensionSource = join(root, 'extension')
const extensionRuntimeRoot = join(staging, 'KeyVault-PC', 'extension')
const cliRuntimeRoot = join(staging, 'KeyVault-PC', 'cli')

const { node: nodeExecutable } = await ensureNodeRuntime(runtimeRoot)
if (!brokerRuntimeRoot.startsWith(`${staging}${sep}`)) throw new Error('Invalid broker staging path')
rmSync(brokerRuntimeRoot, { recursive: true, force: true })
mkdirSync(brokerRuntimeRoot, { recursive: true })
// Type declarations and source maps only serve a developer checkout, so they are not installed.
cpSync(join(brokerSource, 'dist'), join(brokerRuntimeRoot, 'dist'), {
  recursive: true,
  filter: (source) => !/\.(?:d\.ts|js\.map)$/u.test(source),
})
cpSync(join(brokerSource, 'package.json'), join(brokerRuntimeRoot, 'package.json'))
cpSync(join(brokerSource, 'package-lock.json'), join(brokerRuntimeRoot, 'package-lock.json'))
const npmCli = process.env.npm_execpath
if (!npmCli || !existsSync(npmCli)) throw new Error('npm CLI path is unavailable')
const installed = spawnSync(process.execPath, [npmCli, 'ci', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund'], {
  cwd: brokerRuntimeRoot,
  stdio: 'inherit',
})
if (installed.status !== 0) throw new Error('Could not prepare the broker production dependencies')
// The setup ships the browser extension next to the app, so it is loaded once from the install folder and
// every app update refreshes it (rather than loading it from a developer checkout that other work changes).
if (!extensionRuntimeRoot.startsWith(`${staging}${sep}`)) throw new Error('Invalid extension staging path')
rmSync(extensionRuntimeRoot, { recursive: true, force: true })
for (const file of extensionRuntimeFiles(extensionSource)) {
  const target = join(extensionRuntimeRoot, ...file.split('/'))
  mkdirSync(dirname(target), { recursive: true })
  cpSync(join(extensionSource, ...file.split('/')), target)
}
// kv ships as cli\kv.cmd next to the app, so it is typed from the install folder, not from a developer checkout.
if (!cliRuntimeRoot.startsWith(`${staging}${sep}`)) throw new Error('Invalid CLI staging path')
rmSync(cliRuntimeRoot, { recursive: true, force: true })
await bundleCli(root, cliRuntimeRoot)
if (process.platform === 'win32') await bundleDedicatedCli(root, cliRuntimeRoot, nodeExecutable)
process.stdout.write(`Native Messaging runtime ready: ${nodeExecutable}\nBroker runtime ready: ${brokerRuntimeRoot}\nExtension ready: ${extensionRuntimeRoot}\nCLI ready: ${cliRuntimeRoot}\n`)
