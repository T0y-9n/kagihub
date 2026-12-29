import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

// The helper is bundled as a resource of the desktop app, so it must exist
// before `tauri build` collects resources. Building it needs the resource
// list switched off. Passing TAURI_CONFIG through the environment here keeps
// the JSON intact; `set TAURI_CONFIG={"..."}` inside a cmd command line did
// not survive Windows argument quoting.
const app = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const built = spawnSync('cargo', [
  'build', '--locked', '--release',
  '--manifest-path', join(app, 'src-tauri', 'Cargo.toml'),
  '--bin', 'key-vault-atomic-replace',
  '--bin', 'key-vault-cli',
  ...(process.platform === 'win32'
    ? ['--features', 'adapter-connector', '--bin', 'code-rei-adapter-host', '--bin', 'kv-trust-company']
    : []),
], {
  cwd: app,
  stdio: 'inherit',
  env: { ...process.env, TAURI_CONFIG: JSON.stringify({ bundle: { resources: null } }) },
})
if (built.error) throw built.error
if (built.status !== 0) process.exit(built.status ?? 1)
// tauri.conf.json lists the helper at src-tauri/target/release. When CARGO_TARGET_DIR points the
// build elsewhere, the helper lands there instead and bundling fails with "resource path doesn't
// exist" (or silently picks up a stale copy left from an earlier build), so put it where the bundle looks.
const targetDir = process.env.CARGO_TARGET_DIR
if (process.platform === 'win32') {
  const cli = join(app, 'artifacts', 'windows', 'native-host-runtime', 'KeyVault-PC', 'cli')
  mkdirSync(cli, { recursive: true })
  copyFileSync(join(targetDir ?? join(app, 'src-tauri', 'target'), 'release', 'key-vault-cli.exe'), join(cli, 'key-vault-cli.exe'))
  const connectors = join(cli, '..', 'connectors')
  mkdirSync(connectors, { recursive: true })
  copyFileSync(join(targetDir ?? join(app, 'src-tauri', 'target'), 'release', 'code-rei-adapter-host.exe'), join(connectors, 'code-rei-adapter-host.exe'))
}
if (targetDir) {
  const bundled = join(app, 'src-tauri', 'target', 'release')
  mkdirSync(bundled, { recursive: true })
  copyFileSync(join(targetDir, 'release', 'key-vault-atomic-replace.exe'), join(bundled, 'key-vault-atomic-replace.exe'))
  if (process.platform === 'win32') {
    copyFileSync(join(targetDir, 'release', 'kv-trust-company.exe'), join(bundled, 'kv-trust-company.exe'))
  }
}
