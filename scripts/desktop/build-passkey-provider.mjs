import { spawnSync } from 'node:child_process'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

// key-vault-passkey-provider.exe (Windows passkey provider) is bundled as a resource, so it
// must exist before `tauri build` collects resources. It is its own crate (src-tauri/passkey-provider)
// because it carries its own manifest with the package identity, which tauri-build would duplicate.
// The output path is fixed (target inside that crate) because tauri.conf.json names it.
const app = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const env = { ...process.env }
delete env.CARGO_TARGET_DIR
const built = spawnSync('cargo', [
  'build', '--locked', '--release',
  '--manifest-path', join(app, 'src-tauri', 'passkey-provider', 'Cargo.toml'),
], { cwd: app, stdio: 'inherit', env })
if (built.error) throw built.error
process.exit(built.status ?? 1)
