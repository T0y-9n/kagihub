import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

// Builds the installer of the general edition. rustc writes the path of every source file into
// the panic messages of a release exe, and dependency sources live under the builder's home, so a
// plain build publishes the builder's Windows account name. The paths are renamed here, and the
// files that go into the installer are searched afterwards: a build that still names the builder, or
// that needs a runtime a clean Windows lacks, fails.
const app = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')

/** rustc uses the last prefix that matches, so the general folders come first. */
export function pathRenames({ home, cargoHome, rustupHome, source }) {
  const pairs = [[home, 'home'], [rustupHome, 'rustup'], [cargoHome, 'cargo'], [source, 'key-vault']]
  const seen = new Set()
  return pairs.flatMap(([folder, name]) => [folder, existsSync(folder) ? realpathSync.native(folder) : folder]
    .filter((path) => !seen.has(path) && seen.add(path))
    .map((path) => `--remap-path-prefix=${path}=${name}`))
}

/** Counts how often a file names a folder, in UTF-8 and UTF-16, with either slash and in any case. */
export function countFolder(bytes, folder) {
  const wanted = folder.replaceAll('\\', '/').toLowerCase()
  const count = (text) => text.replaceAll('\\\\', '/').replaceAll('\\', '/').toLowerCase().split(wanted).length - 1
  return count(bytes.toString('latin1')) + count(bytes.toString('utf16le')) + count(bytes.subarray(1).toString('utf16le'))
}

/** The bundler names the installer after productName, which has to stay Key-Vault; people download this name. */
export function downloadName(installer) {
  return installer.replace(/^Key-Vault_/, 'KagiHub_')
}

function filesUnder(path) {
  if (!existsSync(path)) throw new Error(`A file of the installer is missing: ${path}`)
  return readdirSync(path, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile()).map((entry) => join(entry.parentPath, entry.name))
}

export function filesNamingBuilder(paths, folders) {
  return paths.flatMap((path) => {
    const bytes = readFileSync(path)
    const found = folders.reduce((total, folder) => total + countFolder(bytes, folder), 0)
    return found ? [{ path, found }] : []
  })
}

/** Programs that load the Visual C++ runtime. A clean Windows does not have it, so they stop with an error box there. */
export function filesNeedingVisualC(paths) {
  return paths.filter((path) => /[.](exe|dll|node)$/i.test(path)).flatMap((path) => {
    const found = /(?:vcruntime|msvcp)[0-9]+[a-z0-9_]*[.]dll/i.exec(readFileSync(path).toString('latin1'))
    return found ? [{ path, found: found[0].toLowerCase() }] : []
  })
}

/** The folders of this PC that no shipped file may name. Cargo and rustup can live outside the home folder. */
export function builderFolders({ home, app, env }) {
  return [home, app, env.CARGO_HOME ?? join(home, '.cargo'), env.RUSTUP_HOME ?? join(home, '.rustup')]
}

function run(args, env) {
  const done = spawnSync(process.execPath, args, { cwd: app, stdio: 'inherit', env, windowsHide: true })
  if (done.error) throw done.error
  if (done.status !== 0) process.exit(done.status ?? 1)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const home = homedir()
  const renames = pathRenames({
    home,
    cargoHome: process.env.CARGO_HOME ?? join(home, '.cargo'),
    rustupHome: process.env.RUSTUP_HOME ?? join(home, '.rustup'),
    source: app,
  })
  const own = process.env.RUSTFLAGS?.split(' ').filter(Boolean) ?? []
  // The encoded form separates flags with 0x1f, so a folder name with a space stays one flag.
  const env = { ...process.env, CARGO_ENCODED_RUSTFLAGS: [...own, ...renames].join('\x1f') }
  run(['general-edition/generate-third-party.mjs', '--licenses', 'src-tauri/target/public-licenses'], env)
  run([join('node_modules', '@tauri-apps', 'cli', 'tauri.js'), 'build', '--bundles', 'nsis',
    '--config', 'src-tauri/tauri.public.conf.json', ...process.argv.slice(2)], env)

  const release = join(process.env.CARGO_TARGET_DIR ?? join(app, 'src-tauri', 'target'), 'release')
  const bundled = join(app, 'src-tauri', 'target', 'release')
  const shipped = [
    join(release, 'key-vault-desktop.exe'),
    join(bundled, 'key-vault-atomic-replace.exe'),
    join(bundled, 'kv-trust-company.exe'),
    join(app, 'src-tauri', 'passkey-provider', 'target', 'release', 'key-vault-passkey-provider.exe'),
    ...filesUnder(join(app, 'artifacts', 'windows', 'native-host-runtime', 'KeyVault-PC')),
    ...filesUnder(join(app, 'dist')),
  ]
  const leaks = filesNamingBuilder(shipped, builderFolders({ home, app, env: process.env }))
  console.log(`Checked ${shipped.length} files of the installer for the folders of this PC.`)
  if (leaks.length) {
    for (const { path, found } of leaks) console.error(`  ${relative(app, path)}: ${found}`)
    console.error('These files name the folders of the PC that built them. Do not publish this installer.')
    process.exit(1)
  }
  const needing = filesNeedingVisualC(shipped)
  if (needing.length) {
    for (const { path, found } of needing) console.error(`  ${relative(app, path)}: ${found}`)
    console.error('These programs do not start on a Windows without the Visual C++ runtime. Do not publish this installer.')
    process.exit(1)
  }
  const { version } = JSON.parse(readFileSync(join(app, 'src-tauri', 'tauri.conf.json'), 'utf8'))
  const nsis = join(release, 'bundle', 'nsis')
  const installers = readdirSync(nsis).filter((name) => name.startsWith(`Key-Vault_${version}_`) && name.endsWith('-setup.exe'))
  if (!installers.length) throw new Error(`No installer of ${version} in ${nsis}`)
  for (const name of installers) {
    copyFileSync(join(nsis, name), join(nsis, downloadName(name)))
    console.log(`Installer to publish: ${join(nsis, downloadName(name))}`)
  }
}
