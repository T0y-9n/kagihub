import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { builderFolders, countFolder, downloadName, filesNamingBuilder, filesNeedingVisualC, pathRenames } from './build-public.mjs'

test('a folder is found in UTF-8 and UTF-16, with either slash and in any case', () => {
  const folder = 'C:\\Users\\builder'
  assert.equal(countFolder(Buffer.from('x C:\\Users\\Builder\\a c:/users/builder/b'), folder), 2)
  assert.equal(countFolder(Buffer.from('"C:\\\\Users\\\\builder\\\\a"'), folder), 1)
  assert.equal(countFolder(Buffer.from(folder, 'utf16le'), folder), 1)
  assert.equal(countFolder(Buffer.concat([Buffer.from([0]), Buffer.from(folder, 'utf16le')]), folder), 1)
  assert.equal(countFolder(Buffer.from('C:\\Users\\someone'), folder), 0)
})

test('a shipped file that names the cargo or rustup folder is reported wherever those folders are', () => {
  const root = mkdtempSync(join(tmpdir(), 'kv-public-tools-'))
  try {
    const home = join(root, 'home'), app = join(root, 'app')
    const folders = builderFolders({ home, app, env: { CARGO_HOME: join(root, 'tools', 'cargo'), RUSTUP_HOME: join(root, 'tools', 'rustup') } })
    const shipped = ['cargo', 'rustup', 'elsewhere'].map((name) => {
      const path = join(root, `${name}.exe`)
      writeFileSync(path, `panicked at ${join(root, 'tools', name, 'lib.rs')}`)
      return path
    })
    assert.deepEqual(filesNamingBuilder(shipped, folders).map(({ path }) => path), shipped.slice(0, 2))
    assert.deepEqual(builderFolders({ home, app, env: {} }), [home, app, join(home, '.cargo'), join(home, '.rustup')])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('a real release exe names its source folder until the paths are renamed', () => {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), 'kv-public-')))
  try {
    const source = join(root, 'src folder')
    mkdirSync(source)
    const main = join(source, 'main.rs')
    writeFileSync(main, 'fn main() { let n = std::env::args().count(); if n > 1 { panic!("{n}") } }\n')
    const build = (name, flags) => {
      const exe = join(root, name)
      const done = spawnSync('rustc', ['-O', '-Cstrip=symbols', ...flags, main, '-o', exe], { encoding: 'utf8', windowsHide: true })
      assert.equal(done.status, 0, done.stderr)
      return exe
    }
    const plain = build('plain.exe', [])
    assert.deepEqual(filesNamingBuilder([plain], [root]).map((item) => item.path), [plain])
    const renamed = build('renamed.exe', pathRenames({ home: root, cargoHome: join(root, '.cargo'), rustupHome: join(root, '.rustup'), source }))
    assert.deepEqual(filesNamingBuilder([renamed], [root]), [])
    assert.ok(readFileSync(renamed).toString('latin1').replaceAll('\\', '/').includes('key-vault/main.rs'))
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('the installer people download carries the shown name', () => {
  assert.equal(downloadName('Key-Vault_0.1.89_x64-setup.exe'), 'KagiHub_0.1.89_x64-setup.exe')
})

test('a program that needs the Visual C++ runtime, which a clean Windows lacks, is reported', { skip: process.platform !== 'win32' }, () => {
  const root = mkdtempSync(join(tmpdir(), 'kv-public-crt-'))
  try {
    const main = join(root, 'main.rs')
    writeFileSync(main, 'fn main() { println!("{:?}", std::env::args().collect::<Vec<_>>()) }')
    const [needs, carries] = [['needs.exe', '-crt-static'], ['carries.exe', '+crt-static']].map(([name, feature]) => {
      const exe = join(root, name)
      const done = spawnSync('rustc', ['-O', `-Ctarget-feature=${feature}`, main, '-o', exe], { encoding: 'utf8', windowsHide: true })
      assert.equal(done.status, 0, done.stderr)
      return exe
    })
    const text = join(root, 'notes.txt')
    writeFileSync(text, 'VCRUNTIME140.dll')
    assert.deepEqual(filesNeedingVisualC([needs, carries, text]), [{ path: needs, found: 'vcruntime140.dll' }])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
