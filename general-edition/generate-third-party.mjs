// Writes THIRD_PARTY.md: every third-party component that ends up in the Windows installer or the sync server, with its license.
// The list is read from the lock files and installed packages, never typed by hand.
//   node general-edition/generate-third-party.mjs          rewrite the file
//   node general-edition/generate-third-party.mjs --check  fail when the file no longer matches
//   node general-edition/generate-third-party.mjs --licenses <folder>
//     write the full licence texts the public installer carries (build:desktop:public runs this)
import { execFileSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { NODE_RUNTIME } from '../scripts/desktop/node-runtime.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const app = dirname(here)
const output = join(here, 'THIRD_PARTY.md')
const readJson = path => JSON.parse(readFileSync(path, 'utf8'))
const byName = (a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.version < b.version ? -1 : a.version > b.version ? 1 : 0)

/** Normal (not build or dev) dependencies for 64-bit Windows, from a crate's lock file. */
function rustPackages(manifest) {
  const metadata = JSON.parse(execFileSync('cargo', [
    'metadata', '--format-version', '1', '--locked', '--filter-platform', 'x86_64-pc-windows-msvc',
    '--manifest-path', join(app, manifest),
  ], { maxBuffer: 2 ** 28, windowsHide: true, stdio: ['ignore', 'pipe', 'inherit'] }))
  const nodes = new Map(metadata.resolve.nodes.map(node => [node.id, node]))
  const reached = new Set()
  const queue = [...metadata.workspace_members]
  while (queue.length) {
    const id = queue.pop()
    if (reached.has(id)) continue
    reached.add(id)
    for (const dependency of nodes.get(id).deps)
      if (dependency.dep_kinds.some(kind => kind.kind === null)) queue.push(dependency.pkg)
  }
  // A package without a source is part of Key-Vault itself.
  return metadata.packages.filter(item => reached.has(item.id) && item.source).map(item => ({
    name: item.name, version: item.version, license: item.license ?? '', url: item.repository ?? '',
    folder: dirname(item.manifest_path),
    // Some crates are published without their licence file; another crate of the same repository has it.
    siblings: metadata.packages.filter(other => other.source && item.repository && other.repository === item.repository)
      .map(other => dirname(other.manifest_path)).sort(),
  }))
}

/** The named packages and everything they depend on, resolved the way Node resolves them. */
function npmPackages(root, names) {
  const found = new Map()
  const visit = (name, from, optional) => {
    let folder = from
    while (!existsSync(join(folder, 'node_modules', name, 'package.json'))) {
      const parent = dirname(folder)
      if (parent === folder) {
        if (optional) return
        throw new Error(`${name} is not installed; run npm ci first`)
      }
      folder = parent
    }
    const location = join(folder, 'node_modules', name)
    if (found.has(location)) return
    const info = readJson(join(location, 'package.json'))
    const repository = typeof info.repository === 'string' ? info.repository : info.repository?.url ?? info.homepage ?? ''
    found.set(location, {
      folder: location, siblings: [], name: info.name, version: info.version, license: typeof info.license === 'string' ? info.license : '',
      url: repository.replace(/^git\+/u, '').replace(/^git:\/\//u, 'https://').replace(/^git@github\.com:/u, 'https://github.com/').replace(/^ssh:\/\/git@/u, 'https://').replace(/^github:|^(?=[\w-]+\/[\w.-]+$)/u, 'https://github.com/').replace('https://git@', 'https://').replace(/\.git$/u, ''),
    })
    for (const child of Object.keys(info.dependencies ?? {})) visit(child, location, false)
    for (const child of Object.keys(info.optionalDependencies ?? {})) visit(child, location, true)
  }
  for (const name of names) visit(name, root, false)
  return [...found.values()]
}

/** Packages the window's own source imports; package.json also lists the server's, which have their own table. */
function importedByWindow() {
  const names = new Set(Object.keys(readJson(join(app, 'package.json')).dependencies))
  const used = new Set()
  for (const file of readdirSync(join(app, 'src'), { recursive: true })) {
    if (!/\.tsx?$/u.test(file) || /\.test\.|\.d\.ts$/u.test(file)) continue
    const text = readFileSync(join(app, 'src', file), 'utf8')
    for (const [, specifier] of text.matchAll(/(?:from|import)\s*\(?\s*['"]([^'"]+)['"]/gu)) {
      const name = specifier.split('/').slice(0, specifier.startsWith('@') ? 2 : 1).join('/')
      if (names.has(name)) used.add(name)
    }
  }
  return [...used]
}

// vite-plugin-pwa writes these into the built window and its service worker; no source file imports them.
const SERVICE_WORKER = ['workbox-window', 'workbox-core', 'workbox-precaching', 'workbox-routing', 'workbox-strategies']

const unique = packages => [...new Map(packages.map(item => [`${item.name}@${item.version}`, item])).values()].sort(byName)
const LICENSE_FILE = /^(?:licen[cs]e|copying|copyright|notice|unlicense)/iu
const readText = path => readFileSync(path, 'utf8').replaceAll('\r\n', '\n').trim()

/** The licence texts a package was published with. Fails rather than leaving a package out. */
function licenseTexts(item) {
  for (const folder of [item.folder, ...item.siblings]) {
    const files = readdirSync(folder, { withFileTypes: true }).filter(entry => entry.isFile() && LICENSE_FILE.test(entry.name))
    if (files.length) return files.map(entry => readText(join(folder, entry.name)))
  }
  // Copied from the repository itself (the file has its name), for packages that publish no licence file.
  const copy = join(here, 'licenses', `${basename(item.url ?? '')}.txt`)
  if (existsSync(copy)) return [readText(copy)]
  throw new Error(`No licence text for ${item.name} ${item.version} (${item.license}); add ${copy}`)
}

/** One text per distinct licence, with every component it covers named above it. */
function fullTexts(packages) {
  const covered = new Map()
  for (const item of unique(packages))
    for (const text of new Set(licenseTexts(item))) covered.set(text, [...covered.get(text) ?? [], `${item.name} ${item.version}`])
  const rule = '='.repeat(78)
  return [...covered].map(([text, names]) => `${rule}\n${names.join(', ')}\n${rule}\n\n${text}\n`).join('\n')
}

function table(packages) {
  const rows = unique(packages)
  const missing = rows.filter(item => !item.license)
  if (missing.length) throw new Error(`No licence recorded for: ${missing.map(item => item.name).join(', ')}`)
  return ['| Name / 名前 | Version / 版 | License / ライセンス |', '|---|---|---|',
    ...rows.map(item => `| ${item.url ? `[${item.name}](${item.url})` : item.name} | ${item.version} | ${item.license} |`)].join('\n')
}

const windowPackages = npmPackages(app, [...importedByWindow(), ...SERVICE_WORKER])
const brokerPackages = npmPackages(join(app, 'broker'), Object.keys(readJson(join(app, 'broker/package.json')).dependencies))
const nativePackages = [...rustPackages('src-tauri/Cargo.toml'), ...rustPackages('src-tauri/passkey-provider/Cargo.toml')]
// The server is installed from its lock file on the user's machine, so what is installed here does not matter.
const serverPackages = Object.entries(readJson(join(app, 'server/package-lock.json')).packages)
  .filter(([path, item]) => path && !item.dev).map(([path, item]) => {
    const name = path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length)
    return { name, version: item.version, license: item.license ?? '', url: `https://www.npmjs.com/package/${name}` }
  })
// Data and code that no lock file records.
const vendored = (name, version, folder) => ({ name, version, folder: join(app, folder), siblings: [] })
const vendoredItems = [
  vendored('Apple Password Manager Resources', '(password-rules.json)', 'extension/resources/password-rules'),
  vendored('OpenBSD blowfish.c', '1.21', 'general-edition/licenses/openbsd-blowfish'),
  vendored('OpenBSD bcrypt_pbkdf.c', '1.17', 'general-edition/licenses/openbsd-bcrypt-pbkdf'),
  vendored('Public Suffix List', '(inside tldts)', 'general-edition/licenses/public-suffix-list'),
  vendored('EFF Large Wordlist', '(2016-07-18)', 'general-edition/licenses/eff-large-wordlist'),
]
const text = `# Third-party components and licenses / 使っている部品とライセンス

[First page](../README.md) ・ [最初のページへ](../README.ja.md)

> \`generate-third-party.mjs\` writes this list from the records of the dependencies used in the build. Do not edit it by hand.
>
> この一覧は \`generate-third-party.mjs\` が、組み立てに使う依存の記録から作ります。手で直さないでください。

KagiHub itself is under the GNU GPL, version 3 or later, with a term that asks you to keep its name. See \`LICENSE\` and \`NOTICE.md\` in the source, or in the \`licenses\` folder where the public version is installed. The components below keep their own licenses. Their full license texts are in \`licenses/THIRD_PARTY_LICENSES.txt\` where the public version is installed.

KagiHub 自身は GNU GPL の第 3 版以降です。元にした物に名前を残す条件が付きます。ソースの \`LICENSE\` と \`NOTICE.md\`、または公開版のインストール先の \`licenses\` フォルダにあります。下の部品は、それぞれのライセンスのままです。各部品のライセンスの全文は、公開版のインストール先の \`licenses/THIRD_PARTY_LICENSES.txt\` に入ります。

## Runtime of the connecting part / 仲介役を動かす実行環境

${table([{ name: 'Node.js', version: NODE_RUNTIME.version, license: 'MIT', url: 'https://github.com/nodejs/node' }])}

The licenses of the components inside Node.js are in \`runtime/NODE-LICENSE.txt\` where the app is installed.

Node.js に含まれる部品のライセンスは、インストール先の \`runtime/NODE-LICENSE.txt\` に入っています。

## Window / 画面

${table(windowPackages)}

These are included as well:

- [Public Suffix List](https://publicsuffix.org/), a list of domain boundaries (MPL-2.0), inside tldts.
- [EFF Large Wordlist](https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt), used to make passphrases ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), Electronic Frontier Foundation). Only the dice numbers were removed.
- Code that reads encrypted SSH keys, rewritten from OpenBSD's blowfish.c (Copyright 1997 Niels Provos, BSD 3-Clause) and bcrypt_pbkdf.c (Copyright 2013 Ted Unangst, ISC).

部品のほかに、次の物が入っています。

- ドメインの区切りの一覧 [Public Suffix List](https://publicsuffix.org/)（MPL-2.0）。tldts の中にあります。
- パスフレーズを作る時の単語の一覧 [EFF Large Wordlist](https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt)（[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)、Electronic Frontier Foundation）。さいころの番号だけを外しました。
- 暗号化された SSH 鍵を読む処理。OpenBSD の blowfish.c と bcrypt_pbkdf.c（Copyright 1997 Niels Provos、2013 Ted Unangst）を書き直したものです。前者は BSD 3 条項、後者は ISC です。

## Browser extension / ブラウザの拡張機能

- [Apple Password Manager Resources](https://github.com/apple/password-manager-resources), the password rules of each site (MIT, Copyright 2020 - 2026 Apple Inc.).

- サイトごとのパスワードの決まり [Apple Password Manager Resources](https://github.com/apple/password-manager-resources)（MIT、Copyright 2020 - 2026 Apple Inc.）。

## Connecting part / 仲介役（ブラウザの拡張機能や AI とアプリをつなぐ部分）

${table(brokerPackages)}

## App and Windows passkeys / アプリ本体と Windows のパスキー

${table(nativePackages)}

The Rust standard library (MIT or Apache-2.0) is included as well. Its copyright notices are in \`licenses/RUST-STANDARD-LIBRARY.html\` where the public version is installed.

Rust の標準ライブラリ（MIT または Apache-2.0）も入っています。その著作権の表示は、公開版のインストール先の \`licenses/RUST-STANDARD-LIBRARY.html\` に入ります。

## Sync server (Node version) / 同期サーバー（Node 版）

These are not in the installer. They are installed on your server when it is built. The PHP version uses no third-party components.

インストーラには入っていません。サーバーを組み立てる時に、あなたのサーバーに入ります。PHP 版は外の部品を使っていません。

${table(serverPackages)}
`
const licensesAt = process.argv.indexOf('--licenses')
if (licensesAt > 0) {
  if (!process.argv[licensesAt + 1]) throw new Error('--licenses needs a folder')
  const folder = resolve(process.argv[licensesAt + 1])
  const everything = [...windowPackages, ...brokerPackages, ...nativePackages, ...vendoredItems]
  // MPL-2.0 asks for the address of the source code next to the program itself.
  const index = unique(everything).map(item => [`${item.name} ${item.version}`, item.license, item.url].filter(Boolean).join(' | ')).join('\n')
  const texts = fullTexts(everything)
  mkdirSync(folder, { recursive: true })
  writeFileSync(join(folder, 'THIRD_PARTY_LICENSES.txt'),
    `Third-party software in KagiHub: ${unique(everything).length} components.\nNode.js: see runtime/NODE-LICENSE.txt. Rust standard library: see RUST-STANDARD-LIBRARY.html.\n\nName and version | licence | source code\n\n${index}\n\n${texts}`)
  // KagiHub's own license travels with the program, as section 4 of the GPL asks.
  for (const name of ['LICENSE', 'NOTICE.md']) copyFileSync(join(app, name), join(folder, name))
  // The toolchain that compiles the app describes the standard library it links in.
  const toolchain = execFileSync('rustc', ['--print', 'sysroot'], { encoding: 'utf8', windowsHide: true }).trim()
  copyFileSync(join(toolchain, 'share/doc/rust/COPYRIGHT-library.html'), join(folder, 'RUST-STANDARD-LIBRARY.html'))
  console.log(`${unique(everything).length} components written to ${folder}`)
} else if (process.argv.includes('--check')) {
  if (!existsSync(output) || readFileSync(output, 'utf8').replaceAll('\r\n', '\n') !== text) {
    console.error('THIRD_PARTY.md is out of date. Run: npm run docs:third-party')
    process.exitCode = 1
  }
} else writeFileSync(output, text)
