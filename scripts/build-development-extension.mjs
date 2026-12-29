import { cp, mkdir, readFile, readdir, writeFile } from 'node:fs/promises'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { DEVELOPMENT_APP_ORIGIN_BUILD } from '../extension/security.js'
import { extensionRoot } from './build-firefox-extension.mjs'
import { extensionRuntimeFiles } from './desktop/extension-runtime.mjs'

export function enableDevelopmentAppOrigins(manifest) {
  manifest.version_name = DEVELOPMENT_APP_ORIGIN_BUILD
  manifest.externally_connectable.matches = [
    ...new Set([...manifest.externally_connectable.matches, 'http://localhost/*', 'http://127.0.0.1/*']),
  ]
}

async function build(output) {
  const fromSource = relative(extensionRoot, output)
  if (!fromSource || (!isAbsolute(fromSource) && fromSource !== '..' && !fromSource.startsWith('..' + sep))) {
    throw new Error('Build the development extension outside the extension source. 開発用拡張は拡張のソースの外に作ってください。')
  }
  await mkdir(output, { recursive: true })
  if ((await readdir(output)).length) {
    throw new Error(`The output folder already has files in it. Choose a new or empty folder. 出力先のフォルダーには、すでにファイルがあります。新しいフォルダーか空のフォルダーを指定してください: ${output}`)
  }
  for (const file of extensionRuntimeFiles(extensionRoot)) {
    const target = join(output, file)
    await mkdir(dirname(target), { recursive: true })
    await cp(join(extensionRoot, file), target)
  }
  const manifest = JSON.parse(await readFile(join(extensionRoot, 'manifest.json'), 'utf8'))
  enableDevelopmentAppOrigins(manifest)
  await writeFile(join(output, 'manifest.json'), JSON.stringify(manifest, null, 2))
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const directory = process.argv[2] ?? fileURLToPath(new URL('../artifacts/development-extension', import.meta.url))
  await build(resolve(directory)).catch((error) => {
    console.error(error.message)
    process.exitCode = 1
  })
}
