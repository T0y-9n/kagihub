import { readdirSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import { pathToFileURL } from 'node:url'

// Developer-only parts of the extension folder: tests, the browser e2e harness, notes, type stubs,
// the icon generator and test fixtures. Chrome never loads them, so the setup leaves them out.
const developerOnly = [
  /\.node-test\.mjs$/,
  // Tests that drive a real Chromium (passkey-page, self-reload); they import the e2e harness.
  /\.browser\.mjs$/,
  /^e2e\//,
  /(^|\/)README\.md$/,
  /\.d\.ts$/,
  /\.ps1$/,
  /-fixtures\.json$/,
]

// Lists the extension files the setup ships, as forward-slash paths relative to the extension folder.
export function extensionRuntimeFiles(extensionDir) {
  const files = []
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name)
      const name = relative(extensionDir, path).split(sep).join('/')
      if (entry.isDirectory()) {
        // Skip a developer-only folder as a whole (the trailing slash lets the folder patterns match it).
        if (!developerOnly.some((pattern) => pattern.test(`${name}/`))) walk(path)
      } else if (!developerOnly.some((pattern) => pattern.test(name))) files.push(name)
    }
  }
  walk(extensionDir)
  return files.sort()
}

// The PowerShell package build asks for the list by running this file with the extension folder.
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (!process.argv[2]) throw new Error('Usage: node extension-runtime.mjs <extension folder>')
  process.stdout.write(`${extensionRuntimeFiles(resolve(process.argv[2])).join('\n')}\n`)
}
