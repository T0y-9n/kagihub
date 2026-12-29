import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import { SHIPPED_EXTENSION_ID } from '../integrations/browserExtension'
import { BrowserExtensionDialog } from './BrowserExtensionDialog'

// Chrome derives an unpacked extension's ID from the manifest "key": the first 32 hex digits of the
// SHA-256 of the key, each digit written as a-p.
function idFromManifestKey(): string {
  const manifest = JSON.parse(readFileSync(new URL('../../extension/manifest.json', import.meta.url), 'utf8')) as { key: string }
  const digest = createHash('sha256').update(Buffer.from(manifest.key, 'base64')).digest('hex').slice(0, 32)
  return [...digest].map((digit) => String.fromCharCode(97 + parseInt(digit, 16))).join('')
}

it('the shipped extension ID is the one Chrome gives the extension folder the setup installs', () => {
  expect(SHIPPED_EXTENSION_ID).toBe(idFromManifestKey())
})

it('starts with the shipped extension ID so nobody has to copy it from the options page', () => {
  const html = renderToStaticMarkup(<BrowserExtensionDialog onConnect={async () => undefined} onClose={() => undefined} />)
  expect(html).toContain(`value="${SHIPPED_EXTENSION_ID}"`)
})

it('names the folder the desktop setup installs the extension into', () => {
  const html = renderToStaticMarkup(<BrowserExtensionDialog onConnect={async () => undefined} onClose={() => undefined} />)
  expect(html).toContain('C:\\Program Files\\Key-Vault\\extension')
})
