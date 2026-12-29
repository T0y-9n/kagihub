// Test-only host page module: mounts the real KeePassImportDialog in a real browser page served by Vite,
// so a browser test can render it for a role the generated local vault cannot have (a member who may not
// write to the shared space). The import callback is supplied by the test and writes the real vault.
import { createElement } from 'react'
import { createRoot } from 'react-dom/client'
import { KeePassImportDialog } from '../src/components/KeePassImportDialog'
import type { VaultEntry } from '../src/features/vault/types'

export function mountKeePassImportDialog(target: HTMLElement, props: {
  existing: VaultEntry[]
  canWriteShared: boolean
  onImport: (entries: VaultEntry[], summary: string) => Promise<boolean>
}) {
  const root = createRoot(target)
  root.render(createElement(KeePassImportDialog, { ...props, onClose: () => root.unmount() }))
  return () => root.unmount()
}
