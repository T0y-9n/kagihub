// Test-only host page module: mounts the real SecuritySettingsDialog in a real browser page served by Vite,
// so a browser test can press the breach check with generated entries and watch the real network.
import { createElement } from 'react'
import { createRoot } from 'react-dom/client'
import { SecuritySettingsDialog } from '../src/components/SecuritySettingsDialog'
import type { VaultEntry } from '../src/features/vault/types'

export function mountSecurityDialog(target: HTMLElement, entries: VaultEntry[]) {
  const root = createRoot(target)
  root.render(createElement(SecuritySettingsDialog, { entries, value: 5, onChange: () => {}, onOpenEntry: () => {},
    onClose: () => root.unmount() }))
  return () => root.unmount()
}
