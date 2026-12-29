/**
 * The name to show for a connected app. Our own tools register under their
 * original names, and the broker compares those names with the ones it stored, so they stay as sent and
 * only what the person reads carries the product name.
 */
export function shownAppName(registered: string): string {
  return registered.replace(/^Key[ -]Vault (CLI|Desktop)$/, 'KagiHub $1')
    .replace(/^Code:Rei Desktop Browser$/, 'KagiHub Browser Login')
    .replace(/^Code:Rei Server Install$/, 'KagiHub Server Install')
}
