export const SERVER_INSTALL_DEST_RE = /^[a-z_][a-z0-9_-]{0,31}@[a-z0-9-]+(?:\.[a-z0-9-]+)*:(?:\/(?!\.{1,2}(?:\/|$))[A-Za-z0-9._-]+)+$/u

export function placementLabelFor(fieldLabel: string): string {
  return /* i18n-data */ `配置先 ${fieldLabel}`
}

export function parsePlacementLabel(label: string): string | null {
  const prefix = /* i18n-data */ '配置先 '
  if (!label.startsWith(prefix)) return null
  const fieldLabel = label.slice(prefix.length)
  return fieldLabel.length > 0 && fieldLabel.trim() === fieldLabel ? fieldLabel : null
}
