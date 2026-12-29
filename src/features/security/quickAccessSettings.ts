export interface QuickAccessSettings {
  enabled: boolean
  shortcut: string
  autoTypeEnabled: boolean
  autoTypeShortcut: string
  summonEnabled: boolean
  summonShortcut: string
  lockOnMinimize: boolean
  lockOnTray: boolean
}

export const QUICK_ACCESS_STORAGE_KEY = 'key-vault:quick-access-settings'
export const DEFAULT_QUICK_ACCESS_SETTINGS: Readonly<QuickAccessSettings> = {
  enabled: true,
  shortcut: 'Ctrl+Shift+Space',
  autoTypeEnabled: true,
  autoTypeShortcut: 'Ctrl+Alt+A',
  summonEnabled: true,
  summonShortcut: 'Ctrl+Shift+K',
  lockOnMinimize: false,
  lockOnTray: false,
}

const MODIFIER_LABELS = new Map([
  ['ctrl', 'Ctrl'],
  ['alt', 'Alt'],
  ['shift', 'Shift'],
  ['win', 'Win'],
])
const MODIFIER_ORDER = ['Ctrl', 'Alt', 'Shift', 'Win']

export function normalizeGlobalShortcut(value: string): string | null {
  const parts = value.split('+').map(part => part.trim()).filter(Boolean)
  if (parts.length < 2) return null
  const keyPart = parts.at(-1) ?? ''
  const modifiers = new Set<string>()
  for (const part of parts.slice(0, -1)) {
    const modifier = MODIFIER_LABELS.get(part.toLocaleLowerCase('en-US'))
    if (!modifier || modifiers.has(modifier)) return null
    modifiers.add(modifier)
  }
  const upperKey = keyPart.toLocaleUpperCase('en-US')
  const key = upperKey === 'SPACE' ? 'Space' : /^F(?:[1-9]|1[0-2])$/u.test(upperKey) || /^[A-Z0-9]$/u.test(upperKey) ? upperKey : null
  if (!key) return null
  // Registered for the whole of Windows, Shift with a typing key would stop that character everywhere.
  if (modifiers.size === 1 && modifiers.has('Shift') && !/^F\d/u.test(key)) return null
  return [...MODIFIER_ORDER.filter(modifier => modifiers.has(modifier)), key].join('+')
}

export function readQuickAccessSettings(storage: Pick<Storage, 'getItem'> = localStorage): QuickAccessSettings {
  let parsed: unknown
  try { parsed = JSON.parse(storage.getItem(QUICK_ACCESS_STORAGE_KEY) ?? 'null') } catch { parsed = null }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return { ...DEFAULT_QUICK_ACCESS_SETTINGS }
  const saved = parsed as Partial<Record<keyof QuickAccessSettings, unknown>>
  return {
    enabled: typeof saved.enabled === 'boolean' ? saved.enabled : DEFAULT_QUICK_ACCESS_SETTINGS.enabled,
    shortcut: typeof saved.shortcut === 'string' ? normalizeGlobalShortcut(saved.shortcut) ?? DEFAULT_QUICK_ACCESS_SETTINGS.shortcut : DEFAULT_QUICK_ACCESS_SETTINGS.shortcut,
    autoTypeEnabled: typeof saved.autoTypeEnabled === 'boolean' ? saved.autoTypeEnabled : DEFAULT_QUICK_ACCESS_SETTINGS.autoTypeEnabled,
    autoTypeShortcut: typeof saved.autoTypeShortcut === 'string' ? normalizeGlobalShortcut(saved.autoTypeShortcut) ?? DEFAULT_QUICK_ACCESS_SETTINGS.autoTypeShortcut : DEFAULT_QUICK_ACCESS_SETTINGS.autoTypeShortcut,
    summonEnabled: typeof saved.summonEnabled === 'boolean' ? saved.summonEnabled : DEFAULT_QUICK_ACCESS_SETTINGS.summonEnabled,
    summonShortcut: typeof saved.summonShortcut === 'string' ? normalizeGlobalShortcut(saved.summonShortcut) ?? DEFAULT_QUICK_ACCESS_SETTINGS.summonShortcut : DEFAULT_QUICK_ACCESS_SETTINGS.summonShortcut,
    lockOnMinimize: typeof saved.lockOnMinimize === 'boolean' ? saved.lockOnMinimize : DEFAULT_QUICK_ACCESS_SETTINGS.lockOnMinimize,
    lockOnTray: typeof saved.lockOnTray === 'boolean' ? saved.lockOnTray : DEFAULT_QUICK_ACCESS_SETTINGS.lockOnTray,
  }
}

export function saveQuickAccessSettings(value: QuickAccessSettings, storage: Pick<Storage, 'setItem'> = localStorage): void {
  const shortcut = normalizeGlobalShortcut(value.shortcut) ?? DEFAULT_QUICK_ACCESS_SETTINGS.shortcut
  const autoTypeShortcut = normalizeGlobalShortcut(value.autoTypeShortcut) ?? DEFAULT_QUICK_ACCESS_SETTINGS.autoTypeShortcut
  const summonShortcut = normalizeGlobalShortcut(value.summonShortcut) ?? DEFAULT_QUICK_ACCESS_SETTINGS.summonShortcut
  storage.setItem(QUICK_ACCESS_STORAGE_KEY, JSON.stringify({ ...value, shortcut, autoTypeShortcut, summonShortcut }))
}
