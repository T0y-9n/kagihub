import { isTauri } from '@tauri-apps/api/core'
import { t, tKey } from '../../i18n/translate.ts'

export type KeyboardShortcutAction =
  | 'focus-search'
  | 'copy-username'
  | 'copy-password'
  | 'copy-totp'
  | 'open-site'
  | 'new-entry'
  | 'edit-entry'
  | 'lock-vault'
  | 'show-shortcuts'

export interface KeyboardShortcutInput {
  key: string
  ctrlKey: boolean
  metaKey: boolean
  shiftKey: boolean
  altKey: boolean
  inInput: boolean
  hasTextSelection: boolean
  dialogOpen: boolean
  /** The dialog on top holds unsaved or one-time content, so search must not close it. */
  dialogHoldsWork?: boolean
}

export interface KeyboardShortcutBinding {
  key: string
  ctrlOrMeta: boolean
  shift: boolean
  alt: boolean
}

export type KeyboardShortcutSettings = Readonly<Record<KeyboardShortcutAction, readonly KeyboardShortcutBinding[]>>

export interface KeyboardShortcutDescription {
  action: KeyboardShortcutAction
  keys: string
  description: string
  isDefault: boolean
}

export type KeyboardShortcutCapture =
  | { status: 'ignored' }
  | { status: 'rejected'; reason: string }
  | { status: 'accepted'; binding: KeyboardShortcutBinding }

const STORAGE_KEY = 'key-vault:keyboard-shortcuts'
const STORAGE_VERSION = 1

const NAMED_SHORTCUT_KEYS = new Set([
  'ArrowDown',
  'ArrowLeft',
  'ArrowRight',
  'ArrowUp',
  'Backspace',
  'Delete',
  'End',
  'Enter',
  'Home',
  'Insert',
  'PageDown',
  'PageUp',
  'Tab',
])

const ACTIONS: readonly KeyboardShortcutAction[] = [
  'focus-search',
  'copy-username',
  'copy-password',
  'copy-totp',
  'open-site',
  'new-entry',
  'edit-entry',
  'lock-vault',
  'show-shortcuts',
]

const DESCRIPTIONS: Readonly<Record<KeyboardShortcutAction, string>> = {
  'focus-search': tKey('検索欄へ移動'),
  'copy-username': tKey('選んだ項目のIDをコピー'),
  'copy-password': tKey('選んだ項目のパスワードをコピー'),
  'copy-totp': tKey('確認コードをコピー'),
  'open-site': tKey('選んだ項目のサイトを開く'),
  'new-entry': tKey('新しい項目を作る'),
  'edit-entry': tKey('選んだ項目を編集'),
  'lock-vault': tKey('金庫をロック'),
  'show-shortcuts': tKey('この一覧を開く'),
}

const ctrl = (key: string, shift = false): KeyboardShortcutBinding => ({
  key,
  ctrlOrMeta: true,
  shift,
  alt: false,
})

export const DEFAULT_KEYBOARD_SHORTCUTS: KeyboardShortcutSettings = {
  'focus-search': [ctrl('f')],
  'copy-username': [ctrl('b')],
  'copy-password': [ctrl('c')],
  'copy-totp': [ctrl('c', true)],
  'open-site': [ctrl('u')],
  'new-entry': [ctrl('n')],
  'edit-entry': [ctrl('e')],
  'lock-vault': [ctrl('l')],
  'show-shortcuts': [ctrl('/'), { key: 'F1', ctrlOrMeta: false, shift: false, alt: false }],
}

function bindingSignature(binding: KeyboardShortcutBinding): string {
  return `${Number(binding.ctrlOrMeta)}:${Number(binding.shift)}:${Number(binding.alt)}:${binding.key}`
}

function sameBindings(left: readonly KeyboardShortcutBinding[], right: readonly KeyboardShortcutBinding[]): boolean {
  return left.length === right.length && left.every((binding, index) =>
    bindingSignature(binding) === bindingSignature(right[index]!))
}

function normalizedKey(key: string): string {
  if (key.length === 1) return key.toLocaleLowerCase('en-US')
  if (/^f\d{1,2}$/i.test(key)) return key.toLocaleUpperCase('en-US')
  return key
}

function isModifierKey(key: string): boolean {
  return ['Alt', 'AltGraph', 'Control', 'Meta', 'Shift'].includes(key)
}

function isShortcutKey(key: string): boolean {
  if (key.length === 1) return true
  if (NAMED_SHORTCUT_KEYS.has(key)) return true
  const functionKey = /^F([1-9]|1\d|2[0-4])$/.exec(key)
  return functionKey !== null
}

function validBinding(value: unknown): value is KeyboardShortcutBinding {
  if (!value || typeof value !== 'object') return false
  const binding = value as Partial<KeyboardShortcutBinding>
  if (typeof binding.key !== 'string' || binding.key.length === 0 || binding.key.length > 32) return false
  if (typeof binding.ctrlOrMeta !== 'boolean' || typeof binding.shift !== 'boolean' || typeof binding.alt !== 'boolean') return false
  const key = normalizedKey(binding.key)
  if (!isShortcutKey(key) || isModifierKey(key) || key === 'Escape') return false
  return binding.ctrlOrMeta || binding.alt || (key === 'F1' && !binding.shift)
}

function actionIs(value: string): value is KeyboardShortcutAction {
  return ACTIONS.includes(value as KeyboardShortcutAction)
}

export function captureKeyboardShortcut(input: Pick<KeyboardShortcutInput, 'key' | 'ctrlKey' | 'metaKey' | 'shiftKey' | 'altKey'>): KeyboardShortcutCapture {
  if (isModifierKey(input.key) || input.key === 'Escape') return { status: 'ignored' }
  const binding: KeyboardShortcutBinding = {
    key: normalizedKey(input.key),
    ctrlOrMeta: input.ctrlKey || input.metaKey,
    shift: input.shiftKey,
    alt: input.altKey,
  }
  if (!isShortcutKey(binding.key)) {
    return { status: 'rejected', reason: t('そのキーは近道に使えません。') }
  }
  if (!binding.ctrlOrMeta && !binding.alt) {
    if (binding.key.length === 1) {
      return { status: 'rejected', reason: t('文字キーには Ctrl、Cmd、Alt のいずれかを付けてください。') }
    }
    if (binding.key !== 'F1' || binding.shift) {
      return { status: 'rejected', reason: t('修飾キーなしで使えるのは F1 だけです。') }
    }
  }
  return { status: 'accepted', binding }
}

export function findKeyboardShortcutConflict(
  settings: KeyboardShortcutSettings,
  action: KeyboardShortcutAction,
  binding: KeyboardShortcutBinding,
): { action: KeyboardShortcutAction; description: string } | null {
  const signature = bindingSignature(binding)
  for (const otherAction of ACTIONS) {
    if (otherAction === action) continue
    if (settings[otherAction].some(current => bindingSignature(current) === signature)) {
      return { action: otherAction, description: t(DESCRIPTIONS[otherAction]) }
    }
  }
  return null
}

export function updateKeyboardShortcut(
  settings: KeyboardShortcutSettings,
  action: KeyboardShortcutAction,
  binding: KeyboardShortcutBinding,
): KeyboardShortcutSettings {
  return { ...settings, [action]: [binding] }
}

export function resetKeyboardShortcut(settings: KeyboardShortcutSettings, action: KeyboardShortcutAction): KeyboardShortcutSettings {
  return { ...settings, [action]: DEFAULT_KEYBOARD_SHORTCUTS[action] }
}

export function resetAllKeyboardShortcuts(): KeyboardShortcutSettings {
  return DEFAULT_KEYBOARD_SHORTCUTS
}

export function isDefaultKeyboardShortcut(settings: KeyboardShortcutSettings, action: KeyboardShortcutAction): boolean {
  return sameBindings(settings[action], DEFAULT_KEYBOARD_SHORTCUTS[action])
}

function displayedKey(key: string): string {
  if (key === ' ') return 'Space'
  if (key.length === 1) return key.toLocaleUpperCase('en-US')
  const names: Readonly<Record<string, string>> = {
    ArrowDown: '↓',
    ArrowLeft: '←',
    ArrowRight: '→',
    ArrowUp: '↑',
  }
  return names[key] ?? key
}

export function keyboardShortcutBindingLabel(binding: KeyboardShortcutBinding): string {
  const keys: string[] = []
  if (binding.ctrlOrMeta) keys.push('Ctrl / Cmd')
  if (binding.shift) keys.push('Shift')
  if (binding.alt) keys.push('Alt')
  keys.push(displayedKey(binding.key))
  return keys.join(' + ')
}

export function keyboardShortcutLabel(settings: KeyboardShortcutSettings, action: KeyboardShortcutAction): string {
  return settings[action].map(keyboardShortcutBindingLabel).join(t(' または '))
}

/** The shortest key for one action, for a small hint on a button; the full list stays in the label. */
export function keyboardShortcutHint(settings: KeyboardShortcutSettings, action: KeyboardShortcutAction): string {
  const labels = settings[action].map(keyboardShortcutBindingLabel)
  return labels.reduce((shortest, label) => label.length < shortest.length ? label : shortest, labels[0] ?? '')
}

/** A browser opens its own window on Ctrl+N and never hands the key to the page. */
function browserKeeps(binding: KeyboardShortcutBinding): boolean {
  return binding.key === 'n' && binding.ctrlOrMeta && !binding.alt
}

export function keyboardShortcutDescriptions(settings: KeyboardShortcutSettings, desktop = isTauri()): readonly KeyboardShortcutDescription[] {
  return ACTIONS.map(action => ({
    action,
    keys: keyboardShortcutLabel(settings, action),
    description: !desktop && settings[action].every(browserKeeps)
      ? t('{description}（デスクトップ版だけ）', { description: t(DESCRIPTIONS[action]) }) : t(DESCRIPTIONS[action]),
    isDefault: isDefaultKeyboardShortcut(settings, action),
  }))
}

export const KEYBOARD_SHORTCUTS = keyboardShortcutDescriptions(DEFAULT_KEYBOARD_SHORTCUTS)

export function readKeyboardShortcuts(storage: Pick<Storage, 'getItem'> = localStorage): KeyboardShortcutSettings {
  try {
    const raw = storage.getItem(STORAGE_KEY)
    if (!raw) return DEFAULT_KEYBOARD_SHORTCUTS
    const parsed: unknown = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object') return DEFAULT_KEYBOARD_SHORTCUTS
    const record = parsed as { version?: unknown; overrides?: unknown }
    if (record.version !== STORAGE_VERSION || !record.overrides || typeof record.overrides !== 'object' || Array.isArray(record.overrides)) {
      return DEFAULT_KEYBOARD_SHORTCUTS
    }
    let restored = DEFAULT_KEYBOARD_SHORTCUTS
    for (const [action, value] of Object.entries(record.overrides)) {
      if (!actionIs(action) || !validBinding(value)) return DEFAULT_KEYBOARD_SHORTCUTS
      const binding = { ...value, key: normalizedKey(value.key) }
      restored = updateKeyboardShortcut(restored, action, binding)
    }
    for (const action of ACTIONS) {
      if (restored[action].some(binding => findKeyboardShortcutConflict(restored, action, binding))) {
        return DEFAULT_KEYBOARD_SHORTCUTS
      }
    }
    return restored
  } catch {
    return DEFAULT_KEYBOARD_SHORTCUTS
  }
}

export function saveKeyboardShortcuts(
  settings: KeyboardShortcutSettings,
  storage: Pick<Storage, 'setItem'> = localStorage,
): void {
  const overrides: Partial<Record<KeyboardShortcutAction, KeyboardShortcutBinding>> = {}
  for (const action of ACTIONS) {
    if (!isDefaultKeyboardShortcut(settings, action)) overrides[action] = settings[action][0]!
  }
  storage.setItem(STORAGE_KEY, JSON.stringify({ version: STORAGE_VERSION, overrides }))
}

/** Paste, cut, copy, select all, undo and redo: inside an input they belong to the input, whatever was moved onto them. */
function isTextEditingKey(input: KeyboardShortcutInput): boolean {
  if (input.altKey || !(input.ctrlKey || input.metaKey)) return false
  return (input.shiftKey ? ['v', 'z'] : ['a', 'c', 'v', 'x', 'y', 'z']).includes(normalizedKey(input.key))
}

export function keyboardShortcutAction(
  input: KeyboardShortcutInput,
  settings: KeyboardShortcutSettings = DEFAULT_KEYBOARD_SHORTCUTS,
): KeyboardShortcutAction | null {
  const signature = bindingSignature({
    key: normalizedKey(input.key),
    ctrlOrMeta: input.ctrlKey || input.metaKey,
    shift: input.shiftKey,
    alt: input.altKey,
  })
  const action = ACTIONS.find(candidate => settings[candidate].some(binding => bindingSignature(binding) === signature))
  if (!action) return null
  if (input.inInput && isTextEditingKey(input)) return null
  if (action === 'copy-password' && (input.inInput || input.hasTextSelection)) return null
  if (input.dialogOpen && action !== 'focus-search' && action !== 'lock-vault') return null
  if (input.dialogHoldsWork && action === 'focus-search') return null
  return action
}
