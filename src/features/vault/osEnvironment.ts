/**
 * The environment-variable item registered with the OS, so a variable is added and removed from the vault.
 *
 * Only the Windows per-user environment (HKCU\Environment) and only from the Windows desktop app.
 * The value goes to Rust once, when the person presses the button (src-tauri/src/os_env.rs wipes it after
 * writing), the same way a copy takes it to the clipboard only when pressed. Nothing here sends the name or
 * the value anywhere else: the kind is not `login`, so the extension, the AI outline and the search
 * projection never see it, and the broker and MCP have no route to the register commands.
 *
 * What was registered is kept on the item itself, in one `env-registration` field (JSON), so it syncs and
 * merges like any other field. The registry does not sync, so the record names the PC it was made on.
 */
import { invoke, isTauri } from '@tauri-apps/api/core'
import { ENV_TARGET_WINDOWS_USER, itemFieldValue } from './itemKinds'
import type { CredentialField, VaultEntry } from './types'
import { t, tKey } from '../../i18n/translate'

export { ENV_TARGET_WINDOWS_USER }

export interface EnvRegistration {
  /** The name it was registered under (the item's name may have changed since). */
  name: string
  target: typeof ENV_TARGET_WINDOWS_USER
  /** ISO time of the registration. */
  at: string
  /** The PC (COMPUTERNAME) whose registry holds it. */
  computer: string
}

const REGISTRATION_LABEL = tKey('OS への登録')

/** Kept in step with RESERVED_NAMES in src-tauri/src/os_env.rs, which refuses them again. */
const RESERVED_NAMES = new Set([
  'PATH', 'PATHEXT', 'TEMP', 'TMP', 'USERPROFILE', 'USERNAME', 'USERDOMAIN', 'APPDATA', 'LOCALAPPDATA', 'HOMEDRIVE',
  'HOMEPATH', 'HOMESHARE', 'SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC', 'ONEDRIVE', 'ONEDRIVECONSUMER',
  'ONEDRIVECOMMERCIAL', 'PSMODULEPATH', 'PROGRAMFILES', 'PROGRAMDATA', 'NODE_OPTIONS', 'NODE_PATH',
])
const RESERVED_PREFIXES = ['KEYVAULT_', 'KEY_VAULT_', 'WEBVIEW2_']

/** Why a name cannot be registered, in words; null when it can. */
export function envNameProblem(name: string): string | null {
  if (!name) return t('変数の名前を入れてください。')
  if (name.length > 255 || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return t('変数の名前は英字か _ で始め、英数字と _ だけで書いてください。')
  const uppercase = name.toUpperCase()
  if (RESERVED_NAMES.has(uppercase) || RESERVED_PREFIXES.some(prefix => uppercase.startsWith(prefix))) {
    return t('{name} は Windows や鍵ハブが使う名前なので登録できません。', { name })
  }
  return null
}

export function envRegistration(entry: Pick<VaultEntry, 'kind' | 'fields'>): EnvRegistration | null {
  if (entry.kind !== 'env') return null
  const raw = entry.fields.find(field => field.purpose === 'env-registration')?.value
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw) as Partial<EnvRegistration>
    if (typeof parsed.name !== 'string' || parsed.target !== ENV_TARGET_WINDOWS_USER || typeof parsed.at !== 'string' ||
      typeof parsed.computer !== 'string') return null
    return { name: parsed.name, target: parsed.target, at: parsed.at, computer: parsed.computer }
  } catch { return null }
}

/** The item with its registration recorded; the field keeps its id so two devices merge it as one field. */
export function withEnvRegistration(entry: VaultEntry, registration: EnvRegistration): VaultEntry {
  const value = JSON.stringify(registration)
  const existing = entry.fields.find(field => field.purpose === 'env-registration')
  if (existing) return { ...entry, fields: entry.fields.map(field => field === existing ? { ...field, value } : field) }
  const field: CredentialField = { id: crypto.randomUUID(), label: REGISTRATION_LABEL, purpose: 'env-registration', value, sensitive: false, autofill: false }
  return { ...entry, fields: [...entry.fields, field] }
}

export function withoutEnvRegistration(entry: VaultEntry): VaultEntry {
  return { ...entry, fields: entry.fields.filter(field => field.purpose !== 'env-registration') }
}

export type EnvRegisterPlan =
  | { step: 'refuse'; reason: string }
  | { step: 'write'; overwrite: boolean }
  | { step: 'confirm'; message: string }

/**
 * What pressing "Register with OS" should do. `osHasName` is whether the OS already has the name (only that:
 * the old value is never read). Overwriting asks first unless it is this item's own registration on this PC.
 */
export function planEnvRegister(entries: readonly VaultEntry[], entry: VaultEntry, osHasName: boolean, computer: string): EnvRegisterPlan {
  const name = itemFieldValue(entry, 'env-name')
  const problem = envNameProblem(name)
  if (problem) return { step: 'refuse', reason: problem }
  if (!itemFieldValue(entry, 'env-value')) return { step: 'refuse', reason: t('値が空です。値を入れてから登録してください。') }
  const own = envRegistration(entry)
  if (own && own.computer === computer && own.name !== name) {
    return { step: 'refuse', reason: t('この PC には古い名前 {name} で登録されています。先に「OS から外す」を押してから登録し直してください。', { name: own.name }) }
  }
  if (!osHasName) return { step: 'write', overwrite: false }
  if (own && own.computer === computer && own.name === name) return { step: 'write', overwrite: true }
  // Windows treats environment names case-insensitively.
  const other = entries.find(item => {
    const registration = envRegistration(item)
    return item.id !== entry.id && registration?.computer === computer && registration.name.toUpperCase() === name.toUpperCase()
  })
  const owner = other ? t('金庫の別の項目「{title}」が登録した物です。', { title: other.title }) : t('鍵ハブの外で登録された物です。')
  return { step: 'confirm', message: t('この PC には既に {name} があります。{owner}元の値は表示しません。上書きすると元の値は戻せません。上書きしますか？', { name, owner }) }
}

/** The environment-variable items whose registration lives in this PC's registry. */
export function registeredHere(entries: readonly VaultEntry[], computer: string): VaultEntry[] {
  return entries.filter(entry => envRegistration(entry)?.computer === computer)
}

/** Registering is offered only in the Windows desktop app; a browser cannot reach the OS environment. */
export function osEnvironmentAvailable(): boolean {
  return isTauri() && /Windows/i.test(navigator.userAgent)
}

export interface EnvVarStatus { exists: boolean; computer: string }

/** This PC's name (COMPUTERNAME). */
export function envComputerName(): Promise<string> {
  return invoke<string>('env_var_computer')
}

/** Whether the OS has the name, and which PC this is. The value of an existing variable is never returned. */
export function envVarStatus(name: string): Promise<EnvVarStatus> {
  return invoke<EnvVarStatus>('env_var_status', { name })
}

/** Writes the value. It leaves the vault only here, when the person pressed the button. */
export function registerEnvVar(name: string, value: string, overwrite: boolean): Promise<EnvVarStatus> {
  return invoke<EnvVarStatus>('env_var_register', { name, value, overwrite })
}

export function unregisterEnvVar(name: string): Promise<EnvVarStatus> {
  return invoke<EnvVarStatus>('env_var_unregister', { name })
}

const ERROR_TEXT: Record<string, string> = {
  ENV_EXISTS: tKey('同じ名前の変数が OS に既にあります。'),
  ENV_NAME_INVALID: tKey('変数の名前は英字か _ で始め、英数字と _ だけで書いてください。'),
  ENV_NAME_RESERVED: tKey('Windows や鍵ハブが使う名前なので登録できません。'),
  ENV_VALUE_INVALID: tKey('値に使えない文字が含まれています。'),
  ENV_REGISTRY_UNAVAILABLE: tKey('Windows の環境変数に書き込めませんでした。'),
  ENV_UNSUPPORTED: tKey('この OS では登録できません。'),
}

export function envErrorText(error: unknown): string {
  const code = typeof error === 'string' ? error : error instanceof Error ? error.message : ''
  return ERROR_TEXT[code] ? t(ERROR_TEXT[code]) : t('OS への登録で問題が起きました。')
}
