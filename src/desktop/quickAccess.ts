import { invoke, isTauri } from '@tauri-apps/api/core'
import type { DesktopAutoTypeStep, DesktopAutoTypeTarget } from '../features/vault/desktopAutoType'
import { t } from '../i18n/translate.ts'

export const QUICK_ACCESS_EVENT = 'key-vault://quick-access'
export const QUICK_ACCESS_CLOSED_EVENT = 'key-vault://quick-access-closed'
export const QUICK_ACCESS_STATUS_EVENT = 'key-vault://global-shortcut-status'
export const AUTO_TYPE_STATUS_EVENT = 'key-vault://desktop-auto-type-shortcut-status'
export const SUMMON_STATUS_EVENT = 'key-vault://summon-shortcut-status'
export const DESKTOP_AUTO_TYPE_EVENT = 'key-vault://desktop-auto-type-request'
export const WINDOW_MINIMIZED_EVENT = 'key-vault://window-minimized'
export const WINDOW_TO_TRAY_EVENT = 'key-vault://window-to-tray'

export interface GlobalShortcutStatus {
  enabled: boolean
  registered: boolean
  shortcut: string
  error?: string
}

export interface DesktopAutoTypeResult {
  status: 'typed' | 'targetChanged' | 'cancelled'
}

export async function configureGlobalShortcut(enabled: boolean, shortcut: string): Promise<GlobalShortcutStatus> {
  if (!isTauri()) return { enabled, registered: false, shortcut }
  return invoke<GlobalShortcutStatus>('global_shortcut_configure', { enabled, shortcut })
}

export async function configureAutoTypeShortcut(enabled: boolean, shortcut: string): Promise<GlobalShortcutStatus> {
  if (!isTauri()) return { enabled, registered: false, shortcut }
  return invoke<GlobalShortcutStatus>('desktop_auto_type_shortcut_configure', { enabled, shortcut })
}

/** The key that brings the main window forward. */
export async function configureSummonShortcut(enabled: boolean, shortcut: string): Promise<GlobalShortcutStatus> {
  if (!isTauri()) return { enabled, registered: false, shortcut }
  return invoke<GlobalShortcutStatus>('summon_shortcut_configure', { enabled, shortcut })
}

export async function closeQuickAccessWindow(): Promise<void> {
  if (isTauri()) await invoke('quick_access_close')
}

export async function showQuickAccessWindow(): Promise<void> {
  if (isTauri()) await invoke('quick_access_show')
}

export async function runDesktopAutoType(target: DesktopAutoTypeTarget, steps: DesktopAutoTypeStep[]): Promise<DesktopAutoTypeResult> {
  if (!isTauri()) throw new Error(t('Auto-Type は Windows 版だけで使えます。'))
  return invoke<DesktopAutoTypeResult>('desktop_auto_type', { targetHwnd: target.targetHwnd, steps })
}

export async function showUnlockWindow(): Promise<void> {
  if (isTauri()) await invoke('quick_access_show_unlock')
}

export async function revealUnlockFromQuickAccess(
  preserveDesktopTarget: boolean,
  onDismiss?: () => void,
): Promise<void> {
  try { await showUnlockWindow() }
  finally { if (!preserveDesktopTarget) onDismiss?.() }
}

export async function isQuickAccessWindowOpen(): Promise<boolean> {
  if (!isTauri()) return false
  return invoke<boolean>('quick_access_is_open')
}
