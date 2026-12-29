// Clears a copied secret from the clipboard (KeePass and 1Password both do this).
// Only the latest secret copied by this app is remembered, in memory, never stored.

import { invoke, isTauri } from '@tauri-apps/api/core'
import { sha256Hex, utf8 } from '../../core/encoding'
import { DEFAULT_CLIPBOARD_CLEAR, type ClipboardClearSeconds } from './clipboardClearDelay'

/** How long a copied secret may stay on the clipboard by default (the choice starts here). */
export const CLIPBOARD_CLEAR_MS = 30_000

// The person's choice (clipboardClearDelay.ts), set from the encrypted settings after unlocking.
let clearSeconds: ClipboardClearSeconds = DEFAULT_CLIPBOARD_CLEAR

export function setClipboardClearSeconds(choice: ClipboardClearSeconds): void {
  clearSeconds = choice
}

export function currentClipboardClearSeconds(): ClipboardClearSeconds {
  return clearSeconds
}

export type SecretClipboard = {
  copy(value: string): Promise<string>
  clearIf(expected: string): Promise<void>
}

let pending: { backend: SecretClipboard; expected: string; timer: number } | null = null
let copyRevision = 0
// The newest secret asked for, until it is cleared; null after a lock.
let newestCopy: string | null = null

/**
 * Whether a copy that was overtaken while it was being written has to clean up after itself. A newer copy of the same
 * secret owns what is on the clipboard now; clearing would take it away from the person.
 */
export function overtakenCopyMustClear(value: string, newest: string | null): boolean {
  return newest !== value
}

export function desktopWriteRequest(text: string) {
  return ['secure_clipboard_write', { text }] as const
}

export function desktopClearRequest(expectedSha256: string) {
  return ['secure_clipboard_clear_if', { expectedSha256 }] as const
}

/** When the copy made at `copiedAt` is cleared, or null when the person chose not to clear on a timer. */
export function clipboardClearDeadline(copiedAt: number): number | null {
  return clearSeconds === 'never' ? null : copiedAt + clearSeconds * 1000
}

/**
 * Empties the clipboard if it still holds the secret this app put there. Something copied later by the person
 * is left alone. When the clipboard cannot be read (the permission was refused), it is emptied anyway: a
 * password left behind costs more than losing a later copy.
 */
async function clearBrowserIfStill(value: string): Promise<void> {
  let current: string | null = null
  try { current = await navigator.clipboard.readText() } catch { current = null }
  if (current !== null && current !== value) return
  try { await navigator.clipboard.writeText('') } catch { /* nothing more can be done from the page */ }
}

export const browserSecretClipboard: SecretClipboard = {
  async copy(value) {
    await navigator.clipboard.writeText(value)
    return value
  },
  clearIf: clearBrowserIfStill,
}

export const desktopSecretClipboard: SecretClipboard = {
  async copy(value) {
    const expected = await sha256Hex(utf8(value))
    const [command, arguments_] = desktopWriteRequest(value)
    await invoke(command, arguments_)
    return expected
  },
  async clearIf(expected) {
    const [command, arguments_] = desktopClearRequest(expected)
    await invoke(command, arguments_)
  },
}

export function selectSecretClipboard(desktop = isTauri()): SecretClipboard {
  return desktop ? desktopSecretClipboard : browserSecretClipboard
}

/**
 * Copies a secret and empties the clipboard after the chosen delay unless something else was copied meanwhile.
 * With 'never' no timer runs, but the secret is still remembered so that locking the vault clears it.
 */
export async function copySecret(value: string): Promise<void> {
  const revision = ++copyRevision
  newestCopy = value
  const backend = selectSecretClipboard()
  const expected = await backend.copy(value)
  // Overtaken by the same secret, it still arms its own timer: the newer copy may fail and would leave none running.
  if (revision !== copyRevision && overtakenCopyMustClear(value, newestCopy)) {
    await backend.clearIf(expected)
    return
  }
  if (pending) window.clearTimeout(pending.timer)
  const entry = { backend, expected, timer: 0 }
  const clearAt = clipboardClearDeadline(Date.now())
  if (clearAt !== null) {
    entry.timer = window.setTimeout(() => {
      if (pending === entry) { pending = null; if (newestCopy === value) newestCopy = null }
      void backend.clearIf(expected)
    }, Math.max(0, clearAt - Date.now()))
  }
  pending = entry
}

/** Empties the clipboard now if it still holds the last copied secret (called when the vault locks). */
export async function clearCopiedSecretNow(): Promise<void> {
  copyRevision += 1
  newestCopy = null
  if (!pending) return
  const { backend, expected, timer } = pending
  window.clearTimeout(timer)
  pending = null
  await backend.clearIf(expected)
}
