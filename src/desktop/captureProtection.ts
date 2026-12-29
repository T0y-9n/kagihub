import { isTauri } from '@tauri-apps/api/core'
import { getCurrentWindow } from '@tauri-apps/api/window'
import { contentProtectedFor, readCaptureProtection } from '../features/security/captureProtection'

/**
 * Applies the capture protection choice to this window. The main window is created protected
 * (tauri.conf.json contentProtected), so the lock screen is hidden before this runs; this only
 * turns it off for people who chose to show the vault in screen sharing, or back on.
 */
export async function applyCaptureProtection(enabled: boolean): Promise<void> {
  const value = contentProtectedFor({ desktop: isTauri(), enabled })
  if (value === null) return
  await getCurrentWindow().setContentProtected(value)
}

/** Called once at startup with the saved choice. A failure leaves the window as created (hidden). */
export function applySavedCaptureProtection(): void {
  let enabled: boolean
  try { enabled = readCaptureProtection() } catch { return }
  void applyCaptureProtection(enabled).catch(() => undefined)
}
