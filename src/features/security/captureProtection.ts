// Screen capture protection: whether the desktop window is hidden from screenshots, recordings
// and screen sharing (Windows: SetWindowDisplayAffinity WDA_EXCLUDEFROMCAPTURE through Tauri's
// setContentProtected). A per-device choice kept in localStorage; on unless the person turns it off.

export const CAPTURE_PROTECTION_STORAGE_KEY = 'key-vault:capture-protection'
export const DEFAULT_CAPTURE_PROTECTION = true

/** Reads the saved choice. Anything missing or broken means "hide" so the window is never exposed by accident. */
export function readCaptureProtection(storage: Pick<Storage, 'getItem'> = localStorage): boolean {
  let parsed: unknown
  try { parsed = JSON.parse(storage.getItem(CAPTURE_PROTECTION_STORAGE_KEY) ?? 'null') } catch { parsed = null }
  return typeof parsed === 'boolean' ? parsed : DEFAULT_CAPTURE_PROTECTION
}

export function saveCaptureProtection(enabled: boolean, storage: Pick<Storage, 'setItem'> = localStorage): void {
  storage.setItem(CAPTURE_PROTECTION_STORAGE_KEY, JSON.stringify(enabled))
}

/** The value to hand to the window's setContentProtected, or null when there is no desktop window to touch. */
export function contentProtectedFor({ desktop, enabled }: { desktop: boolean; enabled: boolean }): boolean | null {
  return desktop ? enabled : null
}
