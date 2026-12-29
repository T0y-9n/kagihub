import { invoke, isTauri } from '@tauri-apps/api/core'
import { relaunch } from '@tauri-apps/plugin-process'

export const NATIVE_UPDATE_CHECK_INTERVAL_MS = 6 * 60 * 60 * 1000

export interface DetectedNativeUpdate {
  version: string
  downloadAndInstall(): Promise<void>
}

export interface NativeUpdaterRuntime {
  isTauri(): boolean
  check(): Promise<DetectedNativeUpdate | null>
  relaunch(): Promise<void>
}

const runtime: NativeUpdaterRuntime = {
  isTauri,
  async check() {
    const version = await invoke<string | null>('native_update_check')
    return version === null ? null : {
      version,
      downloadAndInstall: () => invoke<void>('native_update_install', { expectedVersion: version }),
    }
  },
  relaunch,
}

export async function checkForNativeUpdate(
  updater: NativeUpdaterRuntime = runtime,
): Promise<DetectedNativeUpdate | null> {
  if (!updater.isTauri()) return null
  return updater.check()
}

export async function installNativeUpdate(
  update: DetectedNativeUpdate,
  options: {
    canInstall: () => boolean
    beforeInstall: () => Promise<void> | void
    runtime?: NativeUpdaterRuntime
  },
): Promise<'BLOCKED' | 'RELAUNCHING'> {
  if (!options.canInstall()) return 'BLOCKED'
  await options.beforeInstall()
  await update.downloadAndInstall()
  await (options.runtime ?? runtime).relaunch()
  return 'RELAUNCHING'
}
