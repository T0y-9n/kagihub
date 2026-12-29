import { win32 } from 'node:path'
import { isSharedAppInterpreter } from './app-pairing.js'

/**
 * Apps managed by Code:Rei: the unified installer / updater registers their transport identity, and normal
 * use does not ask for a pairing screen.
 *
 * Each installer writes `appId -> executable path` under HKLM\SOFTWARE\Ryuko\Key-Vault\ManagedApps,
 * which only an administrator can write. The desktop reads that key and hands it to the broker as
 * KV_BROKER_MANAGED_APPS, with the Program Files folders as KV_BROKER_PROGRAM_FILES. A pairing from
 * a registered app is approved without a person when the observed executable is the registered path
 * and that path is under Program Files. The digest is not compared, so a version update keeps working.
 */
export interface ManagedApps {
  readonly apps: Readonly<Record<string, string>>
  readonly programFiles: readonly string[]
}

const APP_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/u
const DRIVE_PATH = /^[a-z]:\\/iu

const fold = (path: string): string => win32.normalize(path).toLowerCase()

function isUnder(root: string, path: string): boolean {
  const relative = win32.relative(fold(root), fold(path))
  return relative !== '' && !relative.startsWith('..') && !win32.isAbsolute(relative)
}

function isAcceptedPath(path: unknown, programFiles: readonly string[]): path is string {
  return typeof path === 'string' && path.length <= 1024 && DRIVE_PATH.test(path)
    && win32.normalize(path) === path && fold(path).endsWith('.exe') && !isSharedAppInterpreter(path)
    && programFiles.some((root) => isUnder(root, path))
}

/**
 * Entries that are malformed or outside Program Files are left out, so one bad registry value
 * cannot stop the broker; those apps fall back to the person-approved pairing.
 */
export function loadManagedApps(appsText: string | undefined, programFilesText: string | undefined): ManagedApps | undefined {
  if (!appsText || !programFilesText) return undefined
  let apps: unknown
  let roots: unknown
  try {
    apps = JSON.parse(appsText)
    roots = JSON.parse(programFilesText)
  } catch {
    return undefined
  }
  if (!Array.isArray(roots) || !apps || typeof apps !== 'object' || Array.isArray(apps)) return undefined
  const programFiles = roots.filter((root): root is string =>
    typeof root === 'string' && DRIVE_PATH.test(root) && win32.normalize(root) === root)
  const accepted: Record<string, string> = {}
  for (const [appId, path] of Object.entries(apps)) {
    if (APP_ID.test(appId) && isAcceptedPath(path, programFiles)) accepted[appId] = path
  }
  return Object.keys(accepted).length > 0 ? { apps: accepted, programFiles } : undefined
}

/** True when `observedPath` is the executable the installer registered for `appId`. */
export function isManagedApp(managed: ManagedApps | undefined, appId: string, observedPath: string): boolean {
  const registered = managed && Object.hasOwn(managed.apps, appId) ? managed.apps[appId] : undefined
  return registered !== undefined && isAcceptedPath(observedPath, managed!.programFiles)
    && fold(registered) === fold(observedPath)
}
