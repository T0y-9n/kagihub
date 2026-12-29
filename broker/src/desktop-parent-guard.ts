// [KV-BROKER-7341-OWNERSHIP-20261214] An installed broker opens 7341 only when the key-vault-desktop.exe beside it
// started it. On 2026-12-12 an old Mail-Thunder started a broker, and the real desktop could not own 7341 again.
//
// - "Installed" means a key-vault-desktop.exe exists two folders above this script (<root>/broker/dist/*.js).
//   The root comes from the script's own location, never from an environment variable, so no variable lifts it.
//   Development checkouts and per-version portable folders have no desktop there and start as before.
// - The parent is asked of the OS through the long-lived PowerShell helper that is already running for peer
//   identity. A parent that is missing, unreadable, another executable, or younger than this process (its pid was
//   reused) is refused at once.
// - "Windows has not answered yet" is none of those: on a busy PC PowerShell alone needed up to 8 s to start. The
//   question is repeated, with a new helper when one exited or hung, until ANSWER_BY_MS. Only then it is refused.
//   Where the helper cannot run at all (Add-Type forbidden), one Get-Process is asked as soon as it has exited.
// - The reason goes to stderr (the desktop's broker.log) and names no folder and no process.
import { lstatSync, realpathSync } from 'node:fs'
import { dirname, join, resolve, win32 } from 'node:path'
import { fileURLToPath } from 'node:url'
import { processImage } from './app-identity.js'

/** EX_CONFIG: the broker did not open its port. The desktop starts it again later, whatever the exit code was. */
export const NOT_DESKTOP_PARENT_EXIT_CODE = 78

const DESKTOP_EXECUTABLE = 'key-vault-desktop.exe'
const FILETIME_UNIX_EPOCH_MS = 11_644_473_600_000n
/** Clocks and process-creation times are not exact; a reused pid starts seconds, not milliseconds, later. */
const START_SLACK_MS = 1_000
/** Counted from the start of this process. The desktop waits 90 s; the rest is for opening the state and the port. */
const ANSWER_BY_MS = 65_000

/** <root>/broker/dist/<script>.js -> <root>. */
export function distributionRoot(moduleUrl: string): string {
  return resolve(dirname(fileURLToPath(moduleUrl)), '..', '..')
}

function normalized(path: string): string {
  return win32.normalize(path.replace(/^\\\\\?\\/u, '')).toLowerCase()
}

export function samePath(left: string, right: string): boolean {
  return normalized(left) === normalized(right)
}

/** `fileTime` is a Windows FILETIME (100 ns since 1601) as the helper prints it. */
export function parentStartedBeforeUs(fileTime: string, ownStartMs: number): boolean {
  if (!/^[1-9][0-9]{0,18}$/u.test(fileTime)) return false
  const parentStartMs = Number(BigInt(fileTime) / 10_000n - FILETIME_UNIX_EPOCH_MS)
  return parentStartMs <= ownStartMs + START_SLACK_MS
}

function sameFile(left: string, right: string): boolean {
  if (samePath(left, right)) return true
  try { return samePath(realpathSync.native(left), realpathSync.native(right)) } catch { return false }
}

/** null: allowed to listen. A string: why it must not (one line for stderr). */
export async function desktopParentRefusal(moduleUrl: string): Promise<string | null> {
  const desktop = join(distributionRoot(moduleUrl), DESKTOP_EXECUTABLE)
  try {
    if (!lstatSync(desktop).isFile()) return `the ${DESKTOP_EXECUTABLE} beside it is not a regular file`
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    if (code === 'ENOENT' || code === 'ENOTDIR') return null
    return `the ${DESKTOP_EXECUTABLE} beside it cannot be checked`
  }
  if (process.platform !== 'win32') return 'the parent process cannot be identified on this system'
  if (!Number.isSafeInteger(process.ppid) || process.ppid <= 0) return 'there is no parent process'
  // The helper and its answer timer are unref'd on purpose, so nothing else holds the loop open while we wait:
  // without this the process would simply end with exit code 0 before the answer arrived.
  const keepAlive = setInterval(() => undefined, 1_000)
  let parent: Awaited<ReturnType<typeof processImage>>
  try { parent = await processImage(process.ppid, ANSWER_BY_MS - process.uptime() * 1000) } finally { clearInterval(keepAlive) }
  if (parent.kind === 'failed') return 'Windows did not answer which program started it'
  if (parent.kind === 'none') return 'the program that started it is gone or cannot be read'
  if (!sameFile(parent.path, desktop)) return `another program started it, not the ${DESKTOP_EXECUTABLE} beside it`
  if (!parentStartedBeforeUs(parent.startedAt, Date.now() - process.uptime() * 1000)) return 'the program that started it is gone and its process number was reused'
  return null
}
