import { createHash } from 'node:crypto'
import { lstatSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { BrokerConfig } from './config.js'

/**
 * Exit code the daemon uses when the installed Key-Vault release was replaced under it.
 * 75 = EX_TEMPFAIL: the supervisor (Mail-Thunder or the Key-Vault desktop) should start
 * the broker again so the trusted launcher measures the new helper.
 */
export const RELEASE_REPLACED_EXIT_CODE = 75

/** How often the daemon compares the installed release with the one it was started from. */
export const RELEASE_WATCH_INTERVAL_MS = 10_000

/**
 * `KV_BROKER_RELEASE_WATCH_MS` shortens the interval for the real-daemon test. Anything that
 * is not an integer from 100 to 600000 falls back to the default.
 */
export function releaseWatchIntervalMs(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env.KV_BROKER_RELEASE_WATCH_MS?.trim()
  if (!raw || !/^\d{3,6}$/.test(raw)) return RELEASE_WATCH_INTERVAL_MS
  const value = Number(raw)
  return value >= 100 && value <= 600_000 ? value : RELEASE_WATCH_INTERVAL_MS
}

/**
 * - `unchanged`: the desktop and the helper are the ones present at broker start.
 * - `helper-changed-only`: the helper no longer matches the pinned hash but the desktop
 *   executable is unchanged. This is not an update; signing writes keep failing closed and
 *   the broker keeps running so a swapped helper never gets trusted by a restart.
 * - `pending`: the desktop changed (or is missing) but the files have not held still yet.
 * - `replaced`: a different desktop and helper held still across two checks — Key-Vault
 *   was updated in place, so this process (old code, old pinned hash) is stale.
 */
export type ReleaseState = 'unchanged' | 'helper-changed-only' | 'pending' | 'replaced'

export interface ReleaseWatch {
  check(): ReleaseState
}

const DESKTOP_EXECUTABLE = 'key-vault-desktop.exe'

/** Reads a file and returns its SHA-256. A parameter only so a test can count the reads. */
export type FileHasher = (path: string) => string

const sha256OfFile: FileHasher = (path) => createHash('sha256').update(readFileSync(path)).digest('hex')

interface Seen { stamp: string; sha256: string }

/**
 * SHA-256 of a regular, non-link file; null while it is missing, a link, or unreadable.
 * The hash is reused while size, modification time and change time are all unchanged, so a
 * quiet release costs one lstat per file per check instead of reading the 7.3 MB desktop
 * (~8.5 MB per 10 s, 2026-12-13). Any write moves the change time, so a replaced file is
 * hashed again. This only spots updates: the signing queue still hashes the helper in full
 * before every use (signing-queue.ts), so the pin itself never rests on this cache.
 */
function regularFileSha256(path: string, seen: Map<string, Seen>, hash: FileHasher): string | null {
  try {
    const metadata = lstatSync(path)
    if (!metadata.isFile() || metadata.isSymbolicLink()) { seen.delete(path); return null }
    const stamp = [metadata.size, metadata.mtimeMs, metadata.ctimeMs, metadata.ino].join(':')
    const known = seen.get(path)
    if (known && known.stamp === stamp) return known.sha256
    const sha256 = hash(path)
    seen.set(path, { stamp, sha256 })
    return sha256
  } catch {
    seen.delete(path)
    return null
  }
}

/**
 * Watches the installed release a packaged broker was started from. Returns undefined when
 * there is nothing to watch: no pinned helper (development / non-Windows launch) or no
 * desktop executable beside it (portable releases live in a fresh directory per version and
 * are never replaced in place).
 */
export function createReleaseWatch(
  config: Pick<BrokerConfig, 'releasePath' | 'atomicReplaceHelper'>,
  hash: FileHasher = sha256OfFile,
): ReleaseWatch | undefined {
  const { releasePath, atomicReplaceHelper } = config
  if (!releasePath || !atomicReplaceHelper) return undefined
  const desktopPath = join(releasePath, DESKTOP_EXECUTABLE)
  const seen = new Map<string, Seen>()
  const desktopAtStart = regularFileSha256(desktopPath, seen, hash)
  if (desktopAtStart === null) return undefined
  // Last observation of a changed release; `replaced` needs the same pair twice in a row.
  let previous: { desktop: string; helper: string | null } | undefined

  return {
    check(): ReleaseState {
      const desktop = regularFileSha256(desktopPath, seen, hash)
      const helper = regularFileSha256(atomicReplaceHelper.path, seen, hash)
      if (desktop === desktopAtStart) {
        previous = undefined
        return helper === atomicReplaceHelper.sha256 ? 'unchanged' : 'helper-changed-only'
      }
      if (desktop === null || helper === null) {
        previous = undefined
        return 'pending'
      }
      const settled = previous !== undefined && previous.desktop === desktop && previous.helper === helper
      previous = { desktop, helper }
      return settled ? 'replaced' : 'pending'
    },
  }
}
