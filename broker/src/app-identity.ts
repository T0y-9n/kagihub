// An app's identity is the executable it runs from, not the `appId` it types into a JSON body.
//
// Why: `appId` is only what the app claims about itself. Another process of the same OS user could register
// with another app's `appId` and have secrets delivered to its own `deliverUrl`. Once there is no per-use
// approval, that claim is the only gate, and a name alone is too weak. So the broker finds the process that
// owns the peer port of the loopback connection, measures the SHA-256 of its executable and returns it in
// the register response. The extension records it in the grant and compares it on every use.
//
// Limit: malware running as the same OS user can replace the executable itself. The hash then changes,
// automatic delivery stops and a person is asked. What this gives is detection, not prevention.
//
// On Windows the owner of the connection is looked up every time. Only the hash of the same running file
// is reused.
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { constants, type BigIntStats } from 'node:fs'
import { open, readFile, readdir, readlink, type FileHandle } from 'node:fs/promises'
import { PEER_LOOKUP_SCRIPT, WindowsPeerLookup, type PeerLookupAnswer, type WindowsPeerImage } from './windows-peer-lookup.js'
import { windowsSystemTool } from './windows-system-tools.js'

export interface AppIdentity {
  /** Absolute path of the executable that owns the loopback connection. */
  path: string
  /** Lowercase hex SHA-256 of that file. */
  sha256: string
}

/** Neither step may hang the register call: a slow shell must degrade to "unknown", never to a stall. */
const COMMAND_TIMEOUT_MS = 4000
/**
 * The whole lookup (helper, then netstat and PowerShell when the helper cannot answer, then hashing) must
 * finish inside this, or the identity is unknown. The steps above can add up to more than 12 s on a busy PC,
 * while the register and bootstrap callers give up after 10 s (EXTENDED_BROKER_CALL_TIMEOUT_MS and the
 * extension's bootstrapTimeoutMs): without this the caller aborted and lost the reply (2026-12-01).
 */
export const IDENTITY_DEADLINE_MS = 7000
const MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024
const WINDOWS_DIGEST_CACHE_SIZE = 128
const WINDOWS_DIGEST_CHUNK_BYTES = 1024 * 1024
const windowsDigests = new Map<string, Promise<string | null>>()

function run(command: string, args: string[], timeout = COMMAND_TIMEOUT_MS): Promise<string | null> {
  return new Promise((resolve) => {
    execFile(command, args, { timeout, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, (error, stdout) => {
      resolve(error ? null : stdout)
    })
  })
}

/**
 * Finds the owning PID in `netstat -ano -p TCP` output. A data row is "TCP local foreign state pid"; only the
 * two address columns and the last column are read, because the header and the state words are localized.
 */
export function netstatOwningPid(output: string, peerPort: number, brokerPort: number): number | null {
  const local = `127.0.0.1:${peerPort}`
  const remote = `127.0.0.1:${brokerPort}`
  for (const line of output.split(/\r?\n/u)) {
    const columns = line.trim().split(/\s+/u)
    if (columns.length !== 5 || columns[0] !== 'TCP' || columns[1] !== local || columns[2] !== remote) continue
    const pid = Number(columns[4])
    return Number.isSafeInteger(pid) && pid > 0 ? pid : null
  }
  return null
}

/**
 * Windows: the peer socket is the one whose *local* port is the peer port and whose remote port is ours.
 * `netstat.exe` gives the owning PID and `Get-Process` its executable path. Both are built in;
 * `wmic` is deliberately not used (removed from recent Windows builds). `Get-NetTCPConnection` was used
 * before, but loading its module cost about 0.5 s on every register (0.6-0.7 s against 0.1-0.2 s for an
 * empty PowerShell, netstat 12-25 ms), and on a busy PC that pushed the lookup past COMMAND_TIMEOUT_MS,
 * so pairing answered APP_IDENTITY_UNAVAILABLE.
 *
 * Even this pair of processes took 0.3-4.1 s each on a PC at full CPU (2026-12-01), so the lookup now goes
 * to one long-lived helper first (windows-peer-lookup.ts) and comes here only when the helper cannot answer.
 */
let sharedPeerLookup: WindowsPeerLookup | null = null

function windowsPeerLookup(): WindowsPeerLookup {
  return sharedPeerLookup ??= new WindowsPeerLookup(PEER_LOOKUP_SCRIPT, COMMAND_TIMEOUT_MS)
}

export async function warmWindowsPeerLookup(): Promise<void> {
  if (process.platform === 'win32') await windowsPeerLookup().warmup()
}

async function windowsExecutable(peerPort: number, brokerPort: number): Promise<{ path: string; peer?: WindowsPeerImage } | null> {
  const answer = await windowsPeerLookup().lookup(peerPort, brokerPort)
  if (answer.kind === 'found') return { path: answer.path, peer: answer }
  if (answer.kind === 'none') return null
  const path = await spawnedExecutablePath(peerPort, brokerPort)
  return path === null ? null : { path }
}

/** One helper gets this long to start and answer before it is replaced by a new one. */
const PROCESS_IMAGE_HELPER_MS = 30_000
/** A helper that exits at once must not turn the wait into a loop that starts PowerShell without a pause. */
const PROCESS_IMAGE_RETRY_MS = 1000

/**
 * Windows: executable path and start time of a known process, asked of the same long-lived helper. 'none' is an
 * answer (no such process, or it cannot be read). 'failed' means nobody answered although this kept asking, with a
 * new helper whenever one exited or hung, until `patienceMs` was over. A helper that exited may never be able to run
 * here (Add-Type is forbidden, or there is no temp folder), so then one Get-Process is asked as well.
 */
export async function processImage(pid: number, patienceMs: number): Promise<PeerLookupAnswer> {
  if (process.platform !== 'win32' || !Number.isSafeInteger(pid) || pid <= 0) return { kind: 'none' }
  const helper = windowsPeerLookup()
  const deadline = performance.now() + patienceMs
  const patience = () => Math.max(1, Math.min(PROCESS_IMAGE_HELPER_MS, deadline - performance.now()))
  for (;;) {
    let answer = await helper.lookupPid(pid, patience())
    if (answer.kind === 'failed' && !helper.running) answer = await spawnedProcessImage(pid, patience())
    if (answer.kind !== 'failed') return answer
    helper.stop()
    if (deadline - performance.now() <= PROCESS_IMAGE_RETRY_MS) return answer
    await new Promise((resolve) => setTimeout(resolve, PROCESS_IMAGE_RETRY_MS))
  }
}

/**
 * The same question to one powershell.exe without Add-Type. It uses only what PowerShell still allows where Add-Type
 * is forbidden (constrained language), so the path comes as character codes instead of changing the output encoding.
 */
export async function spawnedProcessImage(pid: number, timeoutMs: number): Promise<PeerLookupAnswer> {
  if (!Number.isSafeInteger(pid) || pid <= 0) return { kind: 'none' }
  const script = `$ErrorActionPreference = "Stop"; $p = Get-Process -Id ${pid} -ErrorAction SilentlyContinue; `
    + 'if ($null -eq $p -or -not $p.Path) { "NONE" } else { "OK $($p.StartTime.ToFileTimeUtc()) $([int[]][char[]]$p.Path -join \',\')" }'
  const output = (await run(windowsSystemTool('powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command', script], timeoutMs))?.trim()
  if (output === 'NONE') return { kind: 'none' }
  const found = /^OK ([1-9][0-9]{0,18}) ([0-9]{1,5}(?:,[0-9]{1,5})*)$/u.exec(output ?? '')
  if (!found) return { kind: 'failed' }
  return { kind: 'found', pid, startedAt: found[1]!, path: String.fromCharCode(...found[2]!.split(',').map(Number)) }
}

/** The lookup that starts netstat.exe and powershell.exe for one question; used when the helper cannot answer. */
export async function spawnedExecutablePath(peerPort: number, brokerPort: number): Promise<string | null> {
  const table = await run(windowsSystemTool('netstat.exe'), ['-ano', '-p', 'TCP'])
  const pid = table === null ? null : netstatOwningPid(table, peerPort, brokerPort)
  if (pid === null) return null
  const script = `$ErrorActionPreference = "Stop"; $p = Get-Process -Id ${pid}; if ($null -eq $p.Path) { exit 1 }; [Console]::Out.Write($p.Path)`
  const output = await run(windowsSystemTool('powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command', script])
  const path = output?.trim()
  return path ? path : null
}

function hexPort(value: string): number {
  return Number.parseInt(value, 16)
}

/** Linux: /proc/net/tcp maps the socket to an inode, and /proc/<pid>/fd holds `socket:[inode]` links. */
async function linuxExecutablePath(peerPort: number, brokerPort: number): Promise<string | null> {
  let inode: string | null = null
  for (const table of ['/proc/net/tcp', '/proc/net/tcp6']) {
    const text = await readFile(table, 'utf8').catch(() => null)
    if (!text) continue
    for (const line of text.split('\n').slice(1)) {
      const columns = line.trim().split(/\s+/u)
      const local = columns[1]; const remote = columns[2]; const candidate = columns[9]
      if (!local || !remote || !candidate) continue
      if (hexPort(local.split(':')[1] ?? '') === peerPort && hexPort(remote.split(':')[1] ?? '') === brokerPort) { inode = candidate; break }
    }
    if (inode) break
  }
  if (!inode) return null
  const processes = await readdir('/proc').catch(() => [])
  for (const entry of processes) {
    if (!/^\d+$/u.test(entry)) continue
    const descriptors = await readdir(`/proc/${entry}/fd`).catch(() => null)
    if (!descriptors) continue
    for (const descriptor of descriptors) {
      const link = await readlink(`/proc/${entry}/fd/${descriptor}`).catch(() => '')
      if (link === `socket:[${inode}]`) return await readlink(`/proc/${entry}/exe`).catch(() => null)
    }
  }
  return null
}

/** macOS: lsof names both the PID and the command path for the loopback socket. */
async function macosExecutablePath(peerPort: number, brokerPort: number): Promise<string | null> {
  const output = await run('lsof', ['-nP', '-a', '-iTCP@127.0.0.1:' + String(peerPort), '-Fpcn'])
  if (!output) return null
  let pid: string | null = null
  for (const line of output.split('\n')) {
    if (line.startsWith('p')) pid = line.slice(1).trim()
    // `n` lines look like 127.0.0.1:<peerPort>->127.0.0.1:<brokerPort>
    if (line.startsWith('n') && line.includes(`->127.0.0.1:${brokerPort}`) && pid) {
      const path = await run('ps', ['-o', 'comm=', '-p', pid])
      const trimmed = path?.trim()
      return trimmed ? trimmed : null
    }
  }
  return null
}

export async function peerExecutablePath(peerPort: number, brokerPort: number): Promise<string | null> {
  return (await peerExecutable(peerPort, brokerPort))?.path ?? null
}

async function peerExecutable(peerPort: number, brokerPort: number): Promise<{ path: string; peer?: WindowsPeerImage } | null> {
  if (!Number.isInteger(peerPort) || peerPort <= 0 || !Number.isInteger(brokerPort) || brokerPort <= 0) return null
  try {
    if (process.platform === 'win32') return await windowsExecutable(peerPort, brokerPort)
    const path = process.platform === 'linux' ? await linuxExecutablePath(peerPort, brokerPort)
      : process.platform === 'darwin' ? await macosExecutablePath(peerPort, brokerPort) : null
    return path === null ? null : { path }
  } catch {
    // An OS that will not name the peer is treated exactly like one we do not support: unknown identity.
  }
  return null
}

export async function fileDigest(path: string): Promise<string | null> {
  return readExecutableDigest(path)
}

async function readExecutableDigest(path: string, peer?: WindowsPeerImage): Promise<string | null> {
  const flags = process.platform === 'win32' ? 'r' : constants.O_RDONLY | constants.O_NONBLOCK
  const file = await open(path, flags).catch(() => null)
  if (!file) return null
  try {
    const info = await file.stat({ bigint: true })
    if (!info.isFile() || info.size > MAX_EXECUTABLE_BYTES) return null
    if (peer === undefined) return await hashExecutable(file, info)
    // The process creation time prevents PID reuse. Stat the open image even on a hit so that a
    // path replaced or redirected since the last request cannot borrow the previous file's digest.
    const key = JSON.stringify([peer.pid, peer.startedAt, path, fileVersion(info)])
    const saved = windowsDigests.get(key)
    if (saved) return await saved
    const reading = hashExecutable(file, info).catch(() => null)
    windowsDigests.set(key, reading)
    if (windowsDigests.size > WINDOWS_DIGEST_CACHE_SIZE) {
      windowsDigests.delete(windowsDigests.keys().next().value!)
    }
    const digest = await reading
    if (digest === null && windowsDigests.get(key) === reading) windowsDigests.delete(key)
    return digest
  } catch {
    return null
  } finally {
    await file.close().catch(() => undefined)
  }
}

function fileVersion(info: BigIntStats): string {
  return [info.dev, info.ino, info.size, info.ctimeNs, info.mtimeNs].join(':')
}

async function hashExecutable(file: FileHandle, info: BigIntStats): Promise<string | null> {
  const hash = createHash('sha256')
  let bytes = 0
  for await (const chunk of file.createReadStream({
    autoClose: false, end: MAX_EXECUTABLE_BYTES,
    ...(process.platform === 'win32' ? { highWaterMark: WINDOWS_DIGEST_CHUNK_BYTES } : {}),
  })) {
    bytes += chunk.length
    hash.update(chunk)
  }
  const after = await file.stat({ bigint: true })
  if (bytes !== Number(info.size) || fileVersion(after) !== fileVersion(info)) return null
  return hash.digest('hex')
}

/**
 * The identity of whoever holds the loopback connection this request arrived on, or `null` when the
 * platform (or a locked-down environment) will not say. `null` is not a failure: the extension simply
 * refuses to auto-deliver for an app it cannot identify and asks the person instead.
 */
export async function observeAppIdentity(peerPort: number | undefined, brokerPort: number, deadlineMs = IDENTITY_DEADLINE_MS): Promise<AppIdentity | null> {
  if (peerPort === undefined) return null
  return withinDeadline(async () => {
    const image = await peerExecutable(peerPort, brokerPort)
    if (!image) return null
    const sha256 = await readExecutableDigest(image.path, image.peer)
    return sha256 ? { path: image.path, sha256 } : null
  }, deadlineMs)
}

/**
 * `work`'s answer, or null once `deadlineMs` has passed. The child processes behind a late answer are not
 * waited for; they end on their own COMMAND_TIMEOUT_MS, and a late helper answer is consumed by its waiter.
 */
export async function withinDeadline<T>(work: () => Promise<T | null>, deadlineMs: number): Promise<T | null> {
  let timer: NodeJS.Timeout | undefined
  const expired = new Promise<null>((resolve) => { timer = setTimeout(() => resolve(null), deadlineMs) })
  try {
    return await Promise.race([work().catch(() => null), expired])
  } finally {
    clearTimeout(timer)
  }
}
