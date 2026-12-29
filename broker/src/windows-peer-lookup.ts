// On Windows one long-lived PowerShell process names the executable behind a loopback connection.
//
// Why long-lived: starting netstat.exe and powershell.exe on every register took about 0.2 s together on an
// idle PC, but 0.3-4.1 s each on a loaded one (CPU 100%), and when PowerShell hit the 4 s timeout pairing
// failed with 503 APP_IDENTITY_UNAVAILABLE. The cost of starting a process grows with load, so it is started
// only once and queries are sent to the same process one line at a time.
//
// Inside, Windows APIs are called directly (compiled once with Add-Type):
//   - GetExtendedTcpTable (TCP_TABLE_OWNER_PID_ALL): the same table as netstat -ano, gives the owning PID
//   - Process.MainModule.FileName: the same value as .Path of Get-Process. Saved grants compare paths exactly
//     (app-pairing.ts), so QueryFullProcessImageName (which returns the link-resolved path) is not used
//
// Failures: if no answer arrives before the timeout, or the process cannot start (for example where Add-Type
// is forbidden), 'failed' is returned and the caller falls back to netstat + Get-Process. A late answer is
// discarded by the slot of its own query, so the order does not get shifted.
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { windowsSystemTool } from './windows-system-tools.js'

export const PEER_LOOKUP_SCRIPT = String.raw`$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class KvPeerTable {
  [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, int reserved);
  static int Port(uint raw) { return (int)(((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF)); }
  // AF_INET = 2, TCP_TABLE_OWNER_PID_ALL = 5. A row is state, localAddr, localPort, remoteAddr, remotePort, pid.
  public static long OwningPid(int localPort, int remotePort) {
    int size = 0;
    GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 5, 0);
    for (int attempt = 0; attempt < 4; attempt++) {
      IntPtr buffer = Marshal.AllocHGlobal(size);
      try {
        uint result = GetExtendedTcpTable(buffer, ref size, false, 2, 5, 0);
        if (result == 122) continue;
        if (result != 0) return -1;
        int count = Marshal.ReadInt32(buffer);
        for (int i = 0; i < count; i++) {
          IntPtr row = buffer + 4 + i * 24;
          if ((uint)Marshal.ReadInt32(row, 4) != 0x0100007F || (uint)Marshal.ReadInt32(row, 12) != 0x0100007F) continue;
          if (Port((uint)Marshal.ReadInt32(row, 8)) != localPort || Port((uint)Marshal.ReadInt32(row, 16)) != remotePort) continue;
          return (uint)Marshal.ReadInt32(row, 20);
        }
        return 0;
      } finally { Marshal.FreeHGlobal(buffer); }
    }
    return -1;
  }
}
'@
[Console]::Out.WriteLine('READY')
while ($true) {
  $line = [Console]::In.ReadLine()
  if ($null -eq $line) { break }
  $parts = $line.Split(' ')
  try {
    # "PID <n>" names the executable of a known process (the parent check); otherwise "<local port> <remote port>".
    if ($parts[0] -eq 'PID') { $owner = [long][int]$parts[1] }
    else { $owner = [KvPeerTable]::OwningPid([int]$parts[0], [int]$parts[1]) }
    if ($owner -lt 0) { [Console]::Out.WriteLine('FAILED'); continue }
    if ($owner -eq 0) { [Console]::Out.WriteLine('NONE'); continue }
    $process = [System.Diagnostics.Process]::GetProcessById([int]$owner)
    try {
      $path = $process.MainModule.FileName
      if ([string]::IsNullOrEmpty($path)) { [Console]::Out.WriteLine('NONE'); continue }
      try { $started = $process.StartTime.ToFileTimeUtc() }
      catch { [Console]::Out.WriteLine('FAILED'); continue }
      [Console]::Out.WriteLine(('OK {0} {1} {2}' -f $owner, $started, $path))
    } finally { $process.Dispose() }
  } catch { [Console]::Out.WriteLine('NONE') }
}
`

export interface WindowsPeerImage {
  path: string
  pid: number
  /** Windows FILETIME. Keep its full precision rather than converting it to a JS number. */
  startedAt: string
}

export type PeerLookupAnswer = ({ kind: 'found' } & WindowsPeerImage) | { kind: 'none' } | { kind: 'failed' }

interface Waiter { settle: (line: string | null) => void; askedAt: number }

/** A question still unanswered after this long means the helper is stuck; it is stopped and started again. */
const HUNG_MS = 15_000

export class WindowsPeerLookup {
  private child: ChildProcessWithoutNullStreams | null = null
  private buffer = ''
  private ready = false
  private warmupPending: Promise<void> | undefined
  private finishWarmup: (() => void) | undefined
  private readonly waiters: Waiter[] = []

  constructor(private readonly script = PEER_LOOKUP_SCRIPT, private readonly timeoutMs = 4000) {}

  /** Prepare the helper before the broker starts listening, with the normal lookup deadline. */
  warmup(): Promise<void> {
    if (this.ready) return Promise.resolve()
    if (this.warmupPending) return this.warmupPending
    if (!(this.child ?? this.start())) return Promise.resolve()
    this.warmupPending = new Promise((resolve) => {
      const timer = setTimeout(() => this.stop(), this.timeoutMs)
      this.finishWarmup = () => {
        clearTimeout(timer)
        this.warmupPending = undefined
        this.finishWarmup = undefined
        resolve()
      }
    })
    return this.warmupPending
  }

  /** Owner of the connection whose local port is `peerPort` and remote port is `brokerPort`, both on 127.0.0.1. */
  lookup(peerPort: number, brokerPort: number): Promise<PeerLookupAnswer> {
    return this.ask(`${peerPort} ${brokerPort}`)
  }

  /**
   * Executable path and start time of the process with this pid (same helper, same queue). `timeoutMs` lets a caller
   * that can afford it wait for a helper that is still starting, instead of reading "slow" as "no answer".
   */
  lookupPid(pid: number, timeoutMs = this.timeoutMs): Promise<PeerLookupAnswer> {
    return this.ask(`PID ${pid}`, timeoutMs)
  }

  private ask(question: string, timeoutMs = this.timeoutMs): Promise<PeerLookupAnswer> {
    const head = this.waiters[0]
    if (head && Date.now() - head.askedAt > HUNG_MS) this.stop()
    const child = this.child ?? this.start()
    if (!child) return Promise.resolve({ kind: 'failed' })
    return new Promise((resolve) => {
      let settled = false
      const finish = (answer: PeerLookupAnswer) => { if (!settled) { settled = true; clearTimeout(timer); resolve(answer) } }
      // The waiter keeps its place in the queue after a timeout, so a late answer is consumed by it, not by the next question.
      const timer = setTimeout(() => finish({ kind: 'failed' }), timeoutMs)
      timer.unref()
      this.waiters.push({ askedAt: Date.now(), settle: (line) => finish(parseAnswer(line)) })
      child.stdin.write(`${question}\n`)
    })
  }

  /** False after the helper exited or could not start: a 'failed' answer was then not just a slow one. */
  get running(): boolean { return this.child !== null }

  /** Stops the helper; the next lookup starts a new one. */
  stop(): void {
    const child = this.child
    this.child = null
    this.ready = false
    this.buffer = ''
    this.finishWarmup?.()
    for (const waiter of this.waiters.splice(0)) waiter.settle(null)
    if (child) { child.stdin.end(); child.kill() }
  }

  private start(): ChildProcessWithoutNullStreams | null {
    let child: ChildProcessWithoutNullStreams
    try {
      const encoded = Buffer.from(this.script, 'utf16le').toString('base64')
      child = spawn(windowsSystemTool('powershell.exe'), ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] })
    } catch {
      return null
    }
    this.child = child
    child.stdout.setEncoding('utf8')
    child.stdout.on('data', (chunk: string) => { if (this.child === child) this.consume(chunk) })
    child.stderr.resume() // progress and errors are not answers; read them so the pipe never fills
    child.on('error', () => { if (this.child === child) this.stop() })
    child.on('exit', () => { if (this.child === child) this.stop() })
    child.stdin.on('error', () => { if (this.child === child) this.stop() })
    // The helper must never keep the broker (or a test worker) alive on its own.
    child.unref()
    for (const stream of [child.stdin, child.stdout, child.stderr]) (stream as unknown as { unref?: () => void }).unref?.()
    return child
  }

  private consume(chunk: string): void {
    this.buffer += chunk
    let newline: number
    while ((newline = this.buffer.indexOf('\n')) >= 0) {
      const line = this.buffer.slice(0, newline).replace(/\r$/u, '')
      this.buffer = this.buffer.slice(newline + 1)
      if (!this.ready) {
        if (line === 'READY') {
          this.ready = true
          this.finishWarmup?.()
        }
        continue
      }
      this.waiters.shift()?.settle(line)
    }
  }
}

function parseAnswer(line: string | null): PeerLookupAnswer {
  if (line === 'NONE') return { kind: 'none' }
  const found = /^OK ([1-9][0-9]{0,9}) ([1-9][0-9]{0,18}) (.+)$/u.exec(line ?? '')
  if (found) return { kind: 'found', pid: Number(found[1]), startedAt: found[2]!, path: found[3]! }
  return { kind: 'failed' }
}
