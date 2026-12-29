// Who may take the one-shot bootstrap token (DETAILED_DESIGN §25.7, red team 2026-12-01).
//
// Why: the bootstrap route trusted the Origin header alone. A browser cannot forge Origin, but any other
// process can: a single raw HTTP request from Node, curl or PowerShell carrying
// `Origin: chrome-extension://<official id>` took the broker root token (test/spoof-redteam.test.ts,
// attack 1). So the broker now also asks the OS which executable owns the loopback connection, and hands
// the token out only when that is a Chromium-family browser.
//
// What this does NOT stop (measured, not assumed - see the red-team test and the Vault spec):
//   - The manifest pins the extension ID with `key`, so a same-user process can start a real browser with
//     a copy of the extension loaded and win the race before the real extension does.
//   - The same root token is sealed on disk with DPAPI CurrentUser, which any process of the same Windows
//     user can open. This check closes the cheap header forgery and other Windows users; it is not a wall
//     against code already running as this user.
import { execFile } from 'node:child_process'
import { basename, win32 } from 'node:path'
import { IDENTITY_DEADLINE_MS, peerExecutablePath, withinDeadline } from './app-identity.js'
import { windowsSystemTool } from './windows-system-tools.js'

const WINDOWS_BROWSER_PUBLISHERS = new Map([
  ['chrome.exe', ['Google LLC', 'Google Inc']],
  ['msedge.exe', ['Microsoft Corporation']],
  ['brave.exe', ['Brave Software, Inc.']],
  ['vivaldi.exe', ['Vivaldi Technologies AS']],
  ['chromium.exe', ['Google LLC', 'Google Inc']],
])
const READ_BROWSER_PUBLISHER = Buffer.from(
  String.raw`$ErrorActionPreference = 'Stop'
    $signature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:KV_BOOTSTRAP_BROWSER_IMAGE
    if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate) { exit 1 }
    [Console]::Out.Write($signature.SignerCertificate.GetNameInfo('SimpleName', $false))`,
  'utf16le',
).toString('base64')
const LINUX_BROWSERS = new Set(['chrome', 'chromium', 'chromium-browser', 'msedge', 'brave', 'vivaldi-bin'])
// macOS `ps -o comm=` names the helper that owns the network socket ("Google Chrome Helper").
const MACOS_BROWSER_PREFIXES = ['Google Chrome', 'Microsoft Edge', 'Chromium', 'Brave Browser', 'Vivaldi']

/** True when `path` is the executable of a Chromium-family browser on `platform`. */
export function isChromiumBrowserExecutable(path: string, platform: NodeJS.Platform = process.platform): boolean {
  if (platform === 'win32') return WINDOWS_BROWSER_PUBLISHERS.has(win32.basename(path).toLowerCase())
  if (platform === 'darwin') {
    const name = basename(path)
    return MACOS_BROWSER_PREFIXES.some((prefix) => name === prefix || name.startsWith(`${prefix} `))
  }
  return LINUX_BROWSERS.has(basename(path))
}

export async function isTrustedWindowsBrowserExecutable(path: string): Promise<boolean> {
  const publishers = WINDOWS_BROWSER_PUBLISHERS.get(win32.basename(path).toLowerCase())
  const root = process.env.SystemRoot
  if (!publishers || !win32.isAbsolute(path) || !root || !win32.isAbsolute(root)) return false
  const executable = windowsSystemTool('powershell.exe')
  return new Promise((resolve) => {
    execFile(executable, [
      '-NoProfile', '-NonInteractive', '-EncodedCommand', READ_BROWSER_PUBLISHER,
    ], {
      env: {
        SystemRoot: root,
        PSModulePath: win32.join(win32.dirname(executable), 'Modules'),
        KV_BOOTSTRAP_BROWSER_IMAGE: path,
      },
      windowsHide: true,
      timeout: 4000,
      maxBuffer: 4096,
    }, (error, stdout) => {
      resolve(!error && publishers.includes(stdout.trim()))
    })
  })
}

/**
 * Whether the process that owns the loopback connection from `peerPort` is a Chromium-family browser.
 * An OS that will not name the peer answers false: the token is never handed to an unknown process.
 */
export async function bootstrapPeerIsBrowser(peerPort: number | undefined, brokerPort: number): Promise<boolean> {
  if (peerPort === undefined) return false
  const verified = await withinDeadline(async () => {
    const path = await peerExecutablePath(peerPort, brokerPort)
    if (!path || !isChromiumBrowserExecutable(path)) return false
    return process.platform === 'win32' ? isTrustedWindowsBrowserExecutable(path) : true
  }, IDENTITY_DEADLINE_MS)
  return verified === true
}
