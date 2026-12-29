import { execFile } from 'node:child_process'
import { win32 } from 'node:path'
import { isSharedAppInterpreter } from './app-pairing.js'
import type { AppIdentity } from './types.js'
import { windowsSystemTool } from './windows-system-tools.js'

export const RELEASE_APP_IDS = ['key-vault-desktop', 'code-rei-adapter-host'] as const
export type ReleaseAppId = (typeof RELEASE_APP_IDS)[number]
export type ReleaseAppIdentity = AppIdentity & { signerSha256: string }
export type ReleaseAppIdentities = Partial<Record<ReleaseAppId, ReleaseAppIdentity>>

const SHA256 = /^[0-9a-f]{64}$/u
const DRIVE_PATH = /^[a-z]:\\/iu
const READ_SIGNER = Buffer.from(String.raw`
  $ErrorActionPreference = 'Stop'
  $signature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:KV_RELEASE_APP_IMAGE
  if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate) { exit 1 }
  $sha = [Security.Cryptography.SHA256]::Create()
  try { [Console]::Out.Write(([BitConverter]::ToString($sha.ComputeHash($signature.SignerCertificate.RawData))).Replace('-', '').ToLowerInvariant()) }
  finally { $sha.Dispose() }
`, 'utf16le').toString('base64')

export function loadReleaseAppIdentities(text: string): ReleaseAppIdentities {
  const invalid = () => new Error('KV_BROKER_RELEASE_APP_IDENTITIES is invalid')
  let value: unknown
  try { value = JSON.parse(text) } catch { throw invalid() }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw invalid()
  const identities: ReleaseAppIdentities = {}
  for (const [appId, identity] of Object.entries(value)) {
    if (!isReleaseAppId(appId) || !identity || typeof identity !== 'object' || Array.isArray(identity)) throw invalid()
    const { path, sha256, signerSha256 } = identity as Record<string, unknown>
    if (typeof path !== 'string' || !DRIVE_PATH.test(path) || win32.normalize(path) !== path || isSharedAppInterpreter(path)
      || typeof sha256 !== 'string' || !SHA256.test(sha256)
      || typeof signerSha256 !== 'string' || !SHA256.test(signerSha256)) throw invalid()
    identities[appId] = { path, sha256, signerSha256 }
  }
  return identities
}

export function isReleaseAppId(appId: string): appId is ReleaseAppId {
  return RELEASE_APP_IDS.some(id => id === appId)
}

export async function verifyReleaseApp(identity: AppIdentity, expected: ReleaseAppIdentity): Promise<boolean> {
  const root = process.env.SystemRoot
  if (process.platform !== 'win32' || !root || !DRIVE_PATH.test(root) || isSharedAppInterpreter(identity.path)
    || identity.path.toLowerCase() !== expected.path.toLowerCase()
    || identity.sha256 !== expected.sha256) return false
  const executable = windowsSystemTool('powershell.exe')
  return new Promise(resolve => {
    execFile(executable, ['-NoProfile', '-NonInteractive', '-EncodedCommand', READ_SIGNER], {
      env: {
        SystemRoot: root,
        PSModulePath: win32.join(win32.dirname(executable), 'Modules'),
        KV_RELEASE_APP_IMAGE: identity.path,
      },
      windowsHide: true,
      timeout: 4000,
      maxBuffer: 4096,
    }, (error, stdout) => resolve(!error && stdout.trim() === expected.signerSha256))
  })
}
