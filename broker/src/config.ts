import { createHash, timingSafeEqual } from 'node:crypto'
import { lstatSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { isAbsolute, join, resolve } from 'node:path'
import { defaultPairingStatePath } from './app-pairing.js'
import { loadReleaseAppIdentities, type ReleaseAppIdentities } from './release-app-identity.js'
import { loadManagedApps, type ManagedApps } from './managed-apps.js'
import { parseServerInstallDestination } from './server-install-destination.js'

const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/
const DEFAULT_PORT = 7341

export interface BrokerConfig {
  port: number
  token: Buffer
  extensionOrigin?: string
  /**
   * Tests only: let a non-browser process take the bootstrap token when it carries the exact Origin.
   * `loadConfig` never sets this, so the daemon and the MCP broker always require a browser peer
   * (src/bootstrap-peer.ts). Unit tests that exercise the Origin / one-shot rules from Node set it.
   */
  allowNonBrowserBootstrap?: boolean
  /** The bundled desktop serves initial browser and CLI pairing over its verified Windows pipe. */
  protectedBootstrap?: boolean
  /** An external launcher supplies the legacy extension origin with its own broker root token. */
  legacyRootChallenge?: boolean
  packageId?: string
  releasePath?: string
  releaseAppIdentities?: ReleaseAppIdentities
  /** Apps the installers registered under HKLM ManagedApps; they pair without a person. */
  managedApps?: ManagedApps
  /**
   * Location of the pairing ledger (appId / display name / executable path and hash / epoch / revocation
   * time).
   * The ledger holds no secrets. The derivation key for new records is in a protected file next to it.
   * If unset (for example when a test builds the config directly) it is memory only, and pairings are lost
   * when the broker stops.
   */
  pairingStatePath?: string
  /** Durable signing correlations. Contains no canonical bytes, token, or private material. */
  signingStatePath?: string
  atomicReplaceHelper?: { path: string; sha256: string }
  serverInstall?: { identities: Record<string, string>; dedicatedDestinations?: ReadonlySet<string>; requestTtlMs?: number; sshTimeoutMs?: number }
}

export function decodeBrokerToken(value: string | undefined): Buffer {
  if (!value || !TOKEN_PATTERN.test(value)) {
    throw new Error('KV_BROKER_TOKEN must be an unpadded 32-byte Base64URL value')
  }
  const decoded = Buffer.from(value, 'base64url')
  if (decoded.length !== 32 || decoded.toString('base64url') !== value) {
    throw new Error('KV_BROKER_TOKEN must be an unpadded 32-byte Base64URL value')
  }
  return decoded
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): BrokerConfig {
  const releaseAppIdentities = env.KV_BROKER_RELEASE_APP_IDENTITIES === undefined
    ? undefined
    : loadReleaseAppIdentities(env.KV_BROKER_RELEASE_APP_IDENTITIES)
  let serverInstall: NonNullable<BrokerConfig['serverInstall']> = { identities: {}, sshTimeoutMs: 20_000 }
  if (env.KV_SERVER_INSTALL_IDENTITIES) {
    let value: unknown
    try {
      value = JSON.parse(env.KV_SERVER_INSTALL_IDENTITIES)
    } catch {
      throw new Error('KV_SERVER_INSTALL_IDENTITIES is invalid')
    }
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.entries(value).some(([host, path]) => !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/u.test(host) || typeof path !== 'string' || !isAbsolute(path))) {
      throw new Error('KV_SERVER_INSTALL_IDENTITIES is invalid')
    }
    serverInstall = { identities: value as Record<string, string>, sshTimeoutMs: 20_000 }
  }
  if (env.KV_SERVER_INSTALL_DEDICATED_DESTINATIONS !== undefined) {
    try {
      const destinations: unknown = JSON.parse(env.KV_SERVER_INSTALL_DEDICATED_DESTINATIONS)
      if (!Array.isArray(destinations) || destinations.some((dest) =>
        typeof dest !== 'string' || parseServerInstallDestination(dest).dest !== dest)) {
        throw new Error('Invalid destination')
      }
      serverInstall.dedicatedDestinations = new Set(destinations)
    } catch {
      throw new Error('KV_SERVER_INSTALL_DEDICATED_DESTINATIONS is invalid')
    }
  }
  for (const [name, property] of [['KV_SERVER_INSTALL_SSH_TIMEOUT_MS', 'sshTimeoutMs'], ['KV_SERVER_INSTALL_REQUEST_TTL_MS', 'requestTtlMs']] as const) {
    const value = env[name]
    if (value === undefined) continue
    if (!/^[0-9]+$/u.test(value) || Number(value) < 1 || Number(value) > 120_000) throw new Error(`${name} is invalid`)
    serverInstall[property] = Number(value)
  }
  const rawPort = env.KV_BROKER_PORT ?? String(DEFAULT_PORT)
  if (!/^\d{1,5}$/.test(rawPort)) throw new Error('KV_BROKER_PORT must be an integer from 1 to 65535')
  const port = Number(rawPort)
  if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) {
    throw new Error('KV_BROKER_PORT must be an integer from 1 to 65535')
  }
  const configuredOrigin = env.KV_BROKER_EXTENSION_ORIGIN?.trim()
  if (configuredOrigin && !/^chrome-extension:\/\/[a-p]{32}$/.test(configuredOrigin)) {
    throw new Error('KV_BROKER_EXTENSION_ORIGIN must be a Chromium extension origin')
  }
  const packageId = env.KV_BROKER_PACKAGE_ID?.trim()
  const releasePath = env.KV_BROKER_RELEASE_PATH?.trim()
  if ((packageId || releasePath) && (!packageId || !/^[a-f0-9]{64}$/.test(packageId) || !releasePath)) {
    throw new Error('KV_BROKER_PACKAGE_ID and KV_BROKER_RELEASE_PATH must be supplied together')
  }
  const helperPath = env.KV_BROKER_ATOMIC_REPLACE_PATH?.trim()
  const helperSha256 = env.KV_BROKER_ATOMIC_REPLACE_SHA256?.trim()
  if ((helperPath || helperSha256) && (!helperPath || !helperSha256)) {
    throw new Error('KV_BROKER_ATOMIC_REPLACE_PATH and KV_BROKER_ATOMIC_REPLACE_SHA256 must be supplied together')
  }
  let atomicReplaceHelper: BrokerConfig['atomicReplaceHelper']
  if (helperPath && helperSha256) {
    if (!packageId || !releasePath) throw new Error('atomic replace helper requires package identity')
    if (!isAbsolute(helperPath)) throw new Error('KV_BROKER_ATOMIC_REPLACE_PATH must be absolute')
    if (!/^[a-f0-9]{64}$/.test(helperSha256)) {
      throw new Error('KV_BROKER_ATOMIC_REPLACE_SHA256 must be a full lowercase SHA-256')
    }
    const actualPath = resolve(helperPath)
    const expectedPaths = [
      resolve(releasePath, 'windows', 'key-vault-atomic-replace.exe'),
      // Tauri installs external binaries beside the desktop executable. The
      // portable verified release keeps the same helper under windows/.
      resolve(releasePath, 'key-vault-atomic-replace.exe'),
    ]
    const pathMatches = expectedPaths.some((expectedPath) => process.platform === 'win32'
      ? actualPath.toLowerCase() === expectedPath.toLowerCase()
      : actualPath === expectedPath)
    if (!pathMatches) throw new Error('atomic replace helper is outside the verified release path')
    const metadata = lstatSync(actualPath)
    if (!metadata.isFile() || metadata.isSymbolicLink()) {
      throw new Error('atomic replace helper must be a regular non-link file')
    }
    const actualSha256 = createHash('sha256').update(readFileSync(actualPath)).digest('hex')
    if (!timingSafeEqual(Buffer.from(actualSha256, 'hex'), Buffer.from(helperSha256, 'hex'))) {
      throw new Error('atomic replace helper SHA-256 mismatch')
    }
    atomicReplaceHelper = { path: actualPath, sha256: helperSha256 }
  }
  // Ledger location, by default directly under the home directory. It has no secrets, so no DPAPI sealing.
  const pairingStatePath = env.KV_BROKER_PAIRING_PATH?.trim() || defaultPairingStatePath()
  const signingStatePath = env.KV_BROKER_SIGNING_STATE_PATH?.trim() ||
    join(homedir(), '.key-vault-broker', 'signing-queue')
  const managedApps = loadManagedApps(env.KV_BROKER_MANAGED_APPS, env.KV_BROKER_PROGRAM_FILES)
  const token = decodeBrokerToken(env.KV_BROKER_TOKEN)
  if (env === process.env) delete process.env.KV_BROKER_TOKEN
  return {
    port, token, pairingStatePath, signingStatePath,
    ...(releaseAppIdentities ? { releaseAppIdentities } : {}),
    ...(managedApps ? { managedApps } : {}),
    ...(env.KV_BROKER_PROTECTED_BOOTSTRAP === '1'
      ? { protectedBootstrap: true }
      : configuredOrigin ? { legacyRootChallenge: true } : {}),
    ...(configuredOrigin ? { extensionOrigin: configuredOrigin } : {}),
    ...(packageId && releasePath ? { packageId, releasePath } : {}),
    ...(atomicReplaceHelper ? { atomicReplaceHelper } : {}),
    ...(serverInstall ? { serverInstall } : {}),
  }
}

export function tokenMatches(expected: Buffer, provided: string | undefined): boolean {
  if (!provided || !TOKEN_PATTERN.test(provided)) return false
  const decoded = Buffer.from(provided, 'base64url')
  return decoded.length === expected.length && timingSafeEqual(expected, decoded)
}
