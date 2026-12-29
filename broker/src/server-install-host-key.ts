import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { homedir, tmpdir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { promisify } from 'node:util'

const execute = promisify(execFile)
const KEY_LINE = /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) ([A-Za-z0-9+/]+={0,2})$/u

export interface SshHostKey {
  publicKey: string
  fingerprint: string
}

export function parseSshHostKey(publicKey: unknown): SshHostKey | null {
  if (typeof publicKey !== 'string' || publicKey.length > 4096) return null
  const match = KEY_LINE.exec(publicKey)
  if (!match || match[0] !== publicKey) return null
  const bytes = Buffer.from(match[2]!, 'base64')
  const expected = match[1]!
  if (bytes.toString('base64') !== match[2] || bytes.length <= 4 + expected.length ||
      bytes.readUInt32BE(0) !== expected.length || bytes.toString('ascii', 4, 4 + expected.length) !== expected) return null
  return { publicKey, fingerprint: `SHA256:${createHash('sha256').update(bytes).digest('base64').replace(/=+$/u, '')}` }
}

export function systemOpenSsh(program: 'ssh' | 'ssh-keygen'): string {
  if (process.platform !== 'win32') return `/usr/bin/${program}`
  const root = process.env.SystemRoot
  if (!root || !isAbsolute(root)) throw new Error('WINDOWS_SYSTEM_ROOT_UNAVAILABLE')
  return join(root, 'System32', 'OpenSSH', `${program}.exe`)
}

function sshHostFileOptions(knownHosts: string): string[] {
  if (!isAbsolute(knownHosts) || /["\r\n%]/u.test(knownHosts)) throw new Error('KNOWN_HOSTS_PATH_INVALID')
  return [
    '-F', 'none', '-T', '-o', 'BatchMode=yes',
    '-o', 'ForwardAgent=no', '-o', 'ForwardX11=no', '-o', 'ClearAllForwardings=yes',
    '-o', `UserKnownHostsFile="${knownHosts.replaceAll('\\', '/')}"`,
    '-o', 'GlobalKnownHostsFile=none', '-o', 'UpdateHostKeys=no', '-o', 'CheckHostIP=no',
    '-o', 'VerifyHostKeyDNS=no',
  ]
}

export function sshInstallOptions(identity: string, knownHosts: string, agent?: string): string[] {
  return [
    ...sshHostFileOptions(knownHosts),
    ...(agent === undefined ? ['-i', identity, '-o', 'IdentitiesOnly=yes'] : [
      '-o', 'IdentityFile=none', '-o', 'IdentitiesOnly=no',
      '-o', `IdentityAgent=${agent}`, '-o', 'ControlMaster=no', '-o', 'ControlPath=none',
    ]),
    '-o', 'ConnectTimeout=8',
    '-o', 'StrictHostKeyChecking=yes', '-o', 'PreferredAuthentications=publickey',
  ]
}

export async function withPinnedKnownHosts<T>(host: string, key: SshHostKey, run: (path: string) => Promise<T>): Promise<T> {
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-host-'))
  try {
    const path = join(directory, 'known_hosts')
    await writeFile(path, `${host} ${key.publicKey}\n`, { flag: 'wx', mode: 0o600 })
    return await run(path)
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
}

function hostKeysFromLines(stdout: string): SshHostKey[] {
  return stdout.split(/\r?\n/u).flatMap((line) => {
    if (!line || line.startsWith('#') || line.startsWith('@')) return []
    const [, algorithm, data] = line.split(/[ \t]+/u)
    const key = parseSshHostKey(`${algorithm} ${data}`)
    return key ? [key] : []
  })
}

export async function readKnownSshKeys(host: string): Promise<SshHostKey[] | null> {
  const path = join(homedir(), '.ssh', 'known_hosts')
  try {
    const { stdout } = await execute(systemOpenSsh('ssh-keygen'), ['-F', host, '-f', path], {
      timeout: 2_000, maxBuffer: 64 * 1024, windowsHide: true,
    })
    if (stdout.split(/\r?\n/u).some((line) => /^@revoked[ \t]/u.test(line))) return null
    return hostKeysFromLines(stdout)
  } catch (error) {
    if ((error as { code?: unknown }).code === 1) return []
    throw error
  }
}

export async function scanSshHostKeys(host: string): Promise<SshHostKey[]> {
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-host-scan-'))
  try {
    // Older Windows ssh-keyscan cannot negotiate with newer OpenSSH servers.
    // Collect the public keys with the system client, with no user authentication or session.
    const algorithms = ['ssh-ed25519', 'ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521', 'rsa-sha2-512,rsa-sha2-256']
    const keys = await Promise.all(algorithms.map(async (algorithm, index) => {
      const path = join(directory, `observed-${index}`)
      await execute(systemOpenSsh('ssh'), [
        ...sshHostFileOptions(path), '-N', '-o', 'ConnectTimeout=3',
        '-o', 'StrictHostKeyChecking=accept-new', '-o', `HostKeyAlgorithms=${algorithm}`,
        '-o', 'PreferredAuthentications=none', '-o', 'IdentityAgent=none',
        '-o', 'IdentityFile=none', '-o', 'PubkeyAuthentication=no', '--', `key-vault-host-check@${host}`,
      ], { timeout: 3_500, maxBuffer: 8192, windowsHide: true }).catch(() => undefined)
      const contents = await readFile(path, 'utf8').catch((error: NodeJS.ErrnoException) => {
        if (error.code === 'ENOENT') return ''
        throw error
      })
      return hostKeysFromLines(contents)
    }))
    return keys.flat()
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
}

export function classifySshFailure(stderr: string) {
  if (/REMOTE HOST IDENTIFICATION HAS CHANGED|POSSIBLE DNS SPOOFING DETECTED/u.test(stderr)) return 'HOST_KEY_CHANGED' as const
  if (/No .* host key is known|Host key verification failed/u.test(stderr)) return 'HOST_KEY_UNKNOWN' as const
  if (/Permission denied \(|Too many authentication failures/u.test(stderr)) return 'SSH_AUTH_FAILED' as const
  if (/Could not resolve hostname|Connection refused|Connection timed out|No route to host|Network is unreachable/u.test(stderr)) return 'SSH_UNREACHABLE' as const
  return 'SSH_FAILED' as const
}
