import { execFile, spawn } from 'node:child_process'
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { afterEach, describe, expect, it } from 'vitest'

/**
 * The Node host must not serve bootstrap requests directly, even with a real DPAPI file and the former
 * Firefox environment flag. On installed Windows builds the native executable handles those requests.
 */

const execFileAsync = promisify(execFile)
const distDirectory = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist')
const temporaryRoots: string[] = []
// Sealing starts powershell.exe, which can take several seconds during a full test run.
const POWERSHELL_STARTS_MS = 30_000

afterEach(async () => {
  await Promise.all(temporaryRoots.splice(0).map((root) => rm(root, { recursive: true, force: true })))
})

async function sealedLocalAppData(token: string): Promise<string> {
  const localAppData = await mkdtemp(join(tmpdir(), 'key-vault-firefox-token-'))
  temporaryRoots.push(localAppData)
  const stateDirectory = join(localAppData, 'com.ryuko.keyvault', 'native-state')
  await mkdir(stateDirectory, { recursive: true })
  const sealScript = `$ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security;` +
    `$plain=[Text.Encoding]::UTF8.GetBytes($env:KV_TEST_TOKEN);` +
    `$sealed=[System.Security.Cryptography.ProtectedData]::Protect($plain,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser);` +
    `[Console]::Out.Write([Convert]::ToBase64String($sealed))`
  const { stdout } = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(sealScript, 'utf16le').toString('base64')], {
    windowsHide: true, encoding: 'buffer', maxBuffer: 4096, env: { ...process.env, KV_TEST_TOKEN: token },
  })
  await writeFile(join(stateDirectory, 'broker-token'), stdout)
  return localAppData
}

function frame(message: unknown): Buffer {
  const body = Buffer.from(JSON.stringify(message), 'utf8')
  const header = Buffer.alloc(4)
  header.writeUInt32LE(body.length, 0)
  return Buffer.concat([header, body])
}

/** Sends one message to a real fill-host process and returns its one reply. */
async function ask(message: unknown, env: Record<string, string>): Promise<unknown> {
  const child = spawn(process.execPath, [join(distDirectory, 'fill-host.js')], {
    env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true,
  })
  const chunks: Buffer[] = []
  const reply = new Promise<unknown>((resolve, reject) => {
    child.stdout.on('data', (chunk: Buffer) => {
      chunks.push(chunk)
      const all = Buffer.concat(chunks)
      if (all.length >= 4 && all.length >= 4 + all.readUInt32LE(0)) {
        resolve(JSON.parse(all.subarray(4, 4 + all.readUInt32LE(0)).toString('utf8')))
      }
    })
    child.once('error', reject)
    child.once('close', () => reject(new Error('fill host closed without a reply')))
  })
  child.stdin.write(frame(message))
  try { return await reply } finally { child.stdin.end(); child.kill() }
}

describe.runIf(process.platform === 'win32')('Firefox broker token over Native Messaging', () => {
  it('does not read the DPAPI broker token even with the former Firefox environment flag', async () => {
    const token = 'F'.repeat(20) + 'x'.repeat(23)
    const localAppData = await sealedLocalAppData(token)
    expect(await ask({ type: 'broker.token' }, { LOCALAPPDATA: localAppData, KV_FILL_HOST_BROWSER: 'firefox' }))
      .toEqual({ applied: false, result_code: 'INVALID_REQUEST' })
  }, POWERSHELL_STARTS_MS)

  it('refuses the token when the host was not launched for Firefox, or the request carries extra fields', async () => {
    const token = 'G'.repeat(43)
    const localAppData = await sealedLocalAppData(token)
    const chromium = await ask({ type: 'broker.token' }, { LOCALAPPDATA: localAppData, KV_FILL_HOST_BROWSER: '' })
    expect(chromium).toEqual({ applied: false, result_code: 'INVALID_REQUEST' })
    const extra = await ask({ type: 'broker.token', origin: 'x' }, { LOCALAPPDATA: localAppData, KV_FILL_HOST_BROWSER: 'firefox' })
    expect(extra).toEqual({ applied: false, result_code: 'INVALID_REQUEST' })
    expect(JSON.stringify([chromium, extra])).not.toContain(token)
  }, POWERSHELL_STARTS_MS)
})
