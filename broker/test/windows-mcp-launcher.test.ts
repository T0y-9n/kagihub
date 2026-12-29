import { execFile } from 'node:child_process'
import { createHmac, randomBytes } from 'node:crypto'
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { afterEach, describe, expect, it } from 'vitest'

import { loadCurrentUserToken } from '../src/windows-mcp-launcher.js'
import { challengeIssueHeaders } from '../src/challenge-auth.js'
import { authenticatedBrokerCall } from '../src/challenge-client.js'
import { createHttpBridge } from '../src/http-bridge.js'
import { BrokerStore } from '../src/store.js'

const execFileAsync = promisify(execFile)
const temporaryRoots: string[] = []
// This test starts powershell.exe twice (seal, then the launcher's unseal). One cold start took 1-3.5 s alone
// and the pair took 5.3 s while the rest of the broker suite ran in parallel, so the 5 s default timed out.
const TWO_POWERSHELL_STARTS_MS = 30_000

afterEach(async () => {
  await Promise.all(temporaryRoots.splice(0).map((root) => rm(root, { recursive: true, force: true })))
})

describe.runIf(process.platform === 'win32')('Windows MCP launcher token loading', () => {
  it.each([true, false])('enforces the rotated generation with CurrentUser DPAPI (%s)', async (rotated) => {
    const localAppData = await mkdtemp(join(tmpdir(), 'key-vault-mcp-launcher-'))
    temporaryRoots.push(localAppData)
    const stateDirectory = join(localAppData, 'com.ryuko.keyvault', 'native-state')
    const tokenPath = join(stateDirectory, 'broker-token')
    const expectedToken = 'A'.repeat(43)
    await mkdir(stateDirectory, { recursive: true })

    const sealScript = `$ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security;` +
      `$plain=[Text.Encoding]::UTF8.GetBytes($env:KV_TEST_TOKEN);` +
      `$sealed=[System.Security.Cryptography.ProtectedData]::Protect($plain,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser);` +
      `try{[Console]::Out.Write([Convert]::ToBase64String($sealed))}finally{[Array]::Clear($plain,0,$plain.Length);[Array]::Clear($sealed,0,$sealed.Length)}`
    const encoded = Buffer.from(sealScript, 'utf16le').toString('base64')
    const { stdout } = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], {
      windowsHide: true,
      encoding: 'buffer',
      maxBuffer: 4096,
      env: { ...process.env, KV_TEST_TOKEN: rotated ? `v2:${expectedToken}` : expectedToken },
    })
    await writeFile(tokenPath, stdout)
    stdout.fill(0)

    if (rotated) expect(await loadCurrentUserToken(localAppData)).toBe(expectedToken)
    else await expect(loadCurrentUserToken(localAppData)).rejects.toThrow('INVALID_DPAPI_TOKEN')
  }, TWO_POWERSHELL_STARTS_MS)

  it('rotates the standalone package credential and recovers the same generation from a protected copy', async () => {
    const localAppData = await mkdtemp(join(tmpdir(), 'key-vault-standalone-'))
    temporaryRoots.push(localAppData)
    const common = join(import.meta.dirname, '../../scripts/windows/payload/Common.ps1')
    const entry = `$ErrorActionPreference='Stop'; . $env:KV_TEST_COMMON; `
    const run = async (script: string) => {
      const encoded = Buffer.from(entry + script, 'utf16le').toString('base64')
      return execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded], {
        windowsHide: true,
        env: { ...process.env, LOCALAPPDATA: localAppData, KV_TEST_COMMON: common },
      })
    }
    await run(`
      [void][IO.Directory]::CreateDirectory($script:KeyVaultStateRoot)
      $old = [Text.Encoding]::UTF8.GetBytes(('A' * 43))
      $sealed = [Security.Cryptography.ProtectedData]::Protect($old,$script:KeyVaultEntropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
      [IO.File]::WriteAllText($script:KeyVaultSecretFile,[Convert]::ToBase64String($sealed))
    `)
    await Promise.all([run('Initialize-KeyVaultBrokerToken'), run('Initialize-KeyVaultBrokerToken')])
    const rotated = await loadCurrentUserToken(localAppData, true)
    expect(rotated === 'A'.repeat(43)).toBe(false)
    const config = { port: 0, token: Buffer.from(rotated, 'base64url'), protectedBootstrap: true }
    const broker = createHttpBridge(config, new BrokerStore())
    await new Promise<void>((resolve, reject) => broker.once('error', reject).listen(0, '127.0.0.1', resolve))
    try {
      const address = broker.address()
      if (typeof address !== 'object' || address === null) throw new Error('Missing test listener')
      config.port = address.port
      const previous = Buffer.from('A'.repeat(43), 'base64url')
      await expect(authenticatedBrokerCall({ ...config, token: previous }, '/v1/auth/extension-token'))
        .rejects.toThrow('BROKER_CHALLENGE_HTTP_401')
      const issued = await authenticatedBrokerCall(config, '/v1/auth/extension-token')
      expect(issued.status).toBe(200)
      const scoped = Buffer.from(JSON.parse(issued.bodyText).token, 'base64url')
      const oldScoped = createHmac('sha256', previous).update('key-vault/broker-extension/v1').digest()
      for (const [key, expected] of [[oldScoped, 401], [scoped, 200]] as const) {
        const nonce = randomBytes(24).toString('base64url')
        const response = await fetch(`http://127.0.0.1:${config.port}/v1/auth/challenge?client=extension&clientNonce=${nonce}`, {
          headers: challengeIssueHeaders(key, 'extension', 'extension', nonce),
        })
        expect(response.status).toBe(expected)
        await response.body?.cancel()
      }
    } finally {
      await new Promise<void>((resolve, reject) => broker.close(error => error ? reject(error) : resolve()))
    }
    await run(`
      $backup = [IO.File]::ReadAllText($script:KeyVaultSecretFile)
      [IO.File]::WriteAllText($script:KeyVaultSecretFile,'damaged')
      try {
        Initialize-KeyVaultBrokerToken
        throw 'Expected recovery error.'
      } catch {
        if ($_.Exception.Message -ne $script:KeyVaultTokenRecovery) { throw }
      }
      if ([IO.File]::ReadAllText($script:KeyVaultSecretFile) -ne 'damaged') { throw 'Protected file was rewritten.' }
      [IO.File]::Delete($script:KeyVaultSecretFile)
      try {
        Initialize-KeyVaultBrokerToken
        throw 'Expected missing file error.'
      } catch {
        if ($_.Exception.Message -ne $script:KeyVaultTokenRecovery) { throw }
      }
      if ([IO.File]::Exists($script:KeyVaultSecretFile)) { throw 'Protected file was recreated.' }
      [IO.File]::WriteAllText($script:KeyVaultSecretFile,$backup)
      Initialize-KeyVaultBrokerToken
    `)
    expect(await loadCurrentUserToken(localAppData, true) === rotated).toBe(true)
  }, 45_000)
})
