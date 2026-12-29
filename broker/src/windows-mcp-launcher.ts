#!/usr/bin/env node
import { execFile } from 'node:child_process'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { windowsSystemTool } from './windows-system-tools.js'

const execFileAsync = promisify(execFile)
const TOKEN_PATTERN = /^v2:([A-Za-z0-9_-]{43})$/u

export async function loadCurrentUserToken(localAppData = process.env.LOCALAPPDATA, standalone = false): Promise<string> {
  if (process.platform !== 'win32' || !localAppData) throw new Error('WINDOWS_USER_CONTEXT_REQUIRED')
  const relativePath = standalone ? 'Ryuko\\KeyVault\\.state\\broker-token.dpapi' : 'com.ryuko.keyvault\\native-state\\broker-token'
  const secretPath = `${localAppData}\\${relativePath}`
  const entropy = standalone ? '[Text.Encoding]::UTF8.GetBytes(\'Ryuko-KeyVault-Broker-v1\')' : '$null'
  const script = `$ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security;` +
    `$protected=[Convert]::FromBase64String(([IO.File]::ReadAllText($env:KV_DPAPI_FILE)).Trim());` +
    `$plain=[System.Security.Cryptography.ProtectedData]::Unprotect($protected,${entropy},[System.Security.Cryptography.DataProtectionScope]::CurrentUser);` +
    `try{[Console]::Out.Write([Text.Encoding]::UTF8.GetString($plain))}finally{[Array]::Clear($plain,0,$plain.Length)}`
  const encoded = Buffer.from(script, 'utf16le').toString('base64')
  const { stdout } = await execFileAsync(windowsSystemTool('powershell.exe'), ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], {
    windowsHide: true, encoding: 'buffer', maxBuffer: 4096, env: { ...process.env, KV_DPAPI_FILE: secretPath },
  })
  const token = TOKEN_PATTERN.exec(stdout.toString('utf8'))?.[1]
  stdout.fill(0)
  if (!token) throw new Error('INVALID_DPAPI_TOKEN')
  return token
}

export async function runWindowsMcp(standalone = false): Promise<void> {
  try {
    if (process.report) process.report.excludeEnv = true
    process.env.KV_BROKER_TOKEN = await loadCurrentUserToken(undefined, standalone)
    process.env.KV_BROKER_PORT = '7341'
    process.env.KV_BROKER_EXTENSION_ORIGIN = 'chrome-extension://ldpehloghmdpjckjofcmliembdjnhmkb'
    await import('./mcp-proxy.js')
  } catch {
    process.stderr.write('Could not start the KagiHub connection. Start KagiHub and check its message about the protected connection file.\n')
    process.exitCode = 1
  }
}

const entryPath = process.argv[1]
if (entryPath && pathToFileURL(resolve(entryPath)).href === import.meta.url) await runWindowsMcp()
