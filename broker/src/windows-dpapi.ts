import { spawn } from 'node:child_process'
import { windowsSystemTool } from './windows-system-tools.js'

export async function dpapi(mode: 'protect' | 'unprotect', input: Buffer): Promise<Buffer> {
  if (process.platform !== 'win32') throw new Error('SECURE_STORAGE_UNAVAILABLE')
  const method = mode === 'protect' ? 'Protect' : 'Unprotect'
  const script = `Add-Type -AssemblyName System.Security;$raw=[Convert]::FromBase64String([Console]::In.ReadToEnd());$out=[Security.Cryptography.ProtectedData]::${method}($raw,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser);[Console]::Out.Write([Convert]::ToBase64String($out))`
  return await new Promise<Buffer>((resolve, reject) => {
    const child = spawn(windowsSystemTool('powershell.exe'), ['-NoProfile', '-NonInteractive', '-Command', script], { stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true })
    const chunks: Buffer[] = []
    let length = 0
    child.stdout.on('data', (chunk: Buffer) => {
      length += chunk.length
      if (length <= 128 * 1024) chunks.push(chunk)
      else child.kill()
    })
    child.once('error', reject)
    child.once('close', (code) => {
      if (code !== 0 || length > 128 * 1024) { reject(new Error('SECURE_STORAGE_UNAVAILABLE')); return }
      try { resolve(Buffer.from(Buffer.concat(chunks).toString('ascii').trim(), 'base64')) } catch { reject(new Error('SECURE_STORAGE_UNAVAILABLE')) }
    })
    child.stdin.end(input.toString('base64'))
  })
}
