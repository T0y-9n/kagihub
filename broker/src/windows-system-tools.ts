import { win32 } from 'node:path'

export function windowsSystemTool(name: 'netstat.exe' | 'powershell.exe'): string {
  const root = process.env.SystemRoot
  if (!root || !/^[A-Za-z]:[\\/]/u.test(root)) throw new Error('WINDOWS_SYSTEM_ROOT_UNAVAILABLE')
  const system = win32.join(root, 'System32')
  return name === 'powershell.exe'
    ? win32.join(system, 'WindowsPowerShell', 'v1.0', name)
    : win32.join(system, name)
}
