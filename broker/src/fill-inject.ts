// OS Unicode SendInput for use_only fill. The secret travels on stdin, never in argv or a temp file.
import { spawn } from 'node:child_process'
import { windowsSystemTool } from './windows-system-tools.js'

/**
 * Typing goes to whatever window has the keyboard, and nothing here proves that this is the page the person
 * approved. Until that check exists, the running broker refuses instead of typing a password into another window.
 */
export async function refuseUnverifiedTyping(): Promise<never> {
  throw new Error('HOST_UNAVAILABLE')
}

const FOREGROUND_WINDOW_SCRIPT = [
  'Add-Type -TypeDefinition @"',
  'using System;',
  'using System.Runtime.InteropServices;',
  'public static class KvWindow { [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow(); }',
  '"@',
  '[Console]::Out.Write([KvWindow]::GetForegroundWindow().ToInt64())',
].join('\n')

// SendInput refuses a cbSize other than the size of the Windows INPUT structure, whose union is as large as MOUSEINPUT.
const KEYBOARD_DECLARATION = [
  'Add-Type -TypeDefinition @"',
  'using System;',
  'using System.Runtime.InteropServices;',
  'public static class KvKeyboard {',
  '  [StructLayout(LayoutKind.Sequential)] struct MOUSEINPUT { public int dx; public int dy; public uint mouseData; public uint dwFlags; public uint time; public UIntPtr dwExtraInfo; }',
  '  [StructLayout(LayoutKind.Sequential)] struct KEYBDINPUT { public ushort wVk; public ushort wScan; public uint dwFlags; public uint time; public UIntPtr dwExtraInfo; }',
  '  [StructLayout(LayoutKind.Explicit)] struct INPUTUNION { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }',
  '  [StructLayout(LayoutKind.Sequential)] struct INPUT { public uint type; public INPUTUNION u; }',
  '  [DllImport("user32.dll", SetLastError=true)] static extern uint SendInput(uint n, INPUT[] p, int cb);',
  '  static INPUT Key(ushort vk, ushort scan, uint flags) { return new INPUT { type=1, u=new INPUTUNION { ki=new KEYBDINPUT { wVk=vk, wScan=scan, dwFlags=flags } } }; }',
  '  static void Send(INPUT down, INPUT up) { if (SendInput(2, new[]{down, up}, Marshal.SizeOf(typeof(INPUT))) != 2) throw new InvalidOperationException("SendInput failed"); }',
  '  public static void Type(string s) { foreach (char c in s) { Send(Key(0, c, 4), Key(0, c, 6)); } }',
  '  public static void Tab() { Send(Key(9, 0, 0), Key(9, 0, 2)); }',
  '}',
  '"@',
  '$reader = New-Object IO.StreamReader([Console]::OpenStandardInput(), [Text.UTF8Encoding]::new($false))',
]

export const FILL_INJECT_SCRIPT = [
  ...KEYBOARD_DECLARATION,
  '$text = $reader.ReadToEnd()',
  '[KvKeyboard]::Type($text)',
].join('\n')

export function fillInjectSpawnPlan(): { command: string; args: readonly string[] } {
  return {
    command: windowsSystemTool('powershell.exe'),
    args: ['-NoProfile', '-STA', '-NonInteractive', '-Command', FILL_INJECT_SCRIPT],
  }
}

export async function injectUnicode(
  value: string,
  spawnImpl: typeof spawn = spawn,
): Promise<void> {
  if (process.platform !== 'win32') throw new Error('HOST_UNAVAILABLE')
  if (value.length === 0) return
  const plan = fillInjectSpawnPlan()
  await new Promise<void>((resolve, reject) => {
    const child = spawnImpl(plan.command, [...plan.args], { stdio: ['pipe', 'ignore', 'ignore'], windowsHide: true })
    child.on('error', reject)
    child.on('close', (code) => {
      if (code === 0) resolve()
      else reject(new Error('HOST_UNAVAILABLE'))
    })
    child.stdin?.write(value, 'utf8')
    child.stdin?.end()
  })
}

export const LOGIN_INJECT_SCRIPT = [
  ...KEYBOARD_DECLARATION,
  '$payload = $reader.ReadToEnd() | ConvertFrom-Json',
  '[KvKeyboard]::Type([string]$payload.username)',
  '[KvKeyboard]::Tab()',
  '[KvKeyboard]::Type([string]$payload.password)',
].join('\n')

async function spawnHiddenPowerShell(
  script: string,
  stdin: string,
  spawnImpl: typeof spawn,
  captureStdout: boolean,
): Promise<string> {
  if (process.platform !== 'win32') throw new Error('HOST_UNAVAILABLE')
  return await new Promise<string>((resolve, reject) => {
    const child = spawnImpl(windowsSystemTool('powershell.exe'), ['-NoProfile', '-STA', '-NonInteractive', '-Command', script], {
      stdio: ['pipe', captureStdout ? 'pipe' : 'ignore', 'ignore'], windowsHide: true,
    })
    const chunks: Buffer[] = []
    child.stdout?.on('data', (chunk: Buffer) => chunks.push(chunk))
    child.on('error', reject)
    child.on('close', (code) => code === 0 ? resolve(Buffer.concat(chunks).toString('utf8').trim()) : reject(new Error('HOST_UNAVAILABLE')))
    child.stdin?.end(stdin, 'utf8')
  })
}

export async function foregroundWindowHandle(spawnImpl: typeof spawn = spawn): Promise<string> {
  const value = await spawnHiddenPowerShell(FOREGROUND_WINDOW_SCRIPT, '', spawnImpl, true)
  if (!/^[1-9][0-9]*$/u.test(value)) throw new Error('HOST_UNAVAILABLE')
  return value
}

/** Types username, Tab, and password into the already-focused desktop browser. */
export async function injectDesktopLogin(
  username: string,
  password: string,
  spawnImpl: typeof spawn = spawn,
): Promise<void> {
  if (password.length === 0) throw new Error('HOST_UNAVAILABLE')
  await spawnHiddenPowerShell(LOGIN_INJECT_SCRIPT, JSON.stringify({ username, password }), spawnImpl, false)
}
