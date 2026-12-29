import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { serverInstallCommand } from '../src/server-install.js'

const useWsl = process.platform === 'win32' && process.env.KV_INSTALL_TEST_WSL === '1'

function runRemoteShell(setup: string, check: string, payload: Buffer, expectedBytes: number): void {
  const directory = `/tmp/kv-install-test-${randomBytes(12).toString('hex')}`
  const command = serverInstallCommand(`${directory}/secret`, expectedBytes)
  const encoded = payload.toString('base64')
  const script = [
    'set -eu',
    `directory='${directory}'`,
    'mkdir -m 700 "$directory"',
    'trap \'rm -rf -- "$directory"\' EXIT',
    setup,
    'result=0',
    `printf '%s' '${encoded}' | base64 -d | (${command}) || result=$?`,
    check,
  ].join('\n') + '\n'
  const result = useWsl
    ? spawnSync('wsl.exe', ['--', 'sh', '-s'], { input: script, encoding: 'utf8' })
    : spawnSync('/bin/sh', ['-s'], { input: script, encoding: 'utf8' })
  expect(result.error?.message).toBeUndefined()
  expect(result.status, result.stderr).toBe(0)
}

describe.skipIf(process.platform !== 'linux' && !useWsl)('server installation on a real Linux filesystem', () => {
  it('keeps the old file when input ends early', () => {
    runRemoteShell(
      'printf old > "$directory/secret"',
      'test "$result" -eq 4 && test "$(cat "$directory/secret")" = old && test "$(ls -A "$directory")" = secret',
      Buffer.from('partial'),
      30,
    )
  })

  it('rejects a directory destination without writing into it', () => {
    runRemoteShell(
      'mkdir "$directory/secret"',
      'test "$result" -eq 5 && test -z "$(ls -A "$directory/secret")"',
      Buffer.from('value'),
      5,
    )
  })

  it('replaces a file only after receiving the complete UTF-8 payload', () => {
    const payload = Buffer.from('日本語')
    runRemoteShell(
      'printf old > "$directory/secret"',
      'test "$result" -eq 0 && test "$(base64 -w0 "$directory/secret")" = 5pel5pys6Kqe && test "$(stat -c %a "$directory/secret")" = 600',
      payload,
      payload.length,
    )
  })
})
