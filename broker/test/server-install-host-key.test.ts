import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import { parseSshHostKey, sshInstallOptions, systemOpenSsh } from '../src/server-install-host-key.js'

it('uses only the pinned hosts file and disables connection forwarding', () => {
  const directory = mkdtempSync(join(tmpdir(), 'kv host key-'))
  try {
    const knownHosts = join(directory, 'known_hosts')
    const output = execFileSync(systemOpenSsh('ssh'), [
      '-G', ...sshInstallOptions('identity', knownHosts), 'test@example.test',
    ], { encoding: 'utf8' }).replaceAll('\\', '/').replaceAll('\r\n', '\n')
    expect(output).toContain(`userknownhostsfile ${knownHosts.replaceAll('\\', '/')}\n`)
    for (const setting of [
      'globalknownhostsfile none', 'stricthostkeychecking true', 'updatehostkeys false',
      'forwardagent no', 'forwardx11 no', 'clearallforwardings yes', 'preferredauthentications publickey',
    ]) {
      expect(output).toContain(`${setting}\n`)
    }
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
})

it('only accepts a public key and rejects injected known-hosts lines', () => {
  const directory = mkdtempSync(join(tmpdir(), 'kv-key-'))
  try {
    const path = join(directory, 'host')
    execFileSync(systemOpenSsh('ssh-keygen'), ['-q', '-t', 'ed25519', '-N', '', '-f', path])
    const key = execFileSync(systemOpenSsh('ssh-keygen'), ['-y', '-f', path], { encoding: 'utf8' })
      .trim().split(/\s+/u).slice(0, 2).join(' ')
    expect(parseSshHostKey(key)?.fingerprint).toMatch(/^SHA256:[A-Za-z0-9+/]{43}$/u)
    expect(parseSshHostKey(`${key}\nexample.test ${key}`)).toBeNull()
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
})
