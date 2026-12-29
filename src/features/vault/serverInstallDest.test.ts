import { describe, expect, it } from 'vitest'

import { parsePlacementLabel, placementLabelFor, SERVER_INSTALL_DEST_RE } from './serverInstallDest'

function destination(user: string, host: string, path: string): string {
  const userHostSeparator = String.fromCharCode(0x40)
  return `${user}${userHostSeparator}${host}:${path}`
}

describe('server install destination fields', () => {
  it('uses the placement label to identify the secret field by its exact label', () => {
    expect(placementLabelFor('APIキー')).toBe('配置先 APIキー')
    expect(parsePlacementLabel('配置先 APIキー')).toBe('APIキー')
    expect(parsePlacementLabel('配置先 APIキー 旧')).toBe('APIキー 旧')
  })

  it('does not parse an empty or unrelated field label', () => {
    expect(parsePlacementLabel('配置先 ')).toBeNull()
    expect(parsePlacementLabel('APIキーの配置先')).toBeNull()
  })

  it('accepts only absolute SSH destinations with safe path segments', () => {
    expect(SERVER_INSTALL_DEST_RE.test(destination('user_1', 'fixture-host', '/home/user/key'))).toBe(true)
    expect(SERVER_INSTALL_DEST_RE.test(destination('user', 'server.example', '/etc/example/key-1'))).toBe(true)
    expect(SERVER_INSTALL_DEST_RE.test(destination('User', 'host', '/tmp/key'))).toBe(false)
    expect(SERVER_INSTALL_DEST_RE.test(destination('user', 'host', 'relative/key'))).toBe(false)
    expect(SERVER_INSTALL_DEST_RE.test(destination('user', 'host', '/tmp/../key'))).toBe(false)
    expect(SERVER_INSTALL_DEST_RE.test(destination('user', 'host', '/tmp/a b'))).toBe(false)
    expect(SERVER_INSTALL_DEST_RE.test(destination('user', 'host', '/tmp/a;echo'))).toBe(false)
    expect(SERVER_INSTALL_DEST_RE.test(destination('user', 'host', '/tmp/$HOME'))).toBe(false)
  })
})
