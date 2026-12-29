import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { generateEmergencyAccessCode } from '../features/security/emergencyAccessCode'
import { unlockLocalVault } from '../storage/vaultPersistence'
import { EmergencyAccessBanner, EmergencyAccessCodeDialog, EmergencyAccessCodeSheet } from './EmergencyAccessCodeDialog'
import { LockScreen } from './LockScreen'
import { SecuritySettingsDialog } from './SecuritySettingsDialog'

describe('emergency access code on the lock screen', () => {
  it('offers to open with the emergency access code only when this device holds one', () => {
    const lifecycle = new AbortController()
    const withCode = renderToStaticMarkup(<LockScreen onUnlock={unlockLocalVault} requests={[]}
      emergencyAccess={{ onUnlock: async () => { lifecycle.abort() } }} />)
    expect(withCode).toContain('緊急用アクセスコードで開く')
    const without = renderToStaticMarkup(<LockScreen onUnlock={unlockLocalVault} requests={[]} />)
    expect(without).not.toContain('緊急用アクセスコードで開く')
  })
})

describe('emergency access code in the security settings', () => {
  it('has its own section inside the security settings window', () => {
    const lifecycle = new AbortController()
    const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={lifecycle.abort.bind(lifecycle)} onClose={lifecycle.abort.bind(lifecycle)}
      onOpenEntry={lifecycle.abort.bind(lifecycle)} emergencyAccess={{ createdAt: '2026-12-02T03:00:00.000Z', lastUsedAt: '2026-12-03T04:00:00.000Z' }}
      onEmergencyAccessRequest={lifecycle.abort.bind(lifecycle)} onEmergencyAccessRevoke={lifecycle.abort.bind(lifecycle)} />)
    expect(html).toContain('id="emergency-access-title"')
    expect(html).toContain('緊急用アクセスコードを作り直す')
    expect(html).toContain('緊急用アクセスコードを取り消す')
    expect(html).toContain('最後に使われた')
  })

  it('offers to make one when none exists', () => {
    const lifecycle = new AbortController()
    const html = renderToStaticMarkup(<SecuritySettingsDialog entries={[]} value={5} onChange={lifecycle.abort.bind(lifecycle)} onClose={lifecycle.abort.bind(lifecycle)}
      onOpenEntry={lifecycle.abort.bind(lifecycle)} emergencyAccess={null} onEmergencyAccessRequest={lifecycle.abort.bind(lifecycle)} onEmergencyAccessRevoke={lifecycle.abort.bind(lifecycle)} />)
    expect(html).toContain('緊急用アクセスコードを作る')
    expect(html).not.toContain('緊急用アクセスコードを取り消す')
  })
})

describe('emergency access code dialog', () => {
  it('asks for the main passphrase again before making the code', () => {
    const lifecycle = new AbortController()
    const html = renderToStaticMarkup(<EmergencyAccessCodeDialog onCreate={async () => { lifecycle.abort(); return generateEmergencyAccessCode() }}
      onVerifyPassphrase={async () => { lifecycle.abort() }} onClose={lifecycle.abort.bind(lifecycle)} />)
    expect(html).toContain('aria-label="緊急用アクセスコードの前の金庫パスフレーズ"')
    expect(html).not.toMatch(/[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}/u)
  })

  it('prints the code for the trusted person with how to use it, and no passphrase', () => {
    const code = generateEmergencyAccessCode()
    const html = renderToStaticMarkup(<EmergencyAccessCodeSheet code={code} createdOn="2026年12月2日" />)
    expect(html).toContain(code)
    expect(html).toContain('緊急用アクセスコードで開く')
    expect(html).toContain('この端末')
  })
})

describe('emergency access banner', () => {
  it('stands out after the vault is opened with the emergency access code', () => {
    const html = renderToStaticMarkup(<EmergencyAccessBanner />)
    expect(html).toContain('role="alert"')
    expect(html).toContain('緊急用アクセスコードで開いています')
  })
})
