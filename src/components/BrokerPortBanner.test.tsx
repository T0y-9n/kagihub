import { readFileSync } from 'node:fs'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { BROKER_STATUS_EVENT, type BrokerStatus } from '../desktop/brokerStatus'
import { BrokerPortBanner, brokerBlockedMessage } from './BrokerPortBanner'

// 2026-12-11/12: a leftover process held 7341, the desktop ran without a broker, and every pairing
// was refused with nothing on screen saying why.
const blocked: BrokerStatus = { port: 7341, running: false, owned: false, failure: '待ち合わせ役は別のアプリが持っています', blocker: { pid: 1234, exe: 'mail-thunder.exe' } }
const ours: BrokerStatus = { port: 7341, running: true, owned: true, failure: null, blocker: null }

describe('the band that names whoever holds the broker port', () => {
  it('names the application and its PID and says it connects by itself once that application ends', () => {
    expect(brokerBlockedMessage(blocked)).toBe('別のアプリ（mail-thunder.exe・PID 1234）が鍵ハブの接続口を使っているため、ほかのアプリとつながれません。そのアプリを終えると、自動でつながります。')
  })

  it('still names the PID when the OS did not tell the program name', () => {
    const message = brokerBlockedMessage({ ...blocked, blocker: { pid: 4321, exe: null } })
    expect(message).toContain('PID 4321')
    expect(message).not.toContain('null')
  })

  it('says nothing while the broker is ours or the holder is unknown', () => {
    expect(brokerBlockedMessage(ours)).toBeNull()
    expect(brokerBlockedMessage(null)).toBeNull()
    expect(brokerBlockedMessage({ ...blocked, blocker: null })).toBeNull()
  })

  it('renders as an alert in the existing signing-error band, and disappears when the port is ours', () => {
    const html = renderToStaticMarkup(<BrokerPortBanner status={blocked} />)
    expect(html).toContain('signing-error-banner')
    expect(html).toContain('role="alert"')
    expect(html).toContain('PID 1234')
    expect(renderToStaticMarkup(<BrokerPortBanner status={ours} />)).toBe('')
  })

  it('the first-run, locked and unlocked screens each carry the band once', () => {
    const app = readFileSync(new URL('../App.tsx', import.meta.url), 'utf8')
    const setup = app.indexOf("if (appState === 'setup') return")
    const locked = app.indexOf("if (appState === 'locked') return")
    const unlocked = app.indexOf('<div className={`app-shell mode-${mode}`}>')
    expect(setup).toBeGreaterThan(0)
    expect(locked).toBeGreaterThan(setup)
    expect(unlocked).toBeGreaterThan(locked)
    for (const screen of [app.slice(setup, locked), app.slice(locked, unlocked), app.slice(unlocked)]) {
      expect(screen.split('<BrokerPortBanner').length - 1).toBe(1)
    }
  })

  it('the window listens to the desktop event', () => {
    const source = readFileSync(new URL('../desktop/brokerStatus.ts', import.meta.url), 'utf8')
    expect(BROKER_STATUS_EVENT).toBe('key-vault://broker-status')
    expect(source).toContain('listen(BROKER_STATUS_EVENT')
    expect(source).toContain("invoke<BrokerStatus>('broker_status')")
  })
})
