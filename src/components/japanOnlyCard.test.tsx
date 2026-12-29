import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, expect, it } from 'vitest'
import { setLocale } from '../i18n'
import { unlockLocalVault } from '../storage/vaultPersistence'
import { LockScreen } from './LockScreen'
import { MyNumberCardSetting } from './MyNumberCardSetting'

afterEach(() => setLocale('ja'))

const lockScreen = () => renderToStaticMarkup(<LockScreen onUnlock={unlockLocalVault} requests={[]}
  myNumberCard={{ protectionReady: true, onUnlock: async () => undefined }} />)
const setting = () => renderToStaticMarkup(<MyNumberCardSetting target={{ vaultId: 'vault', userId: 'user' }} />)

// The My Number card exists only in Japan, so only the Japanese screens offer it.
it('offers the My Number card on the locked screen only in Japanese', () => {
  expect(lockScreen()).toContain('マイナンバーカード')
  setLocale('en')
  const english = lockScreen()
  expect(english).not.toMatch(/My Number|マイナンバー/u)
  expect(english).toContain('type="submit"')
  setLocale('ja')
  expect(lockScreen()).toContain('マイナンバーカード')
})

it('offers the My Number card setting only in Japanese', () => {
  expect(setting()).toContain('マイナンバーカード')
  setLocale('en')
  expect(setting()).toBe('')
})

// People in other time zones read the times of requests on their own clock.
it('shows the time of a waiting request in the time zone of the computer', () => {
  const createdAt = '2026-12-27T00:30:00.000Z'
  const before = process.env.TZ
  process.env.TZ = 'America/New_York'
  try {
    expect(new Date(createdAt).getHours()).toBe(19)
    const html = renderToStaticMarkup(<LockScreen onUnlock={unlockLocalVault} requests={[
      { request_id: 'request', seat_name: 'app', reason: 'fill', created_at: createdAt, expires_at: createdAt },
    ]} />)
    expect(html).toContain('12-26 19:30')
  } finally {
    if (before === undefined) delete process.env.TZ
    else process.env.TZ = before
  }
})
