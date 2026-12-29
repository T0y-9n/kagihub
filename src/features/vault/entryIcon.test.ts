import { describe, expect, it } from 'vitest'
import { entryIconKind } from './entryIcon'

describe('entryIconKind', () => {
  it('reads Japanese titles, which is what the imported vault is full of', () => {
    expect(entryIconKind('ホームバンキング', null, 'login')).toBe('bank')
    expect(entryIconKind('電子メール', null, 'login')).toBe('mail')
    expect(entryIconKind('公的機関', null, 'login')).toBe('government')
    expect(entryIconKind('電子マネー', null, 'login')).toBe('money')
    expect(entryIconKind('ネットワーク', null, 'login')).toBe('network')
  })

  it('falls back to the URL host when the title says nothing', () => {
    expect(entryIconKind('うれしぃ蔵', 'https://mail.google.com/', 'login')).toBe('mail')
    expect(entryIconKind('本店', 'https://github.com/UresiiZo', 'login')).toBe('code')
  })

  it('ignores the path, which matches cues that have nothing to do with the service', () => {
    // "/mail" under a bank is still the bank.
    expect(entryIconKind('三菱UFJ銀行', 'https://bk.example.test/mail/inbox', 'login')).toBe('bank')
  })

  it('keeps the plain key when nothing matches, rather than guessing wildly', () => {
    expect(entryIconKind('クックパッド', 'https://cookpad.test/', 'login')).toBe('key')
  })

  it('does not find a short cue inside another word', () => {
    for (const title of ['Pipeline', 'Online course', 'Banana stand', 'Digital library', 'Capital', 'Display settings', 'Pharmacy', 'Ghostwriter', 'Governor']) {
      expect(entryIconKind(title, null, 'login'), title).toBe('key')
    }
  })

  it('finds a short cue that stands alone, next to Japanese, or in a host name', () => {
    expect(entryIconKind('LINE', null, 'login')).toBe('social')
    expect(entryIconKind('会社のLINEアカウント', null, 'login')).toBe('social')
    expect(entryIconKind('業務', 'https://line.me/', 'login')).toBe('social')
    expect(entryIconKind('PC2', null, 'login')).toBe('computer')
    expect(entryIconKind('e-Gov', 'https://www.e-gov.go.jp/', 'login')).toBe('government')
  })

  it('keeps the well-known names that hold a short cue', () => {
    expect(entryIconKind('PayPal', 'https://www.paypal.com/', 'login')).toBe('money')
    expect(entryIconKind('MacBook', null, 'login')).toBe('computer')
    expect(entryIconKind('Hotmail', null, 'login')).toBe('mail')
    expect(entryIconKind('localhost', null, 'login')).toBe('network')
  })

  it('always gives a group the folder', () => {
    expect(entryIconKind('Xserver', 'https://xserver.ne.jp', 'group')).toBe('group')
  })

  it('gives an SSH key the key icon regardless of its title', () => {
    expect(entryIconKind('社内サーバー', null, 'ssh-key')).toBe('key')
  })

  it('survives a malformed URL instead of throwing at render time', () => {
    expect(entryIconKind('社内NAS', 'nas.local:5000', 'login')).toBe('network')
    expect(entryIconKind('memo', '::::', 'login')).toBe('key')
  })
})
