import { describe, expect, it } from 'vitest'
import { mailLinkUrl, sitePageUrl } from './sitePage'

describe('external site URL', () => {
  it.each([
    ['https://safe.test/path', 'https://safe.test/path'],
    ['http://local.test/path', 'http://local.test/path'],
  ])('keeps an HTTP(S) destination visible and openable: %s', (input, expected) => {
    expect(sitePageUrl(input)).toBe(expected)
  })

  it.each(['javascript:alert(1)', 'data:text/plain,hello', 'file:///vault', 'https://name:secret@safe.test/'])
    ('rejects a destination outside the safe schemes: %s', input => {
      expect(() => sitePageUrl(input)).toThrow('http または https のページだけを開けます。')
    })
})

describe('mail link URL', () => {
  it('keeps one well-formed address', () => {
    expect(mailLinkUrl('mailto:desk@example.test')).toBe('mailto:desk@example.test')
    expect(mailLinkUrl('MAILTO:Desk.Name@Mail.Example.test')).toBe('mailto:Desk.Name@Mail.Example.test')
  })

  it.each([
    'mailto:a@example.test,b@example.test',
    'mailto:a@example.test?bcc=b@example.test',
    'mailto:a%0D%0A@example.test',
    'mailto:a@localhost',
    'mailto:.a@example.test',
    'mailto:a@example..test',
    'https://example.test/',
    'javascript:alert(1)',
  ])('refuses anything else: %s', input => {
    expect(mailLinkUrl(input)).toBeNull()
  })
})
