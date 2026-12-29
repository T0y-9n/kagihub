import { afterEach, describe, expect, it } from 'vitest'
import { setLocale } from '../../i18n/translate'
import { itemChoiceText, SSH_CAN_SIGN, SSH_CANNOT_SIGN } from './itemKinds'

describe('what an SSH key item says about signing', () => {
  afterEach(() => setLocale('ja'))
  const shown = (value: string) => itemChoiceText('ssh-key', 'ssh-signing-capability', value)

  it('follows the language of the screen, not the one the item was made in', () => {
    setLocale('en')
    const english = [shown(SSH_CAN_SIGN), shown(SSH_CANNOT_SIGN)]
    expect(english.join()).not.toMatch(/[ぁ-ん]/u)
    setLocale('ja')
    expect(english.map(shown)).toEqual([SSH_CAN_SIGN, SSH_CANNOT_SIGN])
  })

  it('shows a text it does not know as it is', () => expect(shown('memo')).toBe('memo'))
})
