import { expect, it } from 'vitest'
import { shownAppName } from './shownAppName'

it('shows our own tools under the product name and leaves every other app alone', () => {
  expect(shownAppName('Key-Vault CLI')).toBe('KagiHub CLI')
  expect(shownAppName('Key Vault Desktop')).toBe('KagiHub Desktop')
  expect(shownAppName('Code:Rei Desktop Browser')).toBe('KagiHub Browser Login')
  expect(shownAppName('Code:Rei Server Install')).toBe('KagiHub Server Install')
  expect(shownAppName('Code:Rei Adapter Host')).toBe('Code:Rei Adapter Host')
  expect(shownAppName('Mail-Thunder')).toBe('Mail-Thunder')
  expect(shownAppName('Not Key-Vault CLI')).toBe('Not Key-Vault CLI')
})
