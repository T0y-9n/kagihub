import { describe, expect, test } from 'vitest'
import { randomBytes } from 'node:crypto'

import { formatCredentialList, selectCredentialField } from './format.js'

describe('Key-Vault CLI output', () => {
  test('list exposes only name, username, and URL', () => {
    const value = randomBytes(18).toString('base64url')
    const output = formatCredentialList([{
      id: 'login-1', name: 'Example', username: 'alice', url: 'https://example.test',
      fields: { password: value },
    }])

    expect(output).toBe('Example\talice\thttps://example.test')
    expect(output).not.toContain(value)
  })

  test('get returns exactly the requested field', () => {
    const password = randomBytes(18).toString('base64url')
    const note = randomBytes(18).toString('base64url')
    const credential = {
      id: 'login-1', name: 'Example', username: 'alice', url: 'https://example.test',
      fields: { password, note },
    }

    expect(selectCredentialField(credential, 'password')).toBe(password)
    expect(() => selectCredentialField(credential, 'missing')).toThrow('FIELD_NOT_FOUND')
  })
})
