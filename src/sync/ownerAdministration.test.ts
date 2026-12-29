import { describe, expect, it } from 'vitest'
import { validateOwnDevices } from './ownerAdministration'

describe('Owner administration response validation', () => {
  const device = { id: '00000000-0000-4000-8000-000000000003', name: 'iPhone', clientType: 'iphone',
    createdAt: '2026-08-14T00:00:00.000Z', revokedAt: null, current: true }

  it('accepts only the exact own-device response shape', () => {
    expect(validateOwnDevices([device])).toEqual([device])
    const recovered = { ...device, recovered: true }
    expect(validateOwnDevices([recovered])).toEqual([recovered])
    expect(() => validateOwnDevices([{ ...device, recovered: false }])).toThrow()
    expect(() => validateOwnDevices([{ ...device, token: 'must-not-be-here' }])).toThrow()
    expect(() => validateOwnDevices([{ ...device, clientType: 'unknown' }])).toThrow()
    expect(() => validateOwnDevices([{ ...device, current: 'yes' }])).toThrow()
    expect(() => validateOwnDevices([{ ...device, id: 'not-a-uuid' }])).toThrow()
  })
})
