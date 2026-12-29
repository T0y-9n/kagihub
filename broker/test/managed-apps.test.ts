import { describe, expect, it } from 'vitest'
import { isManagedApp, loadManagedApps } from '../src/managed-apps.js'

const ROOTS = JSON.stringify(['C:\\Program Files'])
const MT = 'C:\\Program Files\\Mail-Thunder\\mail-thunder.exe'

describe('managed apps registered by an installer', () => {
  it('keeps only well-formed executables under Program Files', () => {
    const managed = loadManagedApps(JSON.stringify({
      'mail-thunder': MT,
      'outside': 'D:\\Apps\\app.exe',
      'escapes': 'C:\\Program Files\\..\\Windows\\evil.exe',
      'Not-An-Id': MT,
      'not-an-exe': 'C:\\Program Files\\Mail-Thunder\\data.json',
    }), ROOTS)
    expect(managed?.apps).toEqual({ 'mail-thunder': MT })
  })

  it('matches the registered path case-insensitively and nothing else', () => {
    const managed = loadManagedApps(JSON.stringify({ 'mail-thunder': MT }), ROOTS)
    expect(isManagedApp(managed, 'mail-thunder', MT.toUpperCase())).toBe(true)
    expect(isManagedApp(managed, 'mail-thunder', 'C:\\Program Files\\Other\\mail-thunder.exe')).toBe(false)
    expect(isManagedApp(managed, 'other-app', MT)).toBe(false)
    expect(isManagedApp(undefined, 'mail-thunder', MT)).toBe(false)
  })

  it('is off when either setting is missing or malformed', () => {
    expect(loadManagedApps(undefined, ROOTS)).toBeUndefined()
    expect(loadManagedApps(JSON.stringify({ 'mail-thunder': MT }), undefined)).toBeUndefined()
    expect(loadManagedApps('{not json', ROOTS)).toBeUndefined()
  })
})
