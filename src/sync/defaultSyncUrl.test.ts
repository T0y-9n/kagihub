import { expect, it } from 'vitest'
import { defaultSyncBaseUrl } from './bootstrapPackage'

it('offers the site that serves the web vault, and nothing where no server is known', () => {
  expect(defaultSyncBaseUrl('https://vault.example.com')).toBe('https://vault.example.com/api')
  // The desktop app and a development server are not sync servers.
  expect(defaultSyncBaseUrl('https://tauri.localhost')).toBe('')
  expect(defaultSyncBaseUrl('tauri://localhost')).toBe('')
  expect(defaultSyncBaseUrl('http://localhost:5173')).toBe('')
})
