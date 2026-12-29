import { expect, it } from 'vitest'
import { acceptsExtensionId, SHIPPED_EXTENSION_ID } from './browserExtension'

const other = 'a'.repeat(32)

it('connects a published page only to the shipped extension', () => {
  expect(acceptsExtensionId(SHIPPED_EXTENSION_ID, 'vault.example.test')).toBe(true)
  expect(acceptsExtensionId(other, 'vault.example.test')).toBe(false)
  expect(acceptsExtensionId(other, 'localhost.example.test')).toBe(false)
  expect(acceptsExtensionId(other, 'tauri.localhost')).toBe(false)
  expect(acceptsExtensionId(other, undefined)).toBe(false)
})

it('leaves a page served from this machine free to use a test extension', () => {
  for (const host of ['127.0.0.1', 'localhost', '[::1]']) expect(acceptsExtensionId(other, host)).toBe(true)
})
