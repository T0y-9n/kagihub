import { expect, it } from 'vitest'
import { appendPasskeyFailure, passkeyFailureMessage, PASSKEY_FAILURES, type PasskeyFailureRecord } from './passkeyFailure'

const record = (minute = 0): PasskeyFailureRecord => ({ at: new Date(Date.UTC(2026, 11, 25, 6, minute)).toISOString(), type: 'passkey.get', reason: 'save' })

it('tells every way a passkey request can end apart', () => {
  expect(new Set(PASSKEY_FAILURES.map(passkeyFailureMessage)).size).toBe(PASSKEY_FAILURES.length)
})

it('names the missing identity check instead of a failed signature', () => {
  expect(PASSKEY_FAILURES as readonly string[]).toContain('verify')
  expect(passkeyFailureMessage('verify' as (typeof PASSKEY_FAILURES)[number])).toContain('本人確認')
})

it('adds to the kept list and keeps the newest 20', () => {
  let stored: string | null = null
  for (let minute = 0; minute < 25; minute += 1) stored = appendPasskeyFailure(stored, record(minute))
  const kept = JSON.parse(stored!) as PasskeyFailureRecord[]
  expect(kept).toHaveLength(20)
  expect(kept.at(-1)).toEqual(record(24))
})

it('starts over when the stored list cannot be read', () => {
  expect(JSON.parse(appendPasskeyFailure('{', record()))).toEqual([record()])
  expect(JSON.parse(appendPasskeyFailure('{"a":1}', record()))).toEqual([record()])
})
