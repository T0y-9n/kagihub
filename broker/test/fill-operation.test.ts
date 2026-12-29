import { describe, expect, it } from 'vitest'
import { FILL_TTL_MS, FillOperationTable, FillProtocolError, parseCredentialUseRequest, requestHash } from '../src/fill-operation.js'
import { decideStandardLogin } from '../src/fill-standard-login.js'

const request = {
  type: 'credential.use',
  operation_key: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  entry_ref: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
  target: 'active_tab',
  tab_id: 7,
  top_frame_origin: 'https://portal.example.test',
}

describe('use_only fill state machine', () => {
  it('replays the same operation_key and hash, and conflicts on a different hash', () => {
    const table = new FillOperationTable()
    const parsed = parseCredentialUseRequest(request)
    const first = table.issue(parsed, 1_000)
    const replay = table.issue(parsed, 1_100)
    expect(replay.phase).toBe('ISSUED')
    expect(replay.requestHash).toBe(requestHash(parsed))
    expect(replay.receipt.operation_id).toBe(first.receipt.operation_id)
    expect(() => table.issue({ ...parsed, tab_id: 8 }, 1_200)).toThrow(FillProtocolError)
  })

  it('expires after 30 seconds and refuses reuse from a terminal phase', () => {
    const table = new FillOperationTable()
    const parsed = parseCredentialUseRequest(request)
    table.issue(parsed, 0)
    const expired = table.get(parsed.operation_key, FILL_TTL_MS + 1)
    expect(expired?.phase).toBe('EXPIRED')
    expect(expired?.receipt.result_code).toBe('EXPIRED')
    expect(() => table.advance(parsed.operation_key, 'FOCUS_CONFIRMED', FILL_TTL_MS + 2)).toThrow(FillProtocolError)
  })

  it('selects STANDARD_LOGIN only when username, password, and submit are unique', () => {
    expect(decideStandardLogin({ usernameCount: 1, passwordCount: 1, submitCount: 1, hasTotpField: false })).toEqual({ kind: 'STANDARD_LOGIN' })
    expect(decideStandardLogin({ usernameCount: 2, passwordCount: 1, submitCount: 1, hasTotpField: false })).toEqual({ kind: 'MACRO_REQUIRED' })
    expect(decideStandardLogin({ usernameCount: 1, passwordCount: 1, submitCount: 1, hasTotpField: true })).toEqual({ kind: 'MACRO_REQUIRED' })
  })
})
