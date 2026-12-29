import { describe, expect, it } from 'vitest'
import { myNumberCardAnswer, myNumberCardRequestLine } from '../src/fill-host.js'
import { FillProtocolError } from '../src/fill-operation.js'

// The extension relays the web vault's My Number card request through this host to key-vault-desktop.exe
// --my-number-card (src-tauri/src/my_number_card.rs). The host passes on only the two shapes the executable knows.
describe('My Number card relay in the native fill host', () => {
  it('passes on only a certificate read or a KagiHub challenge with a 4-digit PIN', () => {
    expect(JSON.parse(myNumberCardRequestLine({ type: 'my_number_card.certificate' }))).toEqual({ type: 'certificate' })
    expect(JSON.parse(myNumberCardRequestLine({ type: 'my_number_card.sign', message: 'a2V5LXZhdWx0', pin: '1234' })))
      .toEqual({ type: 'sign', message: 'a2V5LXZhdWx0', pin: '1234' })
    for (const bad of [
      { type: 'my_number_card.sign', message: 'a2V5', pin: '12' },
      { type: 'my_number_card.sign', message: 'a2V5', pin: '１２３４' },
      { type: 'my_number_card.sign', message: 'not base64url!', pin: '1234' },
      { type: 'my_number_card.sign', message: 'A'.repeat(800), pin: '1234' },
      { type: 'my_number_card.sign', message: 'a2V5', pin: '1234', hash: 'AA' },
      { type: 'my_number_card.certificate', extra: true },
      { type: 'my_number_card.sign_hash', message: 'a2V5', pin: '1234' },
    ]) {
      expect(() => myNumberCardRequestLine(bad), JSON.stringify(bad)).toThrow(FillProtocolError)
    }
  })

  it('returns the card answer as given, and anything else as a card error rather than raw text', () => {
    expect(myNumberCardAnswer('{"ok":true,"certificate":"MIIB_-x"}')).toEqual({ ok: true, certificate: 'MIIB_-x' })
    expect(myNumberCardAnswer('{"ok":true,"signature":"c2ln","certificate":"Y2VydA"}')).toEqual({ ok: true, signature: 'c2ln', certificate: 'Y2VydA' })
    expect(myNumberCardAnswer('{"ok":false,"error":"PIN_WRONG:2"}')).toEqual({ ok: false, error: 'PIN_WRONG:2' })
    expect(myNumberCardAnswer('{"ok":false,"error":"NO_READER"}')).toEqual({ ok: false, error: 'NO_READER' })
    for (const odd of ['', 'panic', '{"ok":false,"error":"<script>"}', '{"ok":true,"certificate":"not base64 url"}', '{"ok":true}']) {
      expect(myNumberCardAnswer(odd), odd).toEqual({ ok: false, error: 'CARD_ERROR:HOST' })
    }
  })
})
