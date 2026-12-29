import { describe, expect, it } from 'vitest'
import { decodeQrMatrix, encodeQr } from '../../core/qr'
import type { VaultEntry } from './types'
import { wifiConnectionPayload, wifiConnectionQrState } from './wifiConnectionQr'

function wifiEntry(security: string, hidden = false): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'wifi', title: '作業場の無線', description: '', environment: 'lan', ownerLabel: '',
    url: '', tags: [], favorite: false, updatedAt: new Date().toISOString(), space: 'personal',
    fields: [
      { id: crypto.randomUUID(), label: 'ネットワーク名（SSID）', purpose: 'wifi-ssid', value: 'A\\B;C,D:E"F', sensitive: false, autofill: false },
      { id: crypto.randomUUID(), label: '暗号の方式', purpose: 'wifi-security', value: security, sensitive: false, autofill: false },
      { id: crypto.randomUUID(), label: 'Wi-Fiのパスワード', purpose: 'wifi-password', value: 'K\\L;M,N:O"P', sensitive: true, autofill: false },
      { id: crypto.randomUUID(), label: '隠しネットワーク', purpose: 'wifi-hidden', value: hidden ? 'true' : 'false', sensitive: false, autofill: false },
    ],
  }
}

describe('Wi-Fi connection QR', () => {
  it('escapes every reserved character and decodes the real QR matrix to the same text', () => {
    const payload = wifiConnectionPayload(wifiEntry('WPA2/WPA3-Personal'))
    expect(payload).toBe('WIFI:T:WPA;S:A\\\\B\\;C\\,D\\:E\\"F;P:K\\\\L\\;M\\,N\\:O\\"P;;')
    expect(decodeQrMatrix(encodeQr(payload!, { errorCorrection: 'M' }).modules).text).toBe(payload)
  })

  it('maps personal, WEP, and open networks and adds H only for a hidden network', () => {
    expect(wifiConnectionPayload(wifiEntry('WPA3-Personal', true))).toContain('T:WPA;')
    expect(wifiConnectionPayload(wifiEntry('WPA3-Personal', true))).toContain(';H:true;;')
    expect(wifiConnectionPayload(wifiEntry('WEP'))).toContain('T:WEP;')
    expect(wifiConnectionPayload(wifiEntry('なし'))).toContain('T:nopass;')
    expect(wifiConnectionPayload(wifiEntry('なし'))).not.toContain(';H:')
  })

  it('refuses Enterprise security instead of producing connection text', () => {
    const entry = wifiEntry('WPA2-Enterprise')
    expect(wifiConnectionQrState(entry)).toBe('unsupported')
    expect(wifiConnectionPayload(entry)).toBeNull()
  })

  it('resolves a stored field reference before encoding the connection password', () => {
    const targetId = crypto.randomUUID()
    const secret = 'shared phrase'
    const source = wifiEntry('WPA2-Personal')
    source.fields = source.fields.map((field) => field.purpose === 'wifi-password'
      ? { ...field, value: `{REF:P@I:${targetId}}` }
      : field)
    const target: VaultEntry = {
      ...wifiEntry('なし'), id: targetId, kind: 'login', title: '参照先',
      fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: secret, sensitive: true, autofill: true }],
    }

    const payload = wifiConnectionPayload(source, { entries: [source, target] })
    expect(payload).toContain(`;P:${secret};;`)
    expect(payload).not.toContain('{REF:')
  })

  it('refuses a field reference that the current member cannot use', () => {
    const targetId = crypto.randomUUID()
    const source = wifiEntry('WPA2-Personal')
    source.fields = source.fields.map((field) => field.purpose === 'wifi-password'
      ? { ...field, value: `{REF:P@I:${targetId}}` }
      : field)
    const target: VaultEntry = {
      ...wifiEntry('なし'), id: targetId, kind: 'login', title: '参照先',
      fields: [{ id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: 'blocked phrase', sensitive: true, autofill: true }],
    }

    expect(wifiConnectionPayload(source, { entries: [source, target], canUse: (entry) => entry.id !== targetId })).toBeNull()
  })
})
