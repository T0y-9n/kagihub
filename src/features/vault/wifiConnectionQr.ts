import { itemFieldValue } from './itemKinds'
import { resolveFieldReference, type FieldReferenceOptions } from './fieldReferences'
import type { ItemFieldPurpose } from '../../core/types'
import type { VaultEntry } from './types'

export type WifiQrAuthentication = 'WPA' | 'WEP' | 'nopass'
export type WifiConnectionQrState = 'ready' | 'unsupported' | 'unavailable'

export interface WifiConnectionReferenceContext {
  entries: readonly VaultEntry[]
  canUse?: FieldReferenceOptions['canUse']
}

/** Wi-Fi item security labels mapped to the authentication names understood by phone cameras. */
export const WIFI_QR_AUTHENTICATION_BY_SECURITY: Readonly<Record<string, WifiQrAuthentication | null>> = {
  'WPA2/WPA3-Personal': 'WPA',
  'WPA3-Personal': 'WPA',
  'WPA2-Personal': 'WPA',
  'WPA-Personal': 'WPA',
  'WPA2/WPA3 Personal': 'WPA',
  'WPA3 Personal': 'WPA',
  'WPA2 Personal': 'WPA',
  'WPA Personal': 'WPA',
  WEP: 'WEP',
  /* i18n-data: a stored value */ 'なし': 'nopass',
  Open: 'nopass',
  None: 'nopass',
  'WPA3-Enterprise': null,
  'WPA2-Enterprise': null,
  'WPA-Enterprise': null,
  'WPA3 Enterprise': null,
  'WPA2 Enterprise': null,
  'WPA Enterprise': null,
  '802.1X': null,
  EAP: null,
}

function escapeWifiQrValue(value: string): string {
  return value.replace(/[\\;,:"]/gu, '\\$&')
}

function valueFor(entry: VaultEntry, purpose: ItemFieldPurpose, references?: WifiConnectionReferenceContext): string {
  const value = itemFieldValue(entry, purpose)
  return references
    ? resolveFieldReference(value, references.entries, { source: entry, canUse: references.canUse })
    : value
}

function authenticationFor(entry: VaultEntry, references?: WifiConnectionReferenceContext): WifiQrAuthentication | null | undefined {
  const security = valueFor(entry, 'wifi-security', references).trim()
  return Object.hasOwn(WIFI_QR_AUTHENTICATION_BY_SECURITY, security)
    ? WIFI_QR_AUTHENTICATION_BY_SECURITY[security]
    : undefined
}

export function wifiConnectionQrState(entry: VaultEntry, references?: WifiConnectionReferenceContext): WifiConnectionQrState {
  try {
    if (entry.kind !== 'wifi' || !valueFor(entry, 'wifi-ssid', references)) return 'unavailable'
    return authenticationFor(entry, references) ? 'ready' : 'unsupported'
  } catch {
    return 'unavailable'
  }
}

export function wifiConnectionPayload(entry: VaultEntry, references?: WifiConnectionReferenceContext): string | null {
  try {
    const authentication = authenticationFor(entry, references)
    if (entry.kind !== 'wifi' || !authentication) return null
    const ssid = escapeWifiQrValue(valueFor(entry, 'wifi-ssid', references))
    const secret = escapeWifiQrValue(valueFor(entry, 'wifi-password', references))
    const hidden = valueFor(entry, 'wifi-hidden', references) === 'true' ? 'H:true;' : ''
    return `WIFI:T:${authentication};S:${ssid};P:${secret};${hidden};`
  } catch {
    return null
  }
}
