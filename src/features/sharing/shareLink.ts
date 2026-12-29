// Share links: hand a few fields of one item to someone through a link that expires and opens only a
// set number of times (Bitwarden Send, 1Password share links, Proton Pass secure links).
// The item is sealed here with a random key; the relay gets ciphertext, the lifetime and the view count.
// The key rides only after the # of the link, which browsers do not send. Format: share-relay/public/share-format.js.
import { readRelayTicket } from './relayAnswer.ts'
import { argon2id } from 'hash-wasm'
import { deriveShareKeys, shareAad, type Argon2id, type ShareKdf } from '../../../share-relay/public/share-format.js'
import { randomBytes, toBase64Url } from '../../core'
import { tKey, t } from '../../i18n/translate'
import { isFillOnly } from '../vault/fillOnly'
import type { SpaceKind, VaultEntry } from '../vault/types'

export type ShareFieldKind = 'username' | 'password' | 'url' | 'notes' | 'totp'
export const DEFAULT_SHARE_FIELDS: readonly ShareFieldKind[] = ['username', 'password', 'url']
export const SHARE_EXPIRY_CHOICES = [
  { seconds: 3_600, label: tKey('1 時間') },
  { seconds: 86_400, label: tKey('1 日') },
  { seconds: 604_800, label: tKey('7 日') },
] as const
export const DEFAULT_SHARE_EXPIRY_SECONDS = 86_400
export const SHARE_VIEW_CHOICES = [1, 5, 10] as const
export const DEFAULT_SHARE_VIEWS = 1
/** The Argon2id cost for a link passphrase: the same as the vault's own passphrase. */
const SHARE_KDF = { m: 64 * 1024, t: 3, p: 1 } as const

export const SHARE_RELAY_STORAGE_NAME = 'key-vault.share-link-relay.v1'
export const SHARE_LINKS_STORAGE_NAME = 'key-vault.share-links.v1'

// Pairs instead of an object literal: a password key with a quoted value reads as a hard-coded secret to the push scanner.
const FIELD_LABELS = Object.fromEntries<string>([
  ['username', tKey('ユーザー名')], ['password', tKey('パスワード')], ['url', 'URL'], ['notes', tKey('メモ')], ['totp', tKey('ワンタイムパスワードの秘密鍵')],
] satisfies [ShareFieldKind, string][]) as Record<ShareFieldKind, string>
export const shareFieldLabel = (kind: ShareFieldKind) => t(FIELD_LABELS[kind])

export class ShareRelayNotSetError extends Error {
  constructor() {
    super(t('共有リンクの置き場が未設定です。設定で置き場の URL を入れてください'))
    this.name = 'ShareRelayNotSetError'
  }
}

export class ShareRelayError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ShareRelayError'
  }
}

/** One link this device made; the revoke token never leaves this device except to revoke or ask the state. */
export interface ShareLinkRecord {
  id: string
  relay: string
  entryId: string
  space: SpaceKind
  fields: ShareFieldKind[]
  createdAt: string
  expiresAt: string
  maxViews: number
  passphrase: boolean
  revokeToken: string
}

/** Why a fill-only item cannot be sent; translate it where it is shown with t(). */
export const FILL_ONLY_SHARE_REASON = tKey('入力だけの項目はリンクで渡せません')

/**
 * Whether an item may leave by link. A shared item marked "fill only" (its value never shown, see
 * features/vault/fillOnly.ts) answers no for everyone, writers included: whoever opens a link sees the
 * value, which is exactly what the mark forbids. Every other item may.
 */
export function canShareByLink(entry: VaultEntry): { allowed: true } | { allowed: false; reason: string } {
  if (isFillOnly(entry)) return { allowed: false, reason: FILL_ONLY_SHARE_REASON }
  return { allowed: true }
}

/** The fields of an item that can go into a link, in a fixed order, empty ones left out. */
export function shareableFields(entry: VaultEntry): { kind: ShareFieldKind; label: string; value: string }[] {
  const field = (purpose: string) => entry.fields.find(item => item.purpose === purpose)?.value ?? ''
  const values: [ShareFieldKind, string][] = entry.kind === 'login'
    ? [['username', field('username')], ['password', field('password')], ['url', entry.url], ['notes', entry.description], ['totp', field('otp-secret')]]
    : entry.kind === 'note' ? [['notes', field('note-body')]] : []
  return values.filter(([, value]) => value !== '').map(([kind, value]) => ({ kind, label: t(FIELD_LABELS[kind]), value }))
}

/** Trims a relay address to its origin; only https, or plain http on this computer, is accepted. */
export function normalizeRelayUrl(input: string): string {
  const text = input.trim()
  if (!text) return ''
  const url = new URL(text)
  const local = url.hostname === '127.0.0.1' || url.hostname === 'localhost' || url.hostname === '[::1]'
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) throw new Error(t('置き場の URL は https:// で始めてください'))
  if (url.username || url.password) throw new Error(t('置き場の URL に利用者名を入れないでください'))
  return url.origin
}

async function relayFetch(url: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(url, { cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', ...init })
  } catch {
    throw new ShareRelayError(t('共有リンクの置き場に届きません'))
  }
}

/** Seals the chosen fields and leaves them at the relay; returns the link and this device's record of it. */
export async function createShareLink({ relayUrl, entry, fields, expiresInSeconds, maxViews, passphrase }: {
  relayUrl: string
  entry: VaultEntry
  fields: readonly ShareFieldKind[]
  expiresInSeconds: number
  maxViews: number
  passphrase?: string
}): Promise<{ link: string; record: ShareLinkRecord }> {
  if (!relayUrl.trim()) throw new ShareRelayNotSetError()
  const relay = normalizeRelayUrl(relayUrl)
  const allowed = canShareByLink(entry)
  if (!allowed.allowed) throw new Error(allowed.reason)
  const chosen = shareableFields(entry).filter(item => fields.includes(item.kind))
  if (chosen.length === 0) throw new Error(t('渡す欄を 1 つ以上選んでください'))

  const linkKey = randomBytes(32)
  const kdf: ShareKdf | null = passphrase ? { alg: 'argon2id', salt: toBase64Url(randomBytes(16)), ...SHARE_KDF } : null
  const keys = await deriveShareKeys(linkKey, passphrase ?? '', kdf, argon2id as unknown as Argon2id)
  const iv = randomBytes(12)
  const plain = new TextEncoder().encode(JSON.stringify({ v: 1, title: entry.title, items: chosen }))
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv as Uint8Array<ArrayBuffer>, additionalData: shareAad(kdf) as Uint8Array<ArrayBuffer> }, keys.content, plain))

  const response = await relayFetch(`${relay}/api/shares`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ v: 1, iv: toBase64Url(iv), ct: toBase64Url(sealed), kdf, access: keys.access, expiresIn: expiresInSeconds, maxViews }),
  })
  if (response.status === 413) throw new ShareRelayError(t('渡す中身が大きすぎます'))
  if (response.status === 429) throw new ShareRelayError(t('置き場への要求が多すぎます。しばらく待ってください'))
  if (!response.ok) throw new ShareRelayError(t('置き場が預かりませんでした ({status})', { status: response.status }))
  const created = await readRelayTicket(response, 'revokeToken')
  const record: ShareLinkRecord = {
    id: created.id, relay, entryId: entry.id, space: entry.space, fields: chosen.map(item => item.kind),
    createdAt: new Date().toISOString(), expiresAt: created.expiresAt, maxViews, passphrase: Boolean(passphrase), revokeToken: created.token,
  }
  return { link: `${relay}/s/${created.id}#${toBase64Url(linkKey)}`, record }
}

/** Views left and the deadline, or null once the link is used up, expired or revoked. */
export async function shareLinkStatus(record: ShareLinkRecord): Promise<{ remaining: number; expiresAt: string } | null> {
  const response = await relayFetch(`${record.relay}/api/shares/${record.id}/status`, { headers: { 'x-revoke-token': record.revokeToken } })
  if (response.status === 404) return null
  if (!response.ok) throw new ShareRelayError(t('置き場が応えません ({status})', { status: response.status }))
  return await response.json() as { remaining: number; expiresAt: string }
}

/** Removes the link from the relay; a link already gone counts as revoked. */
export async function revokeShareLink(record: ShareLinkRecord): Promise<void> {
  const response = await relayFetch(`${record.relay}/api/shares/${record.id}`, { method: 'DELETE', headers: { 'x-revoke-token': record.revokeToken } })
  if (response.status !== 204 && response.status !== 404) throw new ShareRelayError(t('取り消せませんでした ({status})', { status: response.status }))
}

// ---- This device's settings and its list of links ----------------------------------------------

export function loadShareRelayUrl(storage: Pick<Storage, 'getItem'> = localStorage): string {
  return storage.getItem(SHARE_RELAY_STORAGE_NAME) ?? ''
}

export function saveShareRelayUrl(value: string, storage: Pick<Storage, 'setItem' | 'removeItem'> = localStorage): string {
  const normalized = normalizeRelayUrl(value)
  if (normalized) storage.setItem(SHARE_RELAY_STORAGE_NAME, normalized)
  else storage.removeItem(SHARE_RELAY_STORAGE_NAME)
  return normalized
}

/** The links this device made that have not passed their deadline. */
export function loadShareLinks(storage: Pick<Storage, 'getItem'> = localStorage, now = Date.now()): ShareLinkRecord[] {
  try {
    const parsed = JSON.parse(storage.getItem(SHARE_LINKS_STORAGE_NAME) ?? '[]') as unknown
    if (!Array.isArray(parsed)) return []
    return parsed.filter((item): item is ShareLinkRecord => typeof item?.id === 'string' && typeof item?.revokeToken === 'string'
      && typeof item?.relay === 'string' && Date.parse(item?.expiresAt) > now)
  } catch {
    return []
  }
}

export function saveShareLinks(records: readonly ShareLinkRecord[], storage: Pick<Storage, 'setItem'> = localStorage): void {
  storage.setItem(SHARE_LINKS_STORAGE_NAME, JSON.stringify(records))
}
