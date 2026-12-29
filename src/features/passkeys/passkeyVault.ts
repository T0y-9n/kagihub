import { itemFieldsFor, itemFieldValue } from '../vault/itemKinds'
import type { SpaceKind, VaultEntry } from '../vault/types'
import type { CreatePasskeyRequest } from './webauthn'
import { toBase64Url } from './windowsProvider'
import { t } from '../../i18n/translate.ts'

interface CreatedPasskey {
  privateKeyPem: string
  credentialId: string
}

export function createPasskeyEntry(
  request: Pick<CreatePasskeyRequest, 'rpId' | 'username' | 'userHandle'>,
  created: CreatedPasskey,
  space: SpaceKind,
): VaultEntry {
  const now = new Date().toISOString()
  return {
    id: crypto.randomUUID(), kind: 'passkey', parentId: null, title: t('{username}・{rpId}', { username: request.username, rpId: request.rpId }), url: '',
    fields: itemFieldsFor('passkey', {
      'passkey-rp-id': request.rpId,
      'passkey-username': request.username,
      'passkey-user-handle': request.userHandle,
      'passkey-credential-id': created.credentialId,
      'passkey-private-key': created.privateKeyPem,
      'passkey-sign-count': '0',
    }, []),
    description: '', environment: 'other', ownerLabel: '', tags: [], favorite: false, space,
    createdAt: now, updatedAt: now,
  }
}

export function findPasskeyCandidates(
  entries: readonly VaultEntry[],
  request: { rpId: string; allowCredentials: readonly string[] },
): VaultEntry[] {
  const allowed = new Set(request.allowCredentials)
  return entries.filter(entry => entry.kind === 'passkey' && itemFieldValue(entry, 'passkey-rp-id') === request.rpId &&
    (allowed.size === 0 || allowed.has(toBase64Url(itemFieldValue(entry, 'passkey-credential-id')))))
}

export function updatePasskeyCounter(entry: VaultEntry, signCount: number): VaultEntry {
  if (entry.kind !== 'passkey' || !Number.isSafeInteger(signCount) || signCount < 0) throw new TypeError('invalid passkey counter update')
  return {
    ...entry,
    fields: entry.fields.map(field => field.purpose === 'passkey-sign-count' ? { ...field, value: String(signCount) } : { ...field }),
    updatedAt: new Date().toISOString(),
  }
}
