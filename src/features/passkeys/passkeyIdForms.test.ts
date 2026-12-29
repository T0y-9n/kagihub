import { expect, it } from 'vitest'
import type { VaultEntry } from '../vault/types'
import { itemFieldsFor } from '../vault/itemKinds'
import { findPasskeyCandidates } from './passkeyVault'

it('finds a passkey whose id was saved as standard base64', () => {
  const entry = { id: 'p', kind: 'passkey', title: 'p', fields: itemFieldsFor('passkey', { 'passkey-rp-id': 'example.com', 'passkey-credential-id': '+/+/AQ==' }, []) } as unknown as VaultEntry
  expect(findPasskeyCandidates([entry], { rpId: 'example.com', allowCredentials: ['-_-_AQ'] })).toEqual([entry])
  expect(findPasskeyCandidates([entry], { rpId: 'example.com', allowCredentials: ['AQID'] })).toEqual([])
})
