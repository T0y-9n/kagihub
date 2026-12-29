import { describe, expect, it } from 'vitest'
import { generateFillKeyPair, openUseOnlyCatalog } from '../../broker/src/fill-crypto'
import { sealUseOnlyCatalogWeb } from './useOnlyCapsule'

const context = {
  share_id: '11111111-1111-4111-8111-111111111111',
  entry_ref: '22222222-2222-4222-8222-222222222222',
  recipient_device_id: '33333333-3333-4333-8333-333333333333',
  device_fill_key_id: '44444444-4444-4444-8444-444444444444',
  key_generation: 2,
  catalog_revision: 3,
}

describe('encrypted use-only catalog', () => {
  it('authenticates the metadata and binds it to the exact recipient and version', async () => {
    const key = generateFillKeyPair(context.device_fill_key_id)
    const metadata = {
      display_title: '受取端末で読む題名',
      category_path: '配布先/作業用',
      allowed_origins: ['https://portal.example.test'],
    }
    const envelope = await sealUseOnlyCatalogWeb({
      ...context,
      recipientPublicKey: new Uint8Array(key.publicKeyUncompressed),
      metadata,
    })
    for (const value of [metadata.display_title, metadata.category_path, ...metadata.allowed_origins]) {
      expect(JSON.stringify(envelope)).not.toContain(value)
    }
    expect(openUseOnlyCatalog(envelope, key.privateKey, context)).toEqual(metadata)

    const wrongKey = generateFillKeyPair(context.device_fill_key_id)
    expect(() => openUseOnlyCatalog(envelope, wrongKey.privateKey, context)).toThrow()
    for (const changed of [
      { share_id: context.entry_ref }, { entry_ref: context.share_id },
      { recipient_device_id: context.share_id }, { device_fill_key_id: context.entry_ref },
      { key_generation: 3 }, { catalog_revision: 4 },
    ]) {
      expect(() => openUseOnlyCatalog(envelope, key.privateKey, { ...context, ...changed })).toThrow()
      expect(() => openUseOnlyCatalog({ ...envelope, ...changed }, key.privateKey, { ...context, ...changed })).toThrow()
    }
  })
})
