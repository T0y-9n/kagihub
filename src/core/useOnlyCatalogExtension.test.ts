import { expect, it } from 'vitest'
import { generateFillKeyPair, openUseOnlyCatalogWeb } from '../../extension/use-only.js'
import { fromB64url, sealUseOnlyCatalogWeb } from './useOnlyCapsule'

it('opens the catalog only under the registered extension key and catalog context', async () => {
  const key = await generateFillKeyPair()
  const context = {
    share_id: crypto.randomUUID(),
    entry_ref: crypto.randomUUID(),
    recipient_device_id: crypto.randomUUID(),
    device_fill_key_id: key.deviceFillKeyId,
    key_generation: 1,
    catalog_revision: 2,
  }
  const metadata = {
    display_title: '受取側の題名',
    category_path: '受取側の分類',
    allowed_origins: ['https://example.test'],
  }
  const envelope = await sealUseOnlyCatalogWeb({
    ...context,
    metadata,
    recipientPublicKey: fromB64url(key.publicKeyBase64url),
  })
  expect(await openUseOnlyCatalogWeb(envelope, key.privateKey, context)).toEqual(metadata)
  const otherKey = await generateFillKeyPair()
  await expect(openUseOnlyCatalogWeb(envelope, otherKey.privateKey, context)).rejects.toThrow()
  const next = { ...context, catalog_revision: context.catalog_revision + 1 }
  await expect(openUseOnlyCatalogWeb({ ...envelope, ...next }, key.privateKey, next)).rejects.toThrow()
})
