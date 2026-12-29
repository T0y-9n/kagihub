import { generateKeyFile } from '../src/core/key-file'
import { beginSiteRotation, finishSiteRotation } from '../src/features/vault/siteRotation'
import type { VaultEntry } from '../src/features/vault/types'
import { deliverSiteRotation, lockBrowserExtension, prepareSiteRotation, saveBrowserExtensionId, syncBrowserExtension } from '../src/integrations/browserExtension'
import { clearVaultSession, createLocalVault, saveLocalEntry, unlockLocalVault } from '../src/storage/vaultPersistence'

// Runs inside the isolated PWA origin; credentials never leave the trial Site/PWA/extension.
export async function startTrial(extension: string, origin: string, username: string, password: string) {
  const key = await generateKeyFile(), phrase = crypto.randomUUID()
  let session = await createLocalVault(phrase, key)
  let entry: VaultEntry = { id: crypto.randomUUID(), space: 'personal', parentId: null, kind: 'login', title: '試験用',
    url: origin, fields: (['username', 'password'] as const).map((purpose, i) => ({ id: crypto.randomUUID(), label: purpose,
      purpose, value: [username, password][i]!, sensitive: i === 1, autofill: true })), description: '', ownerLabel: '',
    environment: 'local', tags: [], favorite: false, updatedAt: new Date().toISOString() }
  const save = async (next: VaultEntry) => { session = await saveLocalEntry([next], session, next); entry = next }
  await save(entry)
  saveBrowserExtensionId(extension)
  const sync = () => syncBrowserExtension([entry], extension)
  await sync()
  let ticket = ''
  return {
    async stage(purpose: 'username' | 'password') { await save(beginSiteRotation(entry, purpose)); await sync() },
    async prepare(mode: 'change' | 'login') { ticket = await prepareSiteRotation(entry.id, entry.siteRotation!, mode) },
    async fill(mode: 'change' | 'login') {
      try { await deliverSiteRotation(entry.id, entry.siteRotation!, mode, ticket) } catch { return false }
      if (mode === 'login') await save({ ...entry, siteRotation: { ...entry.siteRotation!, loginFilled: true } })
      return true
    },
    async reopen() {
      await lockBrowserExtension(extension)
      const pendingId = entry.siteRotation!.id
      clearVaultSession(session)
      const opened = await unlockLocalVault(phrase, key)
      session = opened.session
      entry = opened.entries.find(item => item.id === entry.id)!
      await sync()
      return entry.siteRotation?.id === pendingId && entry.fields.some(field => field.id === entry.siteRotation!.fieldId && field.value === entry.siteRotation!.previous)
    },
    async promote() { const pending = entry.siteRotation!; await save(finishSiteRotation(entry, pending.id, 'confirmed-new'))
      return !entry.siteRotation && entry.fields.some(field => field.id === pending.fieldId && field.value === pending.next) },
  }
}
