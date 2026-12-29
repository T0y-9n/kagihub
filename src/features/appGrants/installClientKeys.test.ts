import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import { describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument } from '../../core/crypto'
import { mergeSettings } from '../../core/merge'
import { viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { exportCxf } from '../credentialExchange/cxf'
import { exportVaultCsv, exportVaultKdbx } from '../export/vaultExport'
import { parseKeePassKdbx } from '../import/keepass-kdbx'
import { generateEd25519OpenSshKey, importOpenSshPrivateKey } from '../ssh/opensshKey'
import { agentIdentities } from '../ssh/sshAgent'
import { createInstallClientKey, findInstallClientKey, installClientKeySettings } from './installClientKeys'
import type { InstallHostPin } from './installHostPins'

async function hostPin(destination: string): Promise<InstallHostPin> {
  const material = await generateEd25519OpenSshKey('')
  return { id: crypto.randomUUID(), destination, publicKey: material.publicKey, replaces: [] }
}

describe('server installation SSH keys', () => {
  it('keeps the dedicated key bound to an active host pin through a settings merge', async () => {
    const target = await hostPin('deploy@host.example:/srv/private/token')
    const other = await hostPin('deploy@host.example:/srv/private/other')
    const key = await createInstallClientKey(target)
    const otherKey = await createInstallClientKey(other)
    const settings = mergeSettings(installClientKeySettings([key]), installClientKeySettings([otherKey]))

    const resolved = findInstallClientKey({ ...settings, installHostPins: [target, other] }, target)
    expect(resolved?.id).toBe(key.id)
    expect((await importOpenSshPrivateKey(resolved!.privateKey, '')).publicKey === key.publicKey).toBe(true)
    expect(findInstallClientKey({ ...settings, installHostPins: [target, other] }, other)?.id).toBe(otherKey.id)
    const changed = { ...await hostPin(target.destination), replaces: [target.id] }
    expect(findInstallClientKey({ ...settings, installHostPins: [target, changed] }, target)).toBeNull()
    expect(findInstallClientKey({ ...installClientKeySettings([key, await createInstallClientKey(target)]), installHostPins: [target] }, target)).toBeNull()
  })

  it('keeps the stored key out of item exports and ordinary SSH agent identities', async () => {
    const pin = await hostPin('deploy@host.example:/srv/private/token')
    const key = await createInstallClientKey(pin)
    const dek = crypto.getRandomValues(new Uint8Array(32))
    const now = new Date().toISOString()
    const salt = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('base64url')
    const states = { ...installClientKeySettings([key]), installHostPins: [pin] }
    const encrypted = await encryptVaultDocument({
      schemaVersion: 1, vaultId: 'install-key-test', spaceId: 'personal', name: 'Test',
      createdAt: now, updatedAt: now, entries: [], changes: [], tombstones: [], settings: states,
    }, dek, [], { name: 'argon2id', salt, userKekSalt: salt, memoryKiB: 19 * 1024, iterations: 2, parallelism: 1 })
    expect(JSON.stringify(encrypted).includes(key.privateKey)).toBe(false)
    const decoded = await decryptVaultEnvelope(encrypted, dek)
    expect(findInstallClientKey(decoded.settings, pin)?.id).toBe(key.id)
    const entries = viewEntriesFromDocument(decoded, 'personal')
    expect(entries).toEqual([])
    expect(agentIdentities(entries, true)).toEqual([])
    expect(exportVaultCsv(entries, ['personal'], 'migration')).toBe(exportVaultCsv([], ['personal'], 'migration'))
    const cxf = exportCxf(entries, { accountId: 'test', username: 'test', email: '' })
    expect(JSON.parse(cxf).accounts[0].items).toEqual([])
    if (!globalThis.DOMParser) Object.assign(globalThis, { DOMParser, XMLSerializer })
    const kdbx = await exportVaultKdbx(entries, ['personal'], 'test export phrase', [])
    expect((await parseKeePassKdbx(kdbx, 'test export phrase')).entries).toEqual([])
  })
})
