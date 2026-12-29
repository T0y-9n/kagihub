import { describe, expect, it } from 'vitest'
import { generateEd25519OpenSshKey } from './opensshKey'
import { agentIdentities, signAgentRequest } from './sshAgent'
import type { VaultEntry } from '../vault/types'

function entry(privateKey: string, publicKey: string): VaultEntry {
  const now = new Date().toISOString()
  return { id: crypto.randomUUID(), parentId: null, kind: 'ssh-key', title: '作業鍵', description: '', environment: 'other', ownerLabel: '', url: '',
    fields: [
      { id: crypto.randomUUID(), label: '秘密鍵', purpose: 'ssh-private-key', value: privateKey, sensitive: true, autofill: false },
      { id: crypto.randomUUID(), label: '公開鍵', purpose: 'ssh-public-key', value: publicKey, sensitive: false, autofill: false },
      { id: crypto.randomUUID(), label: '鍵の種類', purpose: 'ssh-key-type', value: 'ssh-ed25519', sensitive: false, autofill: false },
    ], tags: [], favorite: false, updatedAt: now, space: 'personal' }
}

describe('SSH agent page boundary', () => {
  it('publishes no identities while locked and only public blobs while unlocked', async () => {
    const material = await generateEd25519OpenSshKey('agent test')
    const saved = entry(material.privateKey, material.publicKey)
    expect(agentIdentities([saved], false)).toEqual([])
    const visible = agentIdentities([saved], true)
    expect(visible).toHaveLength(1)
    expect(visible[0]).toMatchObject({ keyId: saved.id, title: saved.title })
    expect(JSON.stringify(visible)).not.toContain('OPENSSH PRIVATE KEY')
  })

  it('signs the requested bytes with the matching real Ed25519 key', async () => {
    const material = await generateEd25519OpenSshKey('agent test')
    const saved = entry(material.privateKey, material.publicKey)
    const data = crypto.getRandomValues(new Uint8Array(48))
    const signatureBlob = await signAgentRequest(saved, data)
    const publicKey = await crypto.subtle.importKey('raw', material.publicBlob.slice(-32) as BufferSource, { name: 'Ed25519' }, false, ['verify'])
    expect(signatureBlob.length).toBeGreaterThan(64)
    expect(await crypto.subtle.verify({ name: 'Ed25519' }, publicKey, signatureBlob.slice(-64) as BufferSource, data as BufferSource)).toBe(true)
  })
})
