import type { VaultEnvelope } from '../../core'
import { verifyVaultExportCredential } from '../export/vaultExport'

/**
 * Turning travel mode on or off re-checks the vault password and key file the same way the export does
 * (Argon2id, key file, envelope decryption). The choice is saved only after that check passes.
 */
export async function confirmTravelModeChange(input: {
  passphrase: string
  keyFile: unknown
  envelope: VaultEnvelope
  userId: string
  next: boolean
  save: (on: boolean) => void
}): Promise<boolean> {
  await verifyVaultExportCredential(input.passphrase, input.keyFile, input.envelope, input.userId)
  input.save(input.next)
  return input.next
}
