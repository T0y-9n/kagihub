export interface PasswordCaptureInboxVaultIdentity {
  identity: { spaceIds: { personal: string; shared: string } }
  personal: { envelope: { vaultId: string } }
  shared: { envelope: { vaultId: string } }
}

export function passwordCaptureInboxInstanceKey(
  extensionId: string,
  vault: PasswordCaptureInboxVaultIdentity,
): string {
  return JSON.stringify([
    extensionId,
    vault.identity.spaceIds.personal,
    vault.personal.envelope.vaultId,
    vault.identity.spaceIds.shared,
    vault.shared.envelope.vaultId,
  ])
}
