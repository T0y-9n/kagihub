import "fake-indexeddb/auto";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { VaultSignerHolder } from "../../src/core/deviceIdentity.ts";
import { prepareDeviceSigner } from "../../src/core/deviceSigningKey.ts";
import { deriveUserKekFromMetadata, generateKeyFile, readKeyFileSecret, unwrapSpaceKey, userKdfForEnvelope } from "../../src/core/index.ts";
import { indexedDbDeviceLocalStore } from "../../src/storage/deviceLocalStore.ts";
import { indexedDbEncryptedVaultStore } from "../../src/storage/encryptedVaultStore.ts";
import { createLocalVault } from "../../src/storage/vaultPersistence.ts";
import { createOwnerSigningCandidate, parseOwnerRotationSigner, projectOwnerSigningKey } from "../../src/sync/bootstrapPackage.ts";
import { approveStaffProvisioning, claimStaffProvisioning, createStaffClaimAttempt, prepareOwnerStaffProvisioning,
  receiveStaffProvisioning, returnStaffWrappedProvisioning, startStaffProvisioning } from "../../src/sync/staffProvisioning.ts";
import { registerVaultRecipientKey } from "../../src/sync/vaultRecipientKeyRegistration.ts";
import { configureVaultSync, ensureOwnerRevocationCheckpoint } from "../../src/sync/vaultSync.ts";
import { buildServer } from "../src/app.js";

it("wraps an invited member's keys for the composed passphrase, however their device typed it", async () => {
  const directory = mkdtempSync(join(tmpdir(), "key-vault-staff-passphrase-"));
  const ownerPassphrase = randomUUID(), ownerKeyFile = await generateKeyFile();
  let session = await createLocalVault(ownerPassphrase, ownerKeyFile);
  const { organizationId, userId } = session.identity;
  const deviceId = randomUUID(), token = randomBytes(32).toString("base64url"), signal = AbortSignal.timeout(50_000);
  const prepared = await prepareDeviceSigner(new VaultSignerHolder(), indexedDbDeviceLocalStore, session.personal.dek, deviceId);
  const metadata = (await indexedDbEncryptedVaultStore.getMetadata())!;
  const app = await buildServer({
    port: 0, host: "127.0.0.1", databasePath: join(directory, "vault.sqlite"), allowedOrigins: ["http://127.0.0.1"],
    revisionRetention: 3, maxEnvelopeBytes: 64 * 1024, trustProxy: false,
    bootstrap: { organizationId, organizationName: "Passphrase test", ownerUserId: userId, ownerEmail: "owner@example.com",
      ownerDisplayName: "Owner", ownerDeviceId: deviceId, ownerDeviceName: "Owner device", ownerDeviceToken: token,
      encryptedManagementKey: metadata.wrappedManagementKey!, ownerSigningKey: projectOwnerSigningKey(prepared) },
  });
  try {
    await app.listen({ port: 0, host: "127.0.0.1" });
    const { port } = app.server.address() as AddressInfo;
    const signer = parseOwnerRotationSigner(createOwnerSigningCandidate(session.identity, prepared), session.identity);
    ({ session } = await configureVaultSync(`http://127.0.0.1:${port}/api`, token, session, signer, deviceId));
    await registerVaultRecipientKey(session, prepared, signal);
    await ensureOwnerRevocationCheckpoint(session, signal);

    const active = await startStaffProvisioning(session, { email: "staff@example.com", displayName: "Staff" });
    const pending = await claimStaffProvisioning(active.invitation, active.inviteSecret.slice(),
      { deviceName: "Staff device", clientType: "desktop" }, await createStaffClaimAttempt());
    await approveStaffProvisioning(await prepareOwnerStaffProvisioning(session, active), session, active, true, ownerPassphrase, ownerKeyFile);

    const text = `がぎぐげご-パスワード-${randomUUID()}`, keyFile = await generateKeyFile();
    expect(text.normalize("NFD")).not.toBe(text.normalize("NFC"));
    const { personalEnvelope, identity } = await returnStaffWrappedProvisioning(
      await receiveStaffProvisioning(pending), text.normalize("NFD"), keyFile, true);
    const composed = await deriveUserKekFromMetadata(text.normalize("NFC"), await readKeyFileSecret(keyFile),
      userKdfForEnvelope(personalEnvelope, identity.userId));
    const wrap = personalEnvelope.wrappedKeys.find(({ recipientType }) => recipientType === "user")!;
    await expect(unwrapSpaceKey(wrap, composed, personalEnvelope.vaultId)).resolves.toHaveLength(32);
  } finally {
    await app.close();
    rmSync(directory, { recursive: true, force: true });
  }
}, 60_000);
