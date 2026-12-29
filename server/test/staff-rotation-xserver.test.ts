import "fake-indexeddb/auto";
import { randomBytes, randomUUID } from "node:crypto";
import { expect, it, onTestFinished } from "vitest";
import { VaultSignerHolder } from "../../src/core/deviceIdentity.ts";
import { prepareDeviceSigner } from "../../src/core/deviceSigningKey.ts";
import { generateKeyFile } from "../../src/core/index.ts";
import { indexedDbDeviceLocalStore } from "../../src/storage/deviceLocalStore.ts";
import { indexedDbEncryptedVaultStore } from "../../src/storage/encryptedVaultStore.ts";
import { createLocalVault, deriveVerifiedLocalUserKek } from "../../src/storage/vaultPersistence.ts";
import { createOwnerSigningCandidate, parseOwnerRotationSigner, projectOwnerSigningKey } from "../../src/sync/bootstrapPackage.ts";
import { HttpEncryptedSyncTransport } from "../../src/sync/syncClient.ts";
import { registerOrAdvanceSigningKey } from "../../src/sync/signingState.ts";
import { registerVaultRecipientKey } from "../../src/sync/vaultRecipientKeyRegistration.ts";
import { commitPendingStaffKeyRotations, configureVaultSync } from "../../src/sync/vaultSync.ts";
// @ts-ignore -- plain JavaScript shared with the node:test suites.
import { startXServerPhp, xserverPhpAvailable } from "../../test/xserver-php.environment.mjs";

const available: boolean = await xserverPhpAvailable();

it.skipIf(!available)("the PHP server takes a rotation without the devices the owner left out, and hashes the stored envelope", async () => {
  const php = await startXServerPhp({ after: (cleanup: () => Promise<void>) => onTestFinished(cleanup) },
    { allowedOrigins: ["https://key-vault.test"] });
  const passphrase = randomUUID(), keyFile = await generateKeyFile();
  let session = await createLocalVault(passphrase, keyFile);
  const { userKek } = await deriveVerifiedLocalUserKek(passphrase, keyFile);
  const { organizationId, userId, spaceIds } = session.identity;
  const deviceId = randomUUID(), token = randomBytes(32).toString("base64url");
  const prepared = await prepareDeviceSigner(new VaultSignerHolder(), indexedDbDeviceLocalStore, session.personal.dek, deviceId);
  const metadata = await indexedDbEncryptedVaultStore.getMetadata();
  await php.install({ format: "key-vault-xserver-bootstrap", version: 1, bootstrap: {
    organizationId, organizationName: "Rotation test", ownerUserId: userId, ownerEmail: "owner@example.com",
    ownerDisplayName: "Owner", ownerDeviceId: deviceId, ownerDeviceName: "Owner device", ownerDeviceToken: token,
    encryptedManagementKey: metadata!.wrappedManagementKey!, ownerSigningKey: projectOwnerSigningKey(prepared),
  } });
  const signer = parseOwnerRotationSigner(createOwnerSigningCandidate(session.identity, prepared), session.identity);
  ({ session } = await configureVaultSync(php.baseUrl, token, session, signer, deviceId));
  const signal = () => AbortSignal.timeout(60_000);
  await registerOrAdvanceSigningKey(session, prepared, 0);
  await registerVaultRecipientKey(session, prepared, signal());

  const transport = new HttpEncryptedSyncTransport(php.baseUrl);
  const state = await transport.headState(spaceIds.shared, token);
  const pulled = await transport.pull(spaceIds.shared, token);
  expect(state.envelopeHash).toMatch(/^[\w-]{43}$/);
  expect(pulled!.envelopeHash).toBe(state.envelopeHash);

  const staffUserId = randomUUID(), unready = randomUUID(), now = new Date().toISOString();
  await php.execute(`INSERT INTO users (user_id, organization_id, email, display_name, role, status, created_at)
      VALUES ('${staffUserId}', '${organizationId}', 'staff@example.com', 'Staff', 'member', 'active', '${now}');
    INSERT INTO space_members (space_id, user_id, permission) VALUES ('${spaceIds.shared}', '${staffUserId}', 'write');
    INSERT INTO devices (device_id, user_id, token_hash, name, client_type, created_at)
      VALUES ('${unready}', '${staffUserId}', UNHEX('${randomBytes(32).toString("hex")}'), 'Old laptop', 'browser', '${now}');
    INSERT INTO pending_shared_key_rotations (space_id, operation_id, revision)
      SELECT space_id, '${randomUUID()}', revision FROM spaces WHERE space_id = '${spaceIds.shared}';`);
  await expect(commitPendingStaffKeyRotations(session, userKek, signal())).resolves.toEqual({
    rotated: 0, pending: "recipients", pendingRecipientUserIds: [staffUserId],
    pendingRecipientDevices: [{ deviceId: unready, userId: staffUserId, deviceName: "Old laptop" }],
  });
  await expect(commitPendingStaffKeyRotations(session, userKek, signal(), [unready])).resolves.toEqual({ rotated: 1 });
  expect(await php.execute("SELECT device_id FROM vault_rotation_exclusions")).toContain(unready);
  expect((await transport.headState(spaceIds.shared, token)).envelopeHash).not.toBe(state.envelopeHash);
}, 110_000);
