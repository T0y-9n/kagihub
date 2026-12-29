import "fake-indexeddb/auto";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { VaultSignerHolder } from "../../src/core/deviceIdentity.ts";
import { prepareDeviceSigner } from "../../src/core/deviceSigningKey.ts";
import { generateKeyFile } from "../../src/core/index.ts";
import { indexedDbDeviceLocalStore } from "../../src/storage/deviceLocalStore.ts";
import { indexedDbEncryptedVaultStore } from "../../src/storage/encryptedVaultStore.ts";
import { createLocalVault, deriveVerifiedLocalUserKek, type VaultSession } from "../../src/storage/vaultPersistence.ts";
import { createOwnerSigningCandidate, parseOwnerRotationSigner, projectOwnerSigningKey } from "../../src/sync/bootstrapPackage.ts";
import { pairedBy, rotationDevice, type RotationTestDevice } from "../../src/sync/rotationFixture.testkit.ts";
import { registerVaultRecipientKey } from "../../src/sync/vaultRecipientKeyRegistration.ts";
import { commitPendingStaffKeyRotations, configureVaultSync, ensureOwnerRevocationCheckpoint, pinStaffRevocationKey,
  publishStaffRevocationKeys, readVaultSyncConfig, refreshOwnerRevocationTrust } from "../../src/sync/vaultSync.ts";
import { buildServer } from "../src/app.js";

const secret = () => randomBytes(32).toString("base64url");

describe("pending staff key rotation against a real server", () => {
  let directory: string;
  let app: Awaited<ReturnType<typeof buildServer>>;
  let sqlite: DatabaseSync;
  let session: VaultSession;
  let userKek: Uint8Array;
  let staffUserId: string;
  const signal = () => AbortSignal.timeout(15_000);

  beforeEach(async () => {
    directory = mkdtempSync(join(tmpdir(), "key-vault-rotation-trust-"));
    const passphrase = randomUUID(), keyFile = await generateKeyFile();
    session = await createLocalVault(passphrase, keyFile);
    ({ userKek } = await deriveVerifiedLocalUserKek(passphrase, keyFile));
    const { organizationId, userId } = session.identity;
    const deviceId = randomUUID(), token = secret();
    const prepared = await prepareDeviceSigner(new VaultSignerHolder(), indexedDbDeviceLocalStore, session.personal.dek, deviceId);
    const metadata = await indexedDbEncryptedVaultStore.getMetadata();
    const databasePath = join(directory, "vault.sqlite");
    app = await buildServer({
      port: 0, host: "127.0.0.1", databasePath, allowedOrigins: ["http://127.0.0.1"], revisionRetention: 3,
      maxEnvelopeBytes: 64 * 1024, trustProxy: false,
      bootstrap: { organizationId, organizationName: "Rotation test", ownerUserId: userId, ownerEmail: "owner@example.com",
        ownerDisplayName: "Owner", ownerDeviceId: deviceId, ownerDeviceName: "Owner device", ownerDeviceToken: token,
        encryptedManagementKey: metadata!.wrappedManagementKey!, ownerSigningKey: projectOwnerSigningKey(prepared) },
    });
    await app.listen({ port: 0, host: "127.0.0.1" });
    const signer = parseOwnerRotationSigner(createOwnerSigningCandidate(session.identity, prepared), session.identity);
    const { port } = app.server.address() as AddressInfo;
    ({ session } = await configureVaultSync(`http://127.0.0.1:${port}/api`, token, session, signer, deviceId));
    await registerVaultRecipientKey(session, prepared, signal());

    sqlite = new DatabaseSync(databasePath);
    staffUserId = randomUUID();
    sqlite.prepare(`INSERT INTO users (user_id, organization_id, email, display_name, role, status, created_at)
      VALUES (?, ?, 'staff@example.com', 'Staff', 'member', 'active', ?)`).run(staffUserId, organizationId, new Date().toISOString());
    sqlite.prepare("INSERT INTO space_members (space_id, user_id, permission) VALUES (?, ?, 'write')")
      .run(session.identity.spaceIds.shared, staffUserId);
  });

  afterEach(async () => {
    sqlite?.close();
    await app?.close();
    rmSync(directory, { recursive: true, force: true });
    for (const { name } of await indexedDB.databases()) indexedDB.deleteDatabase(name!);
  });

  function addDevice(device: RotationTestDevice) {
    const { claim, signature } = device.recipientKey;
    sqlite.prepare(`INSERT INTO devices (device_id, user_id, token_hash, name, client_type, created_at)
      VALUES (?, ?, ?, 'Staff device', 'browser', ?)`).run(device.deviceId, device.userId, randomBytes(32), new Date().toISOString());
    sqlite.prepare(`INSERT INTO vault_recipient_keys (device_id, user_id, organization_id, signing_key_id, signing_generation,
      recipient_generation, recipient_public_key, signature) VALUES (?, ?, ?, ?, 1, 1, ?, ?)`)
      .run(device.deviceId, device.userId, claim.organizationId, claim.signingKeyId, claim.recipientPublicKey, signature);
  }

  /** The rows of an accepted invitation. Whoever controls the server can write them for a key of their own. */
  function addInvited(device: RotationTestDevice) {
    addDevice(device);
    const invitationId = randomUUID(), now = new Date().toISOString(), { organizationId } = session.identity;
    sqlite.prepare(`INSERT INTO invitations (invitation_id, organization_id, user_id, code_hash, staff_protocol_version,
      expires_at, created_at) VALUES (?, ?, ?, ?, 2, ?, ?)`).run(invitationId, organizationId, device.userId, randomBytes(32), now, now);
    sqlite.prepare(`INSERT INTO staff_provisionings (invitation_id, organization_id, user_id, state, device_id, device_name,
      client_type, staff_public_key, staff_signing_public_key, provisioning_token_hash, expires_at, created_at, activated_at,
      recipient_confirmation, sender_confirmation) VALUES (?, ?, ?, 'activated', ?, 'Staff device', 'browser', ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(invitationId, organizationId, device.userId, device.deviceId, device.recipientKey.claim.recipientPublicKey,
        device.signingPublicKey, randomBytes(32), now, now, now, secret(), secret());
  }

  async function addPaired(issuer: RotationTestDevice, device: RotationTestDevice) {
    addDevice(device);
    const { transferId, issuerSigningGeneration, signature } = await pairedBy(issuer, device), now = new Date().toISOString();
    sqlite.prepare(`INSERT INTO device_pairings (pairing_id, organization_id, user_id, initiated_by_device_id, code_hash, state,
      new_device_id, new_device_signing_public_key, device_certificate_json, recipient_confirmation, sender_confirmation,
      expires_at, created_at, completed_at) VALUES (?, ?, ?, ?, ?, 'completed', ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(transferId, session.identity.organizationId, device.userId, issuer.deviceId, randomBytes(32), device.deviceId,
        device.signingPublicKey, JSON.stringify({ issuerSigningGeneration, signature }), secret(), secret(), now, now, now);
  }

  const revision = () => Number(sqlite.prepare("SELECT revision FROM spaces WHERE space_id = ?")
    .get(session.identity.spaceIds.shared)!.revision);
  const requestRotation = () => sqlite.prepare(`INSERT INTO pending_shared_key_rotations (space_id, operation_id, revision)
    VALUES (?, ?, ?)`).run(session.identity.spaceIds.shared, randomUUID(), revision());
  const pin = (device: RotationTestDevice) => pinStaffRevocationKey(session, device.deviceId,
    { userId: device.userId, role: "member", publicKey: device.signingPublicKey });

  it("rotates for the compared device and the device it approved, and signs both into the history", async () => {
    const first = await rotationDevice(session.identity.organizationId, staffUserId);
    const second = await rotationDevice(session.identity.organizationId, staffUserId);
    addInvited(first);
    await addPaired(first, second);
    await pin(first);
    requestRotation();
    const before = revision();

    await expect(commitPendingStaffKeyRotations(session, userKek, signal())).resolves.toEqual({ rotated: 1 });
    expect(revision()).toBe(before + 1);

    await ensureOwnerRevocationCheckpoint(session, signal());
    await publishStaffRevocationKeys(session, signal());
    // The local copy only takes in the last record when it reads the history back from the server.
    await expect(refreshOwnerRevocationTrust(session, signal())).resolves.toBe(false);
    const { ownerRevocationTrust } = (await readVaultSyncConfig(session))!;
    expect(Object.values(ownerRevocationTrust!.staff).map(({ deviceId }) => deviceId).sort())
      .toEqual([first.deviceId, second.deviceId].sort());
  }, 60_000);

  it("sends nothing when the server lists a device this owner never compared", async () => {
    const known = await rotationDevice(session.identity.organizationId, staffUserId);
    const added = await rotationDevice(session.identity.organizationId, staffUserId);
    addInvited(known);
    addInvited(added);
    await pin(known);
    requestRotation();
    const before = revision();

    await expect(commitPendingStaffKeyRotations(session, userKek, signal())).resolves
      .toEqual({ rotated: 0, pending: "unverified", pendingRecipientUserIds: [staffUserId] });
    expect(revision()).toBe(before);
  }, 60_000);

  function addWithoutRecipientKey() {
    const deviceId = randomUUID();
    sqlite.prepare(`INSERT INTO devices (device_id, user_id, token_hash, name, client_type, created_at)
      VALUES (?, ?, ?, 'Old laptop', 'browser', ?)`).run(deviceId, staffUserId, randomBytes(32), new Date().toISOString());
    return { deviceId, userId: staffUserId, deviceName: "Old laptop" };
  }

  it("names the devices without a recipient key and leaves out only the ones the owner chose", async () => {
    const known = await rotationDevice(session.identity.organizationId, staffUserId);
    addInvited(known);
    await pin(known);
    const unready = addWithoutRecipientKey();
    requestRotation();
    const before = revision();
    const waiting = { rotated: 0, pending: "recipients", pendingRecipientUserIds: [staffUserId] };

    await expect(commitPendingStaffKeyRotations(session, userKek, signal())).resolves
      .toEqual({ ...waiting, pendingRecipientDevices: [unready] });
    // Another device appeared after the owner looked at the list: it was never shown, so nothing moves.
    const later = addWithoutRecipientKey();
    const shown = await commitPendingStaffKeyRotations(session, userKek, signal(), [unready.deviceId]);
    expect(shown).toMatchObject(waiting);
    expect(shown.pendingRecipientDevices!.map(({ deviceId }) => deviceId).sort()).toEqual([unready.deviceId, later.deviceId].sort());
    expect(revision()).toBe(before);

    await expect(commitPendingStaffKeyRotations(session, userKek, signal(), [unready.deviceId, later.deviceId])).resolves
      .toEqual({ rotated: 1 });
    expect(revision()).toBe(before + 1);
    const excluded = sqlite.prepare("SELECT device_id FROM vault_rotation_exclusions WHERE space_id = ?").all(session.identity.spaceIds.shared);
    expect(excluded.map(row => row.device_id).sort()).toEqual([unready.deviceId, later.deviceId].sort());
    const delivered = sqlite.prepare("SELECT device_id FROM staff_key_rotation_deliveries").all().map(row => row.device_id);
    expect(delivered).toContain(known.deviceId);
    expect(delivered).not.toContain(unready.deviceId);

    // The signed record names the exclusions, and the history still verifies on this device.
    await ensureOwnerRevocationCheckpoint(session, signal());
    await expect(refreshOwnerRevocationTrust(session, signal())).resolves.toBe(false);
  }, 60_000);

  it("still delivers to a device that registered its key after the owner chose to leave it out", async () => {
    const known = await rotationDevice(session.identity.organizationId, staffUserId);
    addInvited(known);
    await pin(known);
    requestRotation();
    await expect(commitPendingStaffKeyRotations(session, userKek, signal(), [known.deviceId])).resolves.toEqual({ rotated: 1 });
    const delivered = sqlite.prepare("SELECT device_id FROM staff_key_rotation_deliveries").all().map(row => row.device_id);
    expect(delivered).toContain(known.deviceId);
  }, 60_000);
});
