import "fake-indexeddb/auto";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { VaultSignerHolder } from "../../src/core/deviceIdentity.ts";
import { prepareDeviceSigner } from "../../src/core/deviceSigningKey.ts";
import { generateKeyFile } from "../../src/core/index.ts";
import { planEntrySave } from "../../src/features/vault/entryDraft.ts";
import { indexedDbDeviceLocalStore } from "../../src/storage/deviceLocalStore.ts";
import { indexedDbEncryptedVaultStore } from "../../src/storage/encryptedVaultStore.ts";
import { createLocalVault, saveLocalEntry } from "../../src/storage/vaultPersistence.ts";
import { createOwnerSigningCandidate, parseOwnerRotationSigner, projectOwnerSigningKey } from "../../src/sync/bootstrapPackage.ts";
import { activateStaffProvisioning, approveStaffProvisioning, claimStaffProvisioning, clearStaffProvisioningSecrets,
  createStaffClaimAttempt, finalizeStaffProvisioning, prepareOwnerStaffProvisioning, receiveStaffProvisioning,
  returnStaffWrappedProvisioning, startStaffProvisioning } from "../../src/sync/staffProvisioning.ts";
import { registerVaultRecipientKey } from "../../src/sync/vaultRecipientKeyRegistration.ts";
import { configureVaultSync, ensureOwnerRevocationCheckpoint, readVaultSyncConfig } from "../../src/sync/vaultSync.ts";
import { buildServer } from "../src/app.js";

let directory: string;
let app: Awaited<ReturnType<typeof buildServer>>;

async function clearBrowserStorage() {
  for (const { name } of await indexedDB.databases()) {
    await new Promise<void>((resolve, reject) => {
      const erased = indexedDB.deleteDatabase(name!);
      erased.onsuccess = () => resolve();
      erased.onerror = () => reject(erased.error);
    });
  }
}

/** Takes one invited member through a real server up to the point where only their own device has to finish. */
async function finalizedInvitation({ sharedNotes = "", maxEnvelopeBytes = 64 * 1024 } = {}) {
  const ownerPassphrase = randomUUID(), ownerKeyFile = await generateKeyFile();
  let session = await createLocalVault(ownerPassphrase, ownerKeyFile);
  if (sharedNotes) {
    const plan = planEntrySave([], { kind: "note", title: "Notes", url: "", username: "", password: "", parentId: null, space: "shared",
      tags: "", description: sharedNotes, environment: "other", ownerLabel: "", favorite: false }, "shared");
    if (plan.status !== "ready") throw new Error(plan.status);
    session = await saveLocalEntry(plan.entries, session, plan.saved);
  }
  const { organizationId, userId } = session.identity;
  const deviceId = randomUUID(), token = randomBytes(32).toString("base64url"), signal = AbortSignal.timeout(50_000);
  const prepared = await prepareDeviceSigner(new VaultSignerHolder(), indexedDbDeviceLocalStore, session.personal.dek, deviceId);
  const metadata = (await indexedDbEncryptedVaultStore.getMetadata())!;
  app = await buildServer({
    port: 0, host: "127.0.0.1", databasePath: join(directory, "vault.sqlite"), allowedOrigins: ["http://127.0.0.1"],
    revisionRetention: 3, maxEnvelopeBytes, trustProxy: false,
    bootstrap: { organizationId, organizationName: "Deadline test", ownerUserId: userId, ownerEmail: "owner@example.com",
      ownerDisplayName: "Owner", ownerDeviceId: deviceId, ownerDeviceName: "Owner device", ownerDeviceToken: token,
      encryptedManagementKey: metadata.wrappedManagementKey!, ownerSigningKey: projectOwnerSigningKey(prepared) },
  });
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
  const passphrase = randomUUID(), keyFile = await generateKeyFile();
  const awaiting = await returnStaffWrappedProvisioning(await receiveStaffProvisioning(pending), passphrase, keyFile, true);
  await finalizeStaffProvisioning(session, active.invitation.invitationId);
  await clearBrowserStorage();
  return { awaiting, passphrase, keyFile };
}

beforeEach(() => { directory = mkdtempSync(join(tmpdir(), "key-vault-staff-deadline-")); });
afterEach(async () => {
  await app?.close();
  rmSync(directory, { recursive: true, force: true });
  await clearBrowserStorage();
});

it("finishes a member's setup when the invitation expires after the vault was saved", async () => {
  const { awaiting, passphrase, keyFile } = await finalizedInvitation();
  const activating = activateStaffProvisioning(awaiting, passphrase, keyFile);
  activating.catch(() => undefined);
  while (!await indexedDbEncryptedVaultStore.getMetadata()) await new Promise(resolve => setImmediate(resolve));
  // What the clock and the invitation screen do at the deadline.
  awaiting.pending.transcript.expiresAt = Date.now() - 1;
  clearStaffProvisioningSecrets(awaiting.pending);
  const { session } = await activating;
  expect(session.identity.userId).toBe(awaiting.identity.userId);
  expect((await readVaultSyncConfig(session))?.deviceToken).toMatch(/^[A-Za-z0-9_-]{43}$/u);
  expect(await indexedDbDeviceLocalStore.listSigningKeys()).toHaveLength(1);
}, 60_000);

it("saves nothing when the invitation has already expired", async () => {
  const { awaiting, passphrase, keyFile } = await finalizedInvitation();
  awaiting.pending.transcript.expiresAt = Date.now() - 1;
  await expect(activateStaffProvisioning(awaiting, passphrase, keyFile)).rejects.toThrow("招待の有効期限");
  expect(await indexedDbEncryptedVaultStore.getMetadata()).toBeUndefined();
  expect(await indexedDbDeviceLocalStore.listSigningKeys()).toHaveLength(0);
}, 60_000);

it("lets a member join when the shared vault is larger than a request without a key may be", async () => {
  const sharedNotes = randomBytes(150_000).toString("hex");
  const { awaiting, passphrase, keyFile } = await finalizedInvitation({ sharedNotes, maxEnvelopeBytes: 1024 * 1024 });
  expect(JSON.stringify(awaiting.sharedEnvelope).length).toBeGreaterThan(300_000);
  const { entries } = await activateStaffProvisioning(awaiting, passphrase, keyFile);
  expect(entries.find(({ title }) => title === "Notes")?.description).toBe(sharedNotes);
}, 60_000);

it("refuses a wrapped vault without the member's token before reading it", async () => {
  const { awaiting } = await finalizedInvitation();
  const url = `/api/v1/staff-provisioning/${awaiting.pending.invitation.invitationId}/wrapped`;
  const payload = { filler: "A".repeat(1024 * 1024) };
  for (const headers of [{}, { authorization: `Provisioning ${randomBytes(32).toString("base64url")}` }]) {
    const refused = await app.inject({ method: "POST", url, headers, payload });
    expect(refused.statusCode, refused.body).toBe(404);
  }
}, 60_000);
