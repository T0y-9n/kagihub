import { ASYMMETRIC_MATCHERS_OBJECT, JestAsymmetricMatchers, JestChaiExpect } from "@vitest/expect";
import * as chai from "chai";
import { decryptVaultEnvelope, deriveUserKekFromMetadata, encryptVaultDocument, generateSpaceDek,
  wrapOrganizationManagementKey, wrapSpaceKey } from "../../src/core/crypto.ts";
import { toBase64Url } from "../../src/core/encoding.ts";
import { VaultSignerHolder } from "../../src/core/deviceIdentity.ts";
import { prepareDeviceSigner } from "../../src/core/deviceSigningKey.ts";
import { generateKeyFile, readKeyFileSecret } from "../../src/core/key-file.ts";
import { managementRewrapContext, withRecipientProof, withRewrapTag } from "../../src/core/rewrapTag.ts";
import { verifySyncRevision, withSyncRevision } from "../../src/core/syncRevision.ts";
import type { KdfParameters, VaultDocument } from "../../src/core/types.ts";
import { indexedDbDeviceLocalStore } from "../../src/storage/deviceLocalStore.ts";
import { indexedDbEncryptedVaultStore } from "../../src/storage/encryptedVaultStore.ts";
import type { VaultSession } from "../../src/storage/vaultPersistence.ts";
import { HttpEncryptedSyncTransport } from "../../src/sync/syncClient.ts";
import { registerVaultRecipientKey } from "../../src/sync/vaultRecipientKeyRegistration.ts";
import { activateStaffProvisioning, approveStaffProvisioning, claimStaffProvisioning, createStaffClaimAttempt, finalizeStaffProvisioning,
  prepareOwnerStaffProvisioning, receiveStaffProvisioning, returnStaffWrappedProvisioning,
  startStaffProvisioning } from "../../src/sync/staffProvisioning.ts";
import { configureVaultSync, readVaultSyncConfig, storePairedVaultSyncConfig, submitUnlockKeyChange,
  synchronizeBeforeUnlockKeyChange, synchronizeVault } from "../../src/sync/vaultSync.ts";

chai.use(JestChaiExpect);
chai.use(JestAsymmetricMatchers);
const expect = Object.assign(chai.expect, Reflect.get(globalThis, ASYMMETRIC_MATCHERS_OBJECT));

async function fixtureCommand(operation: string, value: string): Promise<unknown> {
  const response = await fetch("/__kv_sync_fixture", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ operation, value }),
  });
  if (!response.ok) throw new Error(`Sync fixture command failed (${response.status})`);
  return response.json();
}

function eraseTrialDatabase(name: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(name);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error("The trial database still has an open connection"));
  });
}

const TOKEN = "integration-owner-token-longer-than-thirty-two-characters";
const ORGANIZATION_ID = "00000000-0000-4000-8000-000000000001";
const OWNER_ID = "00000000-0000-4000-8000-000000000002";

export async function pinsFirstRevisions(address: string) {
  const transport = new HttpEncryptedSyncTransport(address);
  const timestamp = new Date().toISOString();
  const kdf: KdfParameters = {
    name: "argon2id", salt: toBase64Url(new Uint8Array(16).fill(1)),
    userKekSalt: toBase64Url(new Uint8Array(32).fill(2)), memoryKiB: 65536, iterations: 3, parallelism: 1,
  };
  const spaceIds = { shared: crypto.randomUUID(), personal: crypto.randomUUID() };
  const personalDek = generateSpaceDek();
  const seed = async (kind: keyof typeof spaceIds) => {
    const spaceId = spaceIds[kind];
    const dek = kind === "personal" ? personalDek : generateSpaceDek();
    const document: VaultDocument = {
      schemaVersion: 1, vaultId: spaceId, spaceId, name: kind,
      createdAt: timestamp, updatedAt: timestamp, entries: [], tombstones: [], changes: [],
    };
    const wrap = await wrapSpaceKey(dek, generateSpaceDek(), "user", OWNER_ID, spaceId);
    const ownWrap = kind === "shared"
      ? await withRecipientProof(personalDek, { organizationId: ORGANIZATION_ID, spaceId, vaultId: spaceId }, wrap)
      : wrap;
    const envelope = await encryptVaultDocument(document, dek, [ownWrap], kdf);
    const revision = await transport.create(kind, spaceId, TOKEN, envelope);
    return { revision, dek, envelope };
  };
  const session: VaultSession = {
    identity: { organizationId: ORGANIZATION_ID, userId: OWNER_ID, ownerUserId: OWNER_ID, role: "owner", spaceIds },
    shared: await seed("shared"), personal: await seed("personal"),
  };
  await indexedDbEncryptedVaultStore.replaceAll(
    [session.shared, session.personal].map(({ envelope, revision }) =>
      ({ spaceId: envelope.spaceId, envelope, revision, savedAt: timestamp })),
    { id: "organization", ...session.identity, savedAt: timestamp },
  );
  await configureVaultSync(address, TOKEN, session);
  const initial = await readVaultSyncConfig(session);
  expect(initial?.initialTrust?.shared).toMatchObject({ revision: 1, payloadHash: session.shared.envelope.payloadHash });
  expect(await synchronizeVault(session)).toMatchObject({ state: "synced" });
  expect(await transport.head(spaceIds.shared, TOKEN), "Shared revision immediately after initial sync").toBe(1);

  const { dek, envelope } = session.shared;
  const document = { ...await decryptVaultEnvelope(envelope, dek), name: "Edited while offline" };
  const edited = await encryptVaultDocument(document, dek, envelope.wrappedKeys, kdf);
  const shared = { ...session.shared, revision: 2, envelope: edited };
  await indexedDbEncryptedVaultStore.put({ spaceId: spaceIds.shared, revision: 2, envelope: edited, savedAt: timestamp });
  await fixtureCommand("arm", "loseNextSpaceReply");
  const updated = await synchronizeVault({ ...session, shared });
  expect(await fixtureCommand("armed", "loseNextSpaceReply")).toBe(false);
  expect(updated.state).toBe("synced");
  const committed = await transport.pull(spaceIds.shared, TOKEN);
  expect(committed).toMatchObject({ revision: 2, envelope: { formatVersion: 2 } });
  expect(await verifySyncRevision(dek, updated.session.shared.envelope, 2)).toBe(true);
  await expect(decryptVaultEnvelope(updated.session.shared.envelope, dek)).resolves.toEqual(document);
  expect(await transport.pull(spaceIds.personal, TOKEN)).toMatchObject({ revision: 1, envelope: { formatVersion: 1 } });
  expect((await readVaultSyncConfig(updated.session))?.initialTrust).toEqual(initial?.initialTrust);
  await synchronizeBeforeUnlockKeyChange(updated.session);
  expect(await transport.pull(spaceIds.personal, TOKEN)).toMatchObject({ revision: 2, envelope: { formatVersion: 2 } });
  expect(await transport.head(spaceIds.shared, TOKEN)).toBe(2);
}

export async function recoversStaffEnvelopes(address: string) {
  const transport = new HttpEncryptedSyncTransport(address);
  const timestamp = new Date().toISOString();
  const kdf: KdfParameters = {
    name: "argon2id", salt: toBase64Url(new Uint8Array(16).fill(1)),
    userKekSalt: toBase64Url(new Uint8Array(32).fill(2)), memoryKiB: 65536, iterations: 3, parallelism: 1,
  };
  const passphrase = crypto.randomUUID();
  const keyFile = await generateKeyFile();
  const ownerKek = await deriveUserKekFromMetadata(passphrase, await readKeyFileSecret(keyFile), kdf);
  const managementKey = generateSpaceDek();
  const spaceIds = { shared: crypto.randomUUID(), personal: crypto.randomUUID() };
  const createSpace = async (kind: keyof typeof spaceIds) => {
    const spaceId = spaceIds[kind];
    const dek = generateSpaceDek();
    const document: VaultDocument = {
      schemaVersion: 1, vaultId: spaceId, spaceId, name: kind,
      createdAt: timestamp, updatedAt: timestamp, entries: [], tombstones: [], changes: [], settings: {},
    };
    const wraps = await Promise.all([
      wrapSpaceKey(dek, ownerKek, "user", OWNER_ID, spaceId),
      wrapSpaceKey(dek, managementKey, "organization-management", ORGANIZATION_ID, spaceId),
    ]);
    const envelope = await encryptVaultDocument(document, dek, wraps, kdf);
    const revision = await transport.create(kind, spaceId, TOKEN, envelope);
    return { revision, dek, envelope };
  };
  const session: VaultSession = {
    identity: { organizationId: ORGANIZATION_ID, userId: OWNER_ID, ownerUserId: OWNER_ID, role: "owner", spaceIds },
    shared: await createSpace("shared"), personal: await createSpace("personal"),
  };
  const wrappedManagementKey = await wrapOrganizationManagementKey(managementKey, ownerKek, OWNER_ID, ORGANIZATION_ID);
  await indexedDbEncryptedVaultStore.replaceAll(
    [session.shared, session.personal].map(({ envelope, revision }) =>
      ({ spaceId: envelope.spaceId, envelope, revision, savedAt: timestamp })),
    { id: "organization", ...session.identity, wrappedManagementKey, savedAt: timestamp },
  );
  await storePairedVaultSyncConfig(address, TOKEN, session);
  const invitation = await startStaffProvisioning(session, { email: "staff@example.test", displayName: "Staff" });
  const pending = await claimStaffProvisioning(invitation.invitation, invitation.inviteSecret.slice(),
    { deviceName: "Staff browser", clientType: "browser" }, await createStaffClaimAttempt());
  const prepared = await prepareOwnerStaffProvisioning(session, invitation);
  expect(prepared.confirmationCode).toBe(pending.confirmationCode);
  await approveStaffProvisioning(prepared, session, invitation, true, passphrase, keyFile);
  expect(await transport.pull(spaceIds.shared, TOKEN)).toMatchObject({ revision: 2, envelope: { formatVersion: 2 } });
  expect(await transport.pull(spaceIds.personal, TOKEN)).toMatchObject({ revision: 1, envelope: { formatVersion: 1 } });
  const received = await receiveStaffProvisioning(pending);
  const staffPassphrase = crypto.randomUUID();
  const staffKeyFile = await generateKeyFile();
  await fixtureCommand("arm", "loseStaffWrapReply");
  await expect(returnStaffWrappedProvisioning(received, staffPassphrase, staffKeyFile, true)).rejects.toMatchObject({ status: 503 });
  const awaiting = await returnStaffWrappedProvisioning(received, staffPassphrase, staffKeyFile, true);
  await finalizeStaffProvisioning(session, invitation.invitationId);
  expect((await transport.pull(spaceIds.shared, pending.provisioningToken)).envelope).toEqual(awaiting.sharedEnvelope);
  expect((await transport.pull(awaiting.personalSpaceId, pending.provisioningToken)).envelope).toEqual(awaiting.personalEnvelope);
  await eraseTrialDatabase("key-vault-encrypted");
  await eraseTrialDatabase("key-vault-device-local-v1");
  const activated = await activateStaffProvisioning(awaiting, staffPassphrase, staffKeyFile);
  expect(activated.session.shared.envelope).toEqual(awaiting.sharedEnvelope);
  expect(activated.session.personal.envelope).toEqual(awaiting.personalEnvelope);
  const holder = new VaultSignerHolder();
  try {
    const signing = await prepareDeviceSigner(holder, indexedDbDeviceLocalStore, activated.session.personal.dek, pending.deviceId);
    const current = () => fixtureCommand("recipient", pending.deviceId);
    await expect(registerVaultRecipientKey(activated.session, signing, AbortSignal.abort()))
      .rejects.toMatchObject({ name: "AbortError" });
    expect(await current()).toBe(null);
    const { signal } = new AbortController();
    await registerVaultRecipientKey(activated.session, signing, signal);
    const first = await current();
    expect(first).toMatchObject({ recipient_generation: 1 });
    await registerVaultRecipientKey(activated.session, signing, signal);
    expect(await current()).toEqual(first);
  } finally {
    holder.clear();
  }
}

export async function validatesSignedRevisions(address: string) {
  const transport = new HttpEncryptedSyncTransport(address);
  const spaceId = "00000000-0000-4000-8000-000000000101";
  const timestamp = "2026-12-01T00:00:00Z";
  const document: VaultDocument = {
    schemaVersion: 1, vaultId: spaceId, spaceId, name: "First",
    createdAt: timestamp, updatedAt: timestamp, entries: [], tombstones: [], changes: [], settings: {},
  };
  const dek = generateSpaceDek();
  const personalDek = generateSpaceDek();
  const wrapped = await wrapSpaceKey(dek, generateSpaceDek(), "user", OWNER_ID, spaceId);
  const wrap = await withRecipientProof(personalDek, { organizationId: ORGANIZATION_ID, spaceId, vaultId: spaceId }, wrapped);
  const kdf: KdfParameters = {
    name: "argon2id", salt: toBase64Url(new Uint8Array(16).fill(1)),
    userKekSalt: toBase64Url(new Uint8Array(32).fill(2)), memoryKiB: 65536, iterations: 3, parallelism: 1,
  };
  const initial = await encryptVaultDocument(document, dek, [wrap], kdf, 2);
  await expect(transport.create("shared", spaceId, TOKEN, initial)).rejects.toMatchObject({ status: 400 });
  const first = await withSyncRevision(dek, initial, 1);
  expect(await transport.create("shared", spaceId, TOKEN, first)).toBe(1);

  const updated = await encryptVaultDocument({ ...document, name: "Second" }, dek, [wrap], kdf, 2);
  await expect(transport.push(spaceId, TOKEN, 1, await withSyncRevision(dek, updated, 3)))
    .rejects.toMatchObject({ status: 400 });
  const signed = await withSyncRevision(dek, updated, 2);
  expect(await transport.push(spaceId, TOKEN, 1, signed)).toBe(2);
  const legacyUpdate = await encryptVaultDocument({ ...document, name: "Legacy edit" }, dek, [wrap], kdf);
  await expect(transport.push(spaceId, TOKEN, 2, legacyUpdate))
    .rejects.toMatchObject({ status: 426 });
  const remote = await transport.pull(spaceId, TOKEN);
  expect(remote.revision).toBe(2);
  expect(remote.envelope).toEqual(signed);
  expect(await verifySyncRevision(dek, signed, remote.revision)).toBe(true);

  const personalId = "00000000-0000-4000-8000-000000000102";
  const personalWrap = await wrapSpaceKey(personalDek, generateSpaceDek(), "user", OWNER_ID, personalId);
  const personal = await encryptVaultDocument(
    { ...document, vaultId: personalId, spaceId: personalId }, personalDek, [personalWrap], kdf,
  );
  expect(await transport.create("personal", personalId, TOKEN, personal)).toBe(1);
  const session: VaultSession = {
    identity: {
      organizationId: ORGANIZATION_ID, userId: OWNER_ID, ownerUserId: OWNER_ID, role: "owner",
      spaceIds: { shared: spaceId, personal: personalId },
    },
    shared: { revision: 1, dek, envelope: first },
    personal: { revision: 1, dek: personalDek, envelope: personal },
  };
  await indexedDbEncryptedVaultStore.replaceAll(
    [{ spaceId, revision: 1, envelope: first, savedAt: timestamp },
      { spaceId: personalId, revision: 1, envelope: personal, savedAt: timestamp }],
    { id: "organization", ...session.identity, savedAt: timestamp },
  );
  await storePairedVaultSyncConfig(address, TOKEN, session);

  const result = await synchronizeVault(session);
  expect(result.state).toBe("synced");
  expect((await indexedDbEncryptedVaultStore.get(spaceId))?.envelope).toEqual(signed);
  expect((await readVaultSyncConfig(result.session))?.spaces.shared).toMatchObject({
    remoteRevision: 2, baseEnvelope: signed,
  });
  expect((await synchronizeVault(result.session)).state).toBe("synced");
  expect(await transport.head(spaceId, TOKEN)).toBe(2);

  const localDocument = { ...document, name: "Local edit" };
  const localEnvelope = await encryptVaultDocument(localDocument, dek, [wrap], kdf);
  const localState = { revision: result.session.shared.revision + 1, dek, envelope: localEnvelope };
  await indexedDbEncryptedVaultStore.put({
    spaceId, revision: localState.revision, envelope: localEnvelope, savedAt: timestamp,
  });
  const outgoing = await synchronizeVault({ ...result.session, shared: localState });
  expect(outgoing.state).toBe("synced");
  expect(await transport.head(spaceId, TOKEN)).toBe(3);
  const committed = outgoing.session.shared.envelope;
  expect((await transport.pull(spaceId, TOKEN)).envelope).toEqual(committed);
  expect(await verifySyncRevision(dek, committed, 3)).toBe(true);
  await expect(decryptVaultEnvelope(committed, dek)).resolves.toEqual(localDocument);

  const newKek = generateSpaceDek();
  const newKdf = { ...kdf, salt: toBase64Url(new Uint8Array(16).fill(3)) };
  const rewrap = async (key: Uint8Array, id: string) => ({
    ...await wrapSpaceKey(key, newKek, "user", OWNER_ID, id), generation: 1, kdf: newKdf,
  });
  const context = { vaultId: spaceId, spaceId };
  const taggedSharedWrap = await withRewrapTag(dek, context, await rewrap(dek, spaceId));
  const sharedWrap = await withRecipientProof(personalDek, { organizationId: ORGANIZATION_ID, ...context }, taggedSharedWrap);
  const changedPersonalWrap = await withRewrapTag(personalDek, { vaultId: personalId, spaceId: personalId },
    await rewrap(personalDek, personalId));
  const managementWrap = await withRewrapTag(personalDek, managementRewrapContext(ORGANIZATION_ID),
    await rewrap(generateSpaceDek(), ORGANIZATION_ID));
  await fixtureCommand("arm", "loseNextUnlockReply");
  await submitUnlockKeyChange(outgoing.session, {
    shared: sharedWrap, personal: changedPersonalWrap, management: managementWrap,
  }, { shared: 0, personal: 0, management: 0 });
  expect(await fixtureCommand("armed", "loseNextUnlockReply")).toBe(false);
  const rewrapped = await transport.pull(spaceId, TOKEN);
  expect(rewrapped.revision).toBe(4);
  expect(rewrapped.envelope).toMatchObject({ wrappedKeys: [sharedWrap], payload: committed.payload });
  expect(await verifySyncRevision(dek, rewrapped.envelope as typeof committed, 4)).toBe(true);
}

export async function preservesLocalKdf(address: string) {
  const transport = new HttpEncryptedSyncTransport(address);
  const sharedId = "00000000-0000-4000-8000-000000000101";
  const personalId = "00000000-0000-4000-8000-000000000102";
  const timestamp = "2026-12-01T00:00:00Z";
  const sharedDocument: VaultDocument = {
    schemaVersion: 1, vaultId: sharedId, spaceId: sharedId, name: "Local document",
    createdAt: timestamp, updatedAt: timestamp, entries: [], tombstones: [], changes: [], settings: {},
  };
  const localKdf: KdfParameters = {
    name: "argon2id", salt: toBase64Url(new Uint8Array(16).fill(1)),
    userKekSalt: toBase64Url(new Uint8Array(32).fill(2)), memoryKiB: 65536, iterations: 3, parallelism: 1,
  };
  const localDek = generateSpaceDek();
  const localWrap = await wrapSpaceKey(localDek, generateSpaceDek(), "user", OWNER_ID, sharedId);
  const localEnvelope = await encryptVaultDocument(sharedDocument, localDek, [localWrap], localKdf);
  const personalDek = generateSpaceDek();
  const personalEnvelope = await encryptVaultDocument(
    { ...sharedDocument, vaultId: personalId, spaceId: personalId }, personalDek, [], localKdf,
  );
  // Use the same wrap to isolate the KDF check from recipient-proof verification.
  const remoteKdf = { ...localKdf, salt: toBase64Url(new Uint8Array(16).fill(3)) };
  const remoteEnvelope = await encryptVaultDocument(
    { ...sharedDocument, name: "Separate test document" }, localDek, [localWrap], remoteKdf,
  );
  expect(await transport.create("shared", sharedId, TOKEN, remoteEnvelope)).toBe(1);

  const localSession: VaultSession = {
    identity: {
      organizationId: ORGANIZATION_ID, userId: OWNER_ID, ownerUserId: OWNER_ID, role: "owner",
      spaceIds: { shared: sharedId, personal: personalId },
    },
    shared: { revision: 1, dek: localDek, envelope: localEnvelope },
    personal: { revision: 1, dek: personalDek, envelope: personalEnvelope },
  };

  const localRecord = { spaceId: sharedId, revision: 1, envelope: localEnvelope, savedAt: timestamp };
  await indexedDbEncryptedVaultStore.replaceAll(
    [localRecord, { spaceId: personalId, revision: 1, envelope: personalEnvelope, savedAt: timestamp }],
    { id: "organization", ...localSession.identity, savedAt: timestamp },
  );
  await expect(configureVaultSync(address, TOKEN, localSession)).rejects.toThrow("鍵導出設定が一致しません");
  expect(localSession.shared.envelope).toEqual(localEnvelope);
  await expect(decryptVaultEnvelope(localSession.shared.envelope, localDek)).resolves.toEqual(sharedDocument);
  expect((await transport.pull(sharedId, TOKEN)).payloadHash).toBe(remoteEnvelope.payloadHash);

  const nextRemoteEnvelope = await encryptVaultDocument(
    { ...sharedDocument, name: "Separate test document updated" }, localDek, [localWrap], remoteKdf,
  );
  expect(await transport.push(sharedId, TOKEN, 1, nextRemoteEnvelope)).toBe(2);

  await storePairedVaultSyncConfig(address, TOKEN, localSession);
  const checkpoint = await indexedDbEncryptedVaultStore.getMetadata();

  const result = await synchronizeVault(localSession);

  expect(result).toMatchObject({ state: "error", label: expect.stringContaining("鍵導出設定が一致しません") });
  const stored = await indexedDbEncryptedVaultStore.get(sharedId);
  expect(stored).toEqual(localRecord);
  expect(await indexedDbEncryptedVaultStore.getMetadata()).toEqual(checkpoint);
  expect((await readVaultSyncConfig(localSession))?.spaces.shared.remoteRevision).toBe(1);
  await expect(decryptVaultEnvelope(stored!.envelope, localDek)).resolves.toEqual(sharedDocument);
  expect(await transport.head(sharedId, TOKEN)).toBe(2);
}
