import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createECDH, createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { SERVER_CAPABILITIES, buildServer, commitOrganizationKeyRotation, commitOwnerSpaceRotation } from "../src/app.js";
import { VaultDatabase } from "../src/database.js";
import type { ServerConfig } from "../src/config.js";
import { ownerRotationApprovalBytes } from "../src/vault-rotation-proof.js";
import { recoveryApprovalBytes } from "../../src/core/staffDeviceRecovery.js";
import { canonicalJson } from "../../src/core/syncRevision.js";
import { vaultRotationRecordBytes, type VaultRotationRecord } from "../../src/core/vaultRotationRecord.js";

const OWNER_TOKEN = "CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo";
const OWNER_ID = "00000000-0000-4000-8000-000000000002";
const OWNER_DEVICE_ID = "00000000-0000-4000-8000-000000000003";
const ORGANIZATION_ID = "00000000-0000-4000-8000-000000000001";

function envelope(spaceId: string, marker = "one") {
  return {
    format: "key-vault-envelope",
    formatVersion: 1,
    vaultId: spaceId,
    spaceId,
    kdf: { name: "argon2id", salt: "c2FsdA", memoryKiB: 65536, iterations: 3, parallelism: 1 },
    wrappedKeys: [{
      recipientType: "user",
      recipientId: OWNER_ID,
      algorithm: "AES-GCM",
      iv: "aXYxMjM0NTY3ODkw",
      ciphertext: Buffer.from("wrapped-key-ciphertext").toString("base64url"),
    }, {
      recipientType: "organization-management",
      recipientId: ORGANIZATION_ID,
      algorithm: "AES-GCM",
      iv: "aXYxMjM0NTY3ODkw",
      ciphertext: Buffer.alloc(48, 6).toString("base64url"),
    }],
    payload: {
      algorithm: "AES-GCM",
      iv: "aXYxMjM0NTY3ODkw",
      ciphertext: Buffer.from(`encrypted-payload-and-auth-tag-${marker}`).toString("base64url"),
    },
    payloadHash: createHash("sha256").update(`encrypted-payload-and-auth-tag-${marker}`).digest("base64url"),
  };
}

it("binds the initial Owner key and commits personal and shared rotations atomically", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const signingKeyId = randomUUID();
  const wrappedManagementKey = { ...envelope(randomUUID()).wrappedKeys[0], ciphertext: randomBytes(48).toString("base64url") };
  const directory = mkdtempSync(join(tmpdir(), "key-vault-rotation-"));
  const config: ServerConfig = {
    port: 8787, host: "127.0.0.1", databasePath: join(directory, "vault.sqlite"), allowedOrigins: ["https://vault.example.test"],
    revisionRetention: 2, maxEnvelopeBytes: 64 * 1024, trustProxy: false,
    bootstrap: {
      organizationId: ORGANIZATION_ID, organizationName: "Test organization", ownerUserId: OWNER_ID,
      ownerEmail: "owner@example.test", ownerDisplayName: "Owner", ownerDeviceId: OWNER_DEVICE_ID,
      ownerDeviceName: "Owner device", ownerDeviceToken: OWNER_TOKEN, encryptedManagementKey: wrappedManagementKey,
      ownerSigningKey: { signingKeyId, publicKey: publicKey.export({ type: "spki", format: "der" }).subarray(12).toString("base64url"), generation: 1 },
    },
  };
  const app = await buildServer(config);
  const db = new VaultDatabase(config);
  try {
    const recipient = createECDH("prime256v1");
    recipient.generateKeys();
    const recipientPublicKey = recipient.getPublicKey("base64url");
    const register = (keyId: string, signer = privateKey) => {
      const claim = { organizationId: ORGANIZATION_ID, userId: OWNER_ID, deviceId: OWNER_DEVICE_ID,
        signingKeyId: keyId, signingGeneration: 1, recipientGeneration: 1, recipientPublicKey };
      const proof = JSON.stringify(["key-vault/vault-recipient-key/v1", ORGANIZATION_ID, OWNER_ID, OWNER_DEVICE_ID,
        keyId, 1, 1, recipientPublicKey]);
      return app.inject({ method: "PUT", url: `/api/v1/devices/${OWNER_DEVICE_ID}/vault-recipient-key`,
        headers: { authorization: `Bearer ${OWNER_TOKEN}` },
        payload: { claim, signature: sign(null, Buffer.from(proof), signer).toString("base64url") } });
    };
    expect((await register(randomUUID())).statusCode).toBe(400);
    expect((await register(signingKeyId, generateKeyPairSync("ed25519").privateKey)).statusCode).toBe(400);
    const sharedId = randomUUID();
    const personalId = randomUUID();
    const headers = { authorization: `Bearer ${OWNER_TOKEN}` };
    for (const [kind, spaceId] of [["shared", sharedId], ["personal", personalId]] as const) {
      const created = await app.inject({ method: "POST", url: "/api/v1/spaces", headers,
        payload: { id: spaceId, kind, envelope: envelope(spaceId) } });
      expect(created.statusCode, created.body).toBe(201);
    }
    const recipients = () => app.inject({ method: "GET", url: "/api/v1/unlock-key/recipients", headers,
      query: { shared: sharedId, personal: personalId } });
    const waiting = await recipients();
    expect(waiting.statusCode).toBe(200);
    expect(waiting.json()).toMatchObject({
      shared: { spaceId: sharedId, devices: [{ deviceId: OWNER_DEVICE_ID, recipientKey: null }] },
      personal: { spaceId: personalId, devices: [{ deviceId: OWNER_DEVICE_ID, recipientKey: null }] },
    });
    expect((await register(signingKeyId)).statusCode).toBe(200);
    expect((await register(signingKeyId)).statusCode).toBe(200);
    const ready = await recipients();
    expect(ready.statusCode).toBe(200);
    const expectedDevice = { deviceId: OWNER_DEVICE_ID, userId: OWNER_ID, recipientKey: {
      claim: { organizationId: ORGANIZATION_ID, userId: OWNER_ID, deviceId: OWNER_DEVICE_ID,
        signingKeyId, signingGeneration: 1, recipientGeneration: 1, recipientPublicKey },
      signingPublicKey: publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url"),
      signature: expect.any(String),
    } };
    expect(ready.json()).toMatchObject({
      shared: { spaceId: sharedId, revision: 1, devices: [expectedDevice] },
      personal: { spaceId: personalId, revision: 1, devices: [expectedDevice] },
    });
    const owner = { organizationId: ORGANIZATION_ID, userId: OWNER_ID, deviceId: OWNER_DEVICE_ID,
      role: "owner", status: "active", scope: "full" } as const;
    const unavailableUser = randomUUID();
    const unavailableDevice = randomUUID();
    const now = new Date().toISOString();
    db.db.prepare(`INSERT INTO users (user_id, organization_id, email, display_name, role, status, created_at)
      VALUES (?, ?, 'waiting@example.test', 'Waiting', 'member', 'active', ?)`).run(unavailableUser, ORGANIZATION_ID, now);
    db.db.prepare(`INSERT INTO devices (device_id, user_id, token_hash, name, scope, client_type, created_at)
      VALUES (?, ?, ?, 'Waiting device', 'full', 'browser', ?)`)
      .run(unavailableDevice, unavailableUser, randomBytes(32), now);
    const grant = () => db.db.prepare(`INSERT INTO space_members (space_id, user_id, permission)
      VALUES (?, ?, 'read')`).run(sharedId, unavailableUser);
    grant();
    const initial = db.db.prepare("SELECT revision, envelope_json FROM spaces ORDER BY space_id").all();
    const snapshot = (await recipients()).json();
    const ephemeral = createECDH("prime256v1").generateKeys().toString("base64url");
    const delivery = { deviceId: OWNER_DEVICE_ID, recipientGeneration: 1, senderPublicKey: ephemeral,
      salt: randomBytes(32).toString("base64url"), iv: randomBytes(12).toString("base64url"),
      ciphertext: randomBytes(48).toString("base64url") };
    const candidate = (kind: "shared" | "personal", spaceId: string) => ({
      ...snapshot[kind], excludedDeviceIds: [] as string[], deliveries: [{ ...delivery }],
      envelope: { ...envelope(spaceId, "rotation"),
        wrappedKeys: envelope(spaceId).wrappedKeys.map(key => ({ ...key, ciphertext: randomBytes(48).toString("base64url") })),
        formatVersion: 2,
        syncRevision: { revision: 2, mac: Buffer.alloc(32, 9).toString("base64url") } },
    });
    const rotation = { shared: candidate("shared", sharedId), personal: candidate("personal", personalId) };
    const commit = () => commitOwnerSpaceRotation(db, owner, rotation);
    const rejectWithoutWrites = () => {
      expect(commit).toThrow(expect.objectContaining({ status: 409 }));
      expect(db.db.prepare("SELECT revision, envelope_json FROM spaces ORDER BY space_id").all()).toEqual(initial);
      expect(db.db.prepare("SELECT COUNT(*) AS count FROM space_revisions").get()).toEqual({ count: 2 });
    };
    rejectWithoutWrites();
    rotation.shared.excludedDeviceIds = [unavailableDevice];
    db.db.prepare("DELETE FROM space_members WHERE space_id = ? AND user_id = ?").run(sharedId, unavailableUser);
    rejectWithoutWrites();
    grant();
    db.db.prepare("UPDATE devices SET revoked_at = ? WHERE device_id = ?").run(now, unavailableDevice);
    rejectWithoutWrites();
    db.db.prepare("UPDATE devices SET revoked_at = NULL WHERE device_id = ?").run(unavailableDevice);
    rotation.personal.revision = 2;
    rejectWithoutWrites();
    rotation.personal.revision = 1;
    const newRecipient = createECDH("prime256v1");
    const newPublicKey = newRecipient.generateKeys().toString("base64url");
    const newProof = Buffer.from(JSON.stringify(["key-vault/vault-recipient-key/v1", ORGANIZATION_ID, OWNER_ID,
      OWNER_DEVICE_ID, signingKeyId, 1, 2, newPublicKey]));
    const proofUpdate = db.db.prepare("UPDATE vault_recipient_keys SET recipient_generation = ?, recipient_public_key = ?, signature = ?");
    proofUpdate.run(2, newPublicKey, sign(null, newProof, privateKey).toString("base64url"));
    expect((await recipients()).json().personal.devices[0].recipientKey.claim.recipientGeneration).toBe(2);
    rejectWithoutWrites();
    proofUpdate.run(1, recipientPublicKey, snapshot.personal.devices[0].recipientKey.signature);
    db.db.prepare("UPDATE devices SET revoked_at = ?").run(new Date().toISOString());
    expect(commit).toThrow(expect.objectContaining({ status: 403 }));
    expect(db.db.prepare("SELECT revision, envelope_json FROM spaces ORDER BY space_id").all()).toEqual(initial);
    db.db.prepare("UPDATE devices SET revoked_at = NULL").run();
    const deliveries = rotation.personal.deliveries;
    rotation.personal.deliveries = [];
    expect(commit).toThrow(expect.objectContaining({ status: 400 }));
    rotation.personal.deliveries = [...deliveries, ...deliveries];
    expect(commit).toThrow(expect.objectContaining({ status: 400 }));
    rotation.personal.deliveries = deliveries;
    rotation.shared.deliveries.push({ ...delivery, deviceId: unavailableDevice });
    expect(commit).toThrow(expect.objectContaining({ status: 400 }));
    rotation.shared.deliveries.pop();
    rotation.personal.deliveries[0]!.recipientGeneration = 2;
    expect(commit).toThrow(expect.objectContaining({ status: 400 }));
    rotation.personal.deliveries[0]!.recipientGeneration = 1;
    expect(db.db.prepare("SELECT revision, envelope_json FROM spaces ORDER BY space_id").all()).toEqual(initial);
    db.db.exec("CREATE TRIGGER reject_personal_rotation BEFORE UPDATE ON spaces WHEN OLD.kind = 'personal' BEGIN SELECT RAISE(ABORT, 'forced late write failure'); END");
    expect(commit).toThrow("forced late write failure");
    expect(db.db.prepare("SELECT revision, envelope_json FROM spaces ORDER BY space_id").all()).toEqual(initial);
    db.db.exec("DROP TRIGGER reject_personal_rotation");
    expect(db.db.prepare("SELECT COUNT(*) AS count FROM vault_rotation_exclusions").get()).toEqual({ count: 0 });
    expect(db.db.prepare("SELECT COUNT(*) AS count FROM vault_rotation_deliveries").get()).toEqual({ count: 0 });
    expect(commit()).toEqual({ shared: 2, personal: 2 });
    expect(db.db.prepare("SELECT space_id, revision, device_id FROM vault_rotation_deliveries ORDER BY space_id").all())
      .toEqual([sharedId, personalId].sort().map(space_id => ({ space_id, revision: 2, device_id: OWNER_DEVICE_ID })));
    expect(db.db.prepare("SELECT device_id FROM vault_rotation_exclusions").get()).toEqual({ device_id: unavailableDevice });
    for (const kind of ["shared", "personal"] as const) {
      const response = await app.inject({ method: "GET", url: `/api/v1/spaces/${rotation[kind].spaceId}`, headers });
      expect(response.json()).toMatchObject({ revision: 2, envelope: rotation[kind].envelope });
    }
    const staffSpaceId = randomUUID();
    const staffEnvelope = { ...envelope(staffSpaceId), wrappedKeys: [{
      ...envelope(staffSpaceId).wrappedKeys[1]!, ciphertext: randomBytes(48).toString("base64url") },
    ] };
    db.db.prepare(`INSERT INTO spaces (space_id, organization_id, kind, owner_user_id, revision, envelope_json,
      payload_hash, envelope_hash, created_at, updated_at, updated_by_device_id)
      VALUES (?, ?, 'personal', ?, 1, ?, ?, ?, ?, ?, ?)`).run(staffSpaceId, ORGANIZATION_ID, unavailableUser,
        JSON.stringify(staffEnvelope), staffEnvelope.payloadHash, staffEnvelope.payloadHash, now, now, OWNER_DEVICE_ID);
    const next = (space: typeof rotation.personal) => ({
      ...space, revision: 2, envelope: { ...space.envelope,
        syncRevision: { ...space.envelope.syncRevision, revision: 3 },
        payload: envelope(space.spaceId, "organization-rotation").payload,
        wrappedKeys: space.envelope.wrappedKeys.map(wrap => ({ ...wrap, ciphertext: randomBytes(48).toString("base64url") })),
      },
    });
    const staff = { spaceId: staffSpaceId, revision: 1, devices: [snapshot.shared.devices.find((device: { deviceId: string }) =>
      device.deviceId === unavailableDevice)], excludedDeviceIds: [unavailableDevice], deliveries: [], envelope: {
        ...staffEnvelope, formatVersion: 2, syncRevision: rotation.personal.envelope.syncRevision,
        wrappedKeys: staffEnvelope.wrappedKeys.map(wrap => ({ ...wrap, ciphertext: randomBytes(48).toString("base64url") })),
        payload: envelope(staffSpaceId, "organization-rotation").payload,
      } };
    const request = { spaces: [next(rotation.shared), next(rotation.personal), staff], management: {
      expectedGeneration: 0, wrappedKey: { ...wrappedManagementKey, generation: 1, ciphertext: randomBytes(48).toString("base64url") },
    } };
    const rows = () => db.db.prepare("SELECT revision, envelope_json FROM spaces ORDER BY space_id").all();
    const managementRow = () => db.db.prepare("SELECT encrypted_management_key_json FROM organizations").get();
    const original = rows();
    const originalManagement = managementRow();
    expect(() => commitOrganizationKeyRotation(db, owner, { ...request, spaces: request.spaces.slice(0, 2) }))
      .toThrow(expect.objectContaining({ status: 409 }));
    expect(() => commitOrganizationKeyRotation(db, owner, { ...request, trust: { revision: 1 } }))
      .toThrow(expect.objectContaining({ status: 426 }));
    request.management.expectedGeneration = 1;
    expect(() => commitOrganizationKeyRotation(db, owner, request)).toThrow(expect.objectContaining({ status: 409 }));
    request.management.expectedGeneration = 0;
    staff.revision = 2;
    expect(() => commitOrganizationKeyRotation(db, owner, request)).toThrow(expect.objectContaining({ status: 409 }));
    staff.revision = 1;
    expect(rows()).toEqual(original);
    expect(managementRow()).toEqual(originalManagement);
    const operationId = randomUUID();
    const digest = (value: unknown) => createHash("sha256").update(canonicalJson(value)).digest("base64url");
    const record: VaultRotationRecord = {
      operationId, organizationId: ORGANIZATION_ID, signer: { deviceId: OWNER_DEVICE_ID, keyId: signingKeyId, generation: 1 },
      management: [0, 1, digest(request.management.wrappedKey)], trust: null,
      spaces: request.spaces.map(space => ({
        spaceId: space.spaceId, body: [space.revision, space.revision + 1, digest(space.envelope)],
        deliveries: space.deliveries.map(delivery => [OWNER_ID, delivery.deviceId, delivery.recipientGeneration,
          digest([delivery.senderPublicKey, delivery.salt, delivery.iv, delivery.ciphertext])]),
        excludedDeviceIds: space.excludedDeviceIds,
      })),
    };
    const signature = sign(null, vaultRotationRecordBytes(record), privateKey).toString("base64url");
    const commitSigned = (payload: typeof request & { operationId: string; signature: string }) =>
      app.inject({ method: "PUT", url: "/api/v1/owner/key-rotation", headers, payload });
    const signedRequest = { ...request, operationId, signature };
    expect((await commitSigned({ ...signedRequest, signature: randomBytes(64).toString("base64url") })).statusCode).toBe(403);
    expect(rows()).toEqual(original);
    expect(managementRow()).toEqual(originalManagement);
    const committed = await commitSigned(signedRequest);
    expect(committed.statusCode, committed.body).toBe(200);
    expect(committed.json()).toEqual({ [sharedId]: 3, [personalId]: 3, [staffSpaceId]: 2 });
    expect((await commitSigned(signedRequest)).json()).toEqual(committed.json());
    expect((await commitSigned({ ...signedRequest, signature: randomBytes(64).toString("base64url") })).statusCode).toBe(409);
    const fetchDelivery = (spaceId: string) => app.inject({ method: "GET", url: `/api/v1/spaces/${spaceId}/key-rotation`, headers });
    const received = await fetchDelivery(sharedId);
    expect(received.statusCode, received.body).toBe(200);
    expect(received.json()).toMatchObject({ deviceId: OWNER_DEVICE_ID, recipientGeneration: 1, revision: 3,
      body: request.spaces[0]!.envelope, signed: { signature }, trustedSigner: { ...record.signer,
        publicKey: publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url") } });
    expect(vaultRotationRecordBytes(received.json().signed.record)).toEqual(vaultRotationRecordBytes(record));
    expect((await fetchDelivery(staffSpaceId)).statusCode).toBe(404);

    const suspended = await app.inject({ method: "POST", url: `/api/v1/owner/users/${unavailableUser}/suspend`,
      headers, payload: {} });
    expect(suspended.statusCode, suspended.body).toBe(200);
    const pendingPath = "/api/v1/owner/staff-key-rotation";
    const reactivate = () => app.inject({ method: "POST", url: `/api/v1/owner/users/${unavailableUser}/reactivate`, headers, payload: {} });
    expect((await reactivate()).json().error.code).toBe("SHARED_KEY_ROTATION_PENDING");
    const pending = await app.inject({ method: "GET", url: pendingPath, headers });
    const [operation] = pending.json().operations;
    const [affected] = operation.spaces;
    expect(affected).toMatchObject({ spaceId: sharedId, revision: 3, devices: [expectedDevice] });
    const replacement = next(request.spaces[0] as typeof rotation.shared);
    replacement.revision = 3;
    replacement.envelope.syncRevision.revision = 4;
    replacement.envelope.payload = envelope(sharedId, "staff-rotation").payload;
    replacement.excludedDeviceIds = [];
    replacement.devices = affected.devices;
    const staffDeliveryEnvelope = replacement.deliveries[0]!;
    const staffRecord: VaultRotationRecord = {
      operationId: operation.operationId, organizationId: ORGANIZATION_ID, signer: record.signer,
      management: null, trust: null,
      spaces: [{ spaceId: sharedId, body: [3, 4, digest(replacement.envelope)], excludedDeviceIds: [],
        deliveries: [[OWNER_ID, staffDeliveryEnvelope.deviceId, staffDeliveryEnvelope.recipientGeneration,
          digest([staffDeliveryEnvelope.senderPublicKey, staffDeliveryEnvelope.salt, staffDeliveryEnvelope.iv, staffDeliveryEnvelope.ciphertext])]] }],
    };
    const requestStaffRotation = () => app.inject({ method: "PUT", url: pendingPath, headers, payload: {
      operationId: operation.operationId,
      signature: sign(null, vaultRotationRecordBytes(staffRecord), privateKey).toString("base64url"),
      spaces: [replacement],
    } });
    const staffCommit = await requestStaffRotation();
    expect(staffCommit.statusCode, staffCommit.body).toBe(200);
    expect(staffCommit.json()).toEqual({ [sharedId]: 4 });
    expect((await requestStaffRotation()).json()).toEqual(staffCommit.json());
    expect((await app.inject({ method: "GET", url: pendingPath, headers })).json()).toEqual({ operations: [] });
    const staffDelivery = await app.inject({ method: "GET", url: `/api/v1/spaces/${sharedId}/staff-key-rotation`, headers });
    expect(staffDelivery.statusCode, staffDelivery.body).toBe(200);
    expect(staffDelivery.json()).toMatchObject({ revision: 4, signed: { record: staffRecord } });
    expect((await fetchDelivery(sharedId)).json()).toEqual(received.json());
    expect((await reactivate()).statusCode).toBe(200);

    db.db.prepare("UPDATE vault_recipient_keys SET recipient_generation = 2 WHERE device_id = ?").run(OWNER_DEVICE_ID);
    expect((await fetchDelivery(sharedId)).statusCode).toBe(404);
    expect(JSON.parse(String(managementRow()?.encrypted_management_key_json))).toEqual(request.management.wrappedKey);
    expect(db.db.prepare("SELECT revision FROM spaces WHERE space_id = ?").get(staffSpaceId)).toEqual({ revision: 2 });
  } finally {
    db.close();
    await app.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

describe("Key Vault sync API", () => {
  const directory = mkdtempSync(join(tmpdir(), "key-vault-server-test-"));
  const databasePath = join(directory, "vault.sqlite");
  let app: Awaited<ReturnType<typeof buildServer>>;
  let memberOne: { userId: string; deviceToken: string; personalSpaceId: string; deviceId: string; invitationId: string };
  let memberTwo: { userId: string; deviceToken: string; personalSpaceId: string };
  const sharedRotationSpaceId = randomUUID();
  let pairedDeviceToken = "";
  let mirrorDeviceToken = "";
  const ownerSigning = generateKeyPairSync("ed25519");
  const ownerSigningKeyId = randomUUID();
  const ownerPublicSigningKey = ownerSigning.publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url");
  const successorSigning = generateKeyPairSync("ed25519");

  beforeAll(async () => {
    const config: ServerConfig = {
      port: 8787,
      host: "127.0.0.1",
      databasePath,
      allowedOrigins: ["https://vault.example.test"],
      revisionRetention: 2,
      maxEnvelopeBytes: 64 * 1024,
      trustProxy: false,
      bootstrap: {
        organizationId: ORGANIZATION_ID,
        organizationName: "Test organization",
        ownerUserId: OWNER_ID,
        ownerEmail: "owner@example.test",
        ownerDisplayName: "Owner",
        ownerDeviceId: OWNER_DEVICE_ID,
        ownerDeviceName: "Owner device",
        ownerDeviceToken: OWNER_TOKEN,
        encryptedManagementKey: { recipientType: "user", recipientId: OWNER_ID, algorithm: "AES-GCM",
          iv: randomBytes(12).toString("base64url"), ciphertext: randomBytes(48).toString("base64url") },
      },
    };
    app = await buildServer(config);
  });

  afterAll(async () => {
    await app.close();
    rmSync(directory, { recursive: true, force: true });
  });

  const auth = (token = OWNER_TOKEN) => ({ authorization: `Bearer ${token}` });

  it("returns non-cacheable, non-indexable API responses", async () => {
    const health = await app.inject({ method: "GET", url: "/api/v1/health" });
    expect(health.statusCode).toBe(200);
    expect(health.headers["cache-control"]).toBe("no-store");
    expect(health.headers["x-content-type-options"]).toBe("nosniff");
    expect(health.headers["x-robots-tag"]).toContain("noindex");
    expect(health.headers["content-security-policy"]).toContain("default-src 'none'");
  });

  it("requires an independent signing key binding for an existing Owner device", async () => {
    const { privateKey } = generateKeyPairSync("ed25519");
    const recipient = createECDH("prime256v1");
    recipient.generateKeys();
    const signingKeyId = randomUUID();
    const recipientPublicKey = recipient.getPublicKey("base64url");
    const claim = { organizationId: ORGANIZATION_ID, userId: OWNER_ID, deviceId: OWNER_DEVICE_ID, signingKeyId,
      signingGeneration: 1, recipientGeneration: 1, recipientPublicKey };
    const proof = JSON.stringify(["key-vault/vault-recipient-key/v1", ORGANIZATION_ID, OWNER_ID, OWNER_DEVICE_ID,
      signingKeyId, 1, 1, recipientPublicKey]);
    const response = await app.inject({ method: "PUT", url: `/api/v1/devices/${OWNER_DEVICE_ID}/vault-recipient-key`,
      headers: auth(), payload: { claim, signature: sign(null, Buffer.from(proof), privateKey).toString("base64url") } });
    expect(response.statusCode).toBe(403);
    const sqlite = new DatabaseSync(databasePath);
    try {
      expect(sqlite.prepare("SELECT device_id FROM vault_recipient_keys WHERE device_id = ?").get(OWNER_DEVICE_ID)).toBeUndefined();
    } finally {
      sqlite.close();
    }
  });

  it("binds a recipient key to the signing key from the confirmed staff invitation", async () => {
    const userId = randomUUID(), deviceId = randomUUID(), signingKeyId = randomUUID(), invitationId = randomUUID();
    const token = randomBytes(32).toString("base64url");
    const hash = createHash("sha256").update(token).digest();
    const now = new Date().toISOString();
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const enrolledKey = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
    const recipient = createECDH("prime256v1");
    recipient.generateKeys();
    const recipientKey = recipient.getPublicKey("base64url");
    const sqlite = new DatabaseSync(databasePath);
    try {
      sqlite.prepare(`INSERT INTO users (user_id, organization_id, email, display_name, role, status, created_at)
        VALUES (?, ?, 'recipient@example.test', 'Staff', 'member', 'active', ?)`).run(userId, ORGANIZATION_ID, now);
      sqlite.prepare(`INSERT INTO devices (device_id, user_id, token_hash, name, client_type, created_at)
        VALUES (?, ?, ?, 'Staff device', 'browser', ?)`).run(deviceId, userId, hash, now);
      sqlite.prepare(`INSERT INTO invitations (invitation_id, organization_id, user_id, code_hash, staff_protocol_version,
        expires_at, created_at) VALUES (?, ?, ?, ?, 2, ?, ?)`).run(invitationId, ORGANIZATION_ID, userId, hash, now, now);
      sqlite.prepare(`INSERT INTO staff_provisionings (invitation_id, organization_id, user_id, state, device_id,
        device_name, client_type, staff_public_key, staff_signing_public_key, provisioning_token_hash, expires_at,
        created_at, activated_at, recipient_confirmation, sender_confirmation)
        VALUES (?, ?, ?, 'activated', ?, 'Staff device', 'browser', ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(invitationId, ORGANIZATION_ID, userId, deviceId, recipientKey, enrolledKey, hash, now, now, now,
          randomBytes(32).toString("base64url"), randomBytes(32).toString("base64url"));
      const register = (recipientGeneration: number, recipientPublicKey: string, keyId = signingKeyId) => {
        const claim = { organizationId: ORGANIZATION_ID, userId, deviceId, signingKeyId: keyId, signingGeneration: 1,
          recipientGeneration, recipientPublicKey };
        const message = JSON.stringify(["key-vault/vault-recipient-key/v1", ORGANIZATION_ID, userId, deviceId,
          keyId, 1, recipientGeneration, recipientPublicKey]);
        return app.inject({ method: "PUT", url: `/api/v1/devices/${deviceId}/vault-recipient-key`, headers: auth(token),
          payload: { claim, signature: sign(null, Buffer.from(message), privateKey).toString("base64url") } });
      };
      const first = await register(1, recipientKey);
      expect(first.statusCode).toBe(200);
      expect(first.json()).toEqual({ recipientGeneration: 1 });
      const started = await app.inject({ method: "POST", url: "/api/v1/owner/transfer", headers: auth(),
        payload: { targetUserId: userId, ownerPublicKey: recipientKey } });
      expect(started.statusCode).toBe(201);
      const { transferId: ownerTransferId, transferCode } = started.json();
      try {
        const targetSigningKey = { keyId: signingKeyId, generation: 1, publicKey: enrolledKey };
        const recipientConfirmation = randomBytes(32).toString("base64url");
        const joinTransfer = (signingKey: typeof targetSigningKey, targetDeviceId = deviceId) =>
          app.inject({ method: "POST", url: `/api/v1/owner-transfer/${ownerTransferId}/join`, headers: auth(token),
            payload: { transferCode, targetPublicKey: recipientKey, targetDeviceId, targetDeviceName: "Staff device",
              recipientConfirmation, targetSigningKey: signingKey } });
        expect((await joinTransfer(targetSigningKey, randomUUID())).statusCode).toBe(400);
        expect((await joinTransfer({ ...targetSigningKey, keyId: randomUUID() })).statusCode).toBe(403);
        const joined = await joinTransfer(targetSigningKey);
        expect(joined.statusCode).toBe(200);
        expect(joined.json().targetSigningKey).toEqual(targetSigningKey);
        const status = await app.inject({ method: "GET", url: `/api/v1/owner/transfer/${ownerTransferId}`, headers: auth() });
        expect(status.json().targetSigningKey).toEqual(targetSigningKey);
      } finally {
        sqlite.prepare("DELETE FROM owner_transfers WHERE transfer_id = ?").run(ownerTransferId);
      }
      expect((await register(1, recipientKey)).statusCode).toBe(200);
      recipient.generateKeys();
      const replacement = recipient.getPublicKey("base64url");
      expect((await register(1, replacement)).statusCode).toBe(409);
      expect((await register(2, replacement, randomUUID())).statusCode).toBe(400);
      expect((await register(3, replacement)).statusCode).toBe(409);
      expect((await register(2, replacement)).statusCode).toBe(200);
      expect((await register(1, recipientKey)).statusCode).toBe(409);
      expect(sqlite.prepare("SELECT recipient_generation, recipient_public_key FROM vault_recipient_keys WHERE device_id = ?")
        .get(deviceId)).toMatchObject({ recipient_generation: 2, recipient_public_key: replacement });
      sqlite.prepare("UPDATE staff_provisionings SET staff_signing_public_key = ? WHERE invitation_id = ?")
        .run(randomBytes(32).toString("base64url"), invitationId);
      expect((await register(2, replacement)).statusCode).toBe(400);
      sqlite.prepare("UPDATE staff_provisionings SET staff_signing_public_key = ? WHERE invitation_id = ?")
        .run(enrolledKey, invitationId);
      const pairedId = randomUUID(), transferId = randomUUID(), pairedSigningId = randomUUID();
      const pairedToken = randomBytes(32).toString("base64url");
      const pairedHash = createHash("sha256").update(pairedToken).digest();
      const pairedSigner = generateKeyPairSync("ed25519");
      const pairedSigningKey = pairedSigner.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
      const certificateBytes = Buffer.from(JSON.stringify(["key-vault/use-only-device-certificate/v1",
        ORGANIZATION_ID, userId, transferId, deviceId, 1, pairedId, 1, pairedSigningKey]));
      const certificate = sign(null, certificateBytes, privateKey).toString("base64url");
      sqlite.prepare(`INSERT INTO devices (device_id, user_id, token_hash, name, client_type, created_at)
        VALUES (?, ?, ?, 'Paired device', 'browser', ?)`).run(pairedId, userId, pairedHash, now);
      sqlite.prepare(`INSERT INTO device_pairings (pairing_id, organization_id, user_id, initiated_by_device_id, code_hash,
        state, new_device_id, new_device_signing_public_key, device_certificate_json, recipient_confirmation,
        sender_confirmation, expires_at, created_at, completed_at)
        VALUES (?, ?, ?, ?, ?, 'completed', ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(transferId, ORGANIZATION_ID, userId, deviceId, pairedHash, pairedId, pairedSigningKey,
          JSON.stringify({ issuerSigningGeneration: 1, signature: certificate }), randomBytes(32).toString("base64url"),
          randomBytes(32).toString("base64url"), now, now, now);
      const claim = { organizationId: ORGANIZATION_ID, userId, deviceId: pairedId, signingKeyId: pairedSigningId,
        signingGeneration: 1, recipientGeneration: 1, recipientPublicKey: recipientKey };
      const claimBytes = Buffer.from(JSON.stringify(["key-vault/vault-recipient-key/v1",
        ORGANIZATION_ID, userId, pairedId, pairedSigningId, 1, 1, recipientKey]));
      const registerPaired = () => app.inject({ method: "PUT", url: `/api/v1/devices/${pairedId}/vault-recipient-key`,
        headers: auth(pairedToken), payload: { claim, signature: sign(null, claimBytes, pairedSigner.privateKey).toString("base64url") } });
      expect((await registerPaired()).statusCode).toBe(200);
      const certificates = (headers = auth()) => app.inject({ method: "GET",
        url: `/api/v1/owner/use-only-device-certificates?user_id=${userId}`, headers });
      const listed = await certificates();
      expect(listed.statusCode).toBe(200);
      expect(listed.headers["cache-control"]).toBe("no-store");
      expect(listed.json()).toEqual({ certificates: [{ organizationId: ORGANIZATION_ID, userId, deviceId: pairedId,
        signingGeneration: 1, signingPublicKey: pairedSigningKey, transferId, issuerDeviceId: deviceId,
        issuerSigningGeneration: 1, signature: certificate }], revokedDeviceIds: [] });
      expect((await certificates(auth(pairedToken))).statusCode).toBe(404);
      sqlite.prepare("UPDATE device_pairings SET device_certificate_json = ? WHERE pairing_id = ?")
        .run(JSON.stringify({ issuerSigningGeneration: 1, signature: randomBytes(64).toString("base64url") }), transferId);
      expect((await registerPaired()).statusCode).toBe(403);
      sqlite.prepare("UPDATE device_pairings SET device_certificate_json = ? WHERE pairing_id = ?")
        .run(JSON.stringify({ issuerSigningGeneration: 1, signature: certificate }), transferId);
      sqlite.prepare("UPDATE devices SET revoked_at = ? WHERE device_id = ?").run(now, deviceId);
      expect((await registerPaired()).statusCode).toBe(403);
      expect((await certificates()).json().revokedDeviceIds).toEqual([deviceId]);
    } finally {
      sqlite.prepare("DELETE FROM users WHERE user_id = ?").run(userId);
      sqlite.close();
    }
  });

  async function inviteAndClaim(label: string, conflictBeforeFinalize = false, formatVersion = 1) {
    const invitation = await app.inject({
      method: "POST",
      url: "/api/v1/owner/invitations",
      headers: auth(),
      payload: { email: `${label}@example.test`, displayName: label, role: "member" },
    });
    expect(invitation.statusCode).toBe(201);
    const inviteBody = invitation.json();
    const deviceId = randomUUID();
    const staffPublicKey = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 4)]).toString("base64url");
    const ownerPublicKey = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 5)]).toString("base64url");
    const claim = await app.inject({
      method: "POST",
      url: `/api/v1/invitations/${inviteBody.code}/claim`,
      payload: { invitationId: inviteBody.id, deviceId, deviceName: `${label} device`, clientType: "browser", staffPublicKey },
    });
    expect(claim.statusCode).toBe(202);
    expect((await app.inject({ method: "POST", url: `/api/v1/invitations/${inviteBody.code}/claim`,
      payload: { invitationId: inviteBody.id, deviceId, deviceName: `${label} device`, clientType: "browser", staffPublicKey } })).statusCode).toBe(404);
    const claimed = claim.json() as { userId: string; provisioningToken: string };
    const sharedSpaceId = randomUUID();
    const proof = (revision: number) => ({ revision, mac: createHash("sha256").update(`${label}-${revision}`).digest("base64url") });
    const baseShared = { ...envelope(sharedSpaceId, `${label}-shared`), formatVersion,
      ...(formatVersion === 2 ? { syncRevision: proof(1) } : {}) };
    expect((await app.inject({ method: "POST", url: "/api/v1/spaces", headers: auth(),
      payload: { id: sharedSpaceId, kind: "shared", envelope: baseShared } })).statusCode).toBe(201);
    const personalSpaceId = randomUUID();
    const encryptedOwnerBundle = { format: "key-vault-staff-provisioning", version: 1,
      algorithm: "ECDH-P256+HKDF-SHA256+AES-256-GCM", senderPublicKey: ownerPublicKey,
      recipientPublicKey: staffPublicKey, salt: Buffer.alloc(32, 1).toString("base64url"),
      iv: Buffer.alloc(12, 2).toString("base64url"), ciphertext: Buffer.alloc(256, 3).toString("base64url") };
    const wrapped = (recipientType: string, recipientId: string) => ({ recipientType, recipientId, algorithm: "AES-GCM",
      iv: Buffer.alloc(12, 7).toString("base64url"), ciphertext: Buffer.alloc(48, 8).toString("base64url") });
    const personalManagementWrappedKey = wrapped("organization-management", ORGANIZATION_ID);
    const provisionPayload = { ownerPublicKey, encryptedOwnerBundle, sharedSpaceId, expectedSharedRevision: 1, personalSpaceId,
      personalManagementWrappedKey };
    expect((await app.inject({ method: "POST", url: `/api/v1/owner/staff-provisioning/${inviteBody.id}/provision`, headers: auth(),
      payload: provisionPayload })).statusCode).toBe(200);
    expect((await app.inject({ method: "POST", url: `/api/v1/owner/staff-provisioning/${inviteBody.id}/provision`, headers: auth(),
      payload: provisionPayload })).statusCode).toBe(404);
    const sharedEnvelope = { ...baseShared, wrappedKeys: [...baseShared.wrappedKeys, wrapped("user", claimed.userId)],
      ...(formatVersion === 2 ? { syncRevision: proof(2) } : {}) };
    const personalEnvelope = { ...envelope(personalSpaceId, `${label}-personal`), formatVersion,
      wrappedKeys: [personalManagementWrappedKey, wrapped("user", claimed.userId)],
      ...(formatVersion === 2 ? { syncRevision: proof(1) } : {}) };
    const wrappedRequest = { method: "POST" as const, url: `/api/v1/staff-provisioning/${inviteBody.id}/wrapped`,
      headers: { authorization: `Provisioning ${claimed.provisioningToken}` }, payload: { sharedEnvelope, personalEnvelope } };
    if (formatVersion === 2) {
      expect((await app.inject({ ...wrappedRequest, payload: {
        sharedEnvelope, personalEnvelope: { ...personalEnvelope, syncRevision: proof(2) },
      } })).statusCode).toBe(400);
    }
    const wrappedResponse = await app.inject(wrappedRequest);
    expect(wrappedResponse.statusCode, wrappedResponse.body).toBe(200);
    expect((await app.inject(wrappedRequest)).statusCode).toBe(409);
    if (conflictBeforeFinalize) {
      const concurrent = envelope(sharedSpaceId, `${label}-concurrent`);
      expect((await app.inject({ method: "PUT", url: `/api/v1/spaces/${sharedSpaceId}`, headers: { ...auth(), "if-match": '"1"' },
        payload: { envelope: { ...baseShared, payload: concurrent.payload, payloadHash: concurrent.payloadHash,
          ...(formatVersion === 2 ? { syncRevision: proof(2) } : {}) } } })).statusCode).toBe(200);
      expect((await app.inject({ method: "POST", url: `/api/v1/owner/staff-provisioning/${inviteBody.id}/finalize`, headers: auth(), payload: {} })).statusCode).toBe(409);
      expect((await app.inject({ method: "GET", url: `/api/v1/owner/users/${claimed.userId}/personal-space`, headers: auth() })).statusCode).toBe(404);
      expect((await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth(claimed.provisioningToken) })).statusCode).toBe(401);
      return { userId: claimed.userId, deviceToken: claimed.provisioningToken, personalSpaceId, deviceId, invitationId: inviteBody.id };
    }
    const finalizeRequest = { method: "POST" as const, url: `/api/v1/owner/staff-provisioning/${inviteBody.id}/finalize`, headers: auth(), payload: {} };
    expect((await app.inject(finalizeRequest)).statusCode).toBe(200);
    expect((await app.inject(finalizeRequest)).statusCode).toBe(404);
    if (formatVersion === 2) {
      const headers = auth(claimed.provisioningToken);
      const shared = (await app.inject({ method: "GET", url: `/api/v1/spaces/${sharedSpaceId}`, headers })).json();
      const personal = (await app.inject({ method: "GET", url: `/api/v1/spaces/${personalSpaceId}`, headers })).json();
      expect(shared).toMatchObject({ revision: 2, envelope: sharedEnvelope });
      expect(personal).toMatchObject({ revision: 1, envelope: personalEnvelope });
    }
    return { userId: claimed.userId, deviceToken: claimed.provisioningToken, personalSpaceId, deviceId, invitationId: inviteBody.id };
  }

  it("preserves the proofs for both v2 staff Spaces and rejects an out of date invitation", async () => {
    await inviteAndClaim("sync-v2", false, 2);
    await inviteAndClaim("sync-v2-concurrent", true, 2);
  });

  it("serves health/meta, enforces CORS, and does not require auth for them", async () => {
    const health = await app.inject({ method: "GET", url: "/api/v1/health" });
    expect(health.statusCode).toBe(200);
    expect(health.json()).toEqual({ status: "ok" });

    const meta = await app.inject({
      method: "GET", url: "/api/v1/meta", headers: { origin: "https://vault.example.test" },
    });
    expect(meta.json().apiVersion).toBe(1);
    expect(meta.headers["access-control-allow-origin"]).toBe("https://vault.example.test");

    const deniedOrigin = await app.inject({
      method: "GET", url: "/api/v1/meta", headers: { origin: "https://evil.example.test" },
    });
    expect(deniedOrigin.headers["access-control-allow-origin"]).toBeUndefined();

    const readiness = await app.inject({ method: "GET", url: "/api/v1/readiness" });
    expect(readiness.statusCode).toBe(200);
    expect(readiness.json()).toEqual({ status: "ready", schemaVersion: 2,
      capabilities: ["encrypted-space-sync", "staff-zero-knowledge-provisioning", "device-revocation", "staff-suspension", "staff-reactivation"] });
  });

  it("advertises the Node core capabilities and the PHP signing superset at their exact schema versions", async () => {
    const php = readFileSync(join(import.meta.dirname, "..", "..", "xserver", "src", "Application.php"), "utf8");
    const block = php.match(/'capabilities'=>\[([\s\S]*?)\]\]\);/u);
    expect(block).not.toBeNull();
    const phpCapabilities = [...block![1].matchAll(/'([a-z0-9-]+)'/gu)].map((match) => match[1]);
    const nodeCapabilities = ["encrypted-space-sync", "staff-zero-knowledge-provisioning", "device-revocation",
      "staff-suspension", "staff-reactivation"];
    const phpOnlySigningCapabilities = ["signer-revocation-snapshot-v1", "signer-registration-state-v1"];
    // Node has no signing-key or signing-revocation routes; production PHP owns exactly these two capabilities.
    expect(SERVER_CAPABILITIES).toEqual(nodeCapabilities);
    expect(phpCapabilities).toEqual([...nodeCapabilities, ...phpOnlySigningCapabilities]);

    const nodeReadiness = await app.inject({ method: "GET", url: "/api/v1/readiness" });
    expect(nodeReadiness.json().schemaVersion).toBe(2);
    expect(php.match(/'schemaVersion'=>(\d+)/u)?.[1]).toBe("3");
  });

  it("rejects a staff claim after the 24-hour one-time window", async () => {
    const startedAt = Date.now();
    const invitation = await app.inject({ method: "POST", url: "/api/v1/owner/invitations", headers: auth(),
      payload: { email: "expired@example.test", displayName: "Expired", role: "member" } });
    const value = invitation.json();
    const invitationLifetime = Date.parse(value.expiresAt) - startedAt;
    expect(invitationLifetime).toBeGreaterThanOrEqual(24 * 60 * 60_000);
    expect(invitationLifetime).toBeLessThan(24 * 60 * 60_000 + 1_000);
    vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(Date.parse(value.expiresAt) + 1);
    try {
      const publicKey = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 4)]).toString("base64url");
      const claim = await app.inject({ method: "POST", url: `/api/v1/invitations/${value.code}/claim`, payload: {
        invitationId: value.id, deviceId: randomUUID(), deviceName: "Expired device", clientType: "browser", staffPublicKey: publicKey,
      } });
      expect(claim.statusCode).toBe(404);
    } finally { vi.useRealTimers() }
  });

  it("rejects invalid tokens and issues one-use invitation claims", async () => {
    const denied = await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth("wrong") });
    expect(denied.statusCode).toBe(401);
    expect(denied.body).not.toContain("wrong");

    memberOne = await inviteAndClaim("member-one");
    memberTwo = await inviteAndClaim("member-two");
    const list = await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth(memberOne.deviceToken) });
    expect(list.statusCode).toBe(200);
  });

  it("cancels a version 2 staff invitation on a different claim and preserves an identical retry", async () => {
    const start = await app.inject({
      method: "POST", url: "/api/v1/owner/invitations", headers: auth(),
      payload: { email: "version-two@example.test", displayName: "Version two", protocolVersion: 2 },
    });
    expect(start.statusCode).toBe(201);
    const invitation = start.json();
    expect(invitation.protocolVersion).toBe(2);
    const url = `/api/v1/invitations/${invitation.code}/claim`;
    const payload = {
      invitationId: invitation.id, deviceId: randomUUID(), deviceName: "Notebook", clientType: "browser",
      staffPublicKey: Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 6)]).toString("base64url"),
    };
    expect((await app.inject({ method: "POST", url, payload })).statusCode).toBe(404);
    const claim = { ...payload, protocolVersion: 2, staffSigningPublicKey: Buffer.alloc(32, 5).toString("base64url"), recipientConfirmation: Buffer.alloc(32, 7).toString("base64url"),
      provisioningToken: Buffer.alloc(32, 8).toString("base64url") };
    expect((await app.inject({ method: "POST", url, payload: claim })).statusCode).toBe(202);
    expect((await app.inject({ method: "POST", url, payload: claim })).json().provisioningToken).toBe(claim.provisioningToken);
    const ownerPath = `/api/v1/owner/staff-provisioning/${invitation.id}`;
    expect((await app.inject({ method: "GET", url: ownerPath, headers: auth() })).json().recipientConfirmation).toBe(claim.recipientConfirmation);
    expect((await app.inject({ method: "GET", url: ownerPath, headers: auth() })).json().newDevice.staffSigningPublicKey).toBe(claim.staffSigningPublicKey);
    expect((await app.inject({ method: "POST", url, payload: { ...claim, staffSigningPublicKey: Buffer.alloc(32, 9).toString("base64url") } })).statusCode).toBe(409);
    expect((await app.inject({ method: "GET", url: ownerPath, headers: auth() })).json().state).toBe("cancelled");
    expect((await app.inject({ method: "POST", url: `${ownerPath}/provision`, headers: auth(), payload: {} })).statusCode).toBe(404);
    const reissue = await app.inject({
      method: "POST", url: "/api/v1/owner/invitations", headers: auth(),
      payload: { email: "version-two@example.test", displayName: "Version two", protocolVersion: 2 },
    });
    expect(reissue.statusCode).toBe(201);
    expect(reissue.json().userId).toBe(invitation.userId);
    expect(reissue.json().id).not.toBe(invitation.id);
    expect((await app.inject({ method: "POST", url, payload: claim })).statusCode).toBe(404);
  });

  it("rolls back staff activation atomically when the shared Space CAS loses", async () => {
    await inviteAndClaim("member-cas-conflict", true);
  });

  it("expires an unjoined Owner transfer and rejects its code", async () => {
    const publicKey = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 9)]).toString("base64url");
    const start = await app.inject({ method: "POST", url: "/api/v1/owner/transfer", headers: auth(),
      payload: { targetUserId: memberOne.userId, ownerPublicKey: publicKey } });
    expect(start.statusCode).toBe(201); const value = start.json();
    vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(Date.now() + 16 * 60_000);
    try {
      const join = await app.inject({ method: "POST", url: `/api/v1/owner-transfer/${value.transferId}/join`,
        headers: auth(memberOne.deviceToken), payload: { transferCode: value.transferCode, targetPublicKey: publicKey,
          targetDeviceId: memberOne.deviceId, targetDeviceName: "Test device",
          targetSigningKey: { keyId: randomUUID(), generation: 1, publicKey: randomBytes(32).toString("base64url") },
          recipientConfirmation: Buffer.alloc(32, 1).toString("base64url") } });
      expect(join.statusCode).toBe(404);
    } finally { vi.useRealTimers() }
  });

  it("keeps personal-space metadata hidden from other members but visible to owner", async () => {
    const personalId = memberOne.personalSpaceId;

    const hiddenGet = await app.inject({
      method: "GET", url: `/api/v1/spaces/${personalId}`, headers: auth(memberTwo.deviceToken),
    });
    expect(hiddenGet.statusCode).toBe(404);
    const otherList = await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth(memberTwo.deviceToken) });
    expect(otherList.body).not.toContain(personalId);

    const ownerRead = await app.inject({
      method: "GET", url: `/api/v1/owner/users/${memberOne.userId}/personal-space`, headers: auth(),
    });
    expect(ownerRead.statusCode).toBe(200);
    expect(ownerRead.json().id).toBe(personalId);
  });

  it("supports shared ACL, HEAD/GET, CAS updates, conflicts, and revision retention", async () => {
    const spaceId = randomUUID();
    const created = await app.inject({
      method: "POST", url: "/api/v1/spaces", headers: auth(),
      payload: {
        id: spaceId, kind: "shared",
        memberUserIds: [memberOne.userId], envelope: envelope(spaceId),
      },
    });
    expect(created.statusCode).toBe(201);
    expect(created.headers.etag).toBe('"1"');
    expect(created.json().payloadHash).toBe(envelope(spaceId).payloadHash);

    const head = await app.inject({ method: "HEAD", url: `/api/v1/spaces/${spaceId}`, headers: auth(memberOne.deviceToken) });
    expect(head.statusCode).toBe(200);
    expect(head.headers["x-key-vault-revision"]).toBe("1");
    const read = await app.inject({ method: "GET", url: `/api/v1/spaces/${spaceId}`, headers: auth(memberOne.deviceToken) });
    expect(head.headers["x-key-vault-envelope-hash"]).toMatch(/^[A-Za-z0-9_-]{43}$/u);
    expect(read.headers["x-key-vault-envelope-hash"]).toBe(head.headers["x-key-vault-envelope-hash"]);

    const unauthorizedMember = await app.inject({
      method: "GET", url: `/api/v1/spaces/${spaceId}`, headers: auth(memberTwo.deviceToken),
    });
    expect(unauthorizedMember.statusCode).toBe(404);

    const [first, conflict] = await Promise.all([
      app.inject({ method: "PUT", url: `/api/v1/spaces/${spaceId}`, headers: { ...auth(), "if-match": '"1"' }, payload: { envelope: envelope(spaceId, "two") } }),
      app.inject({ method: "PUT", url: `/api/v1/spaces/${spaceId}`, headers: { ...auth(), "if-match": '"1"' }, payload: { envelope: envelope(spaceId, "rival") } }),
    ]);
    expect([first.statusCode, conflict.statusCode].sort()).toEqual([200, 409]);
    const conflicted = first.statusCode === 409 ? first : conflict;
    expect(conflicted.json().error.currentRevision).toBe(2);

    const third = await app.inject({
      method: "PUT", url: `/api/v1/spaces/${spaceId}`, headers: { ...auth(), "if-match": "2" },
      payload: { envelope: envelope(spaceId, "three") },
    });
    expect(third.statusCode).toBe(200);
    const revisions = await app.inject({ method: "GET", url: `/api/v1/spaces/${spaceId}/revisions?after=0`, headers: auth() });
    expect(revisions.json().revisions.map((item: { revision: number }) => item.revision)).toEqual([2, 3]);
  });

  it("lists only authorized shared recipients and the Owner's own personal recipients", async () => {
    const shared = randomUUID();
    const personal = randomUUID();
    for (const [kind, id] of [["shared", shared], ["personal", personal]] as const) {
      const created = await app.inject({ method: "POST", url: "/api/v1/spaces", headers: auth(),
        payload: { id, kind, envelope: envelope(id), memberUserIds: [memberOne.userId] } });
      expect(created.statusCode, created.body).toBe(201);
    }
    const read = (token: string, personalSpace = personal) => app.inject({
      method: "GET", url: "/api/v1/unlock-key/recipients", headers: auth(token),
      query: { shared, personal: personalSpace },
    });
    const result = await read(OWNER_TOKEN);
    expect(result.statusCode).toBe(200);
    expect(result.json().shared.devices.map(({ userId }: { userId: string }) => userId).sort())
      .toEqual([OWNER_ID, memberOne.userId].sort());
    expect(result.json().personal.devices.map(({ userId }: { userId: string }) => userId)).toEqual([OWNER_ID]);
    expect((await read(OWNER_TOKEN, memberOne.personalSpaceId)).statusCode).toBe(404);
    expect((await read(memberOne.deviceToken)).statusCode).toBe(404);
  });

  it("rejects missing If-Match, malformed envelopes, and oversized bodies without echoing secrets", async () => {
    const spaceId = randomUUID();
    await app.inject({
      method: "POST", url: "/api/v1/spaces", headers: auth(),
      payload: { id: spaceId, kind: "shared", envelope: envelope(spaceId) },
    });
    const missingMatch = await app.inject({
      method: "PUT", url: `/api/v1/spaces/${spaceId}`, headers: auth(),
      payload: { envelope: envelope(spaceId, "secret-marker") },
    });
    expect(missingMatch.statusCode).toBe(400);
    expect(missingMatch.body).not.toContain("secret-marker");

    const malformed = await app.inject({
      method: "PUT", url: `/api/v1/spaces/${spaceId}`, headers: { ...auth(), "if-match": "1" },
      payload: { envelope: { format: "plaintext", password: "do-not-echo" } },
    });
    expect(malformed.statusCode).toBe(400);
    expect(malformed.body).not.toContain("do-not-echo");

    const oversized = await app.inject({
      method: "PUT", url: `/api/v1/spaces/${spaceId}`, headers: { ...auth(), "if-match": "1" },
      payload: { envelope: { ...envelope(spaceId), payload: { algorithm: "AES-GCM", iv: "aXYxMjM0NTY3ODkw", ciphertext: "A".repeat(70_000) } } },
    });
    expect(oversized.statusCode).toBe(413);

    // Without a device token a caller may send far less than an envelope.
    const keyless = await app.inject({ method: "POST", url: "/api/v1/invitations/any/claim", payload: { filler: "A".repeat(300_000) } });
    expect(keyless.statusCode).toBe(413);
  });

  it("rejects normal updates that remove or replace key wrapping metadata", async () => {
    const spaceId = randomUUID();
    const original = envelope(spaceId);
    expect((await app.inject({
      method: "POST", url: "/api/v1/spaces", headers: auth(),
      payload: { id: spaceId, kind: "shared", envelope: original },
    })).statusCode).toBe(201);

    const changedPayload = envelope(spaceId, "updated");
    expect((await app.inject({
      method: "PUT", url: `/api/v1/spaces/${spaceId}`, headers: { ...auth(), "if-match": "1" },
      payload: { envelope: changedPayload },
    })).statusCode).toBe(200);

    const withoutManagementWrap = { ...envelope(spaceId, "stripped"), wrappedKeys: original.wrappedKeys.slice(0, 1) };
    const stripped = await app.inject({
      method: "PUT", url: `/api/v1/spaces/${spaceId}`, headers: { ...auth(), "if-match": "2" },
      payload: { envelope: withoutManagementWrap },
    });
    expect(stripped.statusCode).toBe(400);

    const replacedKdf = { ...envelope(spaceId, "rekeyed"), kdf: { ...original.kdf, iterations: 4 } };
    const rekeyed = await app.inject({
      method: "PUT", url: `/api/v1/spaces/${spaceId}`, headers: { ...auth(), "if-match": "2" },
      payload: { envelope: replacedKdf },
    });
    expect(rekeyed.statusCode).toBe(400);

    const replacedVault = { ...envelope(spaceId, "revaulted"), vaultId: randomUUID() };
    const revaulted = await app.inject({
      method: "PUT", url: `/api/v1/spaces/${spaceId}`, headers: { ...auth(), "if-match": "2" },
      payload: { envelope: replacedVault },
    });
    expect(revaulted.statusCode).toBe(400);
  });

  const pairingSender = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 8)]).toString("base64url");
  const recipientConfirmation = Buffer.alloc(32, 61).toString("base64url");
  const senderConfirmation = Buffer.alloc(32, 62).toString("base64url");

  it("stops the pairing when two recipients submit separate requests", async () => {
    expect((await app.inject({
      method: "POST", url: "/api/v1/devices/pair", headers: auth(), payload: {},
    })).statusCode).toBe(400);
    const begun = await app.inject({
      method: "POST", url: "/api/v1/devices/pair", headers: auth(), payload: { senderPublicKey: pairingSender },
    });
    expect(begun.statusCode).toBe(201);
    const { pairingId, pairingCode } = begun.json() as { pairingId: string; pairingCode: string };
    const path = "/api/v1/devices/pair/" + pairingId;
    const recipient = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 18)]).toString("base64url");
    const payload = { pairingId, pairingCode, deviceId: randomUUID(), deviceName: "first device",
      clientType: "desktop", newDevicePublicKey: recipient, recipientConfirmation };
    expect((await app.inject({ method: "POST", url: path + "/join", payload })).statusCode).toBe(202);
    expect((await app.inject({ method: "POST", url: path + "/join", payload: { ...payload, deviceId: randomUUID() } })).statusCode).toBe(409);
    expect((await app.inject({ method: "GET", url: path, headers: auth() })).json()).toMatchObject({ state: "cancelled" });
    const completed = await app.inject({ method: "POST", url: path + "/complete", payload: { pairingCode } });
    expect(completed.statusCode).toBe(409);
    expect(completed.json()).not.toHaveProperty("encryptedTransfer");
  });

  it("expires abandoned active pairing rows when a new pairing starts", async () => {
    const stalePairingId = randomUUID();
    const database = new DatabaseSync(databasePath);
    try {
      database.prepare(`INSERT INTO device_pairings
        (pairing_id, organization_id, user_id, initiated_by_device_id, code_hash, state, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, 'approved', ?, ?)`).run(
        stalePairingId, ORGANIZATION_ID, OWNER_ID, OWNER_DEVICE_ID, Buffer.alloc(32, 91),
        "2020-01-01T00:15:00.000Z", "2020-01-01T00:00:00.000Z",
      );
    } finally {
      database.close();
    }

    const started = await app.inject({
      method: "POST", url: "/api/v1/devices/pair", headers: auth(), payload: { senderPublicKey: pairingSender },
    });
    expect(started.statusCode).toBe(201);

    const verified = new DatabaseSync(databasePath, { readOnly: true });
    try {
      const row = verified.prepare("SELECT state FROM device_pairings WHERE pairing_id = ?")
        .get(stalePairingId) as { state: string };
      expect(row.state).toBe("expired");
    } finally {
      verified.close();
    }
  });

  it("pairs a new iPhone through one-time approval without giving the server a plaintext vault secret", async () => {
    const start = await app.inject({
      method: "POST", url: "/api/v1/devices/pair", headers: auth(), payload: { senderPublicKey: pairingSender },
    });
    expect(start.statusCode).toBe(201);
    const started = start.json() as { pairingId: string; pairingCode: string; expiresAt: string };
    const newDeviceId = randomUUID();
    const publicKey = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 7)]).toString("base64url");
    const signingPublicKey = Buffer.alloc(32, 49).toString("base64url");
    const approverPublicKey = pairingSender;

    const secretRejected = await app.inject({
      method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/join`,
      payload: {
        pairingId: started.pairingId, pairingCode: started.pairingCode, deviceId: newDeviceId,
        deviceName: "Owner iPhone", clientType: "iphone", newDevicePublicKey: publicKey, recipientConfirmation,
        password: ["must", "never", "cross", "this", "api"].join("-"),
      },
    });
    expect(secretRejected.statusCode).toBe(400);
    expect(secretRejected.body).not.toContain("must-never-cross-this-api");

    const wrongCode = await app.inject({
      method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/join`,
      payload: {
        pairingId: started.pairingId, pairingCode: "wrong", deviceId: newDeviceId,
        deviceName: "Owner iPhone", clientType: "iphone", newDevicePublicKey: publicKey, recipientConfirmation,
      },
    });
    expect(wrongCode.statusCode).toBe(404);
    const joined = await app.inject({
      method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/join`,
      payload: {
        pairingId: started.pairingId, pairingCode: started.pairingCode, deviceId: newDeviceId,
        deviceName: "Owner iPhone", clientType: "iphone", newDevicePublicKey: publicKey, recipientConfirmation,
        newDeviceSigningPublicKey: signingPublicKey,
      },
    });
    expect(joined.statusCode).toBe(202);
    expect((await app.inject({
      method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/join`,
      payload: {
        pairingId: started.pairingId, pairingCode: started.pairingCode, deviceId: newDeviceId,
        deviceName: "Owner iPhone", clientType: "iphone", newDevicePublicKey: publicKey, recipientConfirmation,
        newDeviceSigningPublicKey: signingPublicKey,
      },
    })).statusCode).toBe(202);

    const status = await app.inject({
      method: "GET", url: `/api/v1/devices/pair/${started.pairingId}`, headers: auth(),
    });
    expect(status.json().newDevice).toMatchObject({ deviceId: newDeviceId, clientType: "iphone", publicKey,
      signingPublicKey });

    pairedDeviceToken = Buffer.from(new Uint8Array(32).fill(19)).toString("base64url");
    const deviceTokenHash = createHash("sha256").update(pairedDeviceToken, "utf8").digest("base64url");
    const encryptedTransfer = {
      format: "key-vault-device-transfer", version: 2,
      algorithm: "ECDH-P256+HKDF-SHA256+AES-256-GCM",
      senderPublicKey: approverPublicKey, recipientPublicKey: publicKey,
      salt: Buffer.alloc(32, 1).toString("base64url"), iv: Buffer.alloc(12, 2).toString("base64url"),
      // A real pairing carries encrypted shared/personal Envelopes and can
      // legitimately exceed the former fixed 16 KiB transfer ceiling.
      ciphertext: Buffer.alloc(20_000, 3).toString("base64url"),
    };
    const deviceCertificate = { issuerSigningGeneration: 1, signature: Buffer.alloc(64, 51).toString("base64url") };
    const approvalPayload = { approverPublicKey, encryptedTransfer, recipientConfirmation, senderConfirmation,
      deviceTokenHash, deviceCertificate };
    const approved = await app.inject({
      method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/approve`, headers: auth(),
      payload: approvalPayload,
    });
    expect(approved.statusCode).toBe(200);
    const replayedApproval = await app.inject({
      method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/approve`, headers: auth(),
      payload: approvalPayload,
    });
    expect(replayedApproval.statusCode).toBe(200);
    const changedApproval = await app.inject({
      method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/approve`, headers: auth(),
      payload: { ...approvalPayload, deviceCertificate: { ...deviceCertificate, issuerSigningGeneration: 2 } },
    });
    expect(changedApproval.statusCode).toBe(409);

    const complete = await app.inject({
      method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/complete`,
      payload: { pairingCode: started.pairingCode },
    });
    expect(complete.statusCode).toBe(200);
    expect(complete.json()).toMatchObject({ encryptedTransfer, senderConfirmation });
    expect(complete.body).not.toContain(pairedDeviceToken);
    expect((await app.inject({
      method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/complete`,
      payload: { pairingCode: started.pairingCode },
    })).statusCode).toBe(200);

    expect((await app.inject({
      method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/ack`,
      headers: { authorization: "Pairing wrong" }, payload: { pairingCode: started.pairingCode },
    })).statusCode).toBe(404);
    const acknowledged = await app.inject({
      method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/ack`,
      headers: { authorization: `Pairing ${pairedDeviceToken}` }, payload: { pairingCode: started.pairingCode },
    });
    expect(acknowledged.statusCode).toBe(201);
    const repeatedAcknowledgement = await app.inject({
      method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/ack`,
      headers: { authorization: `Pairing ${pairedDeviceToken}` }, payload: { pairingCode: started.pairingCode },
    });
    expect(repeatedAcknowledgement.statusCode).toBe(201);
    expect(repeatedAcknowledgement.json()).toEqual(acknowledged.json());
    expect((await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth(pairedDeviceToken) })).statusCode).toBe(200);

    expect((await app.inject({
      method: "DELETE", url: `/api/v1/devices/${newDeviceId}`, headers: auth(),
    })).statusCode).toBe(204);
    expect((await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth(pairedDeviceToken) })).statusCode).toBe(401);
    expect((await app.inject({
      method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/ack`,
      headers: { authorization: `Pairing ${pairedDeviceToken}` }, payload: { pairingCode: started.pairingCode },
    })).statusCode).toBe(404);
  });

  it("reconnects the same registered device without creating or replacing its registry row", async () => {
    const reconnectDeviceId = OWNER_DEVICE_ID;
    const reconnectToken = OWNER_TOKEN;
    const deviceSnapshot = () => {
      const read = new DatabaseSync(databasePath, { readOnly: true });
      try {
        return {
          count: (read.prepare("SELECT COUNT(*) AS count FROM devices WHERE revoked_at IS NULL").get() as { count: number }).count,
          device: read.prepare(`SELECT device_id, user_id, hex(token_hash) AS token_hash, name, client_type, created_at, revoked_at
            FROM devices WHERE device_id = ?`).get(reconnectDeviceId),
        };
      } finally {
        read.close();
      }
    };
    const before = deviceSnapshot();
    const newDevicePublicKey = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 31)]).toString("base64url");
    const approverPublicKey = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 32)]).toString("base64url");
    const encryptedTransfer = {
      format: "key-vault-device-transfer", version: 2,
      algorithm: "ECDH-P256+HKDF-SHA256+AES-256-GCM",
      senderPublicKey: approverPublicKey, recipientPublicKey: newDevicePublicKey,
      salt: Buffer.alloc(32, 33).toString("base64url"), iv: Buffer.alloc(12, 34).toString("base64url"),
      ciphertext: Buffer.alloc(512, 35).toString("base64url"),
    };

    const reconnectOnce = async () => {
      const startedResponse = await app.inject({
        method: "POST", url: "/api/v1/devices/pair", headers: auth(reconnectToken),
        payload: { mode: "reconnect-current", senderPublicKey: approverPublicKey },
      });
      expect(startedResponse.statusCode).toBe(201);
      const started = startedResponse.json() as {
        pairingId: string; pairingCode: string; mode: string; targetDeviceId: string
      };
      expect(started).toMatchObject({ mode: "reconnect-current", targetDeviceId: reconnectDeviceId });

      const wrongTarget = await app.inject({
        method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/join`,
        payload: { pairingId: started.pairingId, pairingCode: started.pairingCode, deviceId: randomUUID(),
          deviceName: "PC-PRIME-CORE", clientType: "desktop", newDevicePublicKey, recipientConfirmation },
      });
      expect(wrongTarget.statusCode).toBe(400);
      const joined = await app.inject({
        method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/join`,
        payload: { pairingId: started.pairingId, pairingCode: started.pairingCode, deviceId: reconnectDeviceId,
          deviceName: "PC-PRIME-CORE", clientType: "desktop", newDevicePublicKey, recipientConfirmation },
      });
      expect(joined.statusCode).toBe(202);

      const otherRegisteredTokenHash = createHash("sha256").update(memberOne.deviceToken, "utf8").digest("base64url");
      const wrongToken = await app.inject({
        method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/approve`, headers: auth(reconnectToken),
        payload: { approverPublicKey, encryptedTransfer, recipientConfirmation, senderConfirmation, deviceTokenHash: otherRegisteredTokenHash },
      });
      expect(wrongToken.statusCode).toBe(400);
      const approved = await app.inject({
        method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/approve`, headers: auth(reconnectToken),
        payload: { approverPublicKey, encryptedTransfer, recipientConfirmation, senderConfirmation,
          deviceTokenHash: createHash("sha256").update(reconnectToken, "utf8").digest("base64url") },
      });
      expect(approved.statusCode).toBe(200);

      const pairingRead = new DatabaseSync(databasePath, { readOnly: true });
      try {
        expect(pairingRead.prepare(`SELECT new_device_id, device_token_hash FROM device_pairings WHERE pairing_id = ?`)
          .get(started.pairingId)).toEqual({ new_device_id: null, device_token_hash: null });
      } finally {
        pairingRead.close();
      }
      expect((await app.inject({
        method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/complete`,
        payload: { pairingCode: started.pairingCode },
      })).statusCode).toBe(200);
      expect((await app.inject({
        method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/ack`,
        headers: { authorization: `Pairing ${Buffer.alloc(32, 36).toString("base64url")}` },
        payload: { pairingCode: started.pairingCode },
      })).statusCode).toBe(404);
      const acknowledged = await app.inject({
        method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/ack`,
        headers: { authorization: `Pairing ${reconnectToken}` }, payload: { pairingCode: started.pairingCode },
      });
      expect(acknowledged.statusCode).toBe(201);
      expect(acknowledged.json()).toEqual({ pairingId: started.pairingId, state: "completed", deviceId: reconnectDeviceId });
      const completionRead = new DatabaseSync(databasePath, { readOnly: true });
      let completedAt: unknown;
      try {
        completedAt = (completionRead.prepare("SELECT completed_at FROM device_pairings WHERE pairing_id = ?")
          .get(started.pairingId) as { completed_at: unknown }).completed_at;
      } finally {
        completionRead.close();
      }
      const exactRetry = await app.inject({
        method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/ack`,
        headers: { authorization: `Pairing ${reconnectToken}` }, payload: { pairingCode: started.pairingCode },
      });
      expect(exactRetry.statusCode).toBe(201);
      expect(exactRetry.json()).toEqual(acknowledged.json());
      const retryRead = new DatabaseSync(databasePath, { readOnly: true });
      try {
        expect((retryRead.prepare("SELECT completed_at FROM device_pairings WHERE pairing_id = ?")
          .get(started.pairingId) as { completed_at: unknown }).completed_at).toBe(completedAt);
      } finally {
        retryRead.close();
      }
    };

    await reconnectOnce();
    await reconnectOnce();
    expect(deviceSnapshot()).toEqual(before);
    expect((await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth(reconnectToken) })).statusCode).toBe(200);
  });

  it("issues a scoped mirror token that can only list and read visible Spaces", async () => {
    const spaceId = randomUUID();
    expect((await app.inject({
      method: "POST", url: "/api/v1/spaces", headers: auth(),
      payload: { id: spaceId, kind: "shared", envelope: envelope(spaceId, "mirror") },
    })).statusCode).toBe(201);

    const issued = await app.inject({
      method: "POST", url: "/api/v1/owner/mirror-devices", headers: auth(), payload: { name: "BASE-1" },
    });
    expect(issued.statusCode).toBe(201);
    mirrorDeviceToken = issued.json().token;
    expect(mirrorDeviceToken).toMatch(/^kvmr_[A-Za-z0-9_-]{43}$/);

    const devices = await app.inject({ method: "GET", url: "/api/v1/owner/mirror-devices", headers: auth() });
    expect(devices.statusCode).toBe(200);
    expect(devices.body).not.toContain(mirrorDeviceToken);
    const mirrorDeviceId = issued.json().device.id;
    expect(devices.json().devices.some((device: { id: string }) => device.id === mirrorDeviceId)).toBe(true);

    expect((await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth(mirrorDeviceToken) })).statusCode).toBe(200);
    expect((await app.inject({ method: "HEAD", url: `/api/v1/spaces/${spaceId}`, headers: auth(mirrorDeviceToken) })).statusCode).toBe(200);
    expect((await app.inject({ method: "GET", url: `/api/v1/spaces/${spaceId}`, headers: auth(mirrorDeviceToken) })).statusCode).toBe(200);

    for (const request of [
      { method: "GET", url: `/api/v1/spaces/${spaceId}/revisions?after=0` },
      { method: "PUT", url: `/api/v1/spaces/${spaceId}` },
      { method: "POST", url: "/api/v1/spaces" },
      { method: "GET", url: "/api/v1/owner/users" },
      { method: "DELETE", url: `/api/v1/devices/${mirrorDeviceId}` },
    ] as const) {
      const denied = await app.inject({ ...request, headers: auth(mirrorDeviceToken) });
      expect(denied.statusCode, `${request.method} ${request.url}`).toBe(403);
      expect(denied.json().error.code).toBe("FORBIDDEN");
    }

    expect((await app.inject({
      method: "DELETE", url: `/api/v1/devices/${mirrorDeviceId}`, headers: auth(),
    })).statusCode).toBe(204);
    expect((await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth(mirrorDeviceToken) })).statusCode).toBe(401);
  });

  it("rejects a mirror token that tries to revoke a full device and keeps that device active", async () => {
    const issued = await app.inject({
      method: "POST", url: "/api/v1/owner/mirror-devices", headers: auth(), payload: { name: "BASE-1 authorization check" },
    });
    expect(issued.statusCode).toBe(201);
    const token = issued.json().token as string;
    const mirrorDeviceId = issued.json().device.id as string;

    const denied = await app.inject({
      method: "DELETE", url: `/api/v1/devices/${OWNER_DEVICE_ID}`, headers: auth(token),
    });
    expect(denied.statusCode).toBe(403);
    expect(denied.json().error.code).toBe("FORBIDDEN");
    expect((await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth() })).statusCode).toBe(200);

    expect((await app.inject({
      method: "DELETE", url: `/api/v1/devices/${mirrorDeviceId}`, headers: auth(),
    })).statusCode).toBe(204);
  });

  it("lists only the authenticated user's full devices and suspends staff atomically", async () => {
    const devices = await app.inject({ method: "GET", url: "/api/v1/devices", headers: auth(memberOne.deviceToken) });
    expect(devices.statusCode).toBe(200);
    expect(devices.json().devices).toEqual([expect.objectContaining({ name: "member-one device", clientType: "browser", current: true })]);
    expect(devices.body).not.toContain(OWNER_DEVICE_ID);

    const selfDenied = await app.inject({ method: "POST", url: `/api/v1/owner/users/${OWNER_ID}/suspend`,
      headers: auth(), payload: {} });
    expect(selfDenied.statusCode).toBe(404);
    const created = await app.inject({ method: "POST", url: "/api/v1/spaces", headers: auth(),
      payload: { id: sharedRotationSpaceId, kind: "shared", envelope: envelope(sharedRotationSpaceId),
        memberUserIds: [memberOne.userId, memberTwo.userId] } });
    expect(created.statusCode).toBe(201);
    const suspended = await app.inject({ method: "POST", url: `/api/v1/owner/users/${memberTwo.userId}/suspend`,
      headers: auth(), payload: {} });
    expect(suspended.statusCode).toBe(200);
    expect(suspended.json()).toMatchObject({ userId: memberTwo.userId, status: "suspended", revokedDeviceCount: 1,
      removedMembershipCount: 2 });
    expect((await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth(memberTwo.deviceToken) })).statusCode).toBe(401);
    const personalStillRecoverable = await app.inject({ method: "GET",
      url: `/api/v1/owner/users/${memberTwo.userId}/personal-space`, headers: auth() });
    expect(personalStillRecoverable.statusCode).toBe(200);
  });

  it("keeps affected shared reads and personal saves available during staff key rotation", async () => {
    const sharedUrl = `/api/v1/spaces/${sharedRotationSpaceId}`;
    const read = await app.inject({ method: "GET", url: sharedUrl, headers: auth(memberOne.deviceToken) });
    expect(read.statusCode).toBe(200);
    const save = await app.inject({ method: "PUT", url: sharedUrl,
      headers: { ...auth(memberOne.deviceToken), "if-match": String(read.json().revision) },
      payload: { envelope: read.json().envelope } });
    expect(save.statusCode).toBe(409);
    expect(save.json().error.code).toBe("SHARED_KEY_ROTATION_PENDING");

    const personalUrl = "/api/v1/spaces/" + memberOne.personalSpaceId;
    const personal = await app.inject({ method: "GET", url: personalUrl, headers: auth(memberOne.deviceToken) });
    expect(personal.statusCode).toBe(200);
    const personalSave = await app.inject({ method: "PUT", url: personalUrl,
      headers: { ...auth(memberOne.deviceToken), "if-match": String(personal.json().revision) },
      payload: { envelope: personal.json().envelope } });
    expect(personalSave.statusCode).toBe(200);
  });

  it("reactivates suspended staff as the pair of suspend, restores shared membership, and keeps an audit trail", async () => {
    // A suspension from before the upgrade has the same audit event but no pending rotation.
    const legacy = new DatabaseSync(databasePath);
    try {
      legacy.prepare("DELETE FROM pending_shared_key_rotations").run();
    } finally {
      legacy.close();
    }
    const ownerDenied = await app.inject({ method: "POST", url: `/api/v1/owner/users/${OWNER_ID}/reactivate`,
      headers: auth(), payload: {} });
    expect(ownerDenied.statusCode).toBe(404);
    const notSuspended = await app.inject({ method: "POST", url: `/api/v1/owner/users/${memberOne.userId}/reactivate`,
      headers: auth(), payload: {} });
    expect(notSuspended.statusCode).toBe(409);
    const staffDenied = await app.inject({ method: "POST", url: `/api/v1/owner/users/${memberTwo.userId}/reactivate`,
      headers: auth(memberOne.deviceToken), payload: {} });
    expect(staffDenied.statusCode).toBe(404);

    const reactivated = await app.inject({ method: "POST", url: `/api/v1/owner/users/${memberTwo.userId}/reactivate`,
      headers: auth(), payload: {} });
    expect(reactivated.statusCode).toBe(200);
    expect(reactivated.json()).toEqual({ userId: memberTwo.userId, status: "active", restoredMembershipCount: 2, pairingRequired: true });
    const again = await app.inject({ method: "POST", url: `/api/v1/owner/users/${memberTwo.userId}/reactivate`,
      headers: auth(), payload: {} });
    expect(again.statusCode).toBe(409);

    const users = await app.inject({ method: "GET", url: "/api/v1/owner/users", headers: auth() });
    expect(users.json().users).toEqual(expect.arrayContaining([expect.objectContaining({ id: memberTwo.userId, status: "active" })]));
    // Revoked devices stay revoked: the old token is still dead, and the Owner can now start a pairing for the member.
    expect((await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth(memberTwo.deviceToken) })).statusCode).toBe(401);
    const pairing = await app.inject({ method: "POST", url: "/api/v1/devices/pair", headers: auth(),
      payload: { targetUserId: memberTwo.userId, senderPublicKey: pairingSender } });
    expect(pairing.statusCode).toBe(201);

    const events = await app.inject({ method: "GET", url: `/api/v1/owner/users/${memberTwo.userId}/status-events`, headers: auth() });
    expect(events.statusCode).toBe(200);
    expect(events.json().events.map((event: { action: string }) => event.action)).toEqual(["suspend", "reactivate"]);
    expect(events.json().events[0]).toMatchObject({ actorUserId: OWNER_ID, actorDeviceId: OWNER_DEVICE_ID,
      details: { revokedDeviceCount: 1, removedMembershipCount: 2 } });
    const removed = events.json().events[0].details.removedMemberships;
    expect(removed).toHaveLength(2);
    expect(events.json().events[1]).toMatchObject({ details: { restoredMembershipCount: 2, restoredMemberships: removed } });
    const members = await app.inject({ method: "GET", url: `/api/v1/spaces/${removed[0].spaceId}`, headers: auth() });
    expect(members.statusCode).toBe(200);
    expect((await app.inject({ method: "GET", url: `/api/v1/owner/users/${memberTwo.userId}/status-events`,
      headers: auth(memberOne.deviceToken) })).statusCode).toBe(404);
  });

  it("stores hashes rather than plaintext device and invitation tokens", async () => {
    await app.close();
    const databaseBytes = readFileSync(databasePath);
    expect(databaseBytes.includes(Buffer.from(OWNER_TOKEN))).toBe(false);
    expect(databaseBytes.includes(Buffer.from(memberOne.deviceToken))).toBe(false);
    expect(databaseBytes.includes(Buffer.from(pairedDeviceToken))).toBe(false);
    expect(databaseBytes.includes(Buffer.from(mirrorDeviceToken))).toBe(false);
    // Re-open so the suite's finalizer remains valid and persistence is exercised.
    app = await buildServer({
      port: 8787, host: "127.0.0.1", databasePath,
      allowedOrigins: ["https://vault.example.test"], revisionRetention: 2,
      maxEnvelopeBytes: 64 * 1024, trustProxy: false,
    });
    const persisted = await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth() });
    expect(persisted.statusCode).toBe(200);
  });

  it("transfers the single Owner atomically through an E2E bundle and revokes every old Owner credential", async () => {
    const mirror = await app.inject({ method: "POST", url: "/api/v1/owner/mirror-devices", headers: auth(),
      payload: { name: "transfer mirror" } });
    expect(mirror.statusCode).toBe(201);
    const transferMirrorToken = mirror.json().token as string;
    const ecdh = createECDH("prime256v1");
    ecdh.generateKeys();
    const targetPublicKey = ecdh.getPublicKey("base64url");
    const ownerPublicKey = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 10)]).toString("base64url");
    const recipientConfirmation = Buffer.alloc(32, 1).toString("base64url");
    const senderConfirmation = Buffer.alloc(32, 2).toString("base64url");
    const targetDeviceId = memberOne.deviceId;
    const signing = successorSigning;
    const targetSigningKey = { keyId: randomUUID(), generation: 1,
      publicKey: signing.publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url") };
    const sqlite = new DatabaseSync(databasePath);
    try {
      sqlite.prepare(`INSERT INTO owner_signing_roots (organization_id, user_id, device_id, signing_key_id, key_generation, public_key_base64url)
        VALUES (?, ?, ?, ?, 1, ?)`).run(ORGANIZATION_ID, OWNER_ID, OWNER_DEVICE_ID, ownerSigningKeyId, ownerPublicSigningKey);
      sqlite.prepare("UPDATE invitations SET staff_protocol_version = 2 WHERE invitation_id = ?").run(memberOne.invitationId);
      sqlite.prepare(`UPDATE staff_provisionings SET staff_signing_public_key = ?, recipient_confirmation = ?, sender_confirmation = ?
        WHERE invitation_id = ?`).run(targetSigningKey.publicKey, recipientConfirmation, senderConfirmation, memberOne.invitationId);
    } finally {
      sqlite.close();
    }
    const claim = { organizationId: ORGANIZATION_ID, userId: memberOne.userId, deviceId: targetDeviceId,
      signingKeyId: targetSigningKey.keyId, signingGeneration: 1, recipientGeneration: 1, recipientPublicKey: targetPublicKey };
    const proof = Buffer.from(JSON.stringify(["key-vault/vault-recipient-key/v1", ORGANIZATION_ID, claim.userId, targetDeviceId,
      claim.signingKeyId, 1, 1, targetPublicKey]));
    const registered = await app.inject({ method: "PUT", url: `/api/v1/devices/${targetDeviceId}/vault-recipient-key`,
      headers: auth(memberOne.deviceToken), payload: { claim, signature: sign(null, proof, signing.privateKey).toString("base64url") } });
    expect(registered.statusCode, registered.body).toBe(200);
    const startTransfer = () => app.inject({ method: "POST", url: "/api/v1/owner/transfer", headers: auth(),
      payload: { targetUserId: memberOne.userId, ownerPublicKey } });
    expect((await app.inject({ method: "POST", url: "/api/v1/owner/transfer", headers: auth(),
      payload: { targetUserId: memberOne.userId } })).statusCode).toBe(400);
    const join = (transfer: {transferId: string; transferCode: string}, deviceName = "Test device") =>
      app.inject({ method: "POST", url: `/api/v1/owner-transfer/${transfer.transferId}/join`,
        headers: auth(memberOne.deviceToken), payload: { transferCode: transfer.transferCode, targetPublicKey,
          targetDeviceId, targetDeviceName: deviceName, recipientConfirmation, targetSigningKey } });
    const cancelled = await startTransfer();
    expect(cancelled.statusCode).toBe(201);
    expect((await join(cancelled.json())).statusCode).toBe(200);
    expect((await join(cancelled.json(), "Different device")).statusCode).toBe(409);
    const status = await app.inject({ method: "GET", url: `/api/v1/owner/transfer/${cancelled.json().transferId}`, headers: auth() });
    expect(status.json()).toMatchObject({ state: "cancelled" });
    expect(status.json()).not.toHaveProperty("encryptedOwnerBundle");
    const started = await startTransfer();
    expect(started.statusCode).toBe(201);
    const transfer = started.json() as {transferId:string;transferCode:string};
    const missingKey = await app.inject({ method: "POST", url: `/api/v1/owner-transfer/${transfer.transferId}/join`,
      headers: auth(memberOne.deviceToken), payload: { transferCode: transfer.transferCode, targetPublicKey,
        targetDeviceId, targetDeviceName: "Test device", recipientConfirmation } });
    expect(missingKey.statusCode).toBe(400);
    const joined = await join(transfer);
    expect(joined.statusCode).toBe(200);
    expect(joined.json()).toMatchObject({ ownerPublicKey, targetPublicKey, recipientConfirmation, targetDeviceName: "Test device" });
    const rotationUrl = `/api/v1/owner-transfer/${transfer.transferId}/rotation`;
    const rotation = (token: string) => app.inject({ method: "GET", url: rotationUrl, headers: auth(token) });
    expect((await rotation(memberOne.deviceToken)).statusCode).toBe(404);
    expect((await join(transfer)).statusCode).toBe(200);
    const encryptedOwnerBundle = { format: "key-vault-owner-transfer", version: 2,
      algorithm: "ECDH-P256+HKDF-SHA256+AES-256-GCM", senderPublicKey: ownerPublicKey,
      recipientPublicKey: targetPublicKey, salt: Buffer.alloc(32, 1).toString("base64url"),
      iv: Buffer.alloc(12, 2).toString("base64url"), ciphertext: Buffer.alloc(128, 3).toString("base64url") };
    const provision = (version: number, transferId = transfer.transferId) => app.inject({ method: "POST",
      url: `/api/v1/owner/transfer/${transferId}/provision`, headers: auth(),
      payload: { ownerPublicKey, recipientConfirmation, senderConfirmation,
        encryptedOwnerBundle: { ...encryptedOwnerBundle, version } } });
    expect((await provision(1)).statusCode).toBe(400);
    expect((await provision(2)).statusCode).toBe(200);
    expect((await provision(2)).statusCode).toBe(200);
    expect((await rotation(memberTwo.deviceToken)).statusCode).toBe(401);
    expect((await rotation(OWNER_TOKEN)).statusCode).toBe(404);
    const snapshot = await rotation(memberOne.deviceToken);
    expect(snapshot.statusCode, snapshot.body).toBe(200);
    expect(snapshot.json()).toMatchObject({ managementGeneration: 0, trust: null });
    const rotationSpaces = snapshot.json().spaces as Array<{ kind: string; ownerUserId: string; devices: Array<{ userId: string }> }>;
    expect(rotationSpaces).toEqual(expect.arrayContaining([
      expect.objectContaining({ kind: "shared" }),
      expect.objectContaining({ kind: "personal", ownerUserId: memberOne.userId }),
      expect.objectContaining({ kind: "personal", ownerUserId: memberTwo.userId }),
    ]));
    expect(rotationSpaces.flatMap(space => space.devices).some(device => device.userId === OWNER_ID)).toBe(false);
    const stage = async () => {
      const record = Buffer.from(JSON.stringify(["key-vault/vault-rotation-record/v1", transfer.transferId, ORGANIZATION_ID,
        [targetDeviceId, targetSigningKey.keyId, 1], [0, 1, randomBytes(32).toString("base64url")], null, []]));
      const signature = sign(null, record, signing.privateKey).toString("base64url");
      const put = (proof: string, token = memberOne.deviceToken) => app.inject({ method: "PUT", url: rotationUrl,
        headers: auth(token), payload: { request: { spaces: [], management: {}, trust: null }, record: record.toString("base64url"), signature: proof } });
      expect((await put(signature, OWNER_TOKEN)).statusCode).toBe(404);
      expect((await put(sign(null, record, generateKeyPairSync("ed25519").privateKey).toString("base64url"))).statusCode).toBe(403);
      const staged = await put(signature);
      expect(staged.statusCode, staged.body).toBe(200);
      expect((await put(signature)).json()).toEqual(staged.json());
      const status = await app.inject({ method: "GET", url: `/api/v1/owner/transfer/${transfer.transferId}`, headers: auth() });
      expect(status.json()).toMatchObject({ state: "target-wrapped", rotationCandidate: {
        record: record.toString("base64url"), signature, rotationDigest: staged.json().rotationDigest,
      } });
      expect(status.json().rotationCandidate).not.toHaveProperty("request");
      expect((await app.inject({ method: "POST", url: `/api/v1/owner/transfer/${transfer.transferId}/finalize`,
        headers: auth(), payload: {} })).statusCode).toBe(409);
    };
    await stage();
    const snapshotSpaces = snapshot.json().spaces as Array<{
      spaceId: string; kind: string; ownerUserId: string | null; revision: number;
      envelope: ReturnType<typeof envelope>; excludedDeviceIds: string[];
      devices: Array<{ userId: string; deviceId: string; recipientKey: { claim: { recipientGeneration: number } } | null }>;
    }>;
    const encoded = (length: number) => randomBytes(length).toString("base64url");
    const wrap = (recipientType: string, recipientId: string) => ({
      recipientType, recipientId, algorithm: "AES-GCM", iv: encoded(12), ciphertext: encoded(48),
    });
    const wrappedKey = { ...wrap("user", memberOne.userId), generation: 1 };
    const management = { expectedGeneration: 0, wrappedKey };
    const digestValue = (value: unknown) => createHash("sha256").update(canonicalJson(value)).digest("base64url");
    const stageComplete = async (stale: boolean) => {
      const spaces = snapshotSpaces.map((space, index) => {
        const revision = space.revision + (stale && index === snapshotSpaces.length - 1 ? 1 : 0);
        const wrappedKeys = [wrap("organization-management", ORGANIZATION_ID)];
        if (space.kind === "shared" || space.ownerUserId === memberOne.userId) {
          wrappedKeys.push(wrap("user", memberOne.userId));
        }
        const deliveries = space.devices.flatMap(device => device.recipientKey ? [{
          deviceId: device.deviceId, recipientGeneration: device.recipientKey.claim.recipientGeneration,
          senderPublicKey: targetPublicKey, salt: encoded(32), iv: encoded(12), ciphertext: encoded(48),
        }] : []);
        return { ...space, revision, envelope: {
          ...space.envelope, ...envelope(space.spaceId, encoded(16)), vaultId: space.envelope.vaultId,
          formatVersion: 2, syncRevision: { revision: revision + 1, mac: encoded(32) }, wrappedKeys,
        }, deliveries };
      });
      const rotation: VaultRotationRecord = {
        operationId: transfer.transferId, organizationId: ORGANIZATION_ID,
        signer: { deviceId: targetDeviceId, keyId: targetSigningKey.keyId, generation: 1 },
        management: [0, 1, digestValue(wrappedKey)], trust: null,
        spaces: spaces.map(space => ({
          spaceId: space.spaceId, body: [space.revision, space.revision + 1, digestValue(space.envelope)],
          deliveries: space.deliveries.map(delivery => [
            space.devices.find(device => device.deviceId === delivery.deviceId)!.userId,
            delivery.deviceId, delivery.recipientGeneration,
            digestValue([delivery.senderPublicKey, delivery.salt, delivery.iv, delivery.ciphertext]),
          ]),
          excludedDeviceIds: space.excludedDeviceIds,
        })),
      };
      const record = Buffer.from(vaultRotationRecordBytes(rotation));
      const result = await app.inject({ method: "PUT", url: rotationUrl, headers: auth(memberOne.deviceToken),
        payload: { request: { spaces, management, trust: null }, record: record.toString("base64url"),
          signature: sign(null, record, signing.privateKey).toString("base64url") } });
      expect(result.statusCode, result.body).toBe(200);
      const rotationDigest = createHash("sha256").update(record).digest("base64url");
      const approval = ownerRotationApprovalBytes({
        transferId: transfer.transferId, organizationId: ORGANIZATION_ID, rotationDigest,
        from: { ownerUserId: OWNER_ID, deviceId: OWNER_DEVICE_ID, keyId: ownerSigningKeyId, generation: 1, publicKey: ownerPublicSigningKey },
        to: { ownerUserId: memberOne.userId, deviceId: targetDeviceId, ...targetSigningKey },
      });
      return { rotationDigest, signature: sign(null, approval, ownerSigning.privateKey).toString("base64url") };
    };
    const finalize = (payload: { rotationDigest: string; signature: string }) => app.inject({ method: "POST",
      url: '/api/v1/owner/transfer/' + transfer.transferId + '/finalize', headers: auth(), payload });
    const stale = await stageComplete(true);
    expect((await finalize(stale)).statusCode).toBe(409);
    const readState = await rotation(memberOne.deviceToken);
    expect(readState.statusCode).toBe(200);
    expect(readState.json()).toEqual(snapshot.json());
    const approval = await stageComplete(false);
    const proofDb = new DatabaseSync(databasePath);
    const zeroHash = "0".repeat(64);
    const checkpoint = JSON.stringify(["key-vault/revocation-history/v1", ORGANIZATION_ID, 0, zeroHash, 1,
      OWNER_ID, OWNER_DEVICE_ID, ownerSigningKeyId, "owner", "checkpoint", OWNER_ID, [], []]);
    const checkpointHash = createHash("sha256").update(checkpoint).digest("hex");
    proofDb.prepare(`INSERT INTO revocation_history(organization_id,revision,record_sha256,payload_json,signature)
      VALUES (?,1,?,?,?)`).run(ORGANIZATION_ID, checkpointHash, checkpoint,
        sign(null, Buffer.from(checkpoint), ownerSigning.privateKey).toString("base64url"));
    const revokedDevices = proofDb.prepare(`SELECT device_id FROM devices WHERE user_id = ?
      AND (revoked_at IS NULL OR self_recovery_allowed = 1) ORDER BY device_id`).all(OWNER_ID).map(row => row.device_id);
    proofDb.close();
    const historyPayload = JSON.stringify(["key-vault/revocation-history/v1", ORGANIZATION_ID, 1, checkpointHash, 2,
      OWNER_ID, OWNER_DEVICE_ID, ownerSigningKeyId, "owner", "owner-transfer", memberOne.userId,
      revokedDevices, [ownerSigningKeyId], [transfer.transferId, approval.rotationDigest, targetDeviceId,
        targetSigningKey.keyId, targetSigningKey.publicKey]]);
    const signedApproval = { ...approval, history: { previousRevision: 1, previousHash: checkpointHash,
      signature: sign(null, Buffer.from(historyPayload), ownerSigning.privateKey).toString("base64url") } };
    const transferBase = await app.listen({ host: "127.0.0.1", port: 0 });
    const finishByHttp = (payload: typeof approval | typeof signedApproval) =>
      fetch(transferBase + "/api/v1/owner/transfer/" + transfer.transferId + "/finalize", {
        method: "POST", headers: { ...auth(), "content-type": "application/json" }, body: JSON.stringify(payload),
      });
    expect((await finishByHttp(approval)).status).toBe(409);
    expect((await finishByHttp({ ...signedApproval, history: { ...signedApproval.history, signature: encoded(64) } })).status).toBe(403);
    expect((await finalize(stale)).statusCode).toBe(409);
    expect((await finalize({ ...approval, signature: encoded(64) })).statusCode).toBe(403);
    const lateFailure = new DatabaseSync(databasePath);
    lateFailure.exec(`CREATE TRIGGER fail_owner_transfer_completion BEFORE UPDATE OF completed_at ON owner_transfers
      BEGIN SELECT RAISE(ABORT, 'forced rollback'); END`);
    try {
      expect((await finishByHttp(signedApproval)).status).toBe(500);
      expect(lateFailure.prepare("SELECT count(*) AS rows FROM revocation_history").get()?.rows).toBe(1);
      expect((await rotation(memberOne.deviceToken)).json()).toEqual(snapshot.json());
      expect((await app.inject({ method: "GET", url: "/api/v1/owner/users", headers: auth() })).statusCode).toBe(200);
    } finally {
      lateFailure.exec("DROP TRIGGER fail_owner_transfer_completion");
      lateFailure.close();
    }
    const finalized = await finishByHttp(signedApproval);
    expect(finalized.status).toBe(200);
    expect(await finalized.json()).toMatchObject({ state: "completed", oldOwnerRole: "member",
      revokedDeviceCount: 1, mirrorRevokedCount: 1 });
    expect((await app.inject({ method: "GET", url: "/api/v1/owner/users", headers: auth() })).statusCode).toBe(401);
    expect((await app.inject({ method: "GET", url: "/api/v1/spaces", headers: auth(transferMirrorToken) })).statusCode).toBe(401);
    const newOwner = await app.inject({ method: "GET", url: "/api/v1/owner/users", headers: auth(memberOne.deviceToken) });
    expect(newOwner.statusCode).toBe(200);
    expect(newOwner.json().users.find((user: {id:string}) => user.id === OWNER_ID).role).toBe("member");
    const delivered = await app.inject({ method: "GET", url: '/api/v1/spaces/' + memberOne.personalSpaceId + '/key-rotation',
      headers: auth(memberOne.deviceToken) });
    expect(delivered.statusCode, delivered.body).toBe(200);
    expect(delivered.json().ownerApprovals).toMatchObject([{
      ...approval, transferId: transfer.transferId, rotation: { record: { operationId: transfer.transferId } },
    }]);
    expect((await app.inject({ method: "POST", url: '/api/v1/owner/transfer/' + transfer.transferId + '/finalize',
      headers: auth(memberOne.deviceToken), payload: approval })).statusCode).toBe(404);
    const finishedDb = new DatabaseSync(databasePath);
    try {
      expect(finishedDb.prepare("SELECT payload_json FROM revocation_history WHERE revision = 2").get()?.payload_json)
        .toBe(historyPayload);
      // The following cases cover recovery on an installation without signed history.
      finishedDb.prepare("DELETE FROM revocation_history WHERE organization_id = ?").run(ORGANIZATION_ID);
    } finally {
      finishedDb.close();
    }
  });

  it("rejects recovery of former Owner credentials invalidated at or before a completed transfer", async () => {
    const read = () => {
      const database = new DatabaseSync(databasePath, { readOnly: true });
      try {
        return {
          devices: database.prepare(`SELECT device_id, revoked_at FROM devices
            WHERE device_id = ? OR token_hash = ? ORDER BY device_id`)
            .all(OWNER_DEVICE_ID, createHash("sha256").update(pairedDeviceToken).digest()),
          authority: database.prepare(`SELECT organization_id, user_id, revision, minimum_epoch, updated_at, row_sha256
            FROM user_revocation_state WHERE user_id = ?`).get(OWNER_ID),
        };
      } finally {
        database.close();
      }
    };
    const before = read();
    expect(before.devices).toHaveLength(2);
    expect(before.devices).toEqual(expect.arrayContaining([
      expect.objectContaining({ device_id: OWNER_DEVICE_ID, revoked_at: expect.any(String) }),
      expect.objectContaining({ revoked_at: expect.any(String) }),
    ]));

    for (const token of [OWNER_TOKEN, pairedDeviceToken]) {
      const response = await app.inject({ method: "POST", url: "/api/v1/devices/recover-current", headers: auth(token) });
      expect(response.statusCode).toBe(401);
      expect(response.json().error).toMatchObject({
        code: "UNAUTHORIZED", message: "Valid revoked full-device authentication is required",
      });
    }
    expect(read()).toEqual(before);
  });

  it("recovers a former Owner device acquired and self-revoked after the transfer", async () => {
    const sharedSpace = { id: randomUUID(), revision: 1 };
    expect((await app.inject({ method: "POST", url: "/api/v1/spaces", headers: auth(memberOne.deviceToken),
      payload: { id: sharedSpace.id, kind: "shared", envelope: envelope(sharedSpace.id, "staff-recovery"),
        memberUserIds: [OWNER_ID] } })).statusCode).toBe(201);
    const startedResponse = await app.inject({ method: "POST", url: "/api/v1/devices/pair",
      headers: auth(memberOne.deviceToken), payload: { targetUserId: OWNER_ID, senderPublicKey: pairingSender } });
    expect(startedResponse.statusCode).toBe(201);
    const started = startedResponse.json() as { pairingId: string; pairingCode: string };
    const deviceId = randomUUID();
    const deviceToken = Buffer.alloc(32, 41).toString("base64url");
    const newDevicePublicKey = createECDH("prime256v1").generateKeys().toString("base64url");
    const newDeviceSigningPublicKey = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x!;
    const approverPublicKey = pairingSender;
    const joined = await app.inject({ method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/join`, payload: {
      pairingId: started.pairingId, pairingCode: started.pairingCode, deviceId,
      deviceName: "Former Owner post-transfer device", clientType: "desktop", newDevicePublicKey, newDeviceSigningPublicKey, recipientConfirmation,
    } });
    expect(joined.statusCode).toBe(202);
    const encryptedTransfer = {
      format: "key-vault-device-transfer", version: 2,
      algorithm: "ECDH-P256+HKDF-SHA256+AES-256-GCM",
      senderPublicKey: approverPublicKey, recipientPublicKey: newDevicePublicKey,
      salt: Buffer.alloc(32, 44).toString("base64url"), iv: Buffer.alloc(12, 45).toString("base64url"),
      ciphertext: Buffer.alloc(512, 46).toString("base64url"),
    };
    const deviceTokenHash = createHash("sha256").update(deviceToken).digest("base64url");
    const expiresAt = Date.now() + 600_000;
    const recoveryBytes = recoveryApprovalBytes({
      organizationId: ORGANIZATION_ID, pairingId: started.pairingId, userId: OWNER_ID,
      devicePublicKeyFingerprint: createHash("sha256").update(Buffer.from(newDeviceSigningPublicKey, "base64url")).digest("hex"),
      transferPublicKeyFingerprint: createHash("sha256").update(Buffer.from(newDevicePublicKey, "base64url")).digest("hex"),
      expiresAt, sharedSpace,
    });
    const recoveryApproval = {
      expiresAt, sharedSpace, signature: sign(null, recoveryBytes, successorSigning.privateKey).toString("base64url"),
    };
    expect((await app.inject({ method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/approve`,
      headers: auth(memberOne.deviceToken), payload: { approverPublicKey, encryptedTransfer, recipientConfirmation, senderConfirmation, deviceTokenHash, recoveryApproval } })).statusCode).toBe(200);
    expect((await app.inject({ method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/complete`,
      payload: { pairingCode: started.pairingCode } })).statusCode).toBe(200);
    expect((await app.inject({ method: "POST", url: `/api/v1/devices/pair/${started.pairingId}/ack`,
      headers: { authorization: `Pairing ${deviceToken}` }, payload: { pairingCode: started.pairingCode } })).statusCode).toBe(201);

    const read = new DatabaseSync(databasePath, { readOnly: true });
    let transferCompletedAt: string;
    try {
      transferCompletedAt = String((read.prepare(`SELECT completed_at FROM owner_transfers
        WHERE old_owner_user_id = ? AND state = 'completed'`).get(OWNER_ID) as { completed_at: unknown }).completed_at);
    } finally {
      read.close();
    }
    while (new Date().toISOString() <= transferCompletedAt) {
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
    expect((await app.inject({ method: "DELETE", url: `/api/v1/devices/${deviceId}`,
      headers: auth(deviceToken) })).statusCode).toBe(204);
    const replacement = { deviceId: randomUUID(), deviceToken: randomBytes(32).toString("base64url") };
    const recovered = await app.inject({ method: "POST", url: "/api/v1/devices/recover-current",
      headers: auth(deviceToken), payload: replacement });
    expect(recovered.statusCode).toBe(200);
    expect(recovered.json()).toMatchObject({ deviceId: replacement.deviceId, state: "active" });
  });
});

describe("last full-device recovery", () => {
  it("restores only a self-revoked full device when none remain active and advances the authority revision", async () => {
    const directory = mkdtempSync(join(tmpdir(), "key-vault-recovery-test-"));
    const databasePath = join(directory, "vault.sqlite");
    const secondId = randomUUID();
    const secondToken = "s".repeat(43);
    const mirrorId = randomUUID();
    const mirrorToken = "m".repeat(43);
    const otherUserId = randomUUID();
    const otherDeviceId = randomUUID();
    const otherToken = "o".repeat(43);
    const unrelatedDeviceId = randomUUID();
    const recoveryApp = await buildServer({
      port: 8787, host: "127.0.0.1", databasePath, allowedOrigins: ["https://vault.example.test"],
      revisionRetention: 2, maxEnvelopeBytes: 64 * 1024, trustProxy: false,
      bootstrap: {
        organizationId: ORGANIZATION_ID, organizationName: "Recovery test", ownerUserId: OWNER_ID,
        ownerEmail: "owner-recovery@example.test", ownerDisplayName: "Owner", ownerDeviceId: OWNER_DEVICE_ID,
        ownerDeviceName: "Owner device", ownerDeviceToken: OWNER_TOKEN,
        encryptedManagementKey: { algorithm: "AES-GCM", ciphertext: "opaque" },
      },
    });
    const bearer = (token: string) => ({ authorization: `Bearer ${token}` });
    const database = new DatabaseSync(databasePath);
    try {
      const now = new Date().toISOString();
      database.prepare(`INSERT INTO devices
        (device_id, user_id, token_hash, name, scope, client_type, created_at, revoked_at, self_recovery_allowed)
        VALUES (?, ?, ?, 'Second full', 'full', 'desktop', ?, ?, 1)`)
        .run(secondId, OWNER_ID, createHash("sha256").update(secondToken).digest(), now, now);
      database.prepare(`INSERT INTO devices
        (device_id, user_id, token_hash, name, scope, client_type, created_at, revoked_at)
        VALUES (?, ?, ?, 'Mirror', 'mirror-read', 'desktop', ?, ?)`)
        .run(mirrorId, OWNER_ID, createHash("sha256").update(mirrorToken).digest(), now, now);
      database.prepare(`INSERT INTO users
        (user_id, organization_id, email, display_name, role, status, created_at)
        VALUES (?, ?, 'other-recovery@example.test', 'Other user', 'member', 'active', ?)`)
        .run(otherUserId, ORGANIZATION_ID, now);
      database.prepare(`INSERT INTO devices
        (device_id, user_id, token_hash, name, scope, client_type, created_at, revoked_at)
        VALUES (?, ?, ?, 'Other full', 'full', 'desktop', ?, NULL)`)
        .run(otherDeviceId, otherUserId, createHash("sha256").update(otherToken).digest(), now);
      database.prepare(`INSERT INTO devices
        (device_id, user_id, token_hash, name, scope, client_type, created_at, revoked_at)
        VALUES (?, ?, ?, 'Unrelated invalid hash', 'full', 'desktop', ?, ?)`)
        .run(unrelatedDeviceId, otherUserId, 9_007_199_254_740_991n, now, now);

      const recoveryRows = () => ({
        devices: database.prepare(`SELECT device_id, user_id, token_hash, scope, revoked_at, self_recovery_allowed
          FROM devices ORDER BY device_id`).all(),
        revocations: database.prepare(`SELECT organization_id, user_id, revision, minimum_epoch, updated_at, row_sha256
          FROM user_revocation_state ORDER BY user_id`).all(),
      });
      const beforeRejected = recoveryRows();
      for (const token of [otherToken, "u".repeat(43), mirrorToken]) {
        const rejected = await recoveryApp.inject({ method: "POST", url: "/api/v1/devices/recover-current",
          headers: bearer(token) });
        expect(rejected.statusCode).toBe(401);
        expect(rejected.json().error).toMatchObject({
          code: "UNAUTHORIZED", message: "Valid revoked full-device authentication is required",
        });
        expect(recoveryRows()).toEqual(beforeRejected);
      }

      expect((await recoveryApp.inject({ method: "POST", url: "/api/v1/devices/recover-current",
        headers: bearer(OWNER_TOKEN) })).statusCode).toBe(401);
      const activeExists = await recoveryApp.inject({ method: "POST", url: "/api/v1/devices/recover-current",
        headers: bearer(secondToken) });
      expect(activeExists.statusCode).toBe(409);
      expect(activeExists.json().error.code).toBe("REVISION_CONFLICT");

      expect((await recoveryApp.inject({ method: "DELETE", url: `/api/v1/devices/${OWNER_DEVICE_ID}`,
        headers: bearer(OWNER_TOKEN) })).statusCode).toBe(204);
      const firstReplacement = { deviceId: randomUUID(), deviceToken: randomBytes(32).toString("base64url") };
      const first = await recoveryApp.inject({ method: "POST", url: "/api/v1/devices/recover-current",
        headers: bearer(secondToken), payload: firstReplacement });
      expect(first.statusCode).toBe(200);
      expect(first.json()).toEqual({ deviceId: firstReplacement.deviceId, state: "active", revocationRevision: 1 });

      const blockedByRecovered = await recoveryApp.inject({ method: "POST", url: "/api/v1/devices/recover-current",
        headers: bearer(OWNER_TOKEN) });
      expect(blockedByRecovered.statusCode).toBe(409);
      expect((await recoveryApp.inject({ method: "DELETE", url: `/api/v1/devices/${firstReplacement.deviceId}`,
        headers: bearer(firstReplacement.deviceToken) })).statusCode).toBe(204);
      const secondReplacement = { deviceId: randomUUID(), deviceToken: randomBytes(32).toString("base64url") };
      const second = await recoveryApp.inject({ method: "POST", url: "/api/v1/devices/recover-current",
        headers: bearer(OWNER_TOKEN), payload: secondReplacement });
      expect(second.statusCode).toBe(200);
      expect(second.json()).toEqual({ deviceId: secondReplacement.deviceId, state: "active", revocationRevision: 2 });

      const revokedSecond = database.prepare("SELECT revoked_at FROM devices WHERE device_id = ?")
        .get(firstReplacement.deviceId) as { revoked_at: string };
      expect((await recoveryApp.inject({ method: "DELETE", url: `/api/v1/devices/${firstReplacement.deviceId}`,
        headers: bearer(secondReplacement.deviceToken) })).statusCode).toBe(204);
      expect(database.prepare("SELECT revoked_at, self_recovery_allowed FROM devices WHERE device_id = ?")
        .get(firstReplacement.deviceId)).toMatchObject({ revoked_at: revokedSecond.revoked_at, self_recovery_allowed: 0 });
      const afterExplicitRevocation = recoveryRows();
      expect((await recoveryApp.inject({ method: "POST", url: "/api/v1/devices/recover-current",
        headers: bearer(secondToken) })).statusCode).toBe(401);
      expect(recoveryRows()).toEqual(afterExplicitRevocation);

      expect((await recoveryApp.inject({ method: "POST", url: "/api/v1/devices/recover-current",
        headers: bearer(mirrorToken) })).statusCode).toBe(401);
      expect((await recoveryApp.inject({ method: "POST", url: "/api/v1/devices/recover-current",
        headers: bearer("w".repeat(43)) })).statusCode).toBe(401);
      database.prepare("UPDATE users SET status = 'suspended' WHERE user_id = ?").run(OWNER_ID);
      database.prepare("UPDATE devices SET revoked_at = ?, self_recovery_allowed = 1 WHERE device_id = ?")
        .run(now, OWNER_DEVICE_ID);
      expect((await recoveryApp.inject({ method: "POST", url: "/api/v1/devices/recover-current",
        headers: bearer(OWNER_TOKEN) })).statusCode).toBe(401);

      const authority = database.prepare(`SELECT organization_id, user_id, revision, minimum_epoch, updated_at, row_sha256
        FROM user_revocation_state WHERE user_id = ?`).get(OWNER_ID) as {
          organization_id: string; user_id: string; revision: number; minimum_epoch: number;
          updated_at: string; row_sha256: string
        };
      expect(authority).toMatchObject({ revision: 2, minimum_epoch: 0 });
      expect(authority.row_sha256).toBe(createHash("sha256").update(JSON.stringify([
        "user_revocation_state", 1, authority.organization_id, authority.user_id,
        authority.revision, authority.minimum_epoch, authority.updated_at,
      ])).digest("hex"));
    } finally {
      database.close();
      await recoveryApp.close();
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
