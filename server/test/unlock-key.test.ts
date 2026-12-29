import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes, randomUUID, webcrypto } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildServer } from "../src/app.js";
import type { ServerConfig } from "../src/config.js";

const ORGANIZATION_ID = randomUUID();
const OWNER_ID = randomUUID();
const OWNER_DEVICE_ID = randomUUID();
const OWNER_TOKEN = randomBytes(32).toString("base64url");

const b64 = (length: number) => randomBytes(length).toString("base64url");
const kdf = () => ({ name: "argon2id", salt: b64(16), userKekSalt: b64(32), memoryKiB: 65536, iterations: 3, parallelism: 1 });
const userWrap = (extra: Record<string, unknown> = {}) => ({
  recipientType: "user", recipientId: OWNER_ID, algorithm: "AES-GCM", iv: b64(12), ciphertext: b64(48), ...extra,
});

function envelope(spaceId: string, vaultId = randomUUID()) {
  return {
    format: "key-vault-envelope", formatVersion: 1, vaultId, spaceId, kdf: kdf(),
    wrappedKeys: [userWrap(), { recipientType: "organization-management", recipientId: ORGANIZATION_ID,
      algorithm: "AES-GCM", iv: b64(12), ciphertext: b64(48) }],
    payload: { algorithm: "AES-GCM", iv: b64(12), ciphertext: b64(64) },
    payloadHash: b64(32),
  };
}

describe("PUT /api/v1/unlock-key rewrap authentication tag", () => {
  const directory = mkdtempSync(join(tmpdir(), "key-vault-unlock-key-test-"));
  let app: Awaited<ReturnType<typeof buildServer>>;
  let baseUrl: string;
  const spaces: Record<"shared" | "personal", string> = { shared: randomUUID(), personal: randomUUID() };

  beforeAll(async () => {
    const config: ServerConfig = {
      port: 8787, host: "127.0.0.1", databasePath: join(directory, "vault.sqlite"),
      allowedOrigins: ["https://vault.example.test"], revisionRetention: 2, maxEnvelopeBytes: 64 * 1024, trustProxy: false,
      bootstrap: {
        organizationId: ORGANIZATION_ID, organizationName: "Unlock key test", ownerUserId: OWNER_ID,
        ownerEmail: ["owner", "example.test"].join("@"), ownerDisplayName: "Owner", ownerDeviceId: OWNER_DEVICE_ID,
        ownerDeviceName: "Owner device", ownerDeviceToken: OWNER_TOKEN, encryptedManagementKey: userWrap(),
      },
    };
    app = await buildServer(config);
    baseUrl = await app.listen({ host: "127.0.0.1", port: 0 });
    for (const kind of ["shared", "personal"] as const) {
      const created = await app.inject({ method: "POST", url: "/api/v1/spaces", headers: { authorization: `Bearer ${OWNER_TOKEN}` },
        payload: { id: spaces[kind], kind, envelope: envelope(spaces[kind]) } });
      expect(created.statusCode).toBe(201);
    }
  });

  afterAll(async () => {
    await app.close();
    rmSync(directory, { recursive: true, force: true });
  });

  const put = (tag: (kind: string) => Record<string, unknown>) => {
    const sharedKdf = kdf();
    const body = {
      shared: { spaceId: spaces.shared, expectedGeneration: 0, wrappedKey: userWrap({ generation: 1, kdf: sharedKdf, ...tag("shared") }) },
      personal: { spaceId: spaces.personal, expectedGeneration: 0, wrappedKey: userWrap({ generation: 1, kdf: sharedKdf, ...tag("personal") }) },
      management: { expectedGeneration: 0, wrappedKey: userWrap({ generation: 1, kdf: sharedKdf, ...tag("management") }) },
    };
    return app.inject({ method: "PUT", url: "/api/v1/unlock-key", headers: { authorization: `Bearer ${OWNER_TOKEN}` }, payload: body });
  };

  it("refuses a replacement wrap without a rewrap tag", async () => {
    expect((await put(() => ({}))).statusCode).toBe(400);
  });

  it("refuses a rewrap tag that is not 32 bytes", async () => {
    expect((await put(() => ({ rewrapTag: b64(31) }))).statusCode).toBe(400);
  });

  it("stores a 32-byte rewrap tag with each replacement wrap and returns it to readers", async () => {
    const tags = { shared: b64(32), personal: b64(32), management: b64(32) };
    const changed = await put((kind) => ({ rewrapTag: tags[kind as keyof typeof tags] }));
    expect(changed.statusCode, changed.body).toBe(200);
    for (const kind of ["shared", "personal"] as const) {
      const pulled = await app.inject({ method: "GET", url: `/api/v1/spaces/${spaces[kind]}`, headers: { authorization: `Bearer ${OWNER_TOKEN}` } });
      const own = pulled.json().envelope.wrappedKeys.find((item: { recipientType: string }) => item.recipientType === "user");
      expect(own.rewrapTag).toBe(tags[kind]);
    }
    const management = await app.inject({ method: "GET", url: "/api/v1/unlock-key/management-wrap", headers: { authorization: `Bearer ${OWNER_TOKEN}` } });
    expect(management.json().wrappedManagementKey.rewrapTag).toBe(tags.management);
  });

  it("commits each v2 revision together with its new key wrap", async () => {
    const headers = { authorization: `Bearer ${OWNER_TOKEN}` };
    const sharedUrl = `${baseUrl}/api/v1/spaces/${spaces.shared}`;
    const beforeProof = await (await fetch(sharedUrl, { headers })).json();
    const recipientProof = b64(32);
    const proofReply = await fetch(`${sharedUrl}/recipient-proof`, {
      method: "PUT", headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ expectedRevision: beforeProof.revision, recipientProof }),
    });
    expect(proofReply.status, await proofReply.text()).toBe(200);
    const afterProof = await (await fetch(sharedUrl, { headers })).json();
    expect(afterProof.revision).toBe(beforeProof.revision + 1);
    expect(afterProof.envelope).toEqual({
      ...beforeProof.envelope,
      wrappedKeys: [{ ...beforeProof.envelope.wrappedKeys[0], recipientProof }, beforeProof.envelope.wrappedKeys[1]],
    });
    const nextKdf = kdf();
    const candidates = [] as Array<{
      original: ReturnType<typeof envelope>;
      request: { spaceId: string; expectedGeneration: number; expectedRevision: number;
        wrappedKey: ReturnType<typeof userWrap>; syncRevision: { revision: number; mac: string } };
    }>;
    for (const kind of ["shared", "personal"] as const) {
      const spaceId = spaces[kind], url = `/api/v1/spaces/${spaceId}`;
      const current = (await app.inject({ method: "GET", url, headers })).json();
      const expectedRevision = current.revision + 1;
      const original = { ...current.envelope, formatVersion: 2, syncRevision: { revision: expectedRevision, mac: b64(32) } };
      const migrated = await app.inject({ method: "PUT", url, headers: { ...headers, "if-match": String(current.revision) },
        payload: { envelope: original } });
      expect(migrated.statusCode, migrated.body).toBe(200);
      const expectedGeneration = original.wrappedKeys[0].generation ?? 0;
      candidates.push({ original, request: {
        spaceId, expectedGeneration, expectedRevision,
        wrappedKey: userWrap({ generation: expectedGeneration + 1, kdf: nextKdf, rewrapTag: b64(32),
          ...(kind === "shared" ? { recipientProof: b64(32) } : {}) }),
        syncRevision: { revision: expectedRevision + 1, mac: b64(32) },
      } });
    }
    const shared = candidates[0]!.request, personal = candidates[1]!.request;
    const currentManagement = await app.inject({ method: "GET", url: "/api/v1/unlock-key/management-wrap", headers });
    const expectedGeneration = currentManagement.json().wrappedManagementKey.generation ?? 0;
    const management = { expectedGeneration,
      wrappedKey: userWrap({ generation: expectedGeneration + 1, kdf: nextKdf, rewrapTag: b64(32) }) };
    const update = (personalUpdate: typeof personal) => app.inject({
      method: "PUT", url: "/api/v1/unlock-key", headers, payload: { shared, personal: personalUpdate, management },
    });
    const wrongRevision = await update({ ...personal,
      syncRevision: { ...personal.syncRevision, revision: personal.syncRevision.revision + 1 } });
    expect(wrongRevision.statusCode).toBe(400);
    for (const { request } of candidates) {
      const result = await app.inject({ method: "GET", url: `/api/v1/spaces/${request.spaceId}`, headers });
      expect(result.json().revision).toBe(request.expectedRevision);
    }

    const changed = await update(personal);
    expect(changed.statusCode, changed.body).toBe(200);
    expect(changed.json().spaces).toEqual({
      shared: { revision: shared.syncRevision.revision, generation: shared.expectedGeneration + 1 },
      personal: { revision: personal.syncRevision.revision, generation: personal.expectedGeneration + 1 },
    });
    for (const { original, request } of candidates) {
      const result = await app.inject({ method: "GET", url: `/api/v1/spaces/${request.spaceId}`, headers });
      expect(result.json().envelope).toEqual({
        ...original, wrappedKeys: [request.wrappedKey, original.wrappedKeys[1]], syncRevision: request.syncRevision,
      });
    }
  });

  it("rejects an old client removing a recipient proof over HTTP without changing the stored Space", async () => {
    const headers = { authorization: `Bearer ${OWNER_TOKEN}`, "content-type": "application/json" };
    const url = `${baseUrl}/api/v1/spaces/${spaces.shared}`;
    const before = await (await fetch(url, { headers })).json();
    const { recipientProof, ...legacyWrap } = before.envelope.wrappedKeys[0];
    expect(recipientProof).toEqual(expect.any(String));
    const nextKdf = kdf();
    const personal = await (await fetch(`${baseUrl}/api/v1/spaces/${spaces.personal}`, { headers })).json();
    const management = await (await fetch(`${baseUrl}/api/v1/unlock-key/management-wrap`, { headers })).json();
    const personalGeneration = personal.envelope.wrappedKeys[0].generation;
    const managementGeneration = management.wrappedManagementKey.generation;
    const response = await fetch(`${baseUrl}/api/v1/unlock-key`, {
      method: "PUT", headers, body: JSON.stringify({
        shared: { spaceId: spaces.shared, expectedGeneration: legacyWrap.generation, expectedRevision: before.revision,
          wrappedKey: { ...legacyWrap, ...userWrap({ generation: legacyWrap.generation + 1, kdf: nextKdf,
            rewrapTag: b64(32) }) },
          syncRevision: { revision: before.revision + 1, mac: b64(32) } },
        personal: { spaceId: spaces.personal, expectedRevision: personal.revision, expectedGeneration: personalGeneration,
          wrappedKey: userWrap({ generation: personalGeneration + 1, kdf: nextKdf, rewrapTag: b64(32) }),
          syncRevision: { revision: personal.revision + 1, mac: b64(32) } },
        management: { expectedGeneration: managementGeneration,
          wrappedKey: userWrap({ generation: managementGeneration + 1, kdf: nextKdf, rewrapTag: b64(32) }) },
      }),
    });
    expect(response.status).toBe(426);
    expect((await response.json()).error).toMatchObject({
      code: "INCOMPATIBLE_CLIENT", message: "Key Vault: このアプリを新しい版にしてください",
    });
    expect(await (await fetch(url, { headers })).json()).toEqual(before);
  });
});

describe("PUT /api/v1/unlock-key for a member who may only read the shared Space", () => {
  const directory = mkdtempSync(join(tmpdir(), "key-vault-unlock-key-reader-"));
  const databasePath = join(directory, "vault.sqlite");
  let app: Awaited<ReturnType<typeof buildServer>>;
  const owner = (token = OWNER_TOKEN) => ({ authorization: `Bearer ${token}` });
  const publicKey = async () => {
    const pair = await webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    return Buffer.from(await webcrypto.subtle.exportKey("raw", pair.publicKey)).toString("base64url");
  };

  beforeAll(async () => {
    app = await buildServer({
      port: 8787, host: "127.0.0.1", databasePath, allowedOrigins: ["https://vault.example.test"], revisionRetention: 2,
      maxEnvelopeBytes: 64 * 1024, trustProxy: false,
      bootstrap: {
        organizationId: ORGANIZATION_ID, organizationName: "Unlock key reader test", ownerUserId: OWNER_ID,
        ownerEmail: ["owner", "example.test"].join("@"), ownerDisplayName: "Owner", ownerDeviceId: OWNER_DEVICE_ID,
        ownerDeviceName: "Owner device", ownerDeviceToken: OWNER_TOKEN, encryptedManagementKey: userWrap(),
      },
    });
  });

  afterAll(async () => {
    await app.close();
    rmSync(directory, { recursive: true, force: true });
  });

  /** Invites a member through the real provisioning routes, then lowers the shared membership to read. */
  async function readOnlyMember() {
    const invitation = await app.inject({ method: "POST", url: "/api/v1/owner/invitations", headers: owner(),
      payload: { email: ["reader", "example.test"].join("@"), displayName: "Reader", role: "member" } });
    expect(invitation.statusCode, invitation.body).toBe(201);
    const invite = invitation.json() as { id: string; code: string };
    const staffPublicKey = await publicKey(), ownerPublicKey = await publicKey();
    const claim = await app.inject({ method: "POST", url: `/api/v1/invitations/${invite.code}/claim`,
      payload: { invitationId: invite.id, deviceId: randomUUID(), deviceName: "Reader device", clientType: "browser", staffPublicKey } });
    expect(claim.statusCode, claim.body).toBe(202);
    const claimed = claim.json() as { userId: string; provisioningToken: string };
    const sharedSpaceId = randomUUID(), personalSpaceId = randomUUID();
    const baseShared = envelope(sharedSpaceId);
    expect((await app.inject({ method: "POST", url: "/api/v1/spaces", headers: owner(),
      payload: { id: sharedSpaceId, kind: "shared", envelope: baseShared } })).statusCode).toBe(201);
    const personalManagementWrappedKey = { recipientType: "organization-management", recipientId: ORGANIZATION_ID,
      algorithm: "AES-GCM", iv: b64(12), ciphertext: b64(48) };
    const encryptedOwnerBundle = { format: "key-vault-staff-provisioning", version: 1,
      algorithm: "ECDH-P256+HKDF-SHA256+AES-256-GCM", senderPublicKey: ownerPublicKey, recipientPublicKey: staffPublicKey,
      salt: b64(32), iv: b64(12), ciphertext: b64(256) };
    const provision = await app.inject({ method: "POST", url: `/api/v1/owner/staff-provisioning/${invite.id}/provision`,
      headers: owner(), payload: { ownerPublicKey, encryptedOwnerBundle, sharedSpaceId, expectedSharedRevision: 1, personalSpaceId,
        personalManagementWrappedKey } });
    expect(provision.statusCode, provision.body).toBe(200);
    const memberWrap = () => ({ recipientType: "user", recipientId: claimed.userId, algorithm: "AES-GCM", iv: b64(12), ciphertext: b64(48) });
    const personal = envelope(personalSpaceId);
    const wrapped = await app.inject({ method: "POST", url: `/api/v1/staff-provisioning/${invite.id}/wrapped`,
      headers: { authorization: `Provisioning ${claimed.provisioningToken}` }, payload: {
        sharedEnvelope: { ...baseShared, wrappedKeys: [...baseShared.wrappedKeys, memberWrap()] },
        personalEnvelope: { ...personal, wrappedKeys: [personalManagementWrappedKey, memberWrap()] },
      } });
    expect(wrapped.statusCode, wrapped.body).toBe(200);
    const finalized = await app.inject({ method: "POST", url: `/api/v1/owner/staff-provisioning/${invite.id}/finalize`,
      headers: owner(), payload: {} });
    expect(finalized.statusCode, finalized.body).toBe(200);
    const database = new DatabaseSync(databasePath);
    try {
      const lowered = database.prepare("UPDATE space_members SET permission = 'read' WHERE space_id = ? AND user_id = ?")
        .run(sharedSpaceId, claimed.userId);
      expect(lowered.changes).toBe(1);
    } finally { database.close(); }
    return { userId: claimed.userId, token: claimed.provisioningToken, sharedSpaceId, personalSpaceId };
  }

  it("replaces only the reader's own wrap in the shared Space and leaves every other wrap untouched", async () => {
    const reader = await readOnlyMember();
    const before = (await app.inject({ method: "GET", url: `/api/v1/spaces/${reader.sharedSpaceId}`, headers: owner() })).json();
    const nextKdf = kdf();
    const rewrap = () => ({ recipientType: "user", recipientId: reader.userId, algorithm: "AES-GCM", iv: b64(12), ciphertext: b64(48),
      generation: 1, kdf: nextKdf, rewrapTag: b64(32) });
    const shared = rewrap(), personal = rewrap();
    const changed = await app.inject({ method: "PUT", url: "/api/v1/unlock-key", headers: owner(reader.token), payload: {
      shared: { spaceId: reader.sharedSpaceId, expectedGeneration: 0, wrappedKey: shared },
      personal: { spaceId: reader.personalSpaceId, expectedGeneration: 0, wrappedKey: personal },
    } });
    expect(changed.statusCode, changed.body).toBe(200);
    const after = (await app.inject({ method: "GET", url: `/api/v1/spaces/${reader.sharedSpaceId}`, headers: owner() })).json();
    const others = (value: { envelope: { wrappedKeys: Array<{ recipientId: string }> } }) =>
      value.envelope.wrappedKeys.filter((item) => item.recipientId !== reader.userId);
    expect(others(after)).toEqual(others(before));
    expect(after.envelope.payload).toEqual(before.envelope.payload);
    expect(after.envelope.wrappedKeys.find((item: { recipientId: string }) => item.recipientId === reader.userId)).toEqual(shared);
    const write = await app.inject({ method: "PUT", url: `/api/v1/spaces/${reader.sharedSpaceId}`,
      headers: { ...owner(reader.token), "if-match": `"${after.revision}"` }, payload: { envelope: after.envelope } });
    expect(write.statusCode).toBe(404);
  });
});
