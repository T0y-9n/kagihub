import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildServer } from "../src/app.js";
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";
import { expect, it } from "vitest";
import { VaultDatabase } from "../src/database.js";
import { verifyRevocationPage } from "../../src/core/revocationHistory";

it("失効履歴と失効の本体を同じ取引で確定し、古い版での更新を取り消す", () => {
  const organizationId = randomUUID();
  const userId = randomUUID();
  const deviceId = randomUUID();
  const signingKeyId = randomUUID();
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const rawPublicKey = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
  const db = new VaultDatabase({
    port: 8787, host: "127.0.0.1", databasePath: ":memory:", allowedOrigins: [],
    revisionRetention: 2, maxEnvelopeBytes: 65536, trustProxy: false,
    bootstrap: { organizationId, organizationName: "Test", ownerUserId: userId, ownerEmail: "owner@example.test",
      ownerDisplayName: "Owner", ownerDeviceId: deviceId, ownerDeviceName: "Owner device",
      ownerDeviceToken: "isolated-owner-test-device-token", encryptedManagementKey: {} },
  });
  try {
    const zeroHash = "0".repeat(64);
    const payload = (revision: number, previousHash: string, action: string, devices: string[]) => JSON.stringify([
      "key-vault/revocation-history/v1", organizationId, revision - 1, previousHash, revision,
      userId, deviceId, signingKeyId, "owner", action, userId, devices, [],
    ]);
    const checkpoint = payload(1, zeroHash, "checkpoint", []);
    const proof = (value: string) => sign(null, Buffer.from(value), privateKey).toString("base64url");
    const digest = (value: string) => createHash("sha256").update(value).digest("hex");
    expect(() => db.appendRevocationHistory(organizationId, 0, zeroHash, checkpoint, proof(checkpoint), rawPublicKey)).toThrow();
    db.transaction(() => db.appendRevocationHistory(organizationId, 0, zeroHash, checkpoint, proof(checkpoint), rawPublicKey));
    const next = payload(2, digest(checkpoint), "device-revoke", [deviceId]);
    const revokedAt = () => db.db.prepare("SELECT revoked_at FROM devices WHERE device_id = ?").get(deviceId)?.revoked_at;
    const historySize = () => db.db.prepare("SELECT count(*) AS size FROM revocation_history WHERE organization_id = ?").get(organizationId)?.size;

    expect(() => db.transaction(() => {
      db.db.prepare("UPDATE devices SET revoked_at = ? WHERE device_id = ?").run("2026-12-10T00:00:00Z", deviceId);
      db.appendRevocationHistory(organizationId, 0, zeroHash, next, proof(next), rawPublicKey);
    })).toThrow("REVOCATION_HISTORY_LINK_INVALID");
    expect(revokedAt()).toBeNull();
    expect(historySize()).toBe(1);
    expect(() => db.transaction(() => {
      db.db.prepare("UPDATE devices SET revoked_at = ? WHERE device_id = ?").run("2026-12-10T00:00:00Z", deviceId);
      db.appendRevocationHistory(organizationId, 1, digest(checkpoint), next, proof(checkpoint), rawPublicKey);
    })).toThrow("REVOCATION_HISTORY_SIGNATURE_INVALID");
    expect(revokedAt()).toBeNull();
    expect(historySize()).toBe(1);

    db.transaction(() => {
      db.db.prepare("UPDATE devices SET revoked_at = ? WHERE device_id = ?").run("2026-12-10T00:00:00Z", deviceId);
      db.appendRevocationHistory(organizationId, 1, digest(checkpoint), next, proof(next), rawPublicKey);
    });
    expect(revokedAt()).toBe("2026-12-10T00:00:00Z");
    expect(historySize()).toBe(2);
  } finally {
    db.close();
  }
});

it("署名付き履歴の開始後は通常の端末失効も署名と同時に確定する", async () => {
  const directory = mkdtempSync(join(tmpdir(), "kv-revocation-history-"));
  const databasePath = join(directory, "vault.sqlite");
  const [organizationId, userId, deviceId, signingKeyId, targetId, alreadyRevoked] = Array.from({ length: 6 }, () => randomUUID());
  const token = randomBytes(32).toString("base64url");
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const trustedKey = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
  const config = {
    port: 8787, host: "127.0.0.1", databasePath, allowedOrigins: ["https://vault.example.test"],
    revisionRetention: 2, maxEnvelopeBytes: 65536, trustProxy: false,
    bootstrap: { organizationId: organizationId!, organizationName: "Test", ownerUserId: userId!,
      ownerEmail: "owner@example.test", ownerDisplayName: "Owner", ownerDeviceId: deviceId!,
      ownerDeviceName: "Owner device", ownerDeviceToken: token, encryptedManagementKey: {},
      ownerSigningKey: { signingKeyId: signingKeyId!, publicKey: trustedKey, generation: 1 as const } },
  };
  const db = new VaultDatabase(config);
  const app = await buildServer(config);
  try {
    const zeroHash = "0".repeat(64);
    const now = new Date().toISOString();
    db.db.prepare("INSERT INTO devices (device_id,user_id,token_hash,name,created_at) VALUES (?,?,?,?,?)")
      .run(targetId!, userId!, randomBytes(32), "Target", now);
    db.db.prepare("INSERT INTO devices (device_id,user_id,token_hash,name,created_at,revoked_at) VALUES (?,?,?,?,?,?)")
      .run(alreadyRevoked!, userId!, randomBytes(32), "Old device", now, now);
    const payload = (revision: number, previousHash: string, action: string, devices: string[]) => JSON.stringify([
      "key-vault/revocation-history/v1", organizationId, revision - 1, previousHash, revision,
      userId, deviceId, signingKeyId, "owner", action, userId, devices, [],
    ]);
    const proof = (value: string) => sign(null, Buffer.from(value), privateKey).toString("base64url");
    const checkpoint = payload(1, zeroHash, "checkpoint", [alreadyRevoked!]);
    const url = await app.listen({ port: 0, host: "127.0.0.1" });
    const checkpointUrl = `${url}/api/v1/owner/revocation-history/checkpoint`;
    const headers = { authorization: `Bearer ${token}` };
    const draft = await fetch(checkpointUrl, { headers });
    expect(draft.status).toBe(200);
    expect(await draft.json()).toEqual({ payload: checkpoint, head: null });
    const commit = (signature: string) => fetch(checkpointUrl, {
      method: "POST", headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ signature }),
    });
    expect((await commit(proof(checkpoint.replace(alreadyRevoked!, targetId!)))).status).toBe(403);
    const created = await commit(proof(checkpoint));
    expect(created.status).toBe(201);
    const { head } = await created.json() as { head: { revision: number; hash: string } };
    expect((await commit(proof(checkpoint))).status).toBe(409);
    const remove = (signature?: string) => fetch(`${url}/api/v1/devices/${targetId}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${token}`, ...(signature ? { "content-type": "application/json" } : {}) },
      ...(signature ? { body: JSON.stringify({ history: { previousRevision: head.revision, previousHash: head.hash, signature } }) } : {}),
    });
    const target = () => db.db.prepare("SELECT revoked_at FROM devices WHERE device_id = ?").get(targetId!)?.revoked_at;
    expect((await remove()).status).toBe(409);
    expect((await remove(proof(checkpoint))).status).toBe(403);
    expect(target()).toBeNull();
    const next = payload(2, head.hash, "device-revoke", [targetId!]);
    expect((await remove(proof(next))).status).toBe(204);
    expect(target()).toBeTypeOf("string");
    const historyUrl = `${url}/api/v1/devices/revocation-history`;
    expect((await fetch(historyUrl)).status).toBe(401);
    expect((await fetch(`${historyUrl}?after=9007199254740992`, { headers })).status).toBe(400);
    const response = await fetch(`${historyUrl}?after=1`, { headers });
    expect(response.status).toBe(200);
    const received = await response.json();
    const nextHead = { revision: 2, hash: createHash("sha256").update(next).digest("hex") };
    expect(received).toEqual({ head: nextHead, records: [{ payload: next, signature: proof(next) }] });
    const authority = { organizationId: organizationId!, userId: userId!, deviceId: deviceId!,
      signingKeyId: signingKeyId!, role: "owner" as const, publicKey: trustedKey };
    expect(await verifyRevocationPage({ ...head, organizationId: organizationId! }, received, () => authority))
      .toEqual({ ...nextHead, organizationId });
    const complete = await fetch(historyUrl, { headers });
    expect(await verifyRevocationPage(null, await complete.json(), () => authority))
      .toEqual({ ...nextHead, organizationId });
    expect(db.db.prepare("SELECT payload_json FROM revocation_history WHERE organization_id = ? AND revision = 2")
      .get(organizationId!)?.payload_json).toBe(next);
    const staffId = randomUUID();
    const staffDevice = randomUUID();
    db.db.prepare("INSERT INTO users(user_id,organization_id,email,display_name,role,status,created_at) VALUES(?,?,?,?,'member','active',?)")
      .run(staffId, organizationId!, "staff@example.test", "Staff", now);
    db.db.prepare("INSERT INTO devices(device_id,user_id,token_hash,name,created_at) VALUES(?,?,?,?,?)")
      .run(staffDevice, staffId, randomBytes(32), "Staff device", now);
    const staffHead = createHash("sha256").update(next).digest("hex");
    const suspend = (signature?: string) => fetch(`${url}/api/v1/owner/users/${staffId}/suspend`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, ...(signature ? { "content-type": "application/json" } : {}) },
      ...(signature ? { body: JSON.stringify({ history: { previousRevision: 2, previousHash: staffHead, signature } }) } : {}),
    });
    const staffPayload = (devices: string[]) => JSON.stringify(["key-vault/revocation-history/v1", organizationId,
      2, staffHead, 3, userId, deviceId, signingKeyId, "owner", "staff-suspend", staffId, devices, []]);
    expect((await suspend()).status).toBe(409);
    expect((await suspend(proof(staffPayload([])))).status).toBe(403);
    expect(db.db.prepare("SELECT status FROM users WHERE user_id = ?").get(staffId)?.status).toBe("active");
    const signedStaff = staffPayload([staffDevice]);
    expect((await suspend(proof(signedStaff))).status).toBe(200);
    expect(db.db.prepare("SELECT status FROM users WHERE user_id = ?").get(staffId)?.status).toBe("suspended");
    expect(db.db.prepare("SELECT payload_json FROM revocation_history WHERE organization_id = ? AND revision = 3")
      .get(organizationId!)?.payload_json).toBe(signedStaff);

    const recoveryPair = generateKeyPairSync("ed25519");
    const recoveryKey = recoveryPair.publicKey
      .export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
    const staffHash = createHash("sha256").update(signedStaff).digest("hex");
    const recoveryRegistration = JSON.stringify([...JSON.parse(payload(4, staffHash, "owner-recovery-key", [])), [recoveryKey]]);
    const registerRecoveryKey = (signature: string) => fetch(`${url}/api/v1/owner/revocation-history/recovery-key`, {
      method: "POST", headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ publicKey: recoveryKey, history: { previousRevision: 3, previousHash: staffHash, signature } }),
    });
    expect((await registerRecoveryKey(proof(recoveryRegistration.replace(recoveryKey, trustedKey)))).status).toBe(403);
    expect((await registerRecoveryKey(proof(recoveryRegistration))).status).toBe(201);
    expect((await registerRecoveryKey(proof(recoveryRegistration))).status).toBe(409);
    const recoveryHead = createHash("sha256").update(recoveryRegistration).digest("hex");
    const recoverySignature = proof(payload(5, recoveryHead, "device-revoke", [deviceId!]));
    const selfRevoked = await fetch(`${url}/api/v1/devices/${deviceId}`, {
      method: "DELETE", headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ history: { previousRevision: 4, previousHash: recoveryHead, signature: recoverySignature } }),
    });
    expect(selfRevoked.status).toBe(204);
    const newDeviceId = randomUUID();
    const newToken = randomBytes(32).toString("base64url");
    const newKeyId = randomUUID();
    const newPublicKey = generateKeyPairSync("ed25519").publicKey
      .export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
    const previousHash = createHash("sha256").update(payload(5, recoveryHead, "device-revoke", [deviceId!])).digest("hex");
    const ownerRecovered = JSON.stringify(["key-vault/revocation-history/v1", organizationId, 5, previousHash, 6,
      userId, deviceId, signingKeyId, "owner", "owner-recover", userId, [deviceId], [signingKeyId],
      [newDeviceId, newKeyId, newPublicKey]]);
    const recover = (signature: string) => fetch(`${url}/api/v1/devices/recover-current`, {
      method: "POST", headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ deviceId: newDeviceId, deviceToken: newToken, ownerRecovery: {
        signingKeyId: newKeyId, publicKey: newPublicKey, previousRevision: 5, previousHash, signature,
      } }),
    });
    expect((await recover(proof(ownerRecovered))).status).toBe(403);
    const recoveryProof = sign(null, Buffer.from(ownerRecovered), recoveryPair.privateKey).toString("base64url");
    const recovered = await recover(recoveryProof);
    expect(recovered.status).toBe(200);
    expect(await recovered.json()).toMatchObject({ deviceId: newDeviceId, state: "active" });
    expect((await recover(recoveryProof)).status).toBe(401);
    const keepOldRevoked = await fetch(historyUrl, { headers });
    expect(keepOldRevoked.status).toBe(401);
    const replacementHistory = await fetch(`${historyUrl}?after=4`, { headers: { authorization: `Bearer ${newToken}` } });
    expect(replacementHistory.status).toBe(200);
    const replacementRecords = await replacementHistory.json();
    expect(replacementRecords.records).toEqual([
      { payload: payload(5, recoveryHead, "device-revoke", [deviceId!]), signature: recoverySignature },
      { payload: ownerRecovered, signature: recoveryProof },
    ]);
    expect(db.db.prepare("SELECT device_id, signing_key_id FROM owner_signing_roots WHERE organization_id = ?")
      .get(organizationId!)).toEqual({ device_id: newDeviceId, signing_key_id: newKeyId });

  } finally {
    await app.close();
    db.close();
    rmSync(directory, { recursive: true, force: true });
  }
});
