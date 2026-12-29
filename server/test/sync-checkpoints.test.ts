import { createHash, webcrypto } from "node:crypto";
import { afterEach, expect, it } from "vitest";
import { randomBytes, toBase64Url, utf8, type VaultEnvelope } from "../../src/core/index.ts";
import { withSyncRevision } from "../../src/core/syncRevision.ts";
import { indexedDbEncryptedVaultStore } from "../../src/storage/encryptedVaultStore.ts";
import type { VaultSession } from "../../src/storage/vaultPersistence.ts";
import { readVaultSyncConfig, resolveVaultSyncConflict } from "../../src/sync/vaultSync.ts";
import { cleanUp, setUp } from "./synced-vault.ts";

// Node does not say whether it is online. The server in these tests is reachable, so failures must keep their own reason.
Object.defineProperty(navigator, "onLine", { value: true, configurable: true });

afterEach(cleanUp);

async function checkpoint(session: VaultSession, space: "shared" | "personal") {
  return (await readVaultSyncConfig(session))!.spaces[space];
}

function storedRevision(vault: Awaited<ReturnType<typeof setUp>>, space: "shared" | "personal") {
  let revision = 0;
  vault.database((database) => {
    revision = Number(database.prepare("SELECT revision FROM spaces WHERE space_id = ?").get(vault.session.identity.spaceIds[space])!.revision);
  });
  return revision;
}

/** Stores the sync settings as versions before the common base was kept wrote them. */
async function forgetCommonBase(session: VaultSession) {
  const config = structuredClone((await readVaultSyncConfig(session))!);
  delete config.spaces.shared.baseEnvelope;
  delete config.spaces.personal.baseEnvelope;
  const iv = randomBytes(12);
  const key = await webcrypto.subtle.importKey("raw", session.personal.dek, "AES-GCM", false, ["encrypt"]);
  const ciphertext = new Uint8Array(await webcrypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: utf8("Key Vault encrypted sync config v1") }, key, utf8(JSON.stringify(config))));
  const metadata = (await indexedDbEncryptedVaultStore.getMetadata())!;
  await indexedDbEncryptedVaultStore.putMetadata({ ...metadata,
    encryptedSyncConfig: { iv: toBase64Url(iv), ciphertext: toBase64Url(ciphertext) } });
}

it("keeps the progress of the first Space when the next one fails", async () => {
  const vault = await setUp();
  await vault.save({ title: "Shared item", space: "shared" });
  const before = { shared: await checkpoint(vault.session, "shared"), personal: await checkpoint(vault.session, "personal") };
  vault.database((database) => {
    database.prepare("UPDATE spaces SET envelope_json = envelope_json || ' ' WHERE space_id = ?").run(vault.session.identity.spaceIds.personal);
  });

  expect((await vault.sync()).state).toBe("error");

  expect(await checkpoint(vault.session, "shared")).toMatchObject({
    remoteRevision: before.shared.remoteRevision + 1, payloadHash: vault.session.shared.envelope.payloadHash });
  expect(await checkpoint(vault.session, "personal")).toEqual(before.personal);
}, 60_000);

it("recognizes its own upload when the device stopped before recording it", async () => {
  const vault = await setUp();
  await vault.save({ title: "Saved" });
  const stopped = await vault.device();
  expect((await vault.sync()).state).toBe("synced");
  const revision = storedRevision(vault, "personal");

  await vault.openDevice(stopped);
  expect((await checkpoint(vault.session, "personal")).remoteRevision).toBe(revision - 1);
  expect((await vault.sync()).state).toBe("synced");

  expect(storedRevision(vault, "personal")).toBe(revision);
  expect((await checkpoint(vault.session, "personal")).remoteRevision).toBe(revision);
}, 60_000);

it("does not record an upload that cannot be read back exactly", async () => {
  const vault = await setUp();
  await vault.save({ title: "Saved" });
  const before = await checkpoint(vault.session, "personal");
  // The database damages what the server stores, right after the upload.
  vault.database((database) => {
    database.exec("CREATE TRIGGER damage AFTER UPDATE OF envelope_json ON spaces BEGIN UPDATE spaces SET envelope_json = envelope_json || ' ' WHERE space_id = NEW.space_id; END");
  });

  expect((await vault.sync()).state).not.toBe("synced");

  expect(storedRevision(vault, "personal")).toBe(before.remoteRevision + 1);
  expect(await checkpoint(vault.session, "personal")).toEqual(before);
}, 60_000);

it("takes nothing from a Vault whose key settings differ", async () => {
  const vault = await setUp();
  await vault.save({ title: "Item" });
  await vault.sync();
  const before = await checkpoint(vault.session, "personal");
  const { envelope } = vault.session.personal, revision = before.remoteRevision + 1;
  const other: VaultEnvelope = await withSyncRevision(vault.session.personal.dek,
    { ...envelope, kdf: { ...envelope.kdf, salt: toBase64Url(randomBytes(16)) } }, revision);
  const json = JSON.stringify(other);
  vault.database((database) => {
    database.prepare("UPDATE spaces SET revision = ?, envelope_json = ?, envelope_hash = ? WHERE space_id = ?")
      .run(revision, json, createHash("sha256").update(json).digest("base64url"), envelope.spaceId);
  });

  const result = await vault.sync();

  expect(result).toMatchObject({ state: "error", label: "同期先の鍵導出設定が一致しません。暗号文を取り込まずに同期を止めました。" });
  expect(vault.session.personal.envelope).toEqual(envelope);
  expect(await checkpoint(vault.session, "personal")).toEqual(before);
  expect(storedRevision(vault, "personal")).toBe(revision);
}, 60_000);

it("merges different fields changed on two devices and uploads the result", async () => {
  const vault = await setUp();
  const item = await vault.save({ title: "Item", description: "base" });
  await vault.sync();
  const other = await vault.device();
  await vault.save({ title: "Item", description: "remote" }, item);
  await vault.sync();

  await vault.openDevice(other);
  await vault.save({ title: "Local", description: "base" }, item);
  expect((await vault.sync()).state).toBe("synced");

  expect(await vault.served()).toEqual({ Local: "remote" });
}, 60_000);

it("asks which side to keep when both devices changed the same field, and uploads nothing before that", async () => {
  const vault = await setUp();
  const item = await vault.save({ title: "Item", description: "base" });
  await vault.sync();
  const other = await vault.device();
  await vault.save({ title: "Remote", description: "remote" }, item);
  await vault.sync();
  const revision = storedRevision(vault, "personal");

  await vault.openDevice(other);
  await vault.save({ title: "Local", description: "base" }, item);
  const conflict = await vault.sync();
  expect(conflict).toMatchObject({ state: "conflict", conflicts: [{ entryId: item.id, changedFields: ["title"] }] });
  expect(storedRevision(vault, "personal")).toBe(revision);

  const resolved = await resolveVaultSyncConflict(vault.session, conflict.pendingConflict!, { [item.id]: "local" });
  expect(resolved.state).toBe("synced");
  expect(await vault.served()).toEqual({ Local: "remote" });
}, 60_000);

it("adds the common base to sync settings that were stored without one", async () => {
  const vault = await setUp();
  await forgetCommonBase(vault.session);
  expect((await checkpoint(vault.session, "personal")).baseEnvelope).toBeUndefined();

  expect((await vault.sync()).state).toBe("synced");

  for (const space of ["shared", "personal"] as const) {
    expect((await checkpoint(vault.session, space)).baseEnvelope).toEqual(vault.session[space].envelope);
  }
}, 60_000);

it("offers a choice for the whole Space when no common base is known", async () => {
  const vault = await setUp();
  const item = await vault.save({ title: "Item" });
  await vault.sync();
  const other = await vault.device();
  await vault.save({ title: "Remote" }, item);
  await vault.sync();

  await vault.openDevice(other);
  await forgetCommonBase(vault.session);
  await vault.save({ title: "Local" }, item);
  const conflict = await vault.sync();
  expect(conflict).toMatchObject({ state: "conflict", conflicts: [{ entryId: "*", changedFields: ["baseSnapshot"] }],
    pendingConflict: { mode: "space" } });
  expect(await vault.served()).toEqual({ Remote: "" });

  const resolved = await resolveVaultSyncConflict(vault.session, conflict.pendingConflict!, { "*": "local" });
  expect(resolved.state).toBe("synced");
  expect(await vault.served()).toEqual({ Local: "" });
}, 60_000);
