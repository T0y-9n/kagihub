import "fake-indexeddb/auto";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { afterEach, expect, it } from "vitest";
import { generateKeyFile, type VaultEnvelope } from "../../src/core/index.ts";
import { changeUnlockKey } from "../../src/features/security/changeUnlockKey.ts";
import { indexedDbEncryptedVaultStore } from "../../src/storage/encryptedVaultStore.ts";
import { purgeSpaceHistory, unlockLocalVault, type VaultSession } from "../../src/storage/vaultPersistence.ts";
import { commitRestoredServerAcceptance, prepareRestoredServerAcceptance } from "../../src/sync/vaultSync.ts";
import { cleanUp, setUp } from "./synced-vault.ts";

afterEach(cleanUp);

const stored = (session: VaultSession) => Promise.all([
  indexedDbEncryptedVaultStore.getMetadata(), ...Object.values(session.identity.spaceIds).map((id) => indexedDbEncryptedVaultStore.get(id)),
]);

it("synchronizes again after the owner accepts a restored server, and every device keeps what it saved", async () => {
  const vault = await setUp();
  const first = await vault.save({ title: "First", description: "one" });
  const removed = await vault.save({ title: "Removed" });
  expect((await vault.sync()).state).toBe("synced");
  await vault.backUp();
  await vault.save({ title: "First", description: "two" }, first);
  await vault.save({ title: "Second" });
  await vault.remove(removed.id);
  expect((await vault.sync()).state).toBe("synced");
  const otherDevice = await vault.device();

  await vault.restore();
  const before = await stored(vault.session);
  const refused = await vault.sync();
  expect(refused).toMatchObject({ state: "error", serverRolledBack: true });
  expect(await vault.served()).toEqual({ First: "one", Removed: "" });
  expect(await prepareRestoredServerAcceptance(vault.session, randomUUID(), vault.keyFile)).toBe(false);
  expect(await prepareRestoredServerAcceptance(vault.session, vault.passphrase, await generateKeyFile())).toBe(false);
  const member: VaultSession = { ...vault.session, identity: { ...vault.session.identity, role: "member" } };
  await expect(prepareRestoredServerAcceptance(member, vault.passphrase, vault.keyFile)).rejects.toThrow();
  expect(await stored(vault.session)).toEqual(before);

  expect((await vault.accept()).conflicts).toEqual([]);
  expect((await vault.sync()).state).toBe("synced");
  expect(await vault.served()).toEqual({ First: "two", Second: "" });
  await vault.save({ title: "Third" });
  expect((await vault.sync()).state).toBe("synced");
  const accepted = await vault.device();

  await vault.openDevice(otherDevice);
  await vault.save({ title: "Offline" });
  const state = await vault.sync();
  if (state.state !== "synced") {
    expect(state.serverRolledBack).toBe(true);
    expect((await vault.accept()).conflicts).toEqual([]);
    expect((await vault.sync()).state).toBe("synced");
  }
  expect(await vault.served()).toEqual({ First: "two", Second: "", Third: "", Offline: "" });

  await vault.openDevice(accepted);
  expect((await vault.sync()).state).toBe("synced");
  expect(vault.entries.map(({ title }) => title).sort()).toEqual(["First", "Offline", "Second", "Third"]);
  await expect(prepareRestoredServerAcceptance(vault.session, vault.passphrase, vault.keyFile)).rejects.toThrow();
}, 120_000);

it("lets a person choose where no common version is left and writes nothing before that", async () => {
  const vault = await setUp();
  const item = await vault.save({ title: "Item", description: "backup" });
  await vault.sync();
  await vault.backUp();
  const behind = await vault.device();
  const later = await vault.save({ title: "Item", description: "later" }, item);
  vault.use((await purgeSpaceHistory("personal", vault.session)).session);
  expect((await vault.sync()).state).toBe("synced");
  await vault.restore();
  expect((await vault.sync()).serverRolledBack).toBe(true);

  const before = await stored(vault.session);
  const pending = await prepareRestoredServerAcceptance(vault.session, vault.passphrase, vault.keyFile);
  if (!pending) throw new Error("wrong credentials");
  expect(pending.conflicts.map(({ entryId, space }) => [entryId, space])).toEqual([[item.id, "personal"]]);
  await expect(commitRestoredServerAcceptance(vault.session, pending, {})).rejects.toThrow();
  await expect(commitRestoredServerAcceptance(vault.session, { ...pending }, { personal: { [item.id]: "remote" } })).rejects.toThrow();
  expect(await stored(vault.session)).toEqual(before);

  // This device changes while the person is choosing.
  await vault.save({ title: "Item", description: "changed here" }, later);
  await expect(commitRestoredServerAcceptance(vault.session, pending, { personal: { [item.id]: "remote" } })).rejects.toThrow();

  // The server changes while the person is choosing: a device that was offline since the backup saves.
  const again = await prepareRestoredServerAcceptance(vault.session, vault.passphrase, vault.keyFile);
  if (!again) throw new Error("wrong credentials");
  const here = await vault.device();
  await vault.openDevice(behind);
  await vault.save({ title: "From the other device" });
  expect((await vault.sync()).state).toBe("synced");
  await vault.openDevice(here);
  await expect(commitRestoredServerAcceptance(vault.session, again, { personal: { [item.id]: "remote" } })).rejects.toThrow();
  expect(await vault.device()).toEqual(here);

  await vault.accept({ [item.id]: "remote" });
  expect((await vault.sync()).state).toBe("synced");
  expect(await vault.served()).toEqual({ Item: "backup", "From the other device": "" });
}, 120_000);

it("refuses a server whose content the key of this vault did not make", async () => {
  const vault = await setUp();
  await vault.save({ title: "Item" });
  await vault.sync();
  await vault.backUp();
  await vault.save({ title: "Later" });
  await vault.sync();
  const before = await stored(vault.session);
  // The server checks its own hash of the row, which whoever rewrites the row can also compute.
  const hashed = (envelope: VaultEnvelope): [string, string] => {
    const json = JSON.stringify(envelope);
    return [json, createHash("sha256").update(json).digest("base64url")];
  };
  const rewrite = (change: (envelope: VaultEnvelope) => void) => (database: DatabaseSync) => {
    for (const row of database.prepare("SELECT space_id, envelope_json FROM spaces").all() as { space_id: string; envelope_json: string }[]) {
      const envelope = JSON.parse(row.envelope_json) as VaultEnvelope;
      change(envelope);
      database.prepare("UPDATE spaces SET envelope_json = ?, envelope_hash = ? WHERE space_id = ?").run(...hashed(envelope), row.space_id);
    }
    const rows = database.prepare("SELECT space_id, revision, envelope_json FROM space_revisions").all() as { space_id: string; revision: number; envelope_json: string }[];
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) {
      const envelope = JSON.parse(row.envelope_json) as VaultEnvelope;
      change(envelope);
      database.prepare("UPDATE space_revisions SET envelope_json = ?, envelope_hash = ? WHERE space_id = ? AND revision = ?").run(...hashed(envelope), row.space_id, row.revision);
    }
  };
  for (const change of [
    (envelope: VaultEnvelope) => { envelope.syncRevision = { ...envelope.syncRevision!, mac: randomBytes(32).toString("base64url") }; },
    (envelope: VaultEnvelope) => { envelope.formatVersion = 1; delete envelope.syncRevision; },
  ]) {
    await vault.restore(rewrite(change));
    expect((await vault.sync()).serverRolledBack).toBeUndefined();
    await expect(prepareRestoredServerAcceptance(vault.session, vault.passphrase, vault.keyFile))
      .rejects.toThrow("同期サーバーのリビジョンを確認できませんでした。");
    expect(await stored(vault.session)).toEqual(before);
  }
}, 120_000);

it("sends the unlock key changed once after the backup again, and refuses a server two changes behind", async () => {
  const vault = await setUp();
  await vault.save({ title: "Item" });
  await vault.sync();
  await vault.backUp();
  const second = `second-${randomUUID()}`, third = `third-${randomUUID()}`;
  vault.use((await changeUnlockKey({ currentPassphrase: vault.passphrase, currentKeyFile: vault.keyFile, newPassphrase: second, newKeyFile: vault.keyFile })).session);
  await vault.sync();
  const once = await vault.device();
  await vault.restore();
  expect((await vault.sync()).serverRolledBack).toBe(true);
  expect(await prepareRestoredServerAcceptance(vault.session, vault.passphrase, vault.keyFile)).toBe(false);
  const pending = await prepareRestoredServerAcceptance(vault.session, second, vault.keyFile);
  if (!pending) throw new Error("wrong credentials");
  vault.use((await commitRestoredServerAcceptance(vault.session, pending, {})).session);
  expect(await vault.sync()).toMatchObject({ state: "synced" });
  await expect(unlockLocalVault(second, vault.keyFile)).resolves.toBeDefined();
  await expect(unlockLocalVault(vault.passphrase, vault.keyFile)).rejects.toThrow();

  await vault.openDevice(once, second);
  await vault.sync();
  vault.use((await changeUnlockKey({ currentPassphrase: second, currentKeyFile: vault.keyFile, newPassphrase: third, newKeyFile: vault.keyFile })).session);
  await vault.sync();
  await vault.restore();
  const before = await stored(vault.session);
  await expect(prepareRestoredServerAcceptance(vault.session, third, vault.keyFile)).rejects.toThrow();
  expect(await stored(vault.session)).toEqual(before);
}, 120_000);

it("opens with the old unlock key until the next sync when only the server saved the change", async () => {
  const vault = await setUp();
  await vault.save({ title: "Item" });
  await vault.sync();
  // What this device keeps when its own save fails after the server accepted the new key.
  const unsaved = await vault.device();
  const next = `next-${randomUUID()}`;
  await changeUnlockKey({ currentPassphrase: vault.passphrase, currentKeyFile: vault.keyFile, newPassphrase: next, newKeyFile: vault.keyFile });

  await expect(vault.openDevice(unsaved, next)).rejects.toThrow();
  await vault.openDevice(unsaved);
  expect((await vault.sync()).state).toBe("synced");
  const synced = await vault.device();
  await expect(vault.openDevice(synced)).rejects.toThrow();
  await vault.openDevice(synced, next);
  expect(vault.entries.map(({ title }) => title)).toEqual(["Item"]);
  expect((await vault.sync()).state).toBe("synced");
}, 120_000);
