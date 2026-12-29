import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";
import { randomBytes, randomUUID } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { expect } from "vitest";
import { VaultSignerHolder } from "../../src/core/deviceIdentity.ts";
import { prepareDeviceSigner } from "../../src/core/deviceSigningKey.ts";
import { decryptVaultEnvelope, generateKeyFile, type VaultEnvelope } from "../../src/core/index.ts";
import { planEntrySave } from "../../src/features/vault/entryDraft.ts";
import type { EntryDraft, VaultEntry } from "../../src/features/vault/types.ts";
import { indexedDbDeviceLocalStore } from "../../src/storage/deviceLocalStore.ts";
import { indexedDbEncryptedVaultStore } from "../../src/storage/encryptedVaultStore.ts";
import { createLocalVault, saveLocalEntry, saveLocalVault, unlockLocalVault, type VaultSession } from "../../src/storage/vaultPersistence.ts";
import { createOwnerSigningCandidate, parseOwnerRotationSigner, projectOwnerSigningKey } from "../../src/sync/bootstrapPackage.ts";
import { commitRestoredServerAcceptance, configureVaultSync, prepareRestoredServerAcceptance, readVaultSyncConfig, synchronizeVault } from "../../src/sync/vaultSync.ts";
import { buildServer } from "../src/app.js";

const cleanups: (() => Promise<void> | void)[] = [];
/** Closes what setUp opened. Call it after each test. */
export async function cleanUp() { while (cleanups.length) await cleanups.pop()!(); }

const draft = (values: Partial<EntryDraft>): EntryDraft => ({
  kind: "login", title: "Item", url: "", username: "", password: "", parentId: null, space: "personal", tags: "",
  description: "", environment: "other", ownerLabel: "", favorite: false, ...values,
});

export interface Device {
  metadata: NonNullable<Awaited<ReturnType<typeof indexedDbEncryptedVaultStore.getMetadata>>>;
  records: NonNullable<Awaited<ReturnType<typeof indexedDbEncryptedVaultStore.get>>>[];
}

/** One synchronized owner device and a server whose database files can be copied and put back. */
export async function setUp() {
  globalThis.indexedDB = new IDBFactory();
  const directory = mkdtempSync(join(tmpdir(), "key-vault-restored-server-"));
  const live = join(directory, "live"), copy = join(directory, "copy");
  mkdirSync(live); mkdirSync(copy);
  const passphrase = randomUUID(), keyFile = await generateKeyFile();
  let session = await createLocalVault(passphrase, keyFile);
  let entries: VaultEntry[] = [];
  const deviceId = randomUUID(), token = randomBytes(32).toString("base64url");
  const prepared = await prepareDeviceSigner(new VaultSignerHolder(), indexedDbDeviceLocalStore, session.personal.dek, deviceId);
  const managementKey = (await indexedDbEncryptedVaultStore.getMetadata())!.wrappedManagementKey!;
  const { organizationId, userId } = session.identity;
  let port = 0;
  const start = async () => {
    const app = await buildServer({
      port, host: "127.0.0.1", databasePath: join(live, "vault.sqlite"), allowedOrigins: ["http://127.0.0.1"],
      revisionRetention: 3, maxEnvelopeBytes: 256 * 1024, trustProxy: false,
      bootstrap: { organizationId, organizationName: "Restore test", ownerUserId: userId, ownerEmail: "owner@example.com",
        ownerDisplayName: "Owner", ownerDeviceId: deviceId, ownerDeviceName: "Owner device", ownerDeviceToken: token,
        encryptedManagementKey: managementKey, ownerSigningKey: projectOwnerSigningKey(prepared) },
    });
    await app.listen({ port, host: "127.0.0.1" });
    port = (app.server.address() as AddressInfo).port;
    return app;
  };
  let app = await start();
  cleanups.push(async () => { await app.close(); rmSync(directory, { recursive: true, force: true }); });
  const files = ["vault.sqlite", "vault.sqlite-wal", "vault.sqlite-shm"];
  const move = (from: string, to: string) => {
    for (const file of files) {
      rmSync(join(to, file), { force: true });
      if (existsSync(join(from, file))) copyFileSync(join(from, file), join(to, file));
    }
  };

  const vault = {
    passphrase, keyFile,
    get session() { return session; },
    get entries() { return entries; },
    use(next: VaultSession, rows: VaultEntry[] = entries) { session = next; entries = rows; },
    async save(values: Partial<EntryDraft>, previous?: VaultEntry) {
      const plan = planEntrySave(entries, draft(previous ? { ...values, id: previous.id } : values), "personal");
      if (plan.status !== "ready") throw new Error(plan.status);
      session = await saveLocalEntry(plan.entries, session, plan.saved);
      entries = plan.entries;
      return plan.saved;
    },
    async remove(id: string) {
      entries = entries.filter((item) => item.id !== id);
      session = await saveLocalVault(entries, session);
    },
    async sync() {
      const result = await synchronizeVault(session);
      session = result.session;
      if (result.entries) {
        const pulled = result.entries, spaces = new Set(pulled.map((item) => item.space));
        entries = [...entries.filter((item) => !spaces.has(item.space)), ...pulled];
      }
      return result;
    },
    async accept(choices: Record<string, "local" | "remote"> = {}) {
      const pending = await prepareRestoredServerAcceptance(session, passphrase, keyFile);
      if (!pending) throw new Error("wrong credentials");
      const accepted = await commitRestoredServerAcceptance(session, pending, { personal: choices });
      session = accepted.session;
      const spaces = new Set(pending.spaces);
      entries = [...entries.filter((item) => !spaces.has(item.space)), ...accepted.entries];
      return pending;
    },
    /** The items of the personal space as the server holds them. */
    async served() {
      const response = await fetch(`http://127.0.0.1:${port}/api/v1/spaces/${session.identity.spaceIds.personal}`,
        { headers: { authorization: `Bearer ${(await readVaultSyncConfig(session))!.deviceToken}` } });
      expect(response.status).toBe(200);
      const { envelope } = await response.json() as { envelope: VaultEnvelope };
      return Object.fromEntries((await decryptVaultEnvelope(envelope, session.personal.dek)).entries.map((item) => [item.title, item.description ?? ""]));
    },
    /** Changes the server's database while the server keeps running. */
    database(change: (database: DatabaseSync) => void) {
      const database = new DatabaseSync(join(live, "vault.sqlite"));
      try { change(database); } finally { database.close(); }
    },
    async backUp() { await app.close(); move(live, copy); app = await start(); },
    async restore(change?: (database: DatabaseSync) => void) {
      await app.close();
      move(copy, live);
      if (change) { const database = new DatabaseSync(join(live, "vault.sqlite")); change(database); database.close(); }
      app = await start();
    },
    /** What this device has stored, to open it later as a second device of the same person. */
    async device(): Promise<Device> {
      const metadata = (await indexedDbEncryptedVaultStore.getMetadata())!;
      const records = await Promise.all(Object.values(session.identity.spaceIds).map(async (id) => (await indexedDbEncryptedVaultStore.get(id))!));
      return structuredClone({ metadata, records });
    },
    async openDevice({ metadata, records }: Device, withPassphrase = passphrase) {
      await indexedDbEncryptedVaultStore.replaceAll(records, metadata);
      ({ session, entries } = await unlockLocalVault(withPassphrase, keyFile));
    },
  };
  const signer = parseOwnerRotationSigner(createOwnerSigningCandidate(session.identity, prepared), session.identity);
  ({ session } = await configureVaultSync(`http://127.0.0.1:${port}/api`, token, session, signer, deviceId));
  expect((await vault.sync()).state).toBe("synced");
  return vault;
}
