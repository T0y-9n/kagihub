import "fake-indexeddb/auto";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, expect, it } from "vitest";
import { VaultSignerHolder } from "../../src/core/deviceIdentity.ts";
import { prepareDeviceSigner } from "../../src/core/deviceSigningKey.ts";
import { generateKeyFile } from "../../src/core/index.ts";
import { indexedDbDeviceLocalStore } from "../../src/storage/deviceLocalStore.ts";
import { indexedDbEncryptedVaultStore } from "../../src/storage/encryptedVaultStore.ts";
import { createLocalVault, type VaultSession } from "../../src/storage/vaultPersistence.ts";
import { createOwnerSigningCandidate, parseOwnerRotationSigner, projectOwnerSigningKey } from "../../src/sync/bootstrapPackage.ts";
import { configureVaultSync, synchronizeVault } from "../../src/sync/vaultSync.ts";
import { buildServer } from "../src/app.js";

let directory: string;
let app: Awaited<ReturnType<typeof buildServer>>;
let relay: http.Server;
let sqlite: DatabaseSync;
let session: VaultSession;
let requests: string[];
let hidesEnvelopeHash: boolean;

/** Passes every request to the real server and back, as a reverse proxy does. It can drop the header old servers lack. */
async function startRelay(port: number) {
  relay = http.createServer((incoming, outgoing) => {
    if (/\/spaces\/[0-9a-f-]{36}$/u.test(incoming.url!)) requests.push(incoming.method!);
    incoming.pipe(http.request({ port, host: "127.0.0.1", path: incoming.url, method: incoming.method, headers: incoming.headers }, answer => {
      const headers = { ...answer.headers };
      if (hidesEnvelopeHash) delete headers["x-key-vault-envelope-hash"];
      outgoing.writeHead(answer.statusCode!, headers);
      answer.pipe(outgoing);
    }));
  });
  await new Promise<void>(resolve => relay.listen(0, "127.0.0.1", resolve));
  return (relay.address() as AddressInfo).port;
}

async function sync() {
  requests = [];
  const result = await synchronizeVault(session);
  session = result.session;
  return { state: result.state, reads: requests.filter(method => method === "GET").length,
    checks: requests.filter(method => method === "HEAD").length };
}

/** Changes the stored personal Vault without raising its revision, and keeps the server's own checksum right. */
function swapStoredVault() {
  const spaceId = session.identity.spaceIds.personal;
  const row = sqlite.prepare("SELECT envelope_json FROM spaces WHERE space_id = ?").get(spaceId)!;
  const envelope = JSON.parse(String(row.envelope_json)) as { syncRevision: { mac: string } };
  envelope.syncRevision.mac = randomBytes(32).toString("base64url");
  const json = JSON.stringify(envelope);
  sqlite.prepare("UPDATE spaces SET envelope_json = ?, envelope_hash = ? WHERE space_id = ?")
    .run(json, createHash("sha256").update(json).digest("base64url"), spaceId);
}

/** Damages the stored personal Vault without touching the checksum next to it. */
function damageStoredVault() {
  sqlite.prepare("UPDATE spaces SET envelope_json = envelope_json || ' ' WHERE space_id = ?").run(session.identity.spaceIds.personal);
}

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), "key-vault-unchanged-sync-"));
  session = await createLocalVault(randomUUID(), await generateKeyFile());
  const { organizationId, userId } = session.identity;
  const deviceId = randomUUID(), token = randomBytes(32).toString("base64url");
  const prepared = await prepareDeviceSigner(new VaultSignerHolder(), indexedDbDeviceLocalStore, session.personal.dek, deviceId);
  const databasePath = join(directory, "vault.sqlite");
  app = await buildServer({
    port: 0, host: "127.0.0.1", databasePath, allowedOrigins: ["http://127.0.0.1"], revisionRetention: 3,
    maxEnvelopeBytes: 64 * 1024, trustProxy: false,
    bootstrap: { organizationId, organizationName: "Unchanged test", ownerUserId: userId, ownerEmail: "owner@example.com",
      ownerDisplayName: "Owner", ownerDeviceId: deviceId, ownerDeviceName: "Owner device", ownerDeviceToken: token,
      encryptedManagementKey: (await indexedDbEncryptedVaultStore.getMetadata())!.wrappedManagementKey!,
      ownerSigningKey: projectOwnerSigningKey(prepared) },
  });
  await app.listen({ port: 0, host: "127.0.0.1" });
  requests = [];
  hidesEnvelopeHash = false;
  const port = await startRelay((app.server.address() as AddressInfo).port);
  const signer = parseOwnerRotationSigner(createOwnerSigningCandidate(session.identity, prepared), session.identity);
  ({ session } = await configureVaultSync(`http://127.0.0.1:${port}/api`, token, session, signer, deviceId));
  sqlite = new DatabaseSync(databasePath);
  // The first passes finish what connecting left open and read each Vault once.
  for (let pass = 0; pass < 3; pass += 1) expect((await sync()).state).toBe("synced");
});

afterEach(async () => {
  sqlite?.close();
  relay?.closeAllConnections();
  relay?.close();
  await app?.close();
  rmSync(directory, { recursive: true, force: true });
  for (const { name } of await indexedDB.databases()) indexedDB.deleteDatabase(name!);
});

it("asks only whether anything changed when nothing did", async () => {
  expect(await sync()).toMatchObject({ state: "synced", reads: 0 });
  expect(requests).toContain("HEAD");
});

it("still finds a Vault swapped on the server under the same revision", async () => {
  swapStoredVault();
  const first = await sync();
  expect(first.state).not.toBe("synced");
  expect(first.reads).toBeGreaterThan(0);
  // Seeing it once must not make it trusted.
  expect((await sync()).state).not.toBe("synced");
});

it("still finds a stored Vault that no longer matches its checksum", async () => {
  damageStoredVault();
  expect((await sync()).state).not.toBe("synced");
});

it("reads the whole Vault from a server that does not say what it holds", async () => {
  hidesEnvelopeHash = true;
  expect(await sync()).toMatchObject({ state: "synced", reads: 2 });
  swapStoredVault();
  expect((await sync()).state).not.toBe("synced");
});
