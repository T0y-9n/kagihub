import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { IncomingMessage, ServerResponse } from "node:http";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { generateSpaceDek, wrapSpaceKey } from "../../src/core/crypto.ts";
import { HttpEncryptedSyncTransport, SyncHttpError } from "../../src/sync/syncClient.ts";
import { createServer } from "vite";
import { fileURLToPath } from "node:url";
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from "../../extension/e2e/harness.mjs";
import { buildServer } from "../src/app.js";
import type { ServerConfig } from "../src/config.js";

const TOKEN = "integration-owner-token-longer-than-thirty-two-characters";
const ORGANIZATION_ID = "00000000-0000-4000-8000-000000000001";
const OWNER_ID = "00000000-0000-4000-8000-000000000002";

function envelope(spaceId: string, marker: string) {
  const ciphertext = Buffer.from(`encrypted-payload-${marker}-with-auth-tag`).toString("base64url");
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
    }],
    payload: { algorithm: "AES-GCM", iv: "aXYxMjM0NTY3ODkw", ciphertext },
    payloadHash: createHash("sha256").update(ciphertext).digest("base64url"),
  };
}

describe("PWA sync transport and live API", () => {
  let directory: string;
  let address: string;
  let app: Awaited<ReturnType<typeof buildServer>>;
  let transport: HttpEncryptedSyncTransport;
  let loseNextUnlockReply: boolean;
  let loseNextSpaceReply: boolean;
  let loseStaffWrapReply: boolean;
  let loseStaffStatusReply: boolean;
  let browserPort: number;

  beforeEach(async () => {
    directory = mkdtempSync(join(tmpdir(), "key-vault-client-server-"));
    browserPort = await freePort();
    const config: ServerConfig = {
      port: 0,
      host: "127.0.0.1",
      databasePath: join(directory, "vault.sqlite"),
      allowedOrigins: [`http://127.0.0.1:${browserPort}`],
      revisionRetention: 3,
      maxEnvelopeBytes: 64 * 1024,
      trustProxy: false,
      bootstrap: {
        organizationId: ORGANIZATION_ID,
        organizationName: "Integration test",
        ownerUserId: OWNER_ID,
        ownerEmail: "owner@example.test",
        ownerDisplayName: "Owner",
        ownerDeviceId: "00000000-0000-4000-8000-000000000003",
        ownerDeviceName: "Test device",
        ownerDeviceToken: TOKEN,
        encryptedManagementKey: await wrapSpaceKey(generateSpaceDek(), generateSpaceDek(), "user", OWNER_ID, ORGANIZATION_ID),
      },
    };
    app = await buildServer(config);
    loseNextUnlockReply = false;
    loseNextSpaceReply = false;
    loseStaffWrapReply = false;
    loseStaffStatusReply = false;
    app.addHook("onSend", async (request, reply, payload) => {
      if (reply.statusCode !== 200) return payload;
      const route = request.routeOptions.url;
      if (loseNextUnlockReply && request.method === "PUT" && route === "/api/v1/unlock-key") {
        loseNextUnlockReply = false;
      } else if (loseNextSpaceReply && request.method === "PUT" && route === "/api/v1/spaces/:spaceId") {
        loseNextSpaceReply = false;
      } else if (loseStaffWrapReply && route === "/api/v1/staff-provisioning/:invitationId/wrapped") {
        loseStaffWrapReply = false;
        loseStaffStatusReply = true;
      } else if (loseStaffStatusReply && route === "/api/v1/staff-provisioning/:invitationId") {
        loseStaffStatusReply = false;
      } else {
        return payload;
      }
      reply.code(503);
      return JSON.stringify({ error: { message: "Reply interrupted after database commit" } });
    });
    address = await app.listen({ port: 0, host: "127.0.0.1" });
    transport = new HttpEncryptedSyncTransport(address);
  });

  afterEach(async () => {
    await app.close();
    rmSync(directory, { recursive: true, force: true });
  });

  async function runBrowserCase(name: string) {
    const root = fileURLToPath(new URL("../../", import.meta.url));
    const browserOrigin = `http://127.0.0.1:${browserPort}`;
    const fixtureCommand = async (request: IncomingMessage, response: ServerResponse) => {
        try {
          if (request.method !== "POST" || request.headers.origin !== browserOrigin) throw new Error("Invalid fixture request");
          let body = "";
          for await (const chunk of request) {
            body += chunk;
            if (body.length > 256) throw new Error("Fixture request too large");
          }
          const { operation, value } = JSON.parse(body);
          let result: unknown;
          if (operation === "arm") {
            if (value === "loseNextSpaceReply") loseNextSpaceReply = true;
            else if (value === "loseNextUnlockReply") loseNextUnlockReply = true;
            else if (value === "loseStaffWrapReply") loseStaffWrapReply = true;
            else throw new Error("Unknown fault");
            result = true;
          } else if (operation === "armed" && value === "loseNextSpaceReply") result = loseNextSpaceReply;
          else if (operation === "armed" && value === "loseNextUnlockReply") result = loseNextUnlockReply;
          else if (operation === "recipient" && typeof value === "string" && /^[a-f0-9-]{36}$/iu.test(value)) {
            const db = new DatabaseSync(join(directory, "vault.sqlite"), { readOnly: true });
            try {
              result = db.prepare(`SELECT recipient_generation, recipient_public_key
                FROM vault_recipient_keys WHERE device_id = ?`).get(value) ?? null;
            } finally { db.close(); }
          } else throw new Error("Unknown fixture command");
          response.setHeader("Content-Type", "application/json");
          response.end(JSON.stringify(result));
        } catch {
          response.statusCode = 400;
          response.end();
        }
    };
    const vite = await createServer({
      root,
      configFile: false,
      logLevel: "error",
      optimizeDeps: { entries: ["server/test/sync-browser-fixture.ts"] },
      server: { host: "127.0.0.1", port: browserPort, strictPort: true },
      plugins: [{ name: "sync-test-fixture", configureServer(server) { server.middlewares.use("/__kv_sync_fixture", fixtureCommand); } }],
    });
    const clients: Awaited<ReturnType<typeof attach>>[] = [];
    let browser: Awaited<ReturnType<typeof launchChromium>> | undefined;
    try {
      await vite.listen();
      browser = await launchChromium({ profilePrefix: "kv-sync-storage-", clients, headless: true, withExtension: false });
      const page = await attach(await openTarget(browser.debugPort, `${browserOrigin}/robots.txt`), clients);
      await retry(() => evaluate(page, "location.pathname === '/robots.txt' && document.readyState === 'complete'"), "Sync test page did not open");
      const failure = await evaluate(page, `import("/server/test/sync-browser-fixture.ts").then(module => module[${JSON.stringify(name)}](${JSON.stringify(address)})).then(() => null, error => String(error?.stack ?? error))`);
      if (failure !== null) throw new Error(String(failure));
    } finally {
      for (const client of clients) client.close();
      try { await browser?.shutdown(); } finally { await vite.close(); }
    }
  }

  it("creates, pulls and conditionally updates encrypted envelopes", async () => {
    const spaceId = "00000000-0000-4000-8000-000000000101";
    const first = envelope(spaceId, "first");
    const second = envelope(spaceId, "second");

    expect(await transport.create("shared", spaceId, TOKEN, first)).toBe(1);
    expect(await transport.head(spaceId, TOKEN)).toBe(1);
    expect((await transport.pull(spaceId, TOKEN)).payloadHash).toBe(first.payloadHash);
    expect(await transport.push(spaceId, TOKEN, 1, second)).toBe(2);
    expect((await transport.pull(spaceId, TOKEN)).payloadHash).toBe(second.payloadHash);

    await expect(transport.push(spaceId, TOKEN, 1, first)).rejects.toMatchObject<Partial<SyncHttpError>>({ status: 409 });
  });

  it("pins the first observed revisions and migrates only the edited Space", () => runBrowserCase("pinsFirstRevisions"), 60_000);
  it("recovers the same signed staff envelopes when the reply and first status read are lost", () => runBrowserCase("recoversStaffEnvelopes"), 60_000);
  it("checks the claimed v2 revision on create and update, and preserves the signed envelope", () => runBrowserCase("validatesSignedRevisions"), 60_000);
  it("keeps the local envelope when a separately sealed vault has different KDF settings", () => runBrowserCase("preservesLocalKdf"), 60_000);
});
