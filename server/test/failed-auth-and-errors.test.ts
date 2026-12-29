import { spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { buildServer } from "../src/app.js";
import { AuthFailures } from "../src/auth-failures.js";
import type { ServerConfig } from "../src/config.js";

const ORGANIZATION_ID = randomUUID();
const OWNER_ID = randomUUID();
const OWNER_TOKEN = randomBytes(32).toString("base64url");
const directories: string[] = [];
const apps: Awaited<ReturnType<typeof buildServer>>[] = [];

async function start(overrides: Partial<ServerConfig> = {}) {
  const directory = mkdtempSync(join(tmpdir(), "key-vault-server-auth-test-"));
  directories.push(directory);
  const databasePath = join(directory, "vault.sqlite");
  const app = await buildServer({
    port: 8787, host: "127.0.0.1", databasePath, allowedOrigins: ["https://vault.example.test"],
    revisionRetention: 2, maxEnvelopeBytes: 64 * 1024, trustProxy: false,
    bootstrap: {
      organizationId: ORGANIZATION_ID, organizationName: "Test organization", ownerUserId: OWNER_ID,
      ownerEmail: "Owner@Example.test", ownerDisplayName: "Owner", ownerDeviceId: randomUUID(),
      ownerDeviceName: "Owner device", ownerDeviceToken: OWNER_TOKEN,
      encryptedManagementKey: { recipientType: "user", recipientId: OWNER_ID, algorithm: "AES-GCM",
        iv: randomBytes(12).toString("base64url"), ciphertext: randomBytes(48).toString("base64url") },
    },
    ...overrides,
  });
  apps.push(app);
  const list = (token: string, headers: Record<string, string> = {}, remoteAddress = "192.0.2.1") => app.inject({
    method: "GET", url: "/api/v1/spaces", remoteAddress, headers: { authorization: `Bearer ${token}`, ...headers },
  });
  return { app, databasePath, list };
}

afterEach(async () => {
  for (const app of apps.splice(0)) await app.close();
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

describe("failed authentication limit", () => {
  it("keeps accepting a valid key while the same address is being limited", async () => {
    const { list } = await start();
    for (let attempt = 0; attempt < 20; attempt += 1) expect((await list("wrong")).statusCode).toBe(401);
    expect((await list("wrong")).statusCode).toBe(429);
    expect((await list(OWNER_TOKEN)).statusCode).toBe(200);
  });

  it("accepts a valid recovery key while the same address is being limited", async () => {
    const { app, databasePath, list } = await start();
    const sqlite = new DatabaseSync(databasePath);
    sqlite.exec("UPDATE devices SET revoked_at = '2026-01-01T00:00:00.000Z', self_recovery_allowed = 1");
    sqlite.close();
    const recover = (token: string) => app.inject({ method: "GET", url: "/api/v1/devices/recover-current",
      remoteAddress: "192.0.2.1", headers: { authorization: `Bearer ${token}` } });
    for (let attempt = 0; attempt < 20; attempt += 1) await list("wrong");
    expect((await recover("wrong")).statusCode).toBe(429);
    expect((await recover(OWNER_TOKEN)).statusCode).toBe(200);
  });

  it("does not let a sender escape the limit by writing its own forwarded addresses", async () => {
    for (const trustProxy of [1, ["192.0.2.1"]]) {
      const { list } = await start({ trustProxy });
      // The proxy appends the address it saw; everything before it was written by the sender.
      const forged = (attempt: number) => ({ "x-forwarded-for": `198.51.100.${attempt}, 203.0.113.9` });
      for (let attempt = 0; attempt < 20; attempt += 1) await list("wrong", forged(attempt));
      expect((await list("wrong", forged(99))).statusCode).toBe(429);
      expect((await list("wrong", { "x-forwarded-for": "203.0.113.10" })).statusCode).toBe(401);
    }
  });

  it("drops expired addresses and never holds more than its capacity", () => {
    const failures = new AuthFailures(3);
    for (const address of ["a", "b", "c"]) expect(failures.record(address, 0)).toBe(false);
    failures.record("d", 60_000);
    expect(failures.size).toBe(1);
    for (const address of ["e", "f", "g"]) failures.record(address, 60_001);
    expect(failures.size).toBe(3);
  });
});

describe("error responses", () => {
  it("answers malformed JSON with 400", async () => {
    const { app } = await start();
    const response = await app.inject({ method: "POST", url: "/api/v1/spaces", payload: "{",
      headers: { authorization: `Bearer ${OWNER_TOKEN}`, "content-type": "application/json" } });
    expect(response.statusCode).toBe(400);
    expect(response.json().error).toMatchObject({ code: "INVALID_REQUEST", requestId: expect.any(String) });
  });

  const sharedSpace = (id: string, extra: object = {}) => ({ method: "POST" as const, url: "/api/v1/spaces",
    headers: { authorization: `Bearer ${OWNER_TOKEN}` },
    payload: { id, kind: "shared", ...extra, envelope: {
      format: "key-vault-envelope", formatVersion: 1, vaultId: id, spaceId: id,
      kdf: { name: "argon2id", salt: "c2FsdA", memoryKiB: 65536, iterations: 3, parallelism: 1 },
      wrappedKeys: [{ recipientType: "user", recipientId: OWNER_ID, algorithm: "AES-GCM",
        iv: randomBytes(12).toString("base64url"), ciphertext: randomBytes(48).toString("base64url") }],
      payload: { algorithm: "AES-GCM", iv: randomBytes(12).toString("base64url"), ciphertext: randomBytes(32).toString("base64url") },
      payloadHash: randomBytes(32).toString("base64url"),
    } } });

  it("answers a repeated Space ID with 409", async () => {
    const { app } = await start();
    const id = randomUUID();
    expect((await app.inject(sharedSpace(id))).statusCode).toBe(201);
    expect((await app.inject(sharedSpace(id))).statusCode).toBe(409);
  });

  it("refuses a member list that is not an array", async () => {
    const { app } = await start();
    expect((await app.inject(sharedSpace(randomUUID(), { memberUserIds: OWNER_ID }))).statusCode).toBe(400);
  });

  it("does not revoke a device when the request asks for something it does not support", async () => {
    const { app, list } = await start();
    const devices = await app.inject({ method: "GET", url: "/api/v1/devices", headers: { authorization: `Bearer ${OWNER_TOKEN}` } });
    const response = await app.inject({ method: "DELETE",
      url: `/api/v1/devices/${devices.json().devices[0].id}?signing_key_id=${randomUUID()}&minimum_epoch=1`,
      headers: { authorization: `Bearer ${OWNER_TOKEN}` } });
    expect(response.statusCode).toBe(400);
    expect((await list(OWNER_TOKEN)).statusCode).toBe(200);
  });

  it("refuses to invite the Owner's own address in another letter case", async () => {
    const { app } = await start();
    const response = await app.inject({ method: "POST", url: "/api/v1/owner/invitations",
      headers: { authorization: `Bearer ${OWNER_TOKEN}` },
      payload: { email: "owner@example.TEST", displayName: "Staff", role: "member" } });
    expect(response.statusCode).toBe(400);
  });
});

describe("server process", () => {
  function run(directory: string, port: number) {
    const child = spawn(process.execPath, ["--import", "tsx", fileURLToPath(new URL("../src/index.ts", import.meta.url))], {
      windowsHide: true, env: { ...process.env, KV_DATA_DIR: directory, KV_HOST: "127.0.0.1", KV_PORT: String(port) },
    });
    let stderr = "";
    child.stderr.on("data", (chunk) => { stderr += String(chunk); });
    const closed = new Promise<number | null>((resolve) => child.on("close", resolve));
    return { child, closed, stderr: () => stderr };
  }

  async function occupy() {
    const server = createServer();
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    return { port: (server.address() as { port: number }).port,
      release: () => new Promise((resolve) => server.close(resolve)) };
  }

  it("says why it cannot listen", async () => {
    const directory = mkdtempSync(join(tmpdir(), "key-vault-server-listen-test-"));
    directories.push(directory);
    const occupied = await occupy();
    try {
      const server = run(directory, occupied.port);
      expect(await server.closed).toBe(1);
      expect(server.stderr()).toContain("EADDRINUSE");
    } finally {
      await occupied.release();
    }
  }, 30_000);

  it("fails the health check and records where, without the message, when the database is unusable", async () => {
    const directory = mkdtempSync(join(tmpdir(), "key-vault-server-health-test-"));
    directories.push(directory);
    const free = await occupy();
    await free.release();
    const server = run(directory, free.port);
    try {
      const health = `http://127.0.0.1:${free.port}/api/v1/health`;
      await expect.poll(() => fetch(health).then((response) => response.status, () => 0), { timeout: 20_000 }).toBe(200);
      const sqlite = new DatabaseSync(join(directory, "key-vault.sqlite"));
      sqlite.exec("PRAGMA foreign_keys = OFF; DROP TABLE organizations");
      sqlite.close();
      const response = await fetch(health);
      expect(response.status).toBe(500);
      const { requestId } = (await response.json() as { error: { requestId: string } }).error;
      await expect.poll(server.stderr).toContain(requestId);
      expect(server.stderr()).toMatch(/ERR_SQLITE_ERROR at app\.ts:\d+/);
      expect(server.stderr()).not.toContain("organizations");
    } finally {
      server.child.kill();
      await server.closed;
    }
  }, 30_000);
});
