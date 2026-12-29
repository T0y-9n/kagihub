import { randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import { buildServer } from "../src/app.js";

const closers: Array<() => Promise<void>> = [];
afterEach(async () => { for (const close of closers.splice(0)) await close(); });

async function start() {
  const directory = mkdtempSync(join(tmpdir(), "key-vault-invitation-email-"));
  const databasePath = join(directory, "vault.sqlite");
  const ownerUserId = randomUUID(), token = randomBytes(32).toString("base64url");
  const app = await buildServer({
    port: 0, host: "127.0.0.1", databasePath, allowedOrigins: ["https://vault.example.com"],
    revisionRetention: 2, maxEnvelopeBytes: 64 * 1024, trustProxy: false,
    bootstrap: {
      organizationId: randomUUID(), organizationName: "Emails", ownerUserId, ownerEmail: "owner@example.com", ownerDisplayName: "Owner",
      ownerDeviceId: randomUUID(), ownerDeviceName: "Owner device", ownerDeviceToken: token,
      encryptedManagementKey: { recipientType: "user", recipientId: ownerUserId, algorithm: "AES-GCM",
        iv: randomBytes(12).toString("base64url"), ciphertext: randomBytes(48).toString("base64url") },
    },
  });
  closers.push(async () => { await app.close(); rmSync(directory, { recursive: true, force: true }); });
  const invite = (email: string) => app.inject({ method: "POST", url: "/api/v1/owner/invitations",
    headers: { authorization: `Bearer ${token}` }, payload: { email, displayName: "Staff", protocolVersion: 2 } });
  return { invite, databasePath };
}

describe("the address of a staff invitation", () => {
  it("is taken when the app takes it and refused when the app refuses it", async () => {
    const { invite } = await start();
    for (const email of ["staff@example.com", "担当@example.com", "staff.@example.com"]) expect((await invite(email)).statusCode, email).toBe(201);
    for (const email of ["staff", "staff@example", "@example.com", "a b@example.com", "a　b@example.com", "staff@example.com\nx"]) {
      expect((await invite(email)).statusCode, email).toBe(400);
    }
  });

  it("still lets someone who was invited before this check be invited again", async () => {
    const { invite, databasePath } = await start();
    const first = await invite("staff@example.com");
    expect(first.statusCode).toBe(201);
    const { userId } = first.json<{ userId: string }>();
    const database = new DatabaseSync(databasePath);
    try {
      database.prepare("UPDATE users SET email = 'staff' WHERE user_id = ?").run(userId);
      database.prepare("UPDATE invitations SET expires_at = ? WHERE user_id = ?").run(new Date(Date.now() - 1000).toISOString(), userId);
    } finally { database.close(); }
    const again = await invite("staff");
    expect(again.statusCode).toBe(201);
    expect(again.json<{ userId: string }>().userId).toBe(userId);
  });
});
