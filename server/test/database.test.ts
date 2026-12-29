import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import type { ServerConfig } from "../src/config.js";
import { VaultDatabase, type Row } from "../src/database.js";

describe("SQLite schema migration", () => {
  const directories: string[] = [];

  afterEach(() => {
    for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
  });

  it("upgrades legacy databases without granting a revoked device recovery or a recipient key", () => {
    const directory = mkdtempSync(join(tmpdir(), "key-vault-db-migration-test-"));
    directories.push(directory);
    const databasePath = join(directory, "vault.sqlite");
    const legacy = new DatabaseSync(databasePath);
    legacy.exec(`CREATE TABLE devices (
      device_id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      token_hash BLOB NOT NULL UNIQUE,
      name TEXT NOT NULL,
      created_at TEXT NOT NULL,
      revoked_at TEXT
    )`);
    legacy.prepare(
      "INSERT INTO devices (device_id, user_id, token_hash, name, created_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?)",
    ).run("legacy-device", "legacy-user", Buffer.from("legacy-hash"), "Legacy device",
      "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z");
    legacy.close();

    const config: ServerConfig = {
      port: 8787,
      host: "127.0.0.1",
      databasePath,
      allowedOrigins: ["https://vault.example.test"],
      revisionRetention: 50,
      maxEnvelopeBytes: 64 * 1024,
      trustProxy: false,
    };
    const migrated = new VaultDatabase(config);
    try {
      const columns = migrated.db.prepare("PRAGMA table_info(devices)").all() as Row[];
      expect(columns.map((column) => column.name)).toEqual(expect.arrayContaining(["scope", "client_type"]));
      const legacyDevice = migrated.db.prepare(
        "SELECT scope, revoked_at, self_recovery_allowed FROM devices WHERE device_id = ?",
      ).get("legacy-device");
      expect(legacyDevice).toMatchObject({
        scope: "full",
        revoked_at: "2026-12-02T00:00:00Z",
        self_recovery_allowed: 0,
      });
      const pairingColumns = migrated.db.prepare("PRAGMA table_info(device_pairings)").all() as Row[];
      expect(pairingColumns.find((column) => column.name === "recovery_approval_json")).toMatchObject({
        type: "TEXT", notnull: 0, dflt_value: null,
      });
      const recipientColumns = migrated.db.prepare("PRAGMA table_info(vault_recipient_keys)").all() as Row[];
      expect(recipientColumns.map((column) => column.name)).toEqual([
        "device_id", "user_id", "organization_id", "signing_key_id", "signing_generation",
        "recipient_generation", "recipient_public_key", "signature",
      ]);
      expect(migrated.db.prepare("SELECT COUNT(*) AS count FROM vault_recipient_keys").get()).toMatchObject({ count: 0 });
    } finally {
      migrated.close();
    }
  });
});
