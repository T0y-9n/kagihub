import { createHash } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { parseOwnerSigningKey, type OwnerSigningKey, type ServerConfig } from "./config.js";
import { tokenHash } from "./security.js";
import { verifyRotationBytes } from "./vault-rotation-proof.js";

export interface AuthenticatedDevice {
  deviceId: string;
  userId: string;
  organizationId: string;
  role: "member" | "manager" | "owner";
  scope: "full" | "mirror-read";
  status: string;
}

export type Row = Record<string, unknown>;

function revocationStateRowHash(organizationId: string, userId: string, revision: number,
  minimumEpoch: number, updatedAt: string): string {
  return createHash("sha256").update(JSON.stringify([
    "user_revocation_state", 1, organizationId, userId, revision, minimumEpoch, updatedAt,
  ]), "utf8").digest("hex");
}

export class VaultDatabase {
  readonly db: DatabaseSync;

  constructor(readonly config: ServerConfig) {
    if (config.databasePath !== ":memory:") mkdirSync(dirname(config.databasePath), { recursive: true });
    this.db = new DatabaseSync(config.databasePath);
    this.db.exec("PRAGMA foreign_keys = ON");
    this.db.exec("PRAGMA busy_timeout = 5000");
    if (config.databasePath !== ":memory:") this.db.exec("PRAGMA journal_mode = WAL");
    this.migrate();
    this.bootstrap();
  }

  close(): void {
    this.db.close();
  }

  transaction<T>(action: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = action();
      this.db.exec("COMMIT");
      return result;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /** Uses the signing key verified beforehand; appends to history in the same transaction as the revocation
   *  update. */
  appendRevocationHistory(organizationId: string, previousRevision: number, previousHash: string,
    payload: string, signature: string, trustedPublicKey: string): { revision: number; hash: string } {
    if (!this.db.isTransaction) throw new Error("REVOCATION_HISTORY_TRANSACTION_REQUIRED");
    const current = this.db.prepare(`SELECT revision, record_sha256 FROM revocation_history
      WHERE organization_id = ? ORDER BY revision DESC LIMIT 1`).get(organizationId);
    const revision = previousRevision + 1;
    if (!Number.isSafeInteger(revision) ||
        previousRevision !== (current?.revision ?? 0) ||
        previousHash !== (current?.record_sha256 ?? "0".repeat(64))) {
      throw new Error("REVOCATION_HISTORY_LINK_INVALID");
    }
    const fields: unknown = JSON.parse(payload);
    if (!Array.isArray(fields) || fields.length !== (["owner-transfer", "owner-recovery-key", "owner-recover", "staff-grant"].includes(fields[9]) ? 14 : 13) || fields[0] !== "key-vault/revocation-history/v1" ||
        fields[1] !== organizationId || fields[2] !== previousRevision || fields[3] !== previousHash ||
        fields[4] !== revision || (fields[9] === "checkpoint") !== (revision === 1)) {
      throw new Error("REVOCATION_HISTORY_RECORD_INVALID");
    }
    const publicKeyBytes = Buffer.from(trustedPublicKey, "base64url");
    const signatureBytes = Buffer.from(signature, "base64url");
    if (publicKeyBytes.length !== 32 || publicKeyBytes.toString("base64url") !== trustedPublicKey ||
        signatureBytes.length !== 64 || signatureBytes.toString("base64url") !== signature ||
        !verifyRotationBytes(Buffer.from(payload, "utf8"), signature, trustedPublicKey)) {
      throw new Error("REVOCATION_HISTORY_SIGNATURE_INVALID");
    }
    const hash = createHash("sha256").update(payload, "utf8").digest("hex");
    this.db.prepare(`INSERT INTO revocation_history
      (organization_id, revision, record_sha256, payload_json, signature) VALUES (?, ?, ?, ?, ?)`)
      .run(organizationId, revision, hash, payload, signature);
    return { revision, hash };
  }

  bindOwnerSigningKey(organizationId: string, userId: string, deviceId: string, value: unknown, fingerprint: string): void {
    const key = parseOwnerSigningKey(value);
    const expected = createHash("sha256").update(Buffer.from(key.publicKey, "base64url")).digest("hex").slice(0, 32);
    if (fingerprint.replaceAll("-", "").toLowerCase() !== expected) throw new Error("Owner signing fingerprint does not match");
    this.transaction(() => {
      if (this.db.prepare("SELECT 1 FROM owner_signing_roots WHERE organization_id = ?").get(organizationId)) {
        throw new Error("The initial Owner signing key is already bound");
      }
      const active = this.db.prepare(`SELECT 1 FROM organizations o
        JOIN users u ON u.user_id = o.owner_user_id AND u.organization_id = o.organization_id
        JOIN devices d ON d.user_id = u.user_id
        WHERE o.organization_id = ? AND u.user_id = ? AND d.device_id = ?
          AND u.role = 'owner' AND u.status = 'active' AND d.scope = 'full' AND d.revoked_at IS NULL`).get(organizationId, userId, deviceId);
      if (!active) throw new Error("The Owner device is not an active full device in this organization");
      this.insertOwnerSigningRoot(organizationId, userId, deviceId, key);
    });
  }

  private insertOwnerSigningRoot(organizationId: string, userId: string, deviceId: string, key: OwnerSigningKey): void {
    this.db.prepare(`INSERT INTO owner_signing_roots
      (organization_id, user_id, device_id, signing_key_id, public_key_base64url, key_generation)
      VALUES (?, ?, ?, ?, ?, ?)`).run(organizationId, userId, deviceId, key.signingKeyId, key.publicKey, key.generation);
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS organizations (
        organization_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        owner_user_id TEXT NOT NULL UNIQUE,
        encrypted_management_key_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS users (
        user_id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(organization_id) ON DELETE CASCADE,
        email TEXT NOT NULL,
        display_name TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('member', 'manager', 'owner')),
        status TEXT NOT NULL CHECK (status IN ('invited', 'active', 'suspended')),
        created_at TEXT NOT NULL,
        UNIQUE (organization_id, email)
      );
      CREATE UNIQUE INDEX IF NOT EXISTS one_owner_per_organization
        ON users(organization_id) WHERE role = 'owner';
      CREATE TABLE IF NOT EXISTS devices (
        device_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        token_hash BLOB NOT NULL UNIQUE,
        name TEXT NOT NULL,
        scope TEXT NOT NULL DEFAULT 'full' CHECK (scope IN ('full', 'mirror-read')),
        client_type TEXT NOT NULL DEFAULT 'desktop' CHECK (client_type IN ('iphone', 'ipad', 'android', 'desktop', 'browser')),
        created_at TEXT NOT NULL,
        revoked_at TEXT,
        self_recovery_allowed INTEGER NOT NULL DEFAULT 0 CHECK (self_recovery_allowed IN (0, 1)),
        bootstrap_credential_replaced_at TEXT
      );
      CREATE UNIQUE INDEX IF NOT EXISTS devices_user_device ON devices(user_id, device_id);
      CREATE TABLE IF NOT EXISTS owner_signing_roots (
        organization_id TEXT PRIMARY KEY NOT NULL REFERENCES organizations(organization_id) ON DELETE CASCADE,
        user_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        signing_key_id TEXT NOT NULL,
        public_key_base64url TEXT NOT NULL CHECK (length(public_key_base64url) = 43),
        key_generation INTEGER NOT NULL CHECK (key_generation = 1),
        FOREIGN KEY (user_id, device_id) REFERENCES devices(user_id, device_id)
      );
      CREATE TABLE IF NOT EXISTS vault_recipient_keys (
        device_id TEXT PRIMARY KEY NOT NULL,
        user_id TEXT NOT NULL,
        organization_id TEXT NOT NULL REFERENCES organizations(organization_id) ON DELETE CASCADE,
        signing_key_id TEXT NOT NULL,
        signing_generation INTEGER NOT NULL CHECK (signing_generation BETWEEN 1 AND 9007199254740991),
        recipient_generation INTEGER NOT NULL CHECK (recipient_generation BETWEEN 1 AND 9007199254740991),
        recipient_public_key TEXT NOT NULL CHECK (length(recipient_public_key) = 87),
        signature TEXT NOT NULL CHECK (length(signature) = 86),
        FOREIGN KEY (user_id, device_id) REFERENCES devices(user_id, device_id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS vault_recipient_keys_organization ON vault_recipient_keys(organization_id);
      CREATE TABLE IF NOT EXISTS user_revocation_state (
        organization_id TEXT NOT NULL REFERENCES organizations(organization_id) ON DELETE CASCADE,
        user_id TEXT PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
        revision INTEGER NOT NULL CHECK (revision >= 0),
        minimum_epoch INTEGER NOT NULL CHECK (minimum_epoch >= 0),
        updated_at TEXT NOT NULL,
        row_sha256 TEXT NOT NULL CHECK (length(row_sha256) = 64)
      );
      CREATE INDEX IF NOT EXISTS user_revocation_state_organization
        ON user_revocation_state(organization_id);
      CREATE TABLE IF NOT EXISTS revocation_history (
        organization_id TEXT NOT NULL REFERENCES organizations(organization_id) ON DELETE CASCADE,
        revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
        record_sha256 TEXT NOT NULL CHECK (length(record_sha256) = 64),
        payload_json TEXT NOT NULL,
        signature TEXT NOT NULL CHECK (length(signature) = 86),
        PRIMARY KEY (organization_id, revision)
      );
      CREATE TABLE IF NOT EXISTS invitations (
        invitation_id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(organization_id) ON DELETE CASCADE,
        user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        code_hash BLOB NOT NULL UNIQUE,
        staff_protocol_version INTEGER NOT NULL DEFAULT 1 CHECK (staff_protocol_version IN (1, 2)),
        expires_at TEXT NOT NULL,
        claimed_at TEXT,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS device_pairings (
        pairing_id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(organization_id) ON DELETE CASCADE,
        user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        initiated_by_device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
        pairing_mode TEXT NOT NULL DEFAULT 'new-device' CHECK (pairing_mode IN ('new-device', 'reconnect-current')),
        target_device_id TEXT REFERENCES devices(device_id) ON DELETE CASCADE,
        code_hash BLOB NOT NULL UNIQUE,
        state TEXT NOT NULL CHECK (state IN ('pending', 'joined', 'approved', 'completed', 'cancelled', 'expired')),
        new_device_id TEXT UNIQUE,
        new_device_name TEXT,
        client_type TEXT CHECK (client_type IN ('iphone', 'ipad', 'android', 'desktop', 'browser')),
        new_device_public_key TEXT,
        sender_public_key TEXT,
        recipient_confirmation TEXT,
        sender_confirmation TEXT,
        approver_public_key TEXT,
        encrypted_transfer_json TEXT,
        device_token_hash BLOB UNIQUE,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        joined_at TEXT,
        approved_at TEXT,
        completed_at TEXT
      );
      CREATE INDEX IF NOT EXISTS pairings_by_user ON device_pairings(user_id, state, expires_at);
      CREATE TABLE IF NOT EXISTS staff_provisionings (
        invitation_id TEXT PRIMARY KEY REFERENCES invitations(invitation_id) ON DELETE CASCADE,
        organization_id TEXT NOT NULL REFERENCES organizations(organization_id) ON DELETE CASCADE,
        user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        state TEXT NOT NULL CHECK (state IN ('key-ready', 'owner-provisioned', 'staff-wrapped', 'activated', 'cancelled', 'expired')),
        device_id TEXT NOT NULL UNIQUE,
        device_name TEXT NOT NULL,
        client_type TEXT NOT NULL CHECK (client_type IN ('iphone', 'ipad', 'android', 'desktop', 'browser')),
        staff_public_key TEXT NOT NULL,
        owner_public_key TEXT,
        recipient_confirmation TEXT,
        sender_confirmation TEXT,
        provisioning_token_hash BLOB NOT NULL UNIQUE,
        encrypted_owner_bundle_json TEXT,
        shared_space_id TEXT,
        expected_shared_revision INTEGER,
        personal_space_id TEXT UNIQUE,
        personal_management_wrap_json TEXT,
        shared_envelope_json TEXT,
        personal_envelope_json TEXT,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        owner_provisioned_at TEXT,
        staff_wrapped_at TEXT,
        activated_at TEXT
      );
      CREATE INDEX IF NOT EXISTS staff_provisionings_by_state
        ON staff_provisionings(organization_id, state, expires_at);
      CREATE TABLE IF NOT EXISTS owner_transfers (
        transfer_id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(organization_id) ON DELETE CASCADE,
        old_owner_user_id TEXT NOT NULL REFERENCES users(user_id),
        target_user_id TEXT NOT NULL REFERENCES users(user_id),
        initiated_by_device_id TEXT NOT NULL REFERENCES devices(device_id),
        code_hash BLOB NOT NULL UNIQUE,
        state TEXT NOT NULL CHECK (state IN ('pending','target-ready','owner-provisioned','target-wrapped','completed','cancelled','expired')),
        target_public_key TEXT,
        owner_public_key TEXT,
        encrypted_owner_bundle_json TEXT,
        wrapped_management_key_json TEXT,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        target_ready_at TEXT,
        owner_provisioned_at TEXT,
        target_wrapped_at TEXT,
        completed_at TEXT
      );
      CREATE TABLE IF NOT EXISTS spaces (
        space_id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(organization_id) ON DELETE CASCADE,
        kind TEXT NOT NULL CHECK (kind IN ('shared', 'personal')),
        owner_user_id TEXT REFERENCES users(user_id) ON DELETE RESTRICT,
        revision INTEGER NOT NULL CHECK (revision >= 1),
        envelope_json TEXT NOT NULL,
        payload_hash TEXT NOT NULL,
        envelope_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        updated_by_device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE RESTRICT,
        CHECK ((kind = 'personal' AND owner_user_id IS NOT NULL) OR (kind = 'shared' AND owner_user_id IS NULL))
      );
      CREATE UNIQUE INDEX IF NOT EXISTS one_personal_space_per_user
        ON spaces(owner_user_id) WHERE kind = 'personal';
      CREATE TABLE IF NOT EXISTS vault_rotation_deliveries (
        space_id TEXT NOT NULL REFERENCES spaces(space_id) ON DELETE CASCADE,
        revision INTEGER NOT NULL,
        device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
        recipient_generation INTEGER NOT NULL,
        encrypted_json TEXT NOT NULL,
        PRIMARY KEY (space_id, device_id)
      );
      CREATE TABLE IF NOT EXISTS vault_rotation_exclusions (
        space_id TEXT NOT NULL REFERENCES spaces(space_id) ON DELETE CASCADE,
        revision INTEGER NOT NULL,
        device_id TEXT NOT NULL,
        excluded_by_device_id TEXT NOT NULL,
        excluded_at TEXT NOT NULL,
        PRIMARY KEY (space_id, revision, device_id)
      );
      CREATE TABLE IF NOT EXISTS vault_rotation_operations (
        organization_id TEXT NOT NULL REFERENCES organizations(organization_id) ON DELETE CASCADE,
        operation_id TEXT NOT NULL,
        device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE RESTRICT,
        request_hash TEXT NOT NULL,
        signature TEXT NOT NULL,
        record_json TEXT NOT NULL,
        revisions_json TEXT NOT NULL,
        PRIMARY KEY (organization_id, operation_id)
      );
      CREATE TABLE IF NOT EXISTS vault_rotation_snapshots (
        space_id TEXT PRIMARY KEY NOT NULL REFERENCES spaces(space_id) ON DELETE CASCADE,
        organization_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        envelope_json TEXT NOT NULL,
        FOREIGN KEY (organization_id, operation_id) REFERENCES vault_rotation_operations(organization_id, operation_id)
      );
      CREATE TABLE IF NOT EXISTS staff_key_rotation_snapshots (
        space_id TEXT PRIMARY KEY REFERENCES spaces(space_id) ON DELETE CASCADE,
        organization_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        envelope_json TEXT NOT NULL,
        FOREIGN KEY (organization_id, operation_id) REFERENCES vault_rotation_operations(organization_id, operation_id)
      );
      CREATE TABLE IF NOT EXISTS staff_key_rotation_deliveries (
        space_id TEXT NOT NULL REFERENCES spaces(space_id) ON DELETE CASCADE,
        revision INTEGER NOT NULL,
        device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
        recipient_generation INTEGER NOT NULL,
        encrypted_json TEXT NOT NULL,
        PRIMARY KEY (space_id, device_id)
      );
      CREATE TABLE IF NOT EXISTS space_members (
        space_id TEXT NOT NULL REFERENCES spaces(space_id) ON DELETE CASCADE,
        user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        permission TEXT NOT NULL CHECK (permission IN ('read', 'write')),
        PRIMARY KEY (space_id, user_id)
      );
      CREATE TABLE IF NOT EXISTS space_revisions (
        space_id TEXT NOT NULL REFERENCES spaces(space_id) ON DELETE CASCADE,
        revision INTEGER NOT NULL,
        envelope_json TEXT NOT NULL,
        payload_hash TEXT NOT NULL,
        envelope_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE RESTRICT,
        PRIMARY KEY (space_id, revision)
      );
      CREATE INDEX IF NOT EXISTS revisions_by_space ON space_revisions(space_id, revision);
      CREATE TABLE IF NOT EXISTS staff_status_events (
        event_id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(organization_id) ON DELETE CASCADE,
        user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        action TEXT NOT NULL CHECK (action IN ('suspend', 'reactivate')),
        actor_user_id TEXT NOT NULL,
        actor_device_id TEXT NOT NULL,
        details_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS staff_status_events_by_user ON staff_status_events(user_id, created_at);
      CREATE TABLE IF NOT EXISTS pending_shared_key_rotations (
        space_id TEXT PRIMARY KEY REFERENCES spaces(space_id) ON DELETE CASCADE,
        operation_id TEXT NOT NULL,
        revision INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS pending_shared_key_rotations_by_operation ON pending_shared_key_rotations(operation_id);
    `);
    const deviceColumns = this.db.prepare("PRAGMA table_info(devices)").all() as Row[];
    if (!deviceColumns.some((column) => column.name === "client_type")) {
      this.db.exec("ALTER TABLE devices ADD COLUMN client_type TEXT NOT NULL DEFAULT 'desktop' CHECK (client_type IN ('iphone', 'ipad', 'android', 'desktop', 'browser'))");
    }
    if (!deviceColumns.some((column) => column.name === "scope")) {
      this.db.exec("ALTER TABLE devices ADD COLUMN scope TEXT NOT NULL DEFAULT 'full' CHECK (scope IN ('full', 'mirror-read'))");
    }
    if (!deviceColumns.some((column) => column.name === "self_recovery_allowed")) {
      this.db.exec("ALTER TABLE devices ADD COLUMN self_recovery_allowed INTEGER NOT NULL DEFAULT 0 CHECK (self_recovery_allowed IN (0, 1))");
    }
    if (!deviceColumns.some((column) => column.name === "bootstrap_credential_replaced_at")) {
      this.db.exec("ALTER TABLE devices ADD COLUMN bootstrap_credential_replaced_at TEXT");
    }
    const pairingColumns = this.db.prepare("PRAGMA table_info(device_pairings)").all() as Row[];
    if (!pairingColumns.some((column) => column.name === "pairing_mode")) {
      this.db.exec("ALTER TABLE device_pairings ADD COLUMN pairing_mode TEXT NOT NULL DEFAULT 'new-device' CHECK (pairing_mode IN ('new-device', 'reconnect-current'))");
    }
    if (!pairingColumns.some((column) => column.name === "target_device_id")) {
      this.db.exec("ALTER TABLE device_pairings ADD COLUMN target_device_id TEXT REFERENCES devices(device_id) ON DELETE CASCADE");
    }
    for (const field of ["sender_public_key", "recipient_confirmation", "sender_confirmation", "new_device_signing_public_key",
      "device_certificate_json", "recovery_approval_json"]) {
      if (!pairingColumns.some((column) => column.name === field)) {
        this.db.exec("ALTER TABLE device_pairings ADD COLUMN " + field + " TEXT");
      }
    }
    const invitationColumns = this.db.prepare("PRAGMA table_info(invitations)").all() as Row[];
    if (!invitationColumns.some((column) => column.name === "staff_protocol_version")) {
      this.db.exec("ALTER TABLE invitations ADD COLUMN staff_protocol_version INTEGER NOT NULL DEFAULT 1 CHECK (staff_protocol_version IN (1, 2))");
    }
    const provisioningColumns = this.db.prepare("PRAGMA table_info(staff_provisionings)").all() as Row[];
    if (!provisioningColumns.some((column) => column.name === "recipient_confirmation")) {
      this.db.exec("ALTER TABLE staff_provisionings ADD COLUMN recipient_confirmation TEXT");
    }
    if (!provisioningColumns.some((column) => column.name === "sender_confirmation")) {
      this.db.exec("ALTER TABLE staff_provisionings ADD COLUMN sender_confirmation TEXT");
    }
    if (!provisioningColumns.some((column) => column.name === "staff_signing_public_key")) {
      this.db.exec("ALTER TABLE staff_provisionings ADD COLUMN staff_signing_public_key TEXT");
    }
    const transferColumns = this.db.prepare("PRAGMA table_info(owner_transfers)").all() as Row[];
    for (const column of ["target_device_id", "target_device_name", "joined_by_device_id",
      "recipient_confirmation", "sender_confirmation", "target_signing_key_json", "rotation_candidate_json", "rotation_approval_json"]) {
      if (!transferColumns.some((entry) => entry.name === column)) {
        this.db.exec(`ALTER TABLE owner_transfers ADD COLUMN ${column} TEXT`);
      }
    }
    if (!transferColumns.some(column => column.name === "rotation_generation")) {
      this.db.exec("ALTER TABLE owner_transfers ADD COLUMN rotation_generation INTEGER");
    }
    const missingStates = this.db.prepare(`SELECT u.organization_id, u.user_id, u.created_at FROM users u
      LEFT JOIN user_revocation_state s ON s.user_id = u.user_id WHERE s.user_id IS NULL
      ORDER BY u.user_id`).all() as Row[];
    const insertState = this.db.prepare(`INSERT INTO user_revocation_state
      (organization_id, user_id, revision, minimum_epoch, updated_at, row_sha256) VALUES (?, ?, 0, 0, ?, ?)`);
    for (const row of missingStates) {
      const organizationId = String(row.organization_id);
      const userId = String(row.user_id);
      const updatedAt = String(row.created_at);
      insertState.run(organizationId, userId, updatedAt,
        revocationStateRowHash(organizationId, userId, 0, 0, updatedAt));
    }
  }

  private bootstrap(): void {
    const bootstrap = this.config.bootstrap;
    if (!bootstrap) return;
    const now = new Date().toISOString();
    this.transaction(() => {
      const count = this.db.prepare("SELECT count(*) AS count FROM organizations").get() as Row;
      if (Number(count.count) > 0) return;
      const ownerSigningKey = bootstrap.ownerSigningKey === undefined ? undefined : parseOwnerSigningKey(bootstrap.ownerSigningKey);
      this.db.prepare(`INSERT INTO organizations
        (organization_id, name, owner_user_id, encrypted_management_key_json, created_at)
        VALUES (?, ?, ?, ?, ?)`)
        .run(bootstrap.organizationId, bootstrap.organizationName, bootstrap.ownerUserId,
          JSON.stringify(bootstrap.encryptedManagementKey), now);
      this.db.prepare(`INSERT INTO users
        (user_id, organization_id, email, display_name, role, status, created_at)
        VALUES (?, ?, ?, ?, 'owner', 'active', ?)`)
        .run(bootstrap.ownerUserId, bootstrap.organizationId, bootstrap.ownerEmail.toLowerCase(),
          bootstrap.ownerDisplayName, now);
      this.db.prepare(`INSERT INTO user_revocation_state
        (organization_id, user_id, revision, minimum_epoch, updated_at, row_sha256)
        VALUES (?, ?, 0, 0, ?, ?)`).run(bootstrap.organizationId, bootstrap.ownerUserId, now,
          revocationStateRowHash(bootstrap.organizationId, bootstrap.ownerUserId, 0, 0, now));
      this.db.prepare(`INSERT INTO devices
        (device_id, user_id, token_hash, name, created_at) VALUES (?, ?, ?, ?, ?)`)
        .run(bootstrap.ownerDeviceId, bootstrap.ownerUserId,
          tokenHash(bootstrap.ownerDeviceToken), bootstrap.ownerDeviceName, now);
      if (ownerSigningKey) this.insertOwnerSigningRoot(bootstrap.organizationId, bootstrap.ownerUserId, bootstrap.ownerDeviceId, ownerSigningKey);
    });
  }
}
