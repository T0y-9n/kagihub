import { createHash, ECDH, randomUUID } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import cors from "@fastify/cors";
import Fastify, { type FastifyInstance, type FastifyRequest } from "fastify";
import { AuthFailures } from "./auth-failures.js";
import type { ServerConfig } from "./config.js";
import { VaultDatabase, type AuthenticatedDevice, type Row } from "./database.js";
import { createSecret, safeHashEqual, sha256Base64Url, tokenHash } from "./security.js";
import { verifyStaffDeviceRecovery, type StaffDeviceRecoveryProof } from "./staff-device-recovery.js";
import { confirmedRecipientSigningKey, readRotationRecipients, validateRecipientKeyProof } from "./vault-recipient-key.js";
import { ownerRotationApprovalBytes, rotationDigest, rotationRecordBytes, verifyRotationBytes, verifyRotationRecord, type RotationRecord } from "./vault-rotation-proof.js";

declare module "fastify" {
  interface FastifyRequest {
    device?: AuthenticatedDevice;
  }
}

type ErrorCode = "INVALID_REQUEST" | "UNAUTHORIZED" | "NOT_FOUND" |
  "FORBIDDEN" | "REVISION_CONFLICT" | "PAYLOAD_TOO_LARGE" | "RATE_LIMITED" | "INCOMPATIBLE_CLIENT" |
  "SHARED_KEY_ROTATION_PENDING";

class ApiFailure extends Error {
  constructor(readonly status: number, readonly code: ErrorCode, message: string,
    readonly currentRevision?: number) {
    super(message);
  }
}

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function revocationStateRowHash(organizationId: string, userId: string, revision: number,
  minimumEpoch: number, updatedAt: string): string {
  return createHash("sha256").update(JSON.stringify([
    "user_revocation_state", 1, organizationId, userId, revision, minimumEpoch, updatedAt,
  ]), "utf8").digest("hex");
}
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const PAIRING_CLIENT_TYPES = new Set(["iphone", "ipad", "android", "desktop", "browser"]);
const PAIRING_TRANSFER_FORMAT = "key-vault-device-transfer";
const PAIRING_TRANSFER_ALGORITHM = "ECDH-P256+HKDF-SHA256+AES-256-GCM";
const STAFF_PROVISIONING_FORMAT = "key-vault-staff-provisioning";
const OWNER_TRANSFER_FORMAT = "key-vault-owner-transfer";
/** For routes a caller reaches with neither a device token nor a provisioning token: they carry only keys and proofs, never an envelope. */
const KEYLESS_BODY_LIMIT = 262_144;
const SERVER_SCHEMA_VERSION = 2;
// The PHP server (xserver/src/Application.php) reports a newer schema and two more capabilities; server/test/app.test.ts pins both.
export const SERVER_CAPABILITIES = ["encrypted-space-sync", "staff-zero-knowledge-provisioning", "device-revocation", "staff-suspension", "staff-reactivation"];

function encodedBytes(value: unknown, minimum: number, exact?: number): value is string {
  if (typeof value !== "string" || !BASE64URL.test(value)) return false;
  const length = Buffer.from(value, "base64url").length;
  return exact === undefined ? length >= minimum : length === exact;
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Request body must be an object");
  }
  return value as Record<string, unknown>;
}

function requiredString(body: Record<string, unknown>, key: string, max = 256): string {
  const value = body[key];
  if (typeof value !== "string" || !value.trim() || value.length > max) {
    throw new ApiFailure(400, "INVALID_REQUEST", `${key} is invalid`);
  }
  return value.trim();
}

/** The rule of the app for an address, and of the PHP server. */
const EMAIL = /^\S+@\S+\.\S+$/u;

function onlyKeys(body: Record<string, unknown>, allowed: readonly string[]): void {
  const allowedSet = new Set(allowed);
  if (Object.keys(body).some((key) => !allowedSet.has(key))) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Request body contains unsupported fields");
  }
}

function base64UrlBytes(value: unknown, exact: number, field: string): string {
  if (typeof value !== "string" || !BASE64URL.test(value)) {
    throw new ApiFailure(400, "INVALID_REQUEST", `${field} is invalid`);
  }
  const decoded = Buffer.from(value, "base64url");
  if (decoded.length !== exact || decoded.toString("base64url") !== value) {
    throw new ApiFailure(400, "INVALID_REQUEST", `${field} is invalid`);
  }
  return value;
}

function p256PublicKey(value: unknown, field: string): string {
  const encoded = base64UrlBytes(value, 65, field);
  if (Buffer.from(encoded, "base64url")[0] !== 0x04) {
    throw new ApiFailure(400, "INVALID_REQUEST", `${field} is invalid`);
  }
  return encoded;
}

function clientType(value: unknown): string {
  if (typeof value !== "string" || !PAIRING_CLIENT_TYPES.has(value)) {
    throw new ApiFailure(400, "INVALID_REQUEST", "clientType is invalid");
  }
  return value;
}

function encryptedTransferJson(value: unknown, senderPublicKey: string, recipientPublicKey: string,
  maxEnvelopeBytes: number): string {
  const transfer = object(value);
  onlyKeys(transfer, ["format", "version", "algorithm", "senderPublicKey", "recipientPublicKey", "salt", "iv", "ciphertext"]);
  if (transfer.format !== PAIRING_TRANSFER_FORMAT || transfer.version !== 2 ||
      transfer.algorithm !== PAIRING_TRANSFER_ALGORITHM || transfer.senderPublicKey !== senderPublicKey ||
      transfer.recipientPublicKey !== recipientPublicKey) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Encrypted transfer identity is invalid");
  }
  base64UrlBytes(transfer.salt, 32, "salt");
  base64UrlBytes(transfer.iv, 12, "iv");
  if (typeof transfer.ciphertext !== "string" || !BASE64URL.test(transfer.ciphertext)) {
    throw new ApiFailure(400, "INVALID_REQUEST", "ciphertext is invalid");
  }
  const ciphertext = Buffer.from(transfer.ciphertext, "base64url");
  if (ciphertext.length < 16 || ciphertext.length > maxEnvelopeBytes * 2 + 131_072 ||
      ciphertext.toString("base64url") !== transfer.ciphertext) {
    throw new ApiFailure(400, "INVALID_REQUEST", "ciphertext is invalid");
  }
  return JSON.stringify(transfer);
}

function staffProtocolVersion(value: unknown): 1 | 2 {
  if (value === undefined || value === 1) return 1;
  if (value === 2) return 2;
  throw new ApiFailure(400, "INVALID_REQUEST", "Staff provisioning version is invalid");
}

function encryptedStaffBundleJson(value: unknown, senderPublicKey: string, recipientPublicKey: string, version: 1 | 2,
  maxEnvelopeBytes: number): string {
  const bundle = object(value);
  onlyKeys(bundle, ["format", "version", "algorithm", "senderPublicKey", "recipientPublicKey", "salt", "iv", "ciphertext"]);
  if (bundle.format !== STAFF_PROVISIONING_FORMAT || bundle.version !== version ||
      bundle.algorithm !== PAIRING_TRANSFER_ALGORITHM || bundle.senderPublicKey !== senderPublicKey ||
      bundle.recipientPublicKey !== recipientPublicKey) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Encrypted staff provisioning identity is invalid");
  }
  base64UrlBytes(bundle.salt, 32, "salt");
  base64UrlBytes(bundle.iv, 12, "iv");
  if (typeof bundle.ciphertext !== "string" || !BASE64URL.test(bundle.ciphertext)) {
    throw new ApiFailure(400, "INVALID_REQUEST", "ciphertext is invalid");
  }
  const ciphertext = Buffer.from(bundle.ciphertext, "base64url");
  if (ciphertext.length < 16 || ciphertext.length > maxEnvelopeBytes * 2 + 131_072 ||
      ciphertext.toString("base64url") !== bundle.ciphertext) {
    throw new ApiFailure(400, "INVALID_REQUEST", "ciphertext is invalid");
  }
  return JSON.stringify(bundle);
}

function encryptedOwnerTransferJson(value: unknown, senderPublicKey: string, recipientPublicKey: string,
  maxEnvelopeBytes: number): string {
  const bundle = object(value);
  onlyKeys(bundle, ["format", "version", "algorithm", "senderPublicKey", "recipientPublicKey", "salt", "iv", "ciphertext"]);
  if (bundle.format !== OWNER_TRANSFER_FORMAT || bundle.version !== 2 ||
      bundle.algorithm !== PAIRING_TRANSFER_ALGORITHM || bundle.senderPublicKey !== senderPublicKey ||
      bundle.recipientPublicKey !== recipientPublicKey) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Encrypted Owner transfer identity is invalid");
  }
  base64UrlBytes(bundle.salt, 32, "salt");
  base64UrlBytes(bundle.iv, 12, "iv");
  if (typeof bundle.ciphertext !== "string" || !BASE64URL.test(bundle.ciphertext)) {
    throw new ApiFailure(400, "INVALID_REQUEST", "ciphertext is invalid");
  }
  const ciphertext = Buffer.from(bundle.ciphertext, "base64url");
  if (ciphertext.length < 16 || ciphertext.length > maxEnvelopeBytes + 65_536 ||
      ciphertext.toString("base64url") !== bundle.ciphertext) {
    throw new ApiFailure(400, "INVALID_REQUEST", "ciphertext is invalid");
  }
  return JSON.stringify(bundle);
}

function hasRecipientWrap(envelope: Record<string, unknown>, type: string, id: string): boolean {
  return Array.isArray(envelope.wrappedKeys) && envelope.wrappedKeys.some((item) => {
    if (!item || typeof item !== "object") return false;
    const wrapped = item as Record<string, unknown>;
    return wrapped.recipientType === type && wrapped.recipientId === id && wrapped.algorithm === "AES-GCM";
  });
}

function assertSharedPayloadUnchanged(candidateJson: string, currentJson: string): void {
  const candidate = JSON.parse(candidateJson) as Record<string, unknown>;
  const current = JSON.parse(currentJson) as Record<string, unknown>;
  assertEnvelopeVersionCanAdvance(candidate, current);
  for (const key of ["format", "formatVersion", "vaultId", "spaceId", "kdf", "payload", "payloadHash"]) {
    if (JSON.stringify(candidate[key]) !== JSON.stringify(current[key])) {
      throw new ApiFailure(409, "REVISION_CONFLICT", "Shared Space changed during staff provisioning");
    }
  }
  const candidateWraps = Array.isArray(candidate.wrappedKeys) ? candidate.wrappedKeys : [];
  const currentWraps = Array.isArray(current.wrappedKeys) ? current.wrappedKeys : [];
  for (const wrapped of currentWraps) {
    if (!candidateWraps.some((item) => JSON.stringify(item) === JSON.stringify(wrapped))) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Existing shared key wraps must be preserved");
    }
  }
  if (candidateWraps.length !== currentWraps.length + 1) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Staff provisioning may add exactly one shared key wrap");
  }
}

function wrappedGeneration(wrapped: Record<string, unknown>): number {
  const generation = wrapped.generation ?? 0;
  if (!Number.isSafeInteger(generation) || Number(generation) < 0 ||
      (wrapped.generation !== undefined && Number(generation) < 1)) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Wrapped key generation is invalid");
  }
  return Number(generation);
}

function unlockKdf(value: unknown): void {
  const kdf = object(value);
  onlyKeys(kdf, ["name", "salt", "userKekSalt", "memoryKiB", "iterations", "parallelism"]);
  if (kdf.name !== "argon2id" || !encodedBytes(kdf.salt, 16, 16) || !encodedBytes(kdf.userKekSalt, 32, 32) ||
      !Number.isSafeInteger(kdf.memoryKiB) || Number(kdf.memoryKiB) < 19 * 1024 ||
      !Number.isSafeInteger(kdf.iterations) || Number(kdf.iterations) < 2 ||
      !Number.isSafeInteger(kdf.parallelism) || Number(kdf.parallelism) < 1) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Wrapped key KDF is invalid");
  }
}

/** The tag is an HMAC the clients verify with the DEK; the server can only check its shape. */
function rewrapTagShape(wrapped: Record<string, unknown>): void {
  if (wrapped.rewrapTag !== undefined && !encodedBytes(wrapped.rewrapTag, 32, 32)) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Wrapped key rewrap tag is invalid");
  }
  if (wrapped.recipientProof !== undefined &&
      (wrapped.recipientType !== "user" || !encodedBytes(wrapped.recipientProof, 32, 32))) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Wrapped key recipient proof is invalid");
  }
}

function assertRecipientProofRetained(current: Record<string, unknown>, candidate: Record<string, unknown>): void {
  if (current.recipientProof !== undefined && candidate.recipientProof === undefined) {
    throw new ApiFailure(426, "INCOMPATIBLE_CLIENT", "Key Vault: このアプリを新しい版にしてください");
  }
}

function unlockWrappedKey(value: unknown, recipientType: string, recipientId: string): Record<string, unknown> {
  const wrapped = object(value);
  onlyKeys(wrapped, ["recipientType", "recipientId", "algorithm", "iv", "ciphertext", "kdf", "generation", "rewrapTag", "recipientProof"]);
  if (wrapped.recipientType !== recipientType || wrapped.recipientId !== recipientId || wrapped.algorithm !== "AES-GCM" ||
      !encodedBytes(wrapped.iv, 12, 12) || !encodedBytes(wrapped.ciphertext, 48, 48)) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Encrypted unlock key wrap is invalid");
  }
  wrappedGeneration(wrapped);
  if (wrapped.kdf !== undefined) unlockKdf(wrapped.kdf);
  rewrapTagShape(wrapped);
  return wrapped;
}

/** Every replacement sent to the dedicated unlock-key route is a rewrap and must carry its tag. */
function rewrappedUnlockKey(value: unknown, recipientType: string, recipientId: string): Record<string, unknown> {
  const wrapped = unlockWrappedKey(value, recipientType, recipientId);
  if (wrapped.rewrapTag === undefined) throw new ApiFailure(400, "INVALID_REQUEST", "Wrapped key rewrap tag is required");
  return wrapped;
}

function wrapsByRecipient(value: unknown): Map<string, Record<string, unknown>> {
  if (!Array.isArray(value)) throw new ApiFailure(400, "INVALID_REQUEST", "wrappedKeys is invalid");
  const wrapped = new Map<string, Record<string, unknown>>();
  for (const item of value) {
    const entry = object(item);
    const identity = `${String(entry.recipientType ?? "")}\0${String(entry.recipientId ?? "")}`;
    if (wrapped.has(identity)) throw new ApiFailure(400, "INVALID_REQUEST", "Duplicate key wrap recipient");
    wrapped.set(identity, entry);
  }
  return wrapped;
}

function assertEnvelopeVersionCanAdvance(candidate: Record<string, unknown>, current: Record<string, unknown>): void {
  if (current.formatVersion === 2 && candidate.formatVersion === 1) {
    throw new ApiFailure(426, "INCOMPATIBLE_CLIENT", "更新してください");
  }
}

function assertEnvelopeKeyUpdateAllowed(candidateJson: string, currentJson: string): void {
  const candidate = JSON.parse(candidateJson) as Record<string, unknown>;
  const current = JSON.parse(currentJson) as Record<string, unknown>;
  assertEnvelopeVersionCanAdvance(candidate, current);
  for (const key of ["vaultId", "kdf"]) {
    if (!isDeepStrictEqual(candidate[key], current[key])) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Normal Space updates cannot change vault or key wrapping metadata");
    }
  }
  const candidateWraps = wrapsByRecipient(candidate.wrappedKeys);
  const currentWraps = wrapsByRecipient(current.wrappedKeys);
  if (candidateWraps.size !== currentWraps.size || [...currentWraps.keys()].some((identity) => !candidateWraps.has(identity))) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Normal Space updates cannot add or remove key wraps");
  }
  for (const [identity, currentWrap] of currentWraps) {
    const candidateWrap = candidateWraps.get(identity)!;
    assertRecipientProofRetained(currentWrap, candidateWrap);
    if (isDeepStrictEqual(candidateWrap, currentWrap)) continue;
    throw new ApiFailure(400, "INVALID_REQUEST", "Normal Space updates cannot change key wraps");
  }
}

function wrappedKeyJson(value: unknown, recipientType: string, recipientId: string): string {
  const wrapped = object(value);
  onlyKeys(wrapped, ["recipientType", "recipientId", "algorithm", "iv", "ciphertext"]);
  if (wrapped.recipientType !== recipientType || wrapped.recipientId !== recipientId || wrapped.algorithm !== "AES-GCM") {
    throw new ApiFailure(400, "INVALID_REQUEST", "Encrypted key wrap identity is invalid");
  }
  base64UrlBytes(wrapped.iv, 12, "iv");
  if (typeof wrapped.ciphertext !== "string" || !encodedBytes(wrapped.ciphertext, 48, 48)) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Encrypted key wrap is invalid");
  }
  return JSON.stringify(wrapped);
}

function uuid(value: unknown, field: string): string {
  if (typeof value !== "string" || !UUID_V4.test(value)) {
    throw new ApiFailure(400, "INVALID_REQUEST", `${field} must be a UUID v4`);
  }
  return value;
}

function envelopeJson(value: unknown, expectedSpaceId: string, maxBytes: number, expectedRevision?: number): {
  json: string; payloadHash: string; envelopeHash: string;
} {
  const envelope = object(value);
  const version = envelope.formatVersion;
  if (envelope.format !== "key-vault-envelope" || (version !== 1 && version !== 2) ||
      envelope.spaceId !== expectedSpaceId || typeof envelope.vaultId !== "string" ||
      !UUID_V4.test(envelope.vaultId)) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Envelope identity or version is invalid");
  }
  if (version === 2) {
    const proof = object(envelope.syncRevision);
    if (expectedRevision === undefined || !Number.isSafeInteger(expectedRevision) || expectedRevision < 1 ||
        Object.keys(proof).length !== 2 || proof.revision !== expectedRevision || !encodedBytes(proof.mac, 32, 32)) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Envelope sync revision is invalid");
    }
  }
  const payload = object(envelope.payload);
  if (payload.algorithm !== "AES-GCM" || typeof payload.iv !== "string" ||
      !encodedBytes(payload.iv, 12, 12) || typeof payload.ciphertext !== "string" ||
      !encodedBytes(payload.ciphertext, 16)) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Encrypted payload is invalid");
  }
  if (!Array.isArray(envelope.wrappedKeys) || envelope.wrappedKeys.length === 0 ||
      envelope.wrappedKeys.length > 1000) {
    throw new ApiFailure(400, "INVALID_REQUEST", "wrappedKeys is invalid");
  }
  for (const item of envelope.wrappedKeys) {
    const wrapped = object(item);
    if ((wrapped.recipientType !== "user" && wrapped.recipientType !== "organization-management") ||
        typeof wrapped.recipientId !== "string" || wrapped.recipientId.length > 128 ||
        wrapped.algorithm !== "AES-GCM" || typeof wrapped.iv !== "string" ||
        !encodedBytes(wrapped.iv, 12, 12) || typeof wrapped.ciphertext !== "string" ||
        !encodedBytes(wrapped.ciphertext, 16)) {
      throw new ApiFailure(400, "INVALID_REQUEST", "A wrapped key is invalid");
    }
    wrappedGeneration(wrapped);
    if (wrapped.kdf !== undefined) unlockKdf(wrapped.kdf);
    rewrapTagShape(wrapped);
  }
  if (!encodedBytes(envelope.payloadHash, 32, 32)) {
    throw new ApiFailure(400, "INVALID_REQUEST", "payloadHash is invalid");
  }
  const json = JSON.stringify(envelope);
  if (Buffer.byteLength(json) > maxBytes) {
    throw new ApiFailure(413, "PAYLOAD_TOO_LARGE", "Encrypted envelope exceeds the configured limit");
  }
  return { json, payloadHash: envelope.payloadHash, envelopeHash: sha256Base64Url(json) } as {
    json: string; payloadHash: string; envelopeHash: string;
  };
}

function serializeSpace(row: Row, includeEnvelope: boolean): Record<string, unknown> {
  const result: Record<string, unknown> = {
    id: row.space_id,
    organizationId: row.organization_id,
    kind: row.kind,
    ownerUserId: row.owner_user_id,
    revision: row.revision,
    payloadHash: row.payload_hash,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
  if (includeEnvelope) {
    const json = String(row.envelope_json);
    if (row.envelope_hash !== sha256Base64Url(json)) {
      throw new ApiFailure(500, "INVALID_REQUEST", "Stored encrypted envelope failed integrity verification");
    }
    result.envelope = JSON.parse(json);
  }
  return result;
}

function canAccess(db: VaultDatabase, device: AuthenticatedDevice, spaceId: string,
  write = false): Row | undefined {
  const row = db.db.prepare(`SELECT s.*, sm.permission
    FROM spaces s LEFT JOIN space_members sm
      ON sm.space_id = s.space_id AND sm.user_id = ?
    WHERE s.space_id = ?`).get(device.userId, spaceId) as Row | undefined;
  if (!row || row.organization_id !== device.organizationId) return undefined;
  if (device.role === "owner") return row;
  if (row.kind === "personal") return row.owner_user_id === device.userId ? row : undefined;
  if (!row.permission) return undefined;
  if (write && row.permission !== "write") return undefined;
  return row;
}

function assertSharedKeyRotationNotPending(db: VaultDatabase, spaceId: string): void {
  if (db.db.prepare("SELECT 1 FROM pending_shared_key_rotations WHERE space_id = ?").get(spaceId)) {
    throw new ApiFailure(409, "SHARED_KEY_ROTATION_PENDING", "The shared Vault key is being rotated");
  }
}

function writeSpaceRevision(db: VaultDatabase, deviceId: string, spaceId: string, expected: number,
  encrypted: ReturnType<typeof envelopeJson>, now: string): number {
  const next = expected + 1;
  const update = db.db.prepare(`UPDATE spaces SET revision = ?, envelope_json = ?, payload_hash = ?, envelope_hash = ?,
    updated_at = ?, updated_by_device_id = ? WHERE space_id = ? AND revision = ?`)
    .run(next, encrypted.json, encrypted.payloadHash, encrypted.envelopeHash, now, deviceId, spaceId, expected);
  if (update.changes !== 1) {
    const latest = db.db.prepare("SELECT revision FROM spaces WHERE space_id = ?").get(spaceId);
    throw new ApiFailure(409, "REVISION_CONFLICT", "Space has a newer revision", Number(latest?.revision ?? 0));
  }
  db.db.prepare(`INSERT INTO space_revisions
    (space_id, revision, envelope_json, payload_hash, envelope_hash, created_at, device_id)
    VALUES (?, ?, ?, ?, ?, ?, ?)`)
    .run(spaceId, next, encrypted.json, encrypted.payloadHash, encrypted.envelopeHash, now, deviceId);
  db.db.prepare(`DELETE FROM space_revisions WHERE space_id = ? AND revision NOT IN
    (SELECT revision FROM space_revisions WHERE space_id = ? ORDER BY revision DESC LIMIT ?)`)
    .run(spaceId, spaceId, db.config.revisionRetention);
  return next;
}

type RotationSpace = {
  spaceId: string;
  revision: number;
  devices: ReturnType<typeof readRotationRecipients>;
  excludedDeviceIds: string[];
  deliveries: unknown[];
  envelope: unknown;
};

type RotationOwner = Pick<AuthenticatedDevice, "organizationId" | "userId" | "deviceId">;
type RotationProof = { operationId: string; signature: string; requestHash: string };

function parseRotationSpaces(value: unknown): RotationSpace[] {
  if (!Array.isArray(value)) throw new ApiFailure(400, "INVALID_REQUEST", "Spaces must be a list");
  return value.map(value => {
    const space = object(value);
    onlyKeys(space, ["spaceId", "revision", "envelope", "devices", "excludedDeviceIds", "deliveries"]);
    if (!Array.isArray(space.devices) || !Array.isArray(space.excludedDeviceIds) || !Array.isArray(space.deliveries) ||
        typeof space.revision !== "number" || !Number.isSafeInteger(space.revision) || space.revision < 1) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Rotation Space is invalid");
    }
    const devices = space.devices.map(value => object(value)) as RotationSpace["devices"];
    return { spaceId: uuid(space.spaceId, "spaceId"), revision: space.revision, envelope: space.envelope, devices,
      excludedDeviceIds: space.excludedDeviceIds.map(id => uuid(id, "excludedDeviceId")), deliveries: space.deliveries };
  });
}

function activeRotationSigner(db: VaultDatabase, organizationId: string, deviceId: string) {
  const row = db.db.prepare(`SELECT r.signing_key_id, r.key_generation, r.public_key_base64url
    FROM owner_signing_roots r JOIN organizations o ON o.organization_id = r.organization_id
    JOIN users u ON u.user_id = r.user_id AND o.owner_user_id = u.user_id
    JOIN devices d ON d.device_id = r.device_id AND d.user_id = r.user_id
    WHERE r.organization_id = ? AND r.device_id = ? AND u.role = 'owner'
      AND u.status = 'active' AND d.scope = 'full' AND d.revoked_at IS NULL`).get(organizationId, deviceId);
  return row && { deviceId, keyId: String(row.signing_key_id), generation: Number(row.key_generation),
    publicKey: String(row.public_key_base64url) };
}
type OrganizationRotation = {
  spaces: RotationSpace[];
  management: { expectedGeneration: number; wrappedKey: unknown };
  trust?: unknown;
};

export function commitOwnerSpaceRotation(db: VaultDatabase, owner: RotationOwner,
  spaces: Record<"shared" | "personal", RotationSpace>): { shared: number; personal: number } {
  const result = commitKeyRotation(db, owner, [["shared", spaces.shared], ["personal", spaces.personal]]);
  return { shared: result.shared!, personal: result.personal! };
}

/** Server-only organization rotation. Fastify does not implement use-only sharing. */
export function commitOrganizationKeyRotation(db: VaultDatabase, owner: RotationOwner,
  request: OrganizationRotation, proof?: RotationProof, previousOwnerId?: string): Record<string, number> {
  if (request.trust !== undefined && request.trust !== null) {
    throw new ApiFailure(426, "INCOMPATIBLE_CLIENT", "This server cannot rotate a use-only trust registry");
  }
  if (!Array.isArray(request.spaces) || request.spaces.length === 0 || !request.management) {
    throw new ApiFailure(400, "INVALID_REQUEST", "Organization Spaces and a management key are required");
  }
  const spaces = new Map<string, RotationSpace>();
  for (const candidate of request.spaces) {
    const spaceId = uuid(candidate.spaceId, "spaceId");
    if (spaces.has(spaceId)) throw new ApiFailure(400, "INVALID_REQUEST", "Duplicate Space in rotation");
    spaces.set(spaceId, candidate);
  }
  const ordered = [...spaces.keys()].sort().map(id => [id, spaces.get(id)!] as const);
  return commitKeyRotation(db, owner, ordered, request.management, proof, previousOwnerId);
}

function pendingSharedRotationSpaces(db: VaultDatabase, organizationId: string, operationId?: string) {
  return db.db.prepare(`SELECT p.space_id, p.operation_id, p.revision
    FROM pending_shared_key_rotations p JOIN spaces s USING (space_id)
    WHERE s.organization_id = ? AND (? IS NULL OR p.operation_id = ?) ORDER BY p.space_id`)
    .all(organizationId, operationId ?? null, operationId ?? null);
}

function commitKeyRotation(db: VaultDatabase, owner: RotationOwner,
  spaces: readonly (readonly [string, RotationSpace])[],
  management?: OrganizationRotation["management"], proof?: RotationProof, previousOwnerId?: string,
  staffRotation = false): Record<string, number> {
  const apply = () => {
    const active = db.db.prepare(`SELECT o.encrypted_management_key_json FROM organizations o
      JOIN users u ON u.user_id = o.owner_user_id AND u.organization_id = o.organization_id
      JOIN devices d ON d.user_id = u.user_id
      WHERE o.organization_id = ? AND u.user_id = ? AND d.device_id = ?
        AND u.role = 'owner' AND u.status = 'active' AND d.scope = 'full' AND d.revoked_at IS NULL`)
      .get(owner.organizationId, owner.userId, owner.deviceId);
    if (!active) throw new ApiFailure(403, "FORBIDDEN", "An active full Owner device is required");
    const device = { ...owner, role: "owner", scope: "full", status: "active" } as const;
    const signer = proof && activeRotationSigner(db, owner.organizationId, owner.deviceId);
    if (proof) {
      if (!signer) throw new ApiFailure(403, "FORBIDDEN", "A verified active Owner signing root is required");
      const existing = db.db.prepare(`SELECT device_id, request_hash, revisions_json FROM vault_rotation_operations
        WHERE organization_id = ? AND operation_id = ?`).get(owner.organizationId, proof.operationId);
      if (existing) {
        if (existing.device_id !== owner.deviceId || existing.request_hash !== proof.requestHash) {
          throw new ApiFailure(409, "REVISION_CONFLICT", "Rotation operation was committed with different input");
        }
        return JSON.parse(String(existing.revisions_json)) as Record<string, number>;
      }
    }
    const pending = staffRotation && proof ? pendingSharedRotationSpaces(db, owner.organizationId, proof.operationId) : [];
    if (staffRotation && (!proof || !signer || pending.length === 0 ||
        !isDeepStrictEqual(pending.map(row => [row.space_id, row.revision]), spaces.map(([id, space]) => [id, space.revision])))) {
      throw new ApiFailure(409, "REVISION_CONFLICT", "Pending shared Vault key rotation changed");
    }
    let record: RotationRecord | undefined = staffRotation && proof && signer ? {
      operationId: proof.operationId, organizationId: owner.organizationId,
      signer: { deviceId: signer.deviceId, keyId: signer.keyId, generation: signer.generation },
      management: null, trust: null, spaces: [],
    } : undefined;
    const deliveriesTable = staffRotation ? "staff_key_rotation_deliveries" : "vault_rotation_deliveries";
    const snapshotsTable = staffRotation ? "staff_key_rotation_snapshots" : "vault_rotation_snapshots";
    const snapshots: Array<{ spaceId: string; revision: number; json: string }> = [];
    if (management) {
      const currentSpaces = db.db.prepare("SELECT space_id FROM spaces WHERE organization_id = ? ORDER BY space_id")
        .all(owner.organizationId).map(row => row.space_id);
      if (!isDeepStrictEqual(currentSpaces, spaces.map(([id]) => id))) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Organization Spaces changed");
      }
      if (!Number.isSafeInteger(management.expectedGeneration) || management.expectedGeneration < 0) {
        throw new ApiFailure(400, "INVALID_REQUEST", "Expected management key generation is invalid");
      }
      const current = unlockWrappedKey(JSON.parse(String(active.encrypted_management_key_json)), "user", previousOwnerId ?? owner.userId);
      const generation = wrappedGeneration(current);
      if (generation !== management.expectedGeneration) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Company management key has a newer generation", generation);
      }
      const replacement = unlockWrappedKey(management.wrappedKey, "user", owner.userId);
      if (generation >= Number.MAX_SAFE_INTEGER || wrappedGeneration(replacement) !== generation + 1 ||
          replacement.ciphertext === current.ciphertext) {
        throw new ApiFailure(400, "INVALID_REQUEST", "A new company management key wrap is required");
      }
      if (proof && signer) {
        record = {
          operationId: proof.operationId, organizationId: owner.organizationId,
          signer: { deviceId: signer.deviceId, keyId: signer.keyId, generation: signer.generation },
          management: [generation, generation + 1, rotationDigest(replacement)], trust: null, spaces: [],
        };
      }
      db.db.prepare("UPDATE organizations SET encrypted_management_key_json = ? WHERE organization_id = ?")
        .run(JSON.stringify(replacement), owner.organizationId);
    }
    const now = new Date().toISOString();

    const commit = ([key, candidate]: readonly [string, RotationSpace]) => {
      const spaceId = uuid(candidate.spaceId, "spaceId");
      const row = canAccess(db, device, spaceId);
      if (!row || (row.kind !== "personal" && row.kind !== "shared") ||
          (staffRotation ? row.kind !== "shared" :
            (!management && (row.kind !== key || (row.kind === "personal" && row.owner_user_id !== owner.userId))))) {
        throw new ApiFailure(404, "NOT_FOUND", "Space not found");
      }
      const kind = row.kind;
      if (!staffRotation && kind === "shared") assertSharedKeyRotationNotPending(db, spaceId);
      const revision = Number(row.revision);
      if (revision !== candidate.revision) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Space has a newer revision", revision);
      }
      const recipientScope = kind === "personal" ? { ...device, userId: String(row.owner_user_id) } : device;
      const current = readRotationRecipients(db, recipientScope, spaceId, kind);
      const proofs = (devices: RotationSpace["devices"]) =>
        devices.map(({ deviceId, userId, recipientKey }) => ({ deviceId, userId, recipientKey }));
      if (!isDeepStrictEqual(proofs(current), proofs(candidate.devices))) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Space recipients changed");
      }
      const unprepared = current.filter(item => item.recipientKey === null).map(item => item.deviceId).sort();
      if (!isDeepStrictEqual(unprepared, [...candidate.excludedDeviceIds].sort())) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Space recipients require registered keys or explicit exclusion");
      }
      const encrypted = envelopeJson(candidate.envelope, spaceId, db.config.maxEnvelopeBytes, revision + 1);
      const previous = JSON.parse(String(row.envelope_json));
      const next = JSON.parse(encrypted.json);
      const oldWraps = new Set(previous.wrappedKeys.map((item: { ciphertext: string }) => item.ciphertext));
      if (next.formatVersion !== 2 || next.vaultId !== previous.vaultId ||
          next.payload.ciphertext === previous.payload.ciphertext ||
          next.wrappedKeys.some((item: { ciphertext: string }) => oldWraps.has(item.ciphertext))) {
        throw new ApiFailure(400, "INVALID_REQUEST", "Key rotation requires a new encrypted payload and wraps for the same vault");
      }
      const wraps = next.wrappedKeys as Record<string, unknown>[];
      const previousWraps = wrapsByRecipient(previous.wrappedKeys);
      for (const [identity, candidateWrap] of wrapsByRecipient(wraps)) {
        const currentWrap = previousWraps.get(identity);
        if (currentWrap) assertRecipientProofRetained(currentWrap, candidateWrap);
      }
      const requiredWraps: [string, string][] = [["organization-management", owner.organizationId]];
      if (kind === "shared" || row.owner_user_id === owner.userId) requiredWraps.push(["user", owner.userId]);
      if ((previousOwnerId || staffRotation) && wraps.length !== requiredWraps.length) {
        throw new ApiFailure(400, "INVALID_REQUEST", "Unexpected key wrap in rotation");
      }
      for (const [type, id] of requiredWraps) {
        const matching = wraps.filter(wrap => wrap.recipientType === type && wrap.recipientId === id);
        if (matching.length !== 1) throw new ApiFailure(400, "INVALID_REQUEST", "Required key wrap is missing or duplicated");
        unlockWrappedKey(matching[0], type, id);
      }
      if (!Array.isArray(candidate.deliveries)) {
        throw new ApiFailure(400, "INVALID_REQUEST", "Key deliveries must be a list");
      }
      const generations = new Map(current.flatMap(({ deviceId, recipientKey }) =>
        recipientKey ? [[deviceId, recipientKey.claim.recipientGeneration] as const] : []));
      const deliveries = candidate.deliveries.map(raw => {
        const delivery = object(raw);
        onlyKeys(delivery, ["deviceId", "recipientGeneration", "senderPublicKey", "salt", "iv", "ciphertext"]);
        const deviceId = uuid(delivery.deviceId, "delivery.deviceId");
        const generation = generations.get(deviceId);
        const { senderPublicKey, salt, iv, ciphertext } = delivery;
        if (generation === undefined || generation !== delivery.recipientGeneration ||
            !encodedBytes(senderPublicKey, 65, 65) || !encodedBytes(salt, 32, 32) ||
            !encodedBytes(iv, 12, 12) || !encodedBytes(ciphertext, 48, 48) ||
            [senderPublicKey, salt, iv, ciphertext].some(value => Buffer.from(value, "base64url").toString("base64url") !== value)) {
          throw new ApiFailure(400, "INVALID_REQUEST", "Invalid key delivery or recipient generation");
        }
        try {
          const point = Buffer.from(senderPublicKey, "base64url");
          if (point[0] !== 4) throw new Error("Expected an uncompressed point");
          ECDH.convertKey(point, "prime256v1", undefined, undefined, "uncompressed");
        } catch {
          throw new ApiFailure(400, "INVALID_REQUEST", "Invalid key delivery public key");
        }
        generations.delete(deviceId);
        return { deviceId, generation, json: JSON.stringify({ senderPublicKey, salt, iv, ciphertext }) };
      });
      if (generations.size !== 0) throw new ApiFailure(400, "INVALID_REQUEST", "Missing key delivery for an eligible device");

      const updated = writeSpaceRevision(db, owner.deviceId, spaceId, revision, encrypted, now);
      if (record) {
        const users = new Map(current.map(item => [item.deviceId, item.userId]));
        record.spaces.push({
          spaceId, body: [revision, updated, rotationDigest(next)], excludedDeviceIds: unprepared,
          deliveries: deliveries.map(({ deviceId, generation, json }) => {
            const { senderPublicKey, salt, iv, ciphertext } = JSON.parse(json);
            return [users.get(deviceId)!, deviceId, generation, rotationDigest([senderPublicKey, salt, iv, ciphertext])];
          }),
        });
        snapshots.push({ spaceId, revision: updated, json: encrypted.json });
      }
      db.db.prepare(`DELETE FROM ${deliveriesTable} WHERE space_id = ?`).run(spaceId);
      const deliver = db.db.prepare(`INSERT INTO ${deliveriesTable}
        (space_id, revision, device_id, recipient_generation, encrypted_json) VALUES (?, ?, ?, ?, ?)`);
      for (const delivery of deliveries) deliver.run(spaceId, updated, delivery.deviceId, delivery.generation, delivery.json);
      const recordExclusion = db.db.prepare(`INSERT INTO vault_rotation_exclusions
        (space_id, revision, device_id, excluded_by_device_id, excluded_at) VALUES (?, ?, ?, ?, ?)`);
      for (const deviceId of unprepared) recordExclusion.run(spaceId, updated, deviceId, owner.deviceId, now);
      return updated;
    };
    const revisions = Object.fromEntries(spaces.map(entry => [entry[0], commit(entry)]));
    if (proof && signer && record) {
      if (!verifyRotationRecord(record, proof.signature, signer.publicKey)) {
        throw new ApiFailure(403, "FORBIDDEN", "The verified Owner key must sign the exact rotation");
      }
      if (previousOwnerId && createHash("sha256").update(rotationRecordBytes(record)).digest("base64url") !== proof.requestHash) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Owner approval does not match the rotation");
      }
      db.db.prepare(`INSERT INTO vault_rotation_operations
        (organization_id, operation_id, device_id, request_hash, signature, record_json, revisions_json)
        VALUES (?, ?, ?, ?, ?, ?, ?)`).run(owner.organizationId, proof.operationId, owner.deviceId, proof.requestHash,
          proof.signature, JSON.stringify(record), JSON.stringify(revisions));
      const publish = db.db.prepare(`INSERT INTO ${snapshotsTable}
        (space_id, organization_id, operation_id, revision, envelope_json) VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(space_id) DO UPDATE SET operation_id = excluded.operation_id, revision = excluded.revision,
          envelope_json = excluded.envelope_json`);
      for (const snapshot of snapshots) publish.run(snapshot.spaceId, owner.organizationId, proof.operationId, snapshot.revision, snapshot.json);
      if (staffRotation) {
        const clear = db.db.prepare("DELETE FROM pending_shared_key_rotations WHERE space_id = ? AND operation_id = ?");
        for (const { spaceId } of snapshots) clear.run(spaceId, proof.operationId);
      }
    }
    return revisions;
  };
  return previousOwnerId ? apply() : db.transaction(apply);
}

/** A row that already exists (SQLITE_CONSTRAINT_UNIQUE or SQLITE_CONSTRAINT_PRIMARYKEY). */
function isDuplicateRow(error: unknown): boolean {
  const errcode = (error as { errcode?: unknown }).errcode;
  return errcode === 2067 || errcode === 1555;
}

/** What failed and where, without the message: it can contain request data. */
export function errorOrigin(error: unknown): string {
  if (!(error instanceof Error)) return "unknown error";
  const code = (error as { code?: unknown }).code;
  const frames = (error.stack ?? "").split("\n").filter((line) => /^\s+at /.test(line) && !line.includes("node:"));
  const place = frames[0]?.match(/([^/\\(]+:\d+:\d+)\)?$/)?.[1];
  return `${error.name}${typeof code === "string" ? ` ${code}` : ""}${place ? ` at ${place}` : ""}`;
}

export async function buildServer(config: ServerConfig): Promise<FastifyInstance> {
  const db = new VaultDatabase(config);
  const { trustProxy } = config;
  const app = Fastify({
    logger: false,
    // Fastify ignores a plain hop count, because only the operator knows that nothing but the proxy reaches this port.
    trustProxy: typeof trustProxy === "number" ? (_address, hop) => hop < trustProxy : trustProxy,
    bodyLimit: config.maxEnvelopeBytes * 3 + 262_144,
    requestIdHeader: false,
  });
  const authFailures = new AuthFailures();
  // Checked only after the key was refused: other senders behind the same address must not lock out a valid key.
  const rejectAuthentication: (request: FastifyRequest, message: string) => never = (request, message) => {
    if (authFailures.record(request.ip)) {
      throw new ApiFailure(429, "RATE_LIMITED", "Too many failed authentication attempts");
    }
    throw new ApiFailure(401, "UNAUTHORIZED", message);
  };

  await app.register(cors, {
    origin(origin, callback) {
      if (!origin || config.allowedOrigins.includes(origin)) {
        callback(null, true);
      } else callback(null, false);
    },
    methods: ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"],
    allowedHeaders: ["Authorization", "Content-Type", "If-Match"],
    exposedHeaders: ["ETag", "X-Key-Vault-Revision", "X-Key-Vault-Updated-At", "X-Key-Vault-Envelope-Hash"],
    maxAge: 600,
  });

  app.addHook("onSend", async (_request, reply, payload) => {
    reply.header("Cache-Control", "no-store");
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("X-Robots-Tag", "noindex, nofollow, noarchive");
    reply.header("Referrer-Policy", "no-referrer");
    reply.header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
    return payload;
  });

  app.addHook("onClose", async () => db.close());

  const authenticate = async (request: FastifyRequest): Promise<void> => {
    const authorization = request.headers.authorization;
    const token = authorization?.startsWith("Bearer ") ? authorization.slice(7) : "";
    const actual = tokenHash(token);
    const candidates = db.db.prepare(`SELECT d.device_id, d.user_id, d.token_hash, d.scope,
        u.organization_id, u.role, u.status
      FROM devices d JOIN users u ON u.user_id = d.user_id
      WHERE d.revoked_at IS NULL`).all() as Row[];
    let matched: Row | undefined;
    for (const candidate of candidates) {
      if (safeHashEqual(actual, candidate.token_hash as Uint8Array)) matched = candidate;
    }
    if (!token || !matched || matched.status !== "active") {
      rejectAuthentication(request, "Valid device authentication is required");
    }
    authFailures.clear(request.ip);
    request.device = {
      deviceId: String(matched.device_id),
      userId: String(matched.user_id),
      organizationId: String(matched.organization_id),
      role: matched.role as AuthenticatedDevice["role"],
      scope: matched.scope as AuthenticatedDevice["scope"],
      status: String(matched.status),
    };
    if (request.device.scope === "mirror-read") {
      const route = request.routeOptions.url;
      const permitted = (request.method === "GET" && route === "/api/v1/spaces") ||
        ((request.method === "GET" || request.method === "HEAD") && route === "/api/v1/spaces/:spaceId");
      if (!permitted) throw new ApiFailure(403, "FORBIDDEN", "Mirror credentials are read-only");
    }
  };

  const authenticateRecoveryCandidate = (request: FastifyRequest): AuthenticatedDevice => {
    const authorization = request.headers.authorization;
    const token = authorization?.startsWith("Bearer ") ? authorization.slice(7) : "";
    const actual = tokenHash(token);
    const matched = db.db.prepare(`SELECT d.device_id, d.user_id, d.token_hash, d.scope, d.revoked_at, d.self_recovery_allowed,
        u.organization_id, u.role, u.status
      FROM devices d JOIN users u ON u.user_id = d.user_id
      WHERE d.token_hash = ? LIMIT 1`).get(actual) as Row | undefined;
    if (!token || !matched || !safeHashEqual(actual, matched.token_hash as Uint8Array) ||
        matched.status !== "active" || matched.scope !== "full" || matched.revoked_at === null ||
        matched.self_recovery_allowed !== 1) {
      rejectAuthentication(request, "Valid revoked full-device authentication is required");
    }
    authFailures.clear(request.ip);
    return {
      deviceId: String(matched.device_id),
      userId: String(matched.user_id),
      organizationId: String(matched.organization_id),
      role: matched.role as AuthenticatedDevice["role"],
      scope: "full",
      status: String(matched.status),
    };
  };

  const ownerOnly = async (request: FastifyRequest): Promise<void> => {
    await authenticate(request);
    if (request.device?.scope !== "full") throw new ApiFailure(403, "FORBIDDEN", "Full device scope is required");
    if (request.device?.role !== "owner") throw new ApiFailure(404, "NOT_FOUND", "Resource not found");
  };

  const currentStaffProvisioning = (invitationId: string): Row | undefined => {
    const row = db.db.prepare(`SELECT p.*, i.staff_protocol_version FROM staff_provisionings p
      JOIN invitations i ON i.invitation_id = p.invitation_id WHERE p.invitation_id = ?`).get(invitationId) as Row | undefined;
    if (!row) return undefined;
    if (["key-ready", "owner-provisioned", "staff-wrapped"].includes(String(row.state)) &&
        String(row.expires_at) <= new Date().toISOString()) {
      db.db.prepare(`UPDATE staff_provisionings SET state = 'expired' WHERE invitation_id = ?
        AND state IN ('key-ready', 'owner-provisioned', 'staff-wrapped')`).run(invitationId);
      return { ...row, state: "expired" };
    }
    return row;
  };

  const currentOwnerTransfer = (transferId: string): Row | undefined => {
    const row = db.db.prepare("SELECT * FROM owner_transfers WHERE transfer_id = ?").get(transferId) as Row | undefined;
    if (!row) return undefined;
    if (["pending", "target-ready", "owner-provisioned", "target-wrapped"].includes(String(row.state)) &&
        String(row.expires_at) <= new Date().toISOString()) {
      db.db.prepare(`UPDATE owner_transfers SET state = 'expired', rotation_candidate_json = NULL WHERE transfer_id = ?
        AND state IN ('pending', 'target-ready', 'owner-provisioned', 'target-wrapped')`).run(transferId);
      return { ...row, state: "expired" };
    }
    return row;
  };

  const serializeOwnerTransfer = (row: Row): Record<string, unknown> => {
    const result: Record<string, unknown> = {
      transferId: row.transfer_id, state: row.state, organizationId: row.organization_id,
      oldOwnerUserId: row.old_owner_user_id, targetUserId: row.target_user_id, expiresAt: row.expires_at,
    };
    if (row.target_device_id) result.targetDeviceId = row.target_device_id;
    if (row.target_device_name) result.targetDeviceName = row.target_device_name;
    if (row.target_signing_key_json) result.targetSigningKey = JSON.parse(String(row.target_signing_key_json));
    if (row.recipient_confirmation) result.recipientConfirmation = row.recipient_confirmation;
    if (row.sender_confirmation) result.senderConfirmation = row.sender_confirmation;
    if (row.target_public_key) result.targetPublicKey = row.target_public_key;
    if (row.owner_public_key) result.ownerPublicKey = row.owner_public_key;
    if (row.encrypted_owner_bundle_json) result.encryptedOwnerBundle = JSON.parse(String(row.encrypted_owner_bundle_json));
    if (row.wrapped_management_key_json) result.wrappedManagementKey = JSON.parse(String(row.wrapped_management_key_json));
    if (row.rotation_candidate_json && row.state === "target-wrapped") {
      const { record, signature, rotationDigest } = JSON.parse(String(row.rotation_candidate_json));
      result.rotationCandidate = { record, signature, rotationDigest };
    }
    return result;
  };

  const authenticateProvisioning = (request: FastifyRequest, invitationId: string, readStatus = false): Row => {
    const authorization = request.headers.authorization;
    const token = authorization?.startsWith("Provisioning ") ? authorization.slice(13) : "";
    let actual: Buffer;
    try { base64UrlBytes(token, 32, "provisioningToken"); actual = tokenHash(token); }
    catch { throw new ApiFailure(404, "NOT_FOUND", "Staff provisioning is invalid or expired"); }
    const row = currentStaffProvisioning(invitationId);
    if (!row || ((!readStatus || row.staff_protocol_version !== 2) && (row.state === "expired" || row.state === "cancelled")) ||
        !safeHashEqual(actual, row.provisioning_token_hash as Uint8Array)) {
      throw new ApiFailure(404, "NOT_FOUND", "Staff provisioning is invalid or expired");
    }
    return row;
  };

  const rawPairing = (pairingId: string): Row | undefined =>
    db.db.prepare("SELECT * FROM device_pairings WHERE pairing_id = ?").get(pairingId) as Row | undefined;

  const currentPairing = (pairingId: string): Row | undefined => {
    const row = rawPairing(pairingId);
    if (!row) return undefined;
    const approvalExpired = row.state === "approved" && typeof row.recovery_approval_json === "string" &&
      JSON.parse(row.recovery_approval_json).expiresAt <= Date.now();
    if (["pending", "joined", "approved"].includes(String(row.state)) &&
        (approvalExpired || String(row.expires_at) <= new Date().toISOString())) {
      db.db.prepare(`UPDATE device_pairings SET state = 'expired', recovery_approval_json = NULL, encrypted_transfer_json = NULL
        WHERE pairing_id = ? AND state IN ('pending', 'joined', 'approved')`)
        .run(pairingId);
      return { ...row, state: "expired" };
    }
    return row;
  };

  const mayManagePairing = (device: AuthenticatedDevice, row: Row): boolean =>
    row.organization_id === device.organizationId && row.initiated_by_device_id === device.deviceId;

  const hasActiveFullDevice = (userId: string): boolean =>
    Boolean(db.db.prepare("SELECT 1 FROM devices WHERE user_id = ? AND scope = 'full' AND revoked_at IS NULL").get(userId));

  const validatePairingRecovery = (row: Row, proof: StaffDeviceRecoveryProof | null): void => {
    const actor = db.db.prepare(`SELECT d.device_id, u.user_id, u.organization_id, u.role
      FROM devices d JOIN users u ON u.user_id = d.user_id
      WHERE d.device_id = ? AND u.organization_id = ? AND d.scope = 'full'
        AND d.revoked_at IS NULL AND u.status = 'active'`)
      .get(String(row.initiated_by_device_id), String(row.organization_id));
    const target = db.db.prepare(`SELECT role FROM users
      WHERE user_id = ? AND organization_id = ? AND status = 'active'`)
      .get(String(row.user_id), String(row.organization_id));
    if (!actor || !target) throw new ApiFailure(404, "NOT_FOUND", "Pairing request not found");
    if (actor.user_id === row.user_id) {
      if (proof !== null) throw new ApiFailure(400, "INVALID_REQUEST", "Recovery approval is not expected");
      return;
    }
    if (!proof?.sharedSpace || actor.role !== "owner" || target.role === "owner" || row.pairing_mode !== "new-device" ||
        hasActiveFullDevice(String(row.user_id))) {
      throw new ApiFailure(403, "FORBIDDEN", "Staff device recovery approval is required");
    }
    const owner = confirmedRecipientSigningKey(db, { deviceId: String(actor.device_id), userId: String(actor.user_id),
      organizationId: String(actor.organization_id), role: "owner", scope: "full", status: "active" });
    if (!owner || !verifyStaffDeviceRecovery({
      organizationId: String(row.organization_id), pairingId: String(row.pairing_id), userId: String(row.user_id),
      devicePublicKey: String(row.new_device_signing_public_key ?? ""),
      transferPublicKey: String(row.new_device_public_key ?? ""),
    }, proof, owner.publicKey, Date.now())) {
      throw new ApiFailure(403, "FORBIDDEN", "Staff device recovery approval is invalid or expired");
    }
    const currentShared = db.db.prepare(`SELECT 1 FROM spaces s JOIN space_members m ON m.space_id = s.space_id
      WHERE s.space_id = ? AND s.organization_id = ? AND s.kind = 'shared' AND s.revision = ? AND m.user_id = ?`)
      .get(proof.sharedSpace.id, String(row.organization_id), proof.sharedSpace.revision, String(row.user_id));
    if (!currentShared) throw new ApiFailure(409, "REVISION_CONFLICT", "The staff member cannot recover this shared revision");
  };

  const storedPairingRecovery = (row: Row): StaffDeviceRecoveryProof | null =>
    typeof row.recovery_approval_json === "string" ? JSON.parse(row.recovery_approval_json) as StaffDeviceRecoveryProof : null;

  const verifyPairingCode = (row: Row, code: string): boolean =>
    safeHashEqual(tokenHash(code), row.code_hash as Uint8Array);

  const serializePairing = (row: Row): Record<string, unknown> => {
    const mode = row.pairing_mode === "reconnect-current" ? "reconnect-current" : "new-device";
    const result: Record<string, unknown> = {
      pairingId: row.pairing_id,
      state: row.state,
      organizationId: row.organization_id,
      userId: row.user_id,
      mode,
      ...(mode === "reconnect-current" ? { targetDeviceId: row.target_device_id } : {}),
      expiresAt: row.expires_at,
      ...(row.sender_public_key ? { senderPublicKey: row.sender_public_key } : {}),
      ...(row.recipient_confirmation ? { recipientConfirmation: row.recipient_confirmation } : {}),
    };
    if (row.new_device_id || (mode === "reconnect-current" && row.new_device_public_key)) {
      result.newDevice = {
        deviceId: mode === "reconnect-current" ? row.target_device_id : row.new_device_id,
        deviceName: row.new_device_name,
        clientType: row.client_type,
        publicKey: row.new_device_public_key,
        ...(row.new_device_signing_public_key ? { signingPublicKey: row.new_device_signing_public_key } : {}),
      };
    }
    return result;
  };

  app.setErrorHandler((error, request, reply) => {
    let failure: ApiFailure;
    const status = (error as { statusCode?: number }).statusCode;
    if (error instanceof ApiFailure) failure = error;
    else if (status === 413) {
      failure = new ApiFailure(413, "PAYLOAD_TOO_LARGE", "Request body exceeds the configured limit");
    } else if (status !== undefined && status >= 400 && status < 500) {
      failure = new ApiFailure(status, "INVALID_REQUEST", "The request is malformed");
    } else if (isDuplicateRow(error)) {
      failure = new ApiFailure(409, "INVALID_REQUEST", "The request conflicts with existing data");
    } else {
      failure = new ApiFailure(500, "INVALID_REQUEST", "The request could not be processed");
      process.stderr.write(`Request ${request.id} failed: ${errorOrigin(error)}\n`);
    }
    const detail: Record<string, unknown> = {
      code: failure.code,
      message: failure.message,
      requestId: request.id,
    };
    if (failure.currentRevision !== undefined) detail.currentRevision = failure.currentRevision;
    void reply.status(failure.status).send({ error: detail });
  });

  app.get("/api/v1/health", async () => {
    // A constant SELECT never touches the database file, so read a table.
    db.db.prepare("SELECT 1 FROM organizations LIMIT 1").get();
    return { status: "ok" };
  });
  app.get("/api/v1/meta", async () => ({
    product: "key-vault-sync",
    apiVersion: 1,
    compatibleClientVersions: [1],
    maxEnvelopeBytes: config.maxEnvelopeBytes,
  }));
  app.get("/api/v1/readiness", async () => {
    const requiredTables = ["organizations", "users", "devices", "user_revocation_state", "invitations",
      "staff_provisionings", "spaces", "space_members"];
    const tables = new Set((db.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Row[])
      .map((row) => String(row.name)));
    const requiredColumns: Record<string, string[]> = {
      devices: ["scope", "client_type", "revoked_at", "token_hash", "bootstrap_credential_replaced_at"],
      user_revocation_state: ["organization_id", "user_id", "revision", "minimum_epoch", "updated_at", "row_sha256"],
      invitations: ["code_hash", "claimed_at", "expires_at", "staff_protocol_version"],
      staff_provisionings: ["state", "provisioning_token_hash", "encrypted_owner_bundle_json", "shared_envelope_json",
        "personal_envelope_json", "expected_shared_revision", "recipient_confirmation", "sender_confirmation"],
      spaces: ["revision", "envelope_json", "payload_hash"],
      space_members: ["space_id", "user_id", "permission"],
    };
    const columnsReady = Object.entries(requiredColumns).every(([table, names]) => {
      const columns = new Set((db.db.prepare(`PRAGMA table_info(${table})`).all() as Row[]).map((row) => String(row.name)));
      return names.every((name) => columns.has(name));
    });
    const ready = requiredTables.every((table) => tables.has(table)) && columnsReady;
    if (!ready) throw new ApiFailure(503, "INCOMPATIBLE_CLIENT", "Server schema is not ready");
    return { status: "ready", schemaVersion: SERVER_SCHEMA_VERSION, capabilities: SERVER_CAPABILITIES };
  });

  app.post("/api/v1/invitations/:code/claim", { bodyLimit: KEYLESS_BODY_LIMIT }, async (request, reply) => {
    const code = requiredString(request.params as Record<string, unknown>, "code", 256);
    const body = object(request.body);
    onlyKeys(body, ["invitationId", "deviceId", "deviceName", "clientType", "staffPublicKey",
      "protocolVersion", "recipientConfirmation", "provisioningToken", "staffSigningPublicKey"]);
    const version = staffProtocolVersion(body.protocolVersion);
    const invitationId = uuid(body.invitationId, "invitationId");
    const deviceId = uuid(body.deviceId, "deviceId");
    const deviceName = requiredString(body, "deviceName", 128);
    const type = clientType(body.clientType);
    const staffPublicKey = p256PublicKey(body.staffPublicKey, "staffPublicKey");
    const actual = tokenHash(code);
    const staffSigningPublicKey = body.staffSigningPublicKey === undefined ? null
      : base64UrlBytes(body.staffSigningPublicKey, 32, "staffSigningPublicKey");
    let recipientConfirmation: string | null = null;
    let provisioningToken = createSecret();
    if (version === 2) {
      recipientConfirmation = base64UrlBytes(body.recipientConfirmation, 32, "recipientConfirmation");
      provisioningToken = base64UrlBytes(body.provisioningToken, 32, "provisioningToken");
    } else if (body.recipientConfirmation !== undefined || body.provisioningToken !== undefined || staffSigningPublicKey !== null) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Version 2 staff claim fields require version 2");
    }
    const now = new Date().toISOString();
    const tokenDigest = tokenHash(provisioningToken);
    const candidate = db.transaction(() => {
      const invitation = db.db.prepare(`SELECT i.*, u.status, u.role
        FROM invitations i JOIN users u ON u.user_id = i.user_id
        WHERE i.invitation_id = ? AND i.expires_at > ?`).get(invitationId, now) as Row | undefined;
      if (!invitation || invitation.staff_protocol_version !== version ||
          !safeHashEqual(actual, invitation.code_hash as Uint8Array) || invitation.status !== "invited" ||
          (invitation.role !== "member" && invitation.role !== "manager")) {
        throw new ApiFailure(404, "NOT_FOUND", "Invitation is invalid or expired");
      }
      if (invitation.claimed_at !== null) {
        if (version !== 2) throw new ApiFailure(404, "NOT_FOUND", "Invitation is invalid or expired");
        const previous = currentStaffProvisioning(invitationId);
        if (previous && ["key-ready", "owner-provisioned", "staff-wrapped"].includes(String(previous.state)) &&
            previous.device_id === deviceId && previous.device_name === deviceName &&
            previous.client_type === type && previous.staff_public_key === staffPublicKey &&
            previous.recipient_confirmation === recipientConfirmation && previous.staff_signing_public_key === staffSigningPublicKey &&
            safeHashEqual(tokenDigest, previous.provisioning_token_hash as Uint8Array)) {
          return invitation;
        }
        db.db.prepare(`UPDATE staff_provisionings SET state = 'cancelled', encrypted_owner_bundle_json = NULL,
          recipient_confirmation = NULL, sender_confirmation = NULL, shared_envelope_json = NULL, personal_envelope_json = NULL
          WHERE invitation_id = ? AND state IN ('key-ready', 'owner-provisioned', 'staff-wrapped')`).run(invitationId);
        return null;
      }
      const claim = db.db.prepare(`UPDATE invitations SET claimed_at = ?
        WHERE invitation_id = ? AND claimed_at IS NULL AND expires_at > ?`)
        .run(now, invitationId, now);
      if (claim.changes !== 1) throw new ApiFailure(404, "NOT_FOUND", "Invitation is invalid or expired");
      db.db.prepare(`INSERT INTO staff_provisionings
        (invitation_id, organization_id, user_id, state, device_id, device_name, client_type,
         staff_public_key, provisioning_token_hash, expires_at, created_at, recipient_confirmation, staff_signing_public_key)
        VALUES (?, ?, ?, 'key-ready', ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
          invitationId, String(invitation.organization_id), String(invitation.user_id), deviceId, deviceName,
          type, staffPublicKey, tokenDigest, String(invitation.expires_at), now, recipientConfirmation, staffSigningPublicKey,
        );
      return invitation;
    });
    if (!candidate) throw new ApiFailure(409, "INVALID_REQUEST", "Staff invitation has conflicting claims");
    return reply.status(202).send({ invitationId, organizationId: candidate.organization_id,
      userId: candidate.user_id, ownerUserId: (db.db.prepare("SELECT owner_user_id FROM organizations WHERE organization_id = ?")
        .get(String(candidate.organization_id)) as Row).owner_user_id, role: candidate.role, deviceId,
      protocolVersion: version, provisioningToken, state: "key-ready", expiresAt: candidate.expires_at });
  });

  app.post("/api/v1/devices/pair", { preHandler: authenticate }, async (request, reply) => {
    const body = object(request.body);
    onlyKeys(body, ["mode", "targetUserId", "senderPublicKey"]);
    const senderPublicKey = p256PublicKey(body.senderPublicKey, "senderPublicKey");
    const device = request.device!;
    const mode = body.mode === undefined || body.mode === "new-device" ? "new-device"
      : body.mode === "reconnect-current" ? "reconnect-current"
      : (() => { throw new ApiFailure(400, "INVALID_REQUEST", "mode is invalid"); })();
    const targetUserId = body.targetUserId === undefined ? device.userId : uuid(body.targetUserId, "targetUserId");
    if (mode === "reconnect-current" && targetUserId !== device.userId) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Current-device reconnection cannot target another user");
    }
    if (targetUserId !== device.userId && device.role !== "owner") {
      throw new ApiFailure(404, "NOT_FOUND", "User not found");
    }
    const target = db.db.prepare("SELECT organization_id, role, status FROM users WHERE user_id = ?")
      .get(targetUserId) as Row | undefined;
    if (!target || target.organization_id !== device.organizationId || target.status !== "active") {
      throw new ApiFailure(404, "NOT_FOUND", "User not found");
    }
    if (targetUserId !== device.userId && (target.role === "owner" || hasActiveFullDevice(targetUserId))) {
      throw new ApiFailure(403, "FORBIDDEN", "Use an existing device for staff enrollment");
    }
    const pairingId = randomUUID();
    const pairingCode = createSecret();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + 15 * 60_000).toISOString();
    db.db.prepare(`UPDATE device_pairings SET state = 'expired', recovery_approval_json = NULL, encrypted_transfer_json = NULL
      WHERE user_id = ? AND state IN ('pending', 'joined', 'approved') AND expires_at <= ?`)
      .run(targetUserId, now.toISOString());
    const targetDeviceId = mode === "reconnect-current" ? device.deviceId : null;
    db.db.prepare(`INSERT INTO device_pairings
      (pairing_id, organization_id, user_id, initiated_by_device_id, pairing_mode, target_device_id,
       sender_public_key, code_hash, state, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`).run(
        pairingId, device.organizationId, targetUserId, device.deviceId, mode, targetDeviceId,
        senderPublicKey, tokenHash(pairingCode), expiresAt, now.toISOString(),
      );
    return reply.status(201).send({
      pairingId, pairingCode, organizationId: device.organizationId, userId: targetUserId,
      mode, ...(targetDeviceId ? { targetDeviceId } : {}), expiresAt, senderPublicKey,
      ...(targetUserId !== device.userId ? { recovery: true } : {}),
    });
  });

  app.post("/api/v1/devices/pair/:pairingId/join", { bodyLimit: KEYLESS_BODY_LIMIT }, async (request, reply) => {
    const pairingId = uuid((request.params as Record<string, unknown>).pairingId, "pairingId");
    const body = object(request.body);
    onlyKeys(body, ["pairingId", "pairingCode", "deviceId", "deviceName", "clientType", "newDevicePublicKey",
      "newDeviceSigningPublicKey", "recipientConfirmation"]);
    if (body.pairingId !== pairingId) throw new ApiFailure(400, "INVALID_REQUEST", "pairingId is invalid");
    const pairingCode = requiredString(body, "pairingCode", 128);
    const deviceId = uuid(body.deviceId, "deviceId");
    const deviceName = requiredString(body, "deviceName", 128);
    const type = clientType(body.clientType);
    const newDevicePublicKey = p256PublicKey(body.newDevicePublicKey, "newDevicePublicKey");
    const signingPublicKey = body.newDeviceSigningPublicKey === undefined ? null
      : base64UrlBytes(body.newDeviceSigningPublicKey, 32, "newDeviceSigningPublicKey");
    const recipientConfirmation = base64UrlBytes(body.recipientConfirmation, 32, "recipientConfirmation");
    const joinedAt = new Date().toISOString();
    const conflict = db.transaction(() => {
      const row = currentPairing(pairingId);
      if (!row?.sender_public_key || !["pending", "joined", "approved"].includes(String(row.state)) ||
          !verifyPairingCode(row, pairingCode)) {
        throw new ApiFailure(404, "NOT_FOUND", "Pairing request is invalid or expired");
      }
      const reconnect = row.pairing_mode === "reconnect-current";
      if (row.state !== "pending") {
        const sameRequest = (reconnect ? row.target_device_id : row.new_device_id) === deviceId &&
          row.new_device_name === deviceName && row.client_type === type && row.new_device_public_key === newDevicePublicKey &&
          row.new_device_signing_public_key === signingPublicKey &&
          row.recipient_confirmation === recipientConfirmation;
        if (sameRequest) return false;
        db.db.prepare("UPDATE device_pairings SET state = 'cancelled', new_device_id = NULL, encrypted_transfer_json = NULL, device_token_hash = NULL WHERE pairing_id = ?")
          .run(pairingId);
        return true;
      }
      const registered = db.db.prepare("SELECT user_id, revoked_at FROM devices WHERE device_id = ?").get(deviceId) as Row | undefined;
      if (reconnect) {
        if (signingPublicKey !== null || deviceId !== row.target_device_id || !registered ||
            registered.user_id !== row.user_id || registered.revoked_at !== null) {
          throw new ApiFailure(400, "INVALID_REQUEST", "Reconnect target is not the active registered device");
        }
      } else if (registered) {
        throw new ApiFailure(400, "INVALID_REQUEST", "deviceId is already registered");
      }
      const update = db.db.prepare(`UPDATE device_pairings SET state = 'joined', new_device_id = ?,
        new_device_name = ?, client_type = ?, new_device_public_key = ?, new_device_signing_public_key = ?,
        recipient_confirmation = ?, joined_at = ?
        WHERE pairing_id = ? AND state = 'pending'`).run(
          reconnect ? null : deviceId, deviceName, type, newDevicePublicKey, signingPublicKey, recipientConfirmation, joinedAt, pairingId,
        );
      if (update.changes !== 1) throw new ApiFailure(404, "NOT_FOUND", "Pairing request is invalid or expired");
      return false;
    });
    if (conflict) throw new ApiFailure(409, "INVALID_REQUEST", "Conflicting device pairing requests");
    const row = rawPairing(pairingId)!;
    return reply.status(202).send({ pairingId, state: "joined", expiresAt: row.expires_at });
  });

  app.get("/api/v1/devices/pair/:pairingId", { preHandler: authenticate }, async (request) => {
    const pairingId = uuid((request.params as Record<string, unknown>).pairingId, "pairingId");
    const row = currentPairing(pairingId);
    if (!row || !mayManagePairing(request.device!, row)) throw new ApiFailure(404, "NOT_FOUND", "Pairing request not found");
    return serializePairing(row);
  });

  app.post("/api/v1/devices/pair/:pairingId/approve", { preHandler: authenticate }, async (request) => {
    const pairingId = uuid((request.params as Record<string, unknown>).pairingId, "pairingId");
    const body = object(request.body);
    onlyKeys(body, ["approverPublicKey", "encryptedTransfer", "deviceTokenHash", "recipientConfirmation", "senderConfirmation",
      "deviceCertificate", "recoveryApproval"]);
    let recoveryApproval: StaffDeviceRecoveryProof | null = null;
    if (body.recoveryApproval !== undefined) {
      const proof = object(body.recoveryApproval);
      onlyKeys(proof, ["expiresAt", "signature", "sharedSpace"]);
      const shared = object(proof.sharedSpace);
      onlyKeys(shared, ["id", "revision"]);
      if (typeof shared.revision !== "number" || !Number.isSafeInteger(shared.revision) || shared.revision < 1) {
        throw new ApiFailure(400, "INVALID_REQUEST", "Recovery shared revision is invalid");
      }
      const expiresAt = proof.expiresAt;
      if (typeof expiresAt !== "number" || !Number.isSafeInteger(expiresAt)) {
        throw new ApiFailure(400, "INVALID_REQUEST", "Recovery approval expiration is invalid");
      }
      recoveryApproval = { expiresAt, signature: base64UrlBytes(proof.signature, 64, "recoveryApproval.signature"),
        sharedSpace: { id: uuid(shared.id, "recoveryApproval.sharedSpace.id"), revision: shared.revision } };
    }
    const recoveryJson = recoveryApproval === null ? null : JSON.stringify(recoveryApproval);
    const approverPublicKey = p256PublicKey(body.approverPublicKey, "approverPublicKey");
    const deviceTokenHash = base64UrlBytes(body.deviceTokenHash, 32, "deviceTokenHash");
    const recipientConfirmation = base64UrlBytes(body.recipientConfirmation, 32, "recipientConfirmation");
    const senderConfirmation = base64UrlBytes(body.senderConfirmation, 32, "senderConfirmation");
    let certificateJson: string | null = null;
    if (body.deviceCertificate !== undefined) {
      const certificate = object(body.deviceCertificate);
      onlyKeys(certificate, ["issuerSigningGeneration", "signature"]);
      const issuerSigningGeneration = certificate.issuerSigningGeneration;
      if (typeof issuerSigningGeneration !== "number" || !Number.isSafeInteger(issuerSigningGeneration) || issuerSigningGeneration < 1) {
        throw new ApiFailure(400, "INVALID_REQUEST", "issuerSigningGeneration is invalid");
      }
      certificateJson = JSON.stringify({
        issuerSigningGeneration, signature: base64UrlBytes(certificate.signature, 64, "signature"),
      });
    }
    const approvedAt = new Date().toISOString();
    let expiresAt = "";
    db.transaction(() => {
      const row = currentPairing(pairingId);
      if (!row?.sender_public_key || !["joined", "approved"].includes(String(row.state)) || !mayManagePairing(request.device!, row)) {
        throw new ApiFailure(404, "NOT_FOUND", "Pairing request not found");
      }
      validatePairingRecovery(row, recoveryApproval);
      if (row.sender_public_key !== approverPublicKey || row.recipient_confirmation !== recipientConfirmation) {
        throw new ApiFailure(409, "INVALID_REQUEST", "Pairing confirmation changed");
      }
      if (certificateJson !== null && (row.pairing_mode !== "new-device" || !row.new_device_signing_public_key)) {
        throw new ApiFailure(400, "INVALID_REQUEST", "Pairing does not have an enrolled signing key");
      }
      const encryptedJson = encryptedTransferJson(
        body.encryptedTransfer,
        approverPublicKey,
        String(row.new_device_public_key),
        config.maxEnvelopeBytes,
      );
      const tokenHashBytes = Buffer.from(deviceTokenHash, "base64url");
      const existingToken = db.db.prepare("SELECT device_id FROM devices WHERE token_hash = ?").get(tokenHashBytes) as Row | undefined;
      if (row.pairing_mode === "reconnect-current") {
        if (!existingToken || existingToken.device_id !== row.target_device_id) {
          throw new ApiFailure(400, "INVALID_REQUEST", "Reconnect token does not belong to the target device");
        }
      } else if (existingToken) {
        throw new ApiFailure(400, "INVALID_REQUEST", "Device token is already registered");
      }
      const pairingTokenHash = row.pairing_mode === "reconnect-current" ? null : tokenHashBytes;
      if (row.state === "approved") {
        if (row.encrypted_transfer_json !== encryptedJson || row.sender_confirmation !== senderConfirmation ||
            row.device_certificate_json !== certificateJson || row.recovery_approval_json !== recoveryJson ||
            (pairingTokenHash !== null && !safeHashEqual(pairingTokenHash, row.device_token_hash as Uint8Array))) {
          throw new ApiFailure(409, "INVALID_REQUEST", "Pairing approval changed");
        }
        expiresAt = String(row.expires_at);
        return;
      }
      const update = db.db.prepare(`UPDATE device_pairings SET state = 'approved', approver_public_key = ?,
        encrypted_transfer_json = ?, device_token_hash = ?, sender_confirmation = ?, device_certificate_json = ?,
        recovery_approval_json = ?, approved_at = ? WHERE pairing_id = ? AND state = 'joined'`).run(
          approverPublicKey, encryptedJson, pairingTokenHash, senderConfirmation, certificateJson, recoveryJson, approvedAt, pairingId,
        );
      if (update.changes !== 1) throw new ApiFailure(409, "INVALID_REQUEST", "Pairing state changed");
      expiresAt = String(row.expires_at);
    });
    return { pairingId, state: "approved", expiresAt };
  });

  app.post("/api/v1/devices/pair/:pairingId/complete", { bodyLimit: KEYLESS_BODY_LIMIT }, async (request) => {
    const pairingId = uuid((request.params as Record<string, unknown>).pairingId, "pairingId");
    const body = object(request.body);
    onlyKeys(body, ["pairingCode"]);
    const pairingCode = requiredString(body, "pairingCode", 128);
    const row = currentPairing(pairingId);
    if (row?.sender_public_key && row.state === "cancelled" && verifyPairingCode(row, pairingCode)) {
      throw new ApiFailure(409, "INVALID_REQUEST", "Pairing request was cancelled");
    }
    if (!row?.sender_confirmation || row.state !== "approved" || !verifyPairingCode(row, pairingCode)) {
      throw new ApiFailure(404, "NOT_FOUND", "Pairing request is invalid or expired");
    }
    const recovery = storedPairingRecovery(row);
    validatePairingRecovery(row, recovery);
    return {
      pairingId, state: "approved", senderConfirmation: row.sender_confirmation, encryptedTransfer: JSON.parse(String(row.encrypted_transfer_json)),
      ...(recovery ? { recovery: true, recoverySharedSpace: recovery.sharedSpace } : {}),
      approverPublicKey: row.approver_public_key, newDevicePublicKey: row.new_device_public_key,
      expiresAt: row.expires_at,
    };
  });

  app.post("/api/v1/devices/pair/:pairingId/ack", { bodyLimit: KEYLESS_BODY_LIMIT }, async (request, reply) => {
    const pairingId = uuid((request.params as Record<string, unknown>).pairingId, "pairingId");
    const body = object(request.body);
    onlyKeys(body, ["pairingCode"]);
    const pairingCode = requiredString(body, "pairingCode", 128);
    const authorization = request.headers.authorization;
    const deviceToken = authorization?.startsWith("Pairing ") ? authorization.slice(8) : "";
    try {
      base64UrlBytes(deviceToken, 32, "deviceToken");
    } catch {
      throw new ApiFailure(404, "NOT_FOUND", "Pairing request is invalid or expired");
    }
    let deviceId = "";
    db.transaction(() => {
      const row = currentPairing(pairingId);
      if (!row?.sender_confirmation || !verifyPairingCode(row, pairingCode)) {
        throw new ApiFailure(404, "NOT_FOUND", "Pairing request is invalid or expired");
      }
      const reconnect = row.pairing_mode === "reconnect-current";
      const alreadyCompleted = row.state === "completed";
      if (!alreadyCompleted && row.state !== "approved") {
        throw new ApiFailure(404, "NOT_FOUND", "Pairing request is invalid or expired");
      }
      if (!alreadyCompleted) validatePairingRecovery(row, storedPairingRecovery(row));
      deviceId = String(reconnect ? row.target_device_id : row.new_device_id);
      if (reconnect || alreadyCompleted) {
        const existing = db.db.prepare(`SELECT user_id, token_hash, revoked_at FROM devices WHERE device_id = ?`).get(deviceId) as Row | undefined;
        if (!existing || existing.user_id !== row.user_id || existing.revoked_at !== null ||
            (reconnect && (row.new_device_id !== null || row.device_token_hash !== null)) ||
            !safeHashEqual(tokenHash(deviceToken), existing.token_hash as Uint8Array)) {
          throw new ApiFailure(404, "NOT_FOUND", "Pairing request is invalid or expired");
        }
      } else {
        if (!safeHashEqual(tokenHash(deviceToken), row.device_token_hash as Uint8Array)) {
          throw new ApiFailure(404, "NOT_FOUND", "Pairing request is invalid or expired");
        }
        const completedAt = new Date().toISOString();
        db.db.prepare(`INSERT INTO devices (device_id, user_id, token_hash, name, client_type, created_at)
          VALUES (?, ?, ?, ?, ?, ?)`).run(
            deviceId, String(row.user_id), Buffer.from(row.device_token_hash as Uint8Array),
            String(row.new_device_name), String(row.client_type), completedAt,
          );
      }
      if (alreadyCompleted) return;
      const completedAt = new Date().toISOString();
      const update = db.db.prepare(`UPDATE device_pairings SET state = 'completed', completed_at = ?,
        encrypted_transfer_json = CASE WHEN recovery_approval_json IS NOT NULL THEN NULL ELSE encrypted_transfer_json END
        WHERE pairing_id = ? AND state = 'approved'`).run(completedAt, pairingId);
      if (update.changes !== 1) throw new ApiFailure(409, "INVALID_REQUEST", "Pairing state changed");
    });
    return reply.status(201).send({ pairingId, state: "completed", deviceId });
  });

  app.delete("/api/v1/devices/pair/:pairingId", { preHandler: authenticate }, async (request, reply) => {
    const pairingId = uuid((request.params as Record<string, unknown>).pairingId, "pairingId");
    const row = currentPairing(pairingId);
    if (!row || !mayManagePairing(request.device!, row) || !["pending", "joined", "approved"].includes(String(row.state))) {
      throw new ApiFailure(404, "NOT_FOUND", "Pairing request not found");
    }
    const update = db.db.prepare(`UPDATE device_pairings SET state = 'cancelled', recovery_approval_json = NULL, encrypted_transfer_json = NULL
      WHERE pairing_id = ? AND state IN ('pending', 'joined', 'approved')`).run(pairingId);
    if (update.changes !== 1) throw new ApiFailure(409, "INVALID_REQUEST", "Pairing state changed");
    return reply.status(204).send();
  });

  const ownerRecoveryState = (candidate: AuthenticatedDevice) => {
    if (candidate.role !== "owner") return null;
    const org = candidate.organizationId;
    const root = db.db.prepare(`SELECT r.signing_key_id, r.public_key_base64url FROM owner_signing_roots r
      JOIN organizations o ON o.organization_id = r.organization_id AND o.owner_user_id = r.user_id
      WHERE r.organization_id = ? AND r.user_id = ? AND r.device_id = ?`)
      .get(org, candidate.userId, candidate.deviceId);
    const registration = db.db.prepare(`SELECT json_extract(payload_json, '$[13][0]') AS public_key
      FROM revocation_history WHERE organization_id = ? AND json_extract(payload_json, '$[9]') = 'owner-recovery-key'
        AND json_extract(payload_json, '$[5]') = ?
        AND revision > COALESCE((SELECT MAX(revision) FROM revocation_history
          WHERE organization_id = ? AND json_extract(payload_json, '$[9]') = 'owner-transfer'), 0)
      ORDER BY revision DESC LIMIT 1`).get(org, candidate.userId, org);
    const head = db.db.prepare(`SELECT revision, record_sha256 FROM revocation_history
      WHERE organization_id = ? ORDER BY revision DESC LIMIT 1`).get(org);
    if (typeof root?.signing_key_id !== "string" || typeof root.public_key_base64url !== "string" ||
        typeof registration?.public_key !== "string" || typeof head?.revision !== "number" ||
        typeof head.record_sha256 !== "string") return null;
    return {
      previousDeviceId: candidate.deviceId, previousSigningKeyId: root.signing_key_id, previousPublicKey: root.public_key_base64url,
      recoveryPublicKey: registration.public_key, previousRevision: head.revision, previousHash: head.record_sha256,
    };
  };

  app.get("/api/v1/devices/recover-current", async (request, reply) => {
    const candidate = authenticateRecoveryCandidate(request);
    return reply.header("Cache-Control", "no-store").send({ ownerRecovery: ownerRecoveryState(candidate) });
  });

  const applyOwnerRecovery = (candidate: AuthenticatedDevice, deviceId: string, value: unknown) => {
    const proof = object(value);
    onlyKeys(proof, ["signingKeyId", "publicKey", "previousRevision", "previousHash", "signature"]);
    const keyId = uuid(proof.signingKeyId, "signingKeyId");
    const publicKey = base64UrlBytes(proof.publicKey, 32, "publicKey");
    const signature = base64UrlBytes(proof.signature, 64, "signature");
    const state = ownerRecoveryState(candidate);
    if (!state || keyId === state.previousSigningKeyId ||
        publicKey === state.previousPublicKey || publicKey === state.recoveryPublicKey) {
      throw new ApiFailure(403, "FORBIDDEN", "Owner recovery authority is not verified");
    }
    const { previousRevision, previousHash, previousSigningKeyId } = state;
    if (previousRevision !== proof.previousRevision || previousHash !== proof.previousHash) {
      throw new ApiFailure(409, "REVISION_CONFLICT", "Revocation history changed", previousRevision);
    }
    const org = candidate.organizationId;
    const payload = JSON.stringify([
      "key-vault/revocation-history/v1", org, previousRevision, previousHash, previousRevision + 1,
      candidate.userId, candidate.deviceId, previousSigningKeyId, "owner", "owner-recover", candidate.userId,
      [candidate.deviceId], [previousSigningKeyId], [deviceId, keyId, publicKey],
    ]);
    try {
      db.appendRevocationHistory(org, previousRevision, previousHash, payload, signature, state.recoveryPublicKey);
    } catch (error) {
      if (error instanceof Error && error.message === "REVOCATION_HISTORY_SIGNATURE_INVALID") {
        throw new ApiFailure(403, "FORBIDDEN", "The registered recovery key must sign the new Owner key");
      }
      throw error;
    }
    db.db.prepare(`UPDATE owner_signing_roots SET device_id = ?, signing_key_id = ?, public_key_base64url = ?,
      key_generation = 1 WHERE organization_id = ?`).run(deviceId, keyId, publicKey, org);
  };

  app.post("/api/v1/devices/recover-current", async (request) => {
    const candidate = authenticateRecoveryCandidate(request);
    return db.transaction(() => {
      const devices = db.db.prepare(`SELECT d.device_id, d.token_hash, d.scope, d.revoked_at, d.self_recovery_allowed,
          d.name, d.client_type, u.organization_id, u.status FROM devices d JOIN users u ON u.user_id = d.user_id
        WHERE d.user_id = ? ORDER BY d.device_id`).all(candidate.userId) as Row[];
      const target = devices.find((device) => String(device.device_id) === candidate.deviceId);
      if (!target || target.organization_id !== candidate.organizationId || target.status !== "active" ||
          target.scope !== "full" || target.revoked_at === null || target.self_recovery_allowed !== 1 ||
          !safeHashEqual(tokenHash(request.headers.authorization!.slice(7)), target.token_hash as Uint8Array)) {
        throw new ApiFailure(401, "UNAUTHORIZED", "Valid revoked full-device authentication is required");
      }
      const transferInvalidatedCredential = db.db.prepare(`SELECT 1 FROM owner_transfers
        WHERE state = 'completed' AND old_owner_user_id = ? AND organization_id = ?
          AND completed_at >= ? LIMIT 1`).get(candidate.userId, candidate.organizationId, String(target.revoked_at));
      if (transferInvalidatedCredential) {
        throw new ApiFailure(401, "UNAUTHORIZED", "Valid revoked full-device authentication is required");
      }
      if (devices.some((device) => device.scope === "full" && device.revoked_at === null)) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "An active full device already exists");
      }
      const state = db.db.prepare(`SELECT * FROM user_revocation_state WHERE user_id = ?`)
        .get(candidate.userId) as Row | undefined;
      const revision = Number(state?.revision);
      const minimumEpoch = Number(state?.minimum_epoch);
      const updatedAt = String(state?.updated_at ?? "");
      const expectedHash = state && Number.isSafeInteger(revision) && revision >= 0 &&
        Number.isSafeInteger(minimumEpoch) && minimumEpoch >= 0
        ? revocationStateRowHash(candidate.organizationId, candidate.userId, revision, minimumEpoch, updatedAt)
        : "";
      if (!state || state.organization_id !== candidate.organizationId || state.row_sha256 !== expectedHash ||
          revision >= Number.MAX_SAFE_INTEGER) {
        throw new ApiFailure(503, "INCOMPATIBLE_CLIENT", "Revocation state is invalid");
      }
      const now = new Date().toISOString();
      const body = object(request.body);
      onlyKeys(body, ["deviceId", "deviceToken", "ownerRecovery"]);
      const deviceId = uuid(body.deviceId, "deviceId");
      const replacementTokenHash = tokenHash(base64UrlBytes(body.deviceToken, 32, "deviceToken"));
      if (db.db.prepare("SELECT 1 FROM devices WHERE device_id = ? OR token_hash = ?")
        .get(deviceId, replacementTokenHash)) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Replacement device or credential already exists");
      }
      db.db.prepare(`UPDATE devices SET self_recovery_allowed = 0
        WHERE device_id = ? AND user_id = ?`).run(candidate.deviceId, candidate.userId);
      db.db.prepare(`INSERT INTO devices (device_id, user_id, token_hash, name, scope, client_type, created_at)
        VALUES (?, ?, ?, ?, 'full', ?, ?)`)
        .run(deviceId, candidate.userId, replacementTokenHash, String(target.name), String(target.client_type), now);
      if (body.ownerRecovery !== undefined) applyOwnerRecovery(candidate, deviceId, body.ownerRecovery);
      const nextRevision = revision + 1;
      const nextHash = revocationStateRowHash(candidate.organizationId, candidate.userId,
        nextRevision, minimumEpoch, now);
      const advanced = db.db.prepare(`UPDATE user_revocation_state
        SET revision = ?, updated_at = ?, row_sha256 = ?
        WHERE user_id = ? AND revision = ? AND row_sha256 = ?`)
        .run(nextRevision, now, nextHash, candidate.userId, revision, state.row_sha256);
      if (advanced.changes !== 1) throw new ApiFailure(409, "REVISION_CONFLICT", "Revocation snapshot changed");
      return { deviceId, state: "active", revocationRevision: nextRevision };
    });
  });

  app.get("/api/v1/devices", { preHandler: authenticate }, async (request) => {
    const device = request.device!;
    if (device.scope !== "full") throw new ApiFailure(403, "FORBIDDEN", "Full device scope is required");
    const rows = db.db.prepare(`SELECT d.device_id, d.name, d.client_type, d.created_at, d.revoked_at,
      EXISTS (SELECT 1 FROM device_pairings p WHERE p.new_device_id = d.device_id AND p.user_id = d.user_id
        AND p.state = 'completed' AND p.recovery_approval_json IS NOT NULL) AS recovered
      FROM devices d WHERE d.user_id = ? AND d.scope = 'full' ORDER BY d.created_at, d.device_id`).all(device.userId) as Row[];
    return { devices: rows.map((row) => ({ id: row.device_id, name: row.name, clientType: row.client_type,
      createdAt: row.created_at, revokedAt: row.revoked_at, current: row.device_id === device.deviceId,
      ...(row.recovered ? { recovered: true } : {}) })) };
  });

  app.put("/api/v1/devices/:deviceId/vault-recipient-key", { preHandler: authenticate }, async (request) => {
    const device = request.device!;
    const deviceId = uuid((request.params as Record<string, unknown>).deviceId, "deviceId");
    if (deviceId !== device.deviceId) throw new ApiFailure(404, "NOT_FOUND", "Device not found");
    const body = object(request.body);
    onlyKeys(body, ["claim", "signature"]);
    const value = object(body.claim);
    onlyKeys(value, ["organizationId", "userId", "deviceId", "signingKeyId", "signingGeneration",
      "recipientGeneration", "recipientPublicKey"]);
    const { signingGeneration, recipientGeneration, recipientPublicKey } = value;
    if (typeof signingGeneration !== "number" || typeof recipientGeneration !== "number" ||
        typeof recipientPublicKey !== "string" || typeof body.signature !== "string") {
      throw new ApiFailure(400, "INVALID_REQUEST", "Recipient key claim is invalid");
    }
    const claim = {
      organizationId: uuid(value.organizationId, "organizationId"),
      userId: uuid(value.userId, "userId"),
      deviceId: uuid(value.deviceId, "deviceId"),
      signingKeyId: uuid(value.signingKeyId, "signingKeyId"),
      signingGeneration, recipientGeneration, recipientPublicKey,
    };
    const signature = body.signature;
    const credential = tokenHash(request.headers.authorization!.slice(7));
    return db.transaction(() => {
      const active = db.db.prepare(`SELECT 1 FROM devices d JOIN users u ON u.user_id = d.user_id
        WHERE d.device_id = ? AND d.user_id = ? AND u.organization_id = ? AND u.status = 'active'
          AND d.scope = 'full' AND d.revoked_at IS NULL AND d.token_hash = ?`)
        .get(deviceId, device.userId, device.organizationId, credential);
      if (!active) throw new ApiFailure(403, "FORBIDDEN", "Active device is required");
      const signingKey = confirmedRecipientSigningKey(db, device);
      if (signingKey === null) throw new ApiFailure(403, "FORBIDDEN", "Confirmed signing key is required");

      const current = db.db.prepare("SELECT * FROM vault_recipient_keys WHERE device_id = ?").get(deviceId);
      if (current && (current.organization_id !== device.organizationId || current.user_id !== device.userId)) {
        throw new ApiFailure(503, "INCOMPATIBLE_CLIENT", "Recipient key binding is inconsistent");
      }
      const trusted = {
        organizationId: device.organizationId, userId: device.userId, deviceId,
        // Enrollment authenticates the public key. Its holder binds the key ID in the first proof.
        signingKeyId: signingKey.signingKeyId ?? (current ? String(current.signing_key_id) : claim.signingKeyId),
        signingGeneration: 1, signingPublicKey: signingKey.publicKey,
      };
      if (!validateRecipientKeyProof(claim, signature, trusted)) {
        throw new ApiFailure(400, "INVALID_REQUEST", "Recipient key proof is invalid");
      }
      if (current && current.recipient_generation === recipientGeneration && current.recipient_public_key === recipientPublicKey) {
        return { recipientGeneration };
      }
      if (recipientGeneration !== (current ? Number(current.recipient_generation) + 1 : 1) ||
          current?.recipient_public_key === recipientPublicKey) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Recipient key generation does not follow the current key");
      }
      if (current) {
        db.db.prepare(`UPDATE vault_recipient_keys SET recipient_generation = ?, recipient_public_key = ?, signature = ?
          WHERE device_id = ?`).run(recipientGeneration, recipientPublicKey, signature, deviceId);
      } else {
        db.db.prepare(`INSERT INTO vault_recipient_keys (device_id, user_id, organization_id, signing_key_id,
          signing_generation, recipient_generation, recipient_public_key, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
          .run(deviceId, device.userId, device.organizationId, trusted.signingKeyId, trusted.signingGeneration,
            recipientGeneration, recipientPublicKey, signature);
      }
      return { recipientGeneration };
    });
  });

  const refreshRevocationActor = (request: FastifyRequest): AuthenticatedDevice => {
    const authenticated = request.device!;
    const credential = tokenHash(request.headers.authorization!.slice(7));
    const actor = db.db.prepare(`SELECT u.role FROM devices d JOIN users u ON u.user_id = d.user_id
      WHERE d.device_id = ? AND u.user_id = ? AND u.organization_id = ? AND d.token_hash = ?
        AND u.status = 'active' AND d.scope = 'full' AND d.revoked_at IS NULL`)
      .get(authenticated.deviceId, authenticated.userId, authenticated.organizationId, credential);
    if (!actor) throw new ApiFailure(401, "UNAUTHORIZED", "Valid device authentication is required");
    return { ...authenticated, role: actor.role as AuthenticatedDevice["role"] };
  };

  app.put("/api/v1/devices/bootstrap-credential", { preHandler: ownerOnly }, async (request, reply) => {
    const body = object(request.body);
    onlyKeys(body, ["operationId", "expiresAt", "replacementToken", "signature"]);
    const operationId = uuid(body.operationId, "operationId");
    const replacement = tokenHash(base64UrlBytes(body.replacementToken, 32, "replacementToken"));
    const signature = base64UrlBytes(body.signature, 64, "signature");
    const expiresAt = body.expiresAt;
    db.transaction(() => {
      const owner = refreshRevocationActor(request);
      const signer = owner.role === "owner" ? activeRotationSigner(db, owner.organizationId, owner.deviceId) : undefined;
      if (!signer) throw new ApiFailure(403, "FORBIDDEN", "Confirmed Owner signing key is required");
      const now = Date.now();
      if (typeof expiresAt !== "number" || !Number.isSafeInteger(expiresAt) ||
          expiresAt <= now || expiresAt - now > 300_000) {
        throw new ApiFailure(400, "INVALID_REQUEST", "Credential replacement has an invalid expiry");
      }
      const current = tokenHash(request.headers.authorization!.slice(7));
      const proof = Buffer.from(JSON.stringify([
        "key-vault/bootstrap-credential-replacement/v1",
        owner.organizationId, owner.userId, owner.deviceId, signer.keyId, signer.generation,
        operationId, current.toString("base64url"), replacement.toString("base64url"), expiresAt,
      ]));
      if (!verifyRotationBytes(proof, signature, signer.publicKey)) {
        throw new ApiFailure(403, "FORBIDDEN", "The confirmed Owner device must sign the credential replacement");
      }
      if (db.db.prepare("SELECT 1 FROM devices WHERE token_hash = ?").get(replacement)) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Replacement credential is already registered");
      }
      const result = db.db.prepare(`UPDATE devices SET token_hash = ?, bootstrap_credential_replaced_at = ?
        WHERE device_id = ? AND token_hash = ? AND bootstrap_credential_replaced_at IS NULL`)
        .run(replacement, new Date(now).toISOString(), owner.deviceId, current);
      if (result.changes !== 1) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Bootstrap credential has already been replaced");
      }
    });
    return reply.status(204).send();
  });

  app.get("/api/v1/devices/revocation-history", { preHandler: authenticate }, async (request, reply) => {
    const rawAfter = (request.query as Record<string, unknown>).after ?? "0";
    const after = Number(rawAfter);
    if (typeof rawAfter !== "string" || !/^(0|[1-9][0-9]*)$/u.test(rawAfter) || !Number.isSafeInteger(after)) {
      throw new ApiFailure(400, "INVALID_REQUEST", "after is invalid");
    }
    const history = db.transaction(() => {
      const device = refreshRevocationActor(request);
      const row = db.db.prepare(`SELECT revision, record_sha256 FROM revocation_history
        WHERE organization_id = ? ORDER BY revision DESC LIMIT 1`).get(device.organizationId);
      const records = db.db.prepare(`SELECT payload_json AS payload, signature FROM revocation_history
        WHERE organization_id = ? AND revision > ? ORDER BY revision LIMIT 100`).all(device.organizationId, after);
      return { head: row ? { revision: row.revision, hash: row.record_sha256 } : null, records };
    });
    return reply.header("Cache-Control", "no-store").send(history);
  });

  const checkpointPath = "/api/v1/owner/revocation-history/checkpoint";
  const revocationCheckpoint = (write: boolean) => async (request: FastifyRequest) => db.transaction(() => {
    const owner = refreshRevocationActor(request);
    if (owner.role !== "owner") throw new ApiFailure(403, "FORBIDDEN", "Owner access required");
    const current = db.db.prepare(`SELECT revision, record_sha256 FROM revocation_history
      WHERE organization_id = ? ORDER BY revision DESC LIMIT 1`).get(owner.organizationId);
    if (current) {
      if (write) throw new ApiFailure(409, "REVISION_CONFLICT", "Revocation history already exists", Number(current.revision));
      return { payload: null, head: { revision: current.revision, hash: current.record_sha256 } };
    }
    const signer = activeRotationSigner(db, owner.organizationId, owner.deviceId);
    if (!signer) throw new ApiFailure(403, "FORBIDDEN", "Confirmed Owner signing key is required");
    const devices = db.db.prepare(`SELECT d.device_id FROM devices d JOIN users u ON u.user_id = d.user_id
      WHERE u.organization_id = ? AND d.revoked_at IS NOT NULL ORDER BY d.device_id`)
      .all(owner.organizationId).map(row => row.device_id);
    const keys = db.db.prepare(`SELECT DISTINCT json_extract(rotation_approval_json, '$.from.keyId') AS key_id
      FROM owner_transfers WHERE organization_id = ? AND state = 'completed' AND rotation_approval_json IS NOT NULL
      AND json_type(rotation_approval_json, '$.from.keyId') = 'text' ORDER BY key_id`)
      .all(owner.organizationId).map(row => row.key_id);
    const zero = "0".repeat(64);
    const payload = JSON.stringify([
      "key-vault/revocation-history/v1", owner.organizationId, 0, zero, 1,
      owner.userId, owner.deviceId, signer.keyId, "owner", "checkpoint", owner.userId, devices, keys,
    ]);
    if (!write) return { payload, head: null };
    const body = object(request.body);
    onlyKeys(body, ["signature"]);
    const signature = base64UrlBytes(body.signature, 64, "signature");
    try {
      const head = db.appendRevocationHistory(owner.organizationId, 0, zero, payload, signature, signer.publicKey);
      return { payload, head };
    } catch (error) {
      if (error instanceof Error && error.message === "REVOCATION_HISTORY_SIGNATURE_INVALID") {
        throw new ApiFailure(403, "FORBIDDEN", "The trusted device must sign the revocation checkpoint");
      }
      throw error;
    }
  });
  app.get(checkpointPath, { preHandler: ownerOnly }, revocationCheckpoint(false));
  app.post(checkpointPath, { preHandler: ownerOnly }, async (request, reply) => {
    const result = await revocationCheckpoint(true)(request);
    return reply.status(201).send(result);
  });

  const staffRevocationGrant = (organizationId: string, deviceId: string): unknown[] | undefined => {
    const row = db.db.prepare(`SELECT payload_json FROM revocation_history
      WHERE organization_id = ? AND json_extract(payload_json, '$[9]') = 'staff-grant'
        AND json_extract(payload_json, '$[13][0]') = ? ORDER BY revision DESC LIMIT 1`).get(organizationId, deviceId);
    return row && JSON.parse(String(row.payload_json));
  };

  const appendDeviceRevocationOperation = (historyValue: unknown, device: AuthenticatedDevice,
    action: "device-revoke" | "staff-suspend" | "owner-transfer" | "owner-recovery-key" | "staff-grant",
    targetUserId: string, revokedDeviceIds: string[],
    details?: { id: string; digest: string; deviceId: string; keyId: string; publicKey: string } | string[] | string | null) => {
    const head = db.db.prepare(`SELECT revision, record_sha256 FROM revocation_history
      WHERE organization_id = ? ORDER BY revision DESC LIMIT 1`).get(device.organizationId);
    if (head) {
      if (!historyValue) throw new ApiFailure(409, "REVISION_CONFLICT", "Signed revocation history is required", Number(head.revision));
      const history = object(historyValue);
      onlyKeys(history, ["previousRevision", "previousHash", "signature"]);
      if (history.previousRevision !== head.revision || history.previousHash !== head.record_sha256 ||
          typeof history.previousRevision !== "number" || typeof history.previousHash !== "string") {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Revocation history changed", Number(head.revision));
      }
      const signature = base64UrlBytes(history.signature, 64, "signature");
      const root = device.role === "owner" ? activeRotationSigner(db, device.organizationId, device.deviceId) : undefined;
      const signer = device.role === "owner" ? root : confirmedRecipientSigningKey(db, device);
      const signingKeyId = root?.keyId ?? db.db.prepare(`SELECT signing_key_id FROM vault_recipient_keys
        WHERE device_id = ? AND user_id = ? AND organization_id = ?`)
        .get(device.deviceId, device.userId, device.organizationId)?.signing_key_id;
      if (!signer || typeof signingKeyId !== "string") {
        throw new ApiFailure(403, "FORBIDDEN", "Confirmed signing key is required");
      }
      if (device.role !== "owner") {
        const grant = staffRevocationGrant(device.organizationId, device.deviceId);
        const expected = [device.deviceId, signingKeyId, device.role, signer.publicKey];
        if (grant?.[10] !== device.userId || JSON.stringify(grant[13]) !== JSON.stringify(expected) ||
            targetUserId !== device.userId || revokedDeviceIds.some(target =>
              staffRevocationGrant(device.organizationId, target)?.[10] !== targetUserId)) {
          throw new ApiFailure(403, "FORBIDDEN", "Owner-confirmed staff and target devices are required");
        }
      }
      const record: unknown[] = [
        "key-vault/revocation-history/v1", device.organizationId, history.previousRevision, history.previousHash,
        history.previousRevision + 1, device.userId, device.deviceId, signingKeyId, device.role,
        action, targetUserId, revokedDeviceIds, action === "owner-transfer" ? [signingKeyId] : [],
      ];
      if (typeof details === "string" || details === null) record.push([details]);
      else if (Array.isArray(details)) record.push(details);
      else if (details) record.push([details.id, details.digest, details.deviceId, details.keyId, details.publicKey]);
      const payload = JSON.stringify(record);
      try {
        db.appendRevocationHistory(device.organizationId, history.previousRevision, history.previousHash,
          payload, signature, signer.publicKey);
      } catch (error) {
        if (error instanceof Error && error.message === "REVOCATION_HISTORY_SIGNATURE_INVALID") {
          throw new ApiFailure(403, "FORBIDDEN", "The trusted device must sign the revocation");
        }
        throw error;
      }
    } else if (action === "owner-recovery-key" || action === "staff-grant") {
      throw new ApiFailure(409, "REVISION_CONFLICT", "Revocation checkpoint is required", 0);
    }
  };

  app.post("/api/v1/owner/revocation-history/recovery-key", { preHandler: ownerOnly }, async (request, reply) => {
    const body = object(request.body);
    onlyKeys(body, ["publicKey", "history"]);
    const publicKey = body.publicKey === null ? null : base64UrlBytes(body.publicKey, 32, "publicKey");
    db.transaction(() => {
      const owner = refreshRevocationActor(request);
      if (owner.role !== "owner") throw new ApiFailure(403, "FORBIDDEN", "Owner access required");
      const root = activeRotationSigner(db, owner.organizationId, owner.deviceId);
      const signer = confirmedRecipientSigningKey(db, owner);
      if (!root || !signer || signer.publicKey !== root.publicKey) {
        throw new ApiFailure(403, "FORBIDDEN", "The trusted Owner device must register the recovery key");
      }
      appendDeviceRevocationOperation(body.history, owner, "owner-recovery-key", owner.userId, [], publicKey);
    });
    return reply.status(201).send({ registered: true });
  });

  app.get("/api/v1/owner/revocation-history/affected-devices/:userId", { preHandler: ownerOnly }, async (request, reply) => {
    const userId = uuid((request.params as Record<string, unknown>).userId, "userId");
    const deviceIds = db.transaction(() => {
      const owner = refreshRevocationActor(request);
      if (owner.role !== "owner") throw new ApiFailure(403, "FORBIDDEN", "Owner access required");
      return db.db.prepare(`SELECT d.device_id FROM devices d JOIN users u ON u.user_id = d.user_id
        WHERE u.organization_id = ? AND d.user_id = ? AND
          ((d.revoked_at IS NULL AND (d.scope = 'full' OR d.user_id = ?)) OR d.self_recovery_allowed = 1)
        ORDER BY d.device_id`).all(owner.organizationId, userId, owner.userId).map(row => row.device_id);
    });
    return reply.header("Cache-Control", "no-store").send({ deviceIds });
  });

  // Certificates are returned as stored: the owner device verifies them against keys it already trusts.
  app.get("/api/v1/owner/use-only-device-certificates", { preHandler: ownerOnly }, async (request, reply) => {
    const query = object(request.query);
    onlyKeys(query, ["user_id"]);
    const userId = uuid(query.user_id, "user_id");
    const result = db.transaction(() => {
      const owner = refreshRevocationActor(request);
      if (owner.role !== "owner") throw new ApiFailure(403, "FORBIDDEN", "Owner device is required");
      if (!db.db.prepare("SELECT 1 FROM users WHERE user_id = ? AND organization_id = ? AND status != 'suspended'")
        .get(userId, owner.organizationId)) throw new ApiFailure(404, "NOT_FOUND", "Recipient not found");
      const rows = db.db.prepare(`SELECT p.pairing_id, p.initiated_by_device_id, p.new_device_id,
          p.new_device_signing_public_key, p.device_certificate_json
        FROM device_pairings p
        JOIN devices issuer ON issuer.device_id = p.initiated_by_device_id AND issuer.user_id = p.user_id
        JOIN devices recipient ON recipient.device_id = p.new_device_id AND recipient.user_id = p.user_id
        WHERE p.organization_id = ? AND p.user_id = ? AND p.pairing_mode = 'new-device'
          AND p.state = 'completed' AND p.completed_at IS NOT NULL
          AND issuer.scope = 'full' AND recipient.scope = 'full'
          AND p.new_device_signing_public_key IS NOT NULL AND p.device_certificate_json IS NOT NULL
        ORDER BY p.completed_at, p.pairing_id LIMIT 512`).all(owner.organizationId, userId);
      const certificates = rows.flatMap(row => {
        const proof = JSON.parse(String(row.device_certificate_json)) as { issuerSigningGeneration?: unknown; signature?: unknown } | null;
        if (!Number.isInteger(proof?.issuerSigningGeneration) || typeof proof?.signature !== "string") return [];
        return [{ organizationId: owner.organizationId, userId, deviceId: row.new_device_id, signingGeneration: 1,
          signingPublicKey: row.new_device_signing_public_key, transferId: row.pairing_id,
          issuerDeviceId: row.initiated_by_device_id, issuerSigningGeneration: proof.issuerSigningGeneration, signature: proof.signature }];
      });
      const revokedDeviceIds = db.db.prepare(`SELECT device_id FROM devices WHERE user_id = ? AND scope = 'full'
        AND revoked_at IS NOT NULL ORDER BY device_id LIMIT 512`).all(userId).map(row => row.device_id);
      return { certificates, revokedDeviceIds };
    });
    return reply.header("Cache-Control", "no-store").send(result);
  });

  const readStaffRevocationKeys = (owner: AuthenticatedDevice, selected: string | null) => {
    const candidates = db.db.prepare(`SELECT d.device_id, d.user_id, u.role, k.signing_key_id
      FROM devices d JOIN users u ON u.user_id = d.user_id
      JOIN vault_recipient_keys k ON k.device_id = d.device_id AND k.user_id = d.user_id AND k.organization_id = u.organization_id
      WHERE u.organization_id = ? AND u.status = 'active' AND u.role IN ('manager', 'member')
        AND d.revoked_at IS NULL AND d.scope = 'full' AND (? IS NULL OR d.device_id = ?) ORDER BY d.device_id`)
      .all(owner.organizationId, selected, selected);
    return candidates.flatMap(row => {
      const deviceId = String(row.device_id);
      const userId = String(row.user_id);
      const role = row.role as "member" | "manager";
      const signer = confirmedRecipientSigningKey(db, { ...owner, deviceId, userId, role });
      if (!signer || (signer.signingKeyId !== undefined && signer.signingKeyId !== row.signing_key_id)) return [];
      return [{ userId, deviceId, role, signingKeyId: String(row.signing_key_id), publicKey: signer.publicKey }];
    });
  };

  app.get("/api/v1/owner/revocation-history/staff-keys", { preHandler: ownerOnly }, async (request, reply) => {
    const staff = db.transaction(() => {
      const owner = refreshRevocationActor(request);
      if (owner.role !== "owner") throw new ApiFailure(403, "FORBIDDEN", "Owner access required");
      return readStaffRevocationKeys(owner, null);
    });
    return reply.header("Cache-Control", "no-store").send({ staff });
  });

  app.post("/api/v1/owner/revocation-history/staff-keys", { preHandler: ownerOnly }, async (request, reply) => {
    const body = object(request.body);
    onlyKeys(body, ["deviceId", "history"]);
    const deviceId = uuid(body.deviceId, "deviceId");
    db.transaction(() => {
      const owner = refreshRevocationActor(request);
      if (owner.role !== "owner" || !activeRotationSigner(db, owner.organizationId, owner.deviceId)) {
        throw new ApiFailure(403, "FORBIDDEN", "The trusted Owner device must approve the staff key");
      }
      const [staff] = readStaffRevocationKeys(owner, deviceId);
      if (!staff) throw new ApiFailure(409, "REVISION_CONFLICT", "Staff signing key is unavailable");
      appendDeviceRevocationOperation(body.history, owner, "staff-grant", staff.userId, [],
        [staff.deviceId, staff.signingKeyId, staff.role, staff.publicKey]);
    });
    return reply.status(201).send({ registered: true });
  });

  app.delete("/api/v1/devices/:deviceId", { preHandler: authenticate }, async (request, reply) => {
    const targetId = uuid((request.params as Record<string, unknown>).deviceId, "deviceId");
    // The PHP server uses query parameters to revoke only a signing key; never answer that by revoking the device.
    if (Object.keys(request.query as object).length > 0) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Query parameters are not supported");
    }
    db.transaction(() => {
      const device = refreshRevocationActor(request);
      const target = db.db.prepare(`SELECT d.user_id, d.revoked_at, d.self_recovery_allowed, u.organization_id
        FROM devices d JOIN users u ON u.user_id = d.user_id WHERE d.device_id = ?`).get(targetId);
      if (!target || target.organization_id !== device.organizationId ||
          (device.role !== "owner" && target.user_id !== device.userId)) {
        throw new ApiFailure(404, "NOT_FOUND", "Device not found");
      }
      const selfRecoveryAllowed = device.deviceId === targetId ? 1 : 0;
      if (target.revoked_at !== null && (target.self_recovery_allowed !== 1 || selfRecoveryAllowed === 1)) return;

      const body = request.body === undefined ? {} : object(request.body);
      onlyKeys(body, ["history"]);
      appendDeviceRevocationOperation(body.history, device, "device-revoke", String(target.user_id), [targetId]);
      db.db.prepare(`UPDATE devices SET revoked_at = COALESCE(revoked_at, ?), self_recovery_allowed = ?
        WHERE device_id = ?`).run(new Date().toISOString(), selfRecoveryAllowed, targetId);
    });
    return reply.status(204).send();
  });

  app.get("/api/v1/unlock-key/recipients", { preHandler: ownerOnly }, async (request) => {
    const owner = request.device!;
    const query = object(request.query);
    onlyKeys(query, ["shared", "personal"]);
    const spaces = { shared: uuid(query.shared, "shared"), personal: uuid(query.personal, "personal") };
    return db.transaction(() => {
      const read = (kind: "shared" | "personal") => {
        const spaceId = spaces[kind];
        const space = canAccess(db, owner, spaceId);
        if (!space || space.kind !== kind || (kind === "personal" && space.owner_user_id !== owner.userId)) {
          throw new ApiFailure(404, "NOT_FOUND", "Space not found");
        }
        return { spaceId, revision: Number(space.revision), devices: readRotationRecipients(db, owner, spaceId, kind) };
      };
      return { shared: read("shared"), personal: read("personal") };
    });
  });

  app.put("/api/v1/owner/key-rotation", { preHandler: ownerOnly }, async request => {
    const body = object(request.body);
    onlyKeys(body, ["operationId", "signature", "spaces", "management", "trust"]);
    const operationId = uuid(body.operationId, "operationId");
    const signature = body.signature;
    if (!encodedBytes(signature, 64, 64) || Buffer.from(signature, "base64url").toString("base64url") !== signature) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Rotation signature is invalid");
    }
    const spaces = parseRotationSpaces(body.spaces);
    const management = object(body.management);
    onlyKeys(management, ["expectedGeneration", "wrappedKey"]);
    if (typeof management.expectedGeneration !== "number") {
      throw new ApiFailure(400, "INVALID_REQUEST", "Expected management key generation is invalid");
    }
    const input = { spaces, management: { expectedGeneration: management.expectedGeneration, wrappedKey: management.wrappedKey },
      trust: body.trust ?? null };
    const signedRequest = { spaces: body.spaces, management: body.management, trust: body.trust ?? null };
    return commitOrganizationKeyRotation(db, request.device!, input, { operationId, signature,
      requestHash: rotationDigest([signedRequest, signature]) });
  });

  app.get("/api/v1/owner/staff-key-rotation", { preHandler: ownerOnly }, async request => {
    const owner = request.device!;
    return db.transaction(() => {
      const operations = new Map<string, unknown[]>();
      for (const row of pendingSharedRotationSpaces(db, owner.organizationId)) {
        const operationId = String(row.operation_id);
        const spaceId = String(row.space_id);
        const space = canAccess(db, owner, spaceId);
        if (!space || space.kind !== "shared") throw new ApiFailure(409, "REVISION_CONFLICT", "Shared Space changed");
        const spaces = operations.get(operationId) ?? [];
        spaces.push({ spaceId, revision: row.revision, kind: "shared", ownerUserId: null,
          envelope: serializeSpace(space, true).envelope, devices: readRotationRecipients(db, owner, spaceId, "shared"),
          excludedDeviceIds: [] });
        operations.set(operationId, spaces);
      }
      return { operations: [...operations].map(([operationId, spaces]) => ({ operationId, spaces })) };
    });
  });

  app.put("/api/v1/owner/staff-key-rotation", { preHandler: ownerOnly }, async request => {
    const body = object(request.body);
    onlyKeys(body, ["operationId", "signature", "spaces"]);
    const operationId = uuid(body.operationId, "operationId");
    const signature = body.signature;
    if (!encodedBytes(signature, 64, 64) || Buffer.from(signature, "base64url").toString("base64url") !== signature) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Rotation signature is invalid");
    }
    const entries = parseRotationSpaces(body.spaces).map(space => [space.spaceId, space] as const);
    entries.sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0);
    const proof = { operationId, signature, requestHash: rotationDigest(["staff-key-rotation", body.spaces, signature]) };
    return commitKeyRotation(db, request.device!, entries, undefined, proof, undefined, true);
  });

  const readRotationDelivery = (staffRotation: boolean) => async (request: FastifyRequest) => {
    const deliveriesTable = staffRotation ? "staff_key_rotation_deliveries" : "vault_rotation_deliveries";
    const snapshotsTable = staffRotation ? "staff_key_rotation_snapshots" : "vault_rotation_snapshots";
    const spaceId = uuid((request.params as { spaceId: string }).spaceId, "spaceId");
    const authenticated = request.device!;
    return db.transaction(() => {
      const active = db.db.prepare(`SELECT u.role, o.owner_user_id FROM users u
        JOIN devices d ON d.user_id = u.user_id JOIN organizations o ON o.organization_id = u.organization_id
        WHERE o.organization_id = ? AND u.user_id = ? AND d.device_id = ?
          AND u.status = 'active' AND d.scope = 'full' AND d.revoked_at IS NULL`)
        .get(authenticated.organizationId, authenticated.userId, authenticated.deviceId);
      if (!active) throw new ApiFailure(403, "FORBIDDEN", "An active full device is required");
      const device = { ...authenticated, role: active.role as AuthenticatedDevice["role"] };
      const space = canAccess(db, device, spaceId);
      if (!space || (space.kind !== "personal" && space.kind !== "shared")) throw new ApiFailure(404, "NOT_FOUND", "Space not found");
      const row = db.db.prepare(`SELECT s.revision, s.envelope_json, d.encrypted_json, d.recipient_generation,
          r.record_json, r.signature, r.device_id AS signer_device_id
        FROM ${snapshotsTable} s JOIN vault_rotation_operations r USING (organization_id, operation_id)
        JOIN ${deliveriesTable} d ON d.space_id = s.space_id AND d.revision = s.revision
        WHERE s.organization_id = ? AND s.space_id = ? AND d.device_id = ?
          AND (? = 0 OR NOT EXISTS (SELECT 1 FROM vault_rotation_snapshots newer
            WHERE newer.space_id = s.space_id AND newer.revision > s.revision))`)
        .get(device.organizationId, spaceId, device.deviceId, staffRotation ? 1 : 0);
      if (!row) throw new ApiFailure(404, "NOT_FOUND", "No rotation delivery for this device");
      const recipientScope = { ...device, userId: String(space.kind === "personal" ? space.owner_user_id : active.owner_user_id) };
      const candidate = readRotationRecipients(db, recipientScope, spaceId, space.kind).find(item => item.deviceId === device.deviceId);
      if (candidate?.recipientKey?.claim.recipientGeneration !== row.recipient_generation) {
        throw new ApiFailure(404, "NOT_FOUND", "No rotation delivery for the current recipient key");
      }
      const trustedSigner = activeRotationSigner(db, device.organizationId, String(row.signer_device_id));
      const record = JSON.parse(String(row.record_json)) as RotationRecord;
      if (!trustedSigner || record.signer.keyId !== trustedSigner.keyId || record.signer.generation !== trustedSigner.generation ||
          record.signer.deviceId !== trustedSigner.deviceId) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "The rotation signing key is no longer trusted");
      }
      const ownerApprovals = db.db.prepare(`SELECT t.rotation_approval_json, r.record_json, r.signature
        FROM owner_transfers t JOIN vault_rotation_operations r
          ON r.organization_id = t.organization_id AND r.operation_id = t.transfer_id
        WHERE t.organization_id = ? AND t.rotation_approval_json IS NOT NULL ORDER BY t.rotation_generation`)
        .all(device.organizationId).map(entry => ({
          ...JSON.parse(String(entry.rotation_approval_json)),
          rotation: { record: JSON.parse(String(entry.record_json)), signature: entry.signature },
        }));
      return { deviceId: device.deviceId, recipientGeneration: row.recipient_generation, revision: row.revision, ownerApprovals,
        body: JSON.parse(String(row.envelope_json)), delivery: JSON.parse(String(row.encrypted_json)),
        signed: { record, signature: row.signature }, trustedSigner };
    });
  };
  app.get("/api/v1/spaces/:spaceId/key-rotation", { preHandler: authenticate }, readRotationDelivery(false));
  app.get("/api/v1/spaces/:spaceId/staff-key-rotation", { preHandler: authenticate }, readRotationDelivery(true));

  app.get("/api/v1/unlock-key/management-wrap", { preHandler: ownerOnly }, async (request, reply) => {
    const device = request.device!;
    const row = db.db.prepare(`SELECT encrypted_management_key_json FROM organizations
      WHERE organization_id = ? AND owner_user_id = ?`).get(device.organizationId, device.userId) as Row | undefined;
    if (!row) throw new ApiFailure(404, "NOT_FOUND", "Resource not found");
    const wrapped = unlockWrappedKey(JSON.parse(String(row.encrypted_management_key_json)), "user", device.userId);
    return reply.header("ETag", `"${wrappedGeneration(wrapped)}"`).send({ wrappedManagementKey: wrapped });
  });

  app.put("/api/v1/unlock-key", { preHandler: authenticate }, async (request) => {
    const device = request.device!;
    const body = object(request.body); onlyKeys(body, ["shared", "personal", "management"]);
    const parseSpace = (kind: "shared" | "personal") => {
      const value = object(body[kind]);
      onlyKeys(value, ["spaceId", "expectedGeneration", "wrappedKey", "expectedRevision", "syncRevision"]);
      if (!Number.isSafeInteger(value.expectedGeneration) || Number(value.expectedGeneration) < 0) {
        throw new ApiFailure(400, "INVALID_REQUEST", `${kind}.expectedGeneration is invalid`);
      }
      return { spaceId: uuid(value.spaceId, `${kind}.spaceId`), expectedGeneration: Number(value.expectedGeneration),
        wrappedKey: rewrappedUnlockKey(value.wrappedKey, "user", device.userId),
        expectedRevision: value.expectedRevision, syncRevision: value.syncRevision };
    };
    const candidates = { shared: parseSpace("shared"), personal: parseSpace("personal") };
    let management: { expectedGeneration: number; wrappedKey: Record<string, unknown> } | undefined;
    if (device.role === "owner") {
      const value = object(body.management);
      onlyKeys(value, ["expectedGeneration", "wrappedKey"]);
      if (!Number.isSafeInteger(value.expectedGeneration) || Number(value.expectedGeneration) < 0) {
        throw new ApiFailure(400, "INVALID_REQUEST", "management.expectedGeneration is invalid");
      }
      management = { expectedGeneration: Number(value.expectedGeneration),
        wrappedKey: rewrappedUnlockKey(value.wrappedKey, "user", device.userId) };
    } else if (body.management !== undefined) {
      throw new ApiFailure(403, "FORBIDDEN", "Only the Owner may replace the management key wrap");
    }
    const now = new Date().toISOString();
    return db.transaction(() => {
      const prepared = new Map<"shared" | "personal", { row: Row; encrypted: ReturnType<typeof envelopeJson>;
        generation: number }>();
      let expectedKdf: unknown;
      for (const kind of ["shared", "personal"] as const) {
        const candidate = candidates[kind];
        // Reading is enough: only this user's own wrap is replaced below, never the Space's content or others' wraps.
        const row = canAccess(db, device, candidate.spaceId);
        if (row?.kind === "shared") assertSharedKeyRotationNotPending(db, candidate.spaceId);
        if (!row || row.kind !== kind || (kind === "personal" && row.owner_user_id !== device.userId)) {
          throw new ApiFailure(404, "NOT_FOUND", "Space not found");
        }
        const envelope = JSON.parse(String(row.envelope_json)) as Record<string, unknown>;
        if (!Array.isArray(envelope.wrappedKeys)) throw new ApiFailure(400, "INVALID_REQUEST", "Current user key wrap is missing");
        const indexes = envelope.wrappedKeys.flatMap((wrapped, index) => {
          const item = wrapped && typeof wrapped === "object" ? wrapped as Record<string, unknown> : undefined;
          return item?.recipientType === "user" && item.recipientId === device.userId ? [index] : [];
        });
        if (indexes.length !== 1) throw new ApiFailure(400, "INVALID_REQUEST", "Current user key wrap is missing or duplicated");
        const current = unlockWrappedKey(envelope.wrappedKeys[indexes[0]!], "user", device.userId);
        const currentGeneration = wrappedGeneration(current);
        if (currentGeneration !== candidate.expectedGeneration) {
          throw new ApiFailure(409, "REVISION_CONFLICT", "User key wrap has a newer generation", currentGeneration);
        }
        assertRecipientProofRetained(current, candidate.wrappedKey);
        const replacementGeneration = wrappedGeneration(candidate.wrappedKey);
        if (currentGeneration >= Number.MAX_SAFE_INTEGER || replacementGeneration !== currentGeneration + 1 ||
            candidate.wrappedKey.kdf === undefined) {
          throw new ApiFailure(400, "INVALID_REQUEST", "User key wrap generation must increase by one with a KDF");
        }
        if (expectedKdf !== undefined && !isDeepStrictEqual(expectedKdf, candidate.wrappedKey.kdf)) {
          throw new ApiFailure(400, "INVALID_REQUEST", "Unlock key wraps must use one KDF");
        }
        expectedKdf = candidate.wrappedKey.kdf;
        const wrappedKeys = [...envelope.wrappedKeys];
        wrappedKeys[indexes[0]!] = candidate.wrappedKey;
        const revision = Number(row.revision);
        if (envelope.formatVersion === 2) {
          if (candidate.expectedRevision === undefined && candidate.syncRevision === undefined) {
            throw new ApiFailure(426, "INCOMPATIBLE_CLIENT", "更新してください");
          }
          if (!Number.isSafeInteger(candidate.expectedRevision) || Number(candidate.expectedRevision) < 1) {
            throw new ApiFailure(400, "INVALID_REQUEST", "Expected Space revision is required");
          }
          if (candidate.expectedRevision !== revision) {
            throw new ApiFailure(409, "REVISION_CONFLICT", "Space has a newer revision", revision);
          }
          envelope.syncRevision = candidate.syncRevision;
        } else if (candidate.expectedRevision !== undefined || candidate.syncRevision !== undefined) {
          throw new ApiFailure(400, "INVALID_REQUEST", "Envelope sync revision requires v2");
        }
        const encrypted = envelopeJson({ ...envelope, wrappedKeys }, candidate.spaceId, config.maxEnvelopeBytes,
          revision + 1);
        prepared.set(kind, { row, encrypted, generation: replacementGeneration });
      }

      let preparedManagement: { row: Row; wrapped: Record<string, unknown>; generation: number } | undefined;
      if (management) {
        const row = db.db.prepare(`SELECT encrypted_management_key_json FROM organizations
          WHERE organization_id = ? AND owner_user_id = ?`).get(device.organizationId, device.userId) as Row | undefined;
        if (!row) throw new ApiFailure(404, "NOT_FOUND", "Resource not found");
        const current = unlockWrappedKey(JSON.parse(String(row.encrypted_management_key_json)), "user", device.userId);
        const currentGeneration = wrappedGeneration(current);
        if (currentGeneration !== management.expectedGeneration) {
          throw new ApiFailure(409, "REVISION_CONFLICT", "Management key wrap has a newer generation", currentGeneration);
        }
        const replacementGeneration = wrappedGeneration(management.wrappedKey);
        if (currentGeneration >= Number.MAX_SAFE_INTEGER || replacementGeneration !== currentGeneration + 1 ||
            management.wrappedKey.kdf === undefined) {
          throw new ApiFailure(400, "INVALID_REQUEST", "Management key wrap generation must increase by one with a KDF");
        }
        if (!isDeepStrictEqual(expectedKdf, management.wrappedKey.kdf)) {
          throw new ApiFailure(400, "INVALID_REQUEST", "Unlock key wraps must use one KDF");
        }
        preparedManagement = { row, wrapped: management.wrappedKey, generation: replacementGeneration };
      }

      const spaces: Record<string, { revision: number; generation: number }> = {};
      for (const kind of ["shared", "personal"] as const) {
        const value = prepared.get(kind)!;
        const revision = Number(value.row.revision);
        const nextRevision = revision + 1;
        const changed = db.db.prepare(`UPDATE spaces SET revision = ?, envelope_json = ?, payload_hash = ?, envelope_hash = ?,
          updated_at = ?, updated_by_device_id = ? WHERE space_id = ? AND revision = ?`).run(nextRevision,
            value.encrypted.json, value.encrypted.payloadHash, value.encrypted.envelopeHash, now, device.deviceId,
            String(value.row.space_id), revision);
        if (changed.changes !== 1) throw new ApiFailure(409, "REVISION_CONFLICT", "Space changed during unlock key update");
        db.db.prepare(`INSERT INTO space_revisions
          (space_id, revision, envelope_json, payload_hash, envelope_hash, created_at, device_id)
          VALUES (?, ?, ?, ?, ?, ?, ?)`).run(String(value.row.space_id), nextRevision, value.encrypted.json,
            value.encrypted.payloadHash, value.encrypted.envelopeHash, now, device.deviceId);
        db.db.prepare(`DELETE FROM space_revisions WHERE space_id = ? AND revision NOT IN
          (SELECT revision FROM space_revisions WHERE space_id = ? ORDER BY revision DESC LIMIT ?)`)
          .run(String(value.row.space_id), String(value.row.space_id), config.revisionRetention);
        spaces[kind] = { revision: nextRevision, generation: value.generation };
      }
      let managementGeneration: number | undefined;
      if (preparedManagement) {
        const changed = db.db.prepare(`UPDATE organizations SET encrypted_management_key_json = ?
          WHERE organization_id = ? AND owner_user_id = ? AND encrypted_management_key_json = ?`)
          .run(JSON.stringify(preparedManagement.wrapped), device.organizationId, device.userId,
            String(preparedManagement.row.encrypted_management_key_json));
        if (changed.changes !== 1) {
          throw new ApiFailure(409, "REVISION_CONFLICT", "Management key wrap changed during unlock key update");
        }
        managementGeneration = preparedManagement.generation;
      }
      return { spaces, ...(managementGeneration === undefined ? {} : { managementGeneration }) };
    });
  });

  app.get("/api/v1/spaces", { preHandler: authenticate }, async (request) => {
    const device = request.device!;
    const rows = db.db.prepare(`SELECT DISTINCT s.* FROM spaces s
      LEFT JOIN space_members sm ON sm.space_id = s.space_id AND sm.user_id = ?
      WHERE s.organization_id = ? AND
        (? = 'owner' OR (s.kind = 'personal' AND s.owner_user_id = ?) OR
         (s.kind = 'shared' AND sm.user_id IS NOT NULL))
      ORDER BY s.kind, s.space_id`)
      .all(device.userId, device.organizationId, device.role, device.userId) as Row[];
    return { spaces: rows.map((row) => serializeSpace(row, false)) };
  });

  app.post("/api/v1/spaces", { preHandler: authenticate }, async (request, reply) => {
    const device = request.device!;
    const body = object(request.body);
    const spaceId = body.id === undefined ? randomUUID() : uuid(body.id, "id");
    const kind = body.kind;
    if (kind !== "shared" && kind !== "personal") throw new ApiFailure(400, "INVALID_REQUEST", "kind is invalid");
    let ownerUserId: string | null = null;
    if (kind === "personal") {
      ownerUserId = body.ownerUserId === undefined ? device.userId : uuid(body.ownerUserId, "ownerUserId");
      if (ownerUserId !== device.userId && device.role !== "owner") throw new ApiFailure(404, "NOT_FOUND", "User not found");
    } else if (device.role === "member") {
      throw new ApiFailure(404, "NOT_FOUND", "Resource not found");
    }
    const encrypted = envelopeJson(body.envelope, spaceId, config.maxEnvelopeBytes, 1);
    const now = new Date().toISOString();
    if (body.memberUserIds !== undefined && !Array.isArray(body.memberUserIds)) {
      throw new ApiFailure(400, "INVALID_REQUEST", "memberUserIds is invalid");
    }
    const requestedMembers = (body.memberUserIds ?? []).map((id: unknown) => uuid(id, "memberUserIds"));
    db.transaction(() => {
      if (ownerUserId) {
        const user = db.db.prepare("SELECT organization_id FROM users WHERE user_id = ? AND status != 'suspended'")
          .get(ownerUserId) as Row | undefined;
        if (!user || user.organization_id !== device.organizationId) throw new ApiFailure(404, "NOT_FOUND", "User not found");
      }
      db.db.prepare(`INSERT INTO spaces
        (space_id, organization_id, kind, owner_user_id, revision, envelope_json,
         payload_hash, envelope_hash, created_at, updated_at, updated_by_device_id)
        VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)`)
        .run(spaceId, device.organizationId, kind, ownerUserId, encrypted.json,
          encrypted.payloadHash, encrypted.envelopeHash, now, now, device.deviceId);
      db.db.prepare(`INSERT INTO space_revisions
        (space_id, revision, envelope_json, payload_hash, envelope_hash, created_at, device_id)
        VALUES (?, 1, ?, ?, ?, ?, ?)`)
        .run(spaceId, encrypted.json, encrypted.payloadHash, encrypted.envelopeHash, now, device.deviceId);
      if (kind === "shared") {
        const members = new Set([device.userId, ...requestedMembers]);
        for (const userId of members) {
          const user = db.db.prepare("SELECT organization_id FROM users WHERE user_id = ? AND status != 'suspended'")
            .get(userId) as Row | undefined;
          if (!user || user.organization_id !== device.organizationId) throw new ApiFailure(404, "NOT_FOUND", "Member not found");
          db.db.prepare("INSERT INTO space_members (space_id, user_id, permission) VALUES (?, ?, 'write')")
            .run(spaceId, userId);
        }
      }
    });
    const row = db.db.prepare("SELECT * FROM spaces WHERE space_id = ?").get(spaceId) as Row;
    return reply.status(201).header("ETag", '"1"').send(serializeSpace(row, true));
  });

  const getSpace = (request: FastifyRequest): Row => {
    const id = uuid((request.params as Record<string, unknown>).spaceId, "spaceId");
    const row = canAccess(db, request.device!, id);
    if (!row) throw new ApiFailure(404, "NOT_FOUND", "Space not found");
    return row;
  };

  app.head("/api/v1/spaces/:spaceId", { preHandler: authenticate }, async (request, reply) => {
    const row = getSpace(request);
    return reply.header("ETag", `"${row.revision}"`)
      .header("X-Key-Vault-Revision", String(row.revision))
      .header("X-Key-Vault-Envelope-Hash", sha256Base64Url(String(row.envelope_json)))
      .header("X-Key-Vault-Updated-At", String(row.updated_at)).status(200).send();
  });

  app.get("/api/v1/spaces/:spaceId", { preHandler: authenticate }, async (request, reply) => {
    const row = getSpace(request);
    return reply.header("ETag", `"${row.revision}"`)
      .header("X-Key-Vault-Envelope-Hash", sha256Base64Url(String(row.envelope_json))).send(serializeSpace(row, true));
  });

  app.put("/api/v1/spaces/:spaceId", { preHandler: authenticate }, async (request, reply) => {
    const device = request.device!;
    const spaceId = uuid((request.params as Record<string, unknown>).spaceId, "spaceId");
    const initial = canAccess(db, device, spaceId, true);
    if (!initial) throw new ApiFailure(404, "NOT_FOUND", "Space not found");
    const match = request.headers["if-match"];
    const matchText = Array.isArray(match) ? match[0] : match;
    const parsedMatch = matchText?.match(/^(?:W\/)?"?(\d+)"?$/)?.[1];
    if (!parsedMatch) throw new ApiFailure(400, "INVALID_REQUEST", "If-Match revision is required");
    const expected = Number(parsedMatch);
    const encrypted = envelopeJson(object(request.body).envelope, spaceId, config.maxEnvelopeBytes, expected + 1);
    const now = new Date().toISOString();
    let nextRevision = 0;
    db.transaction(() => {
      const current = canAccess(db, device, spaceId, true);
      if (!current) throw new ApiFailure(404, "NOT_FOUND", "Space not found");
      assertSharedKeyRotationNotPending(db, spaceId);
      if (Number(current.revision) !== expected) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Space has a newer revision", Number(current.revision));
      }
      assertEnvelopeKeyUpdateAllowed(encrypted.json, String(current.envelope_json));
      nextRevision = writeSpaceRevision(db, device.deviceId, spaceId, expected, encrypted, now);
    });
    const updated = db.db.prepare("SELECT * FROM spaces WHERE space_id = ?").get(spaceId) as Row;
    return reply.header("ETag", `"${nextRevision}"`).send(serializeSpace(updated, true));
  });

  app.put("/api/v1/spaces/:spaceId/recipient-proof", { preHandler: authenticate }, async (request) => {
    const device = request.device!;
    const spaceId = uuid((request.params as Record<string, unknown>).spaceId, "spaceId");
    const body = object(request.body);
    onlyKeys(body, ["expectedRevision", "recipientProof", "syncRevision"]);
    const expected = Number(body.expectedRevision);
    if (!Number.isSafeInteger(body.expectedRevision) || expected < 1 || !encodedBytes(body.recipientProof, 32, 32)) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Expected revision and recipient proof are required");
    }
    return db.transaction(() => {
      const row = canAccess(db, device, spaceId, false);
      if (!row || row.kind !== "shared") throw new ApiFailure(404, "NOT_FOUND", "Space not found");
      assertSharedKeyRotationNotPending(db, spaceId);
      if (Number(row.revision) !== expected) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Space has a newer revision", Number(row.revision));
      }
      const envelope = JSON.parse(String(row.envelope_json)) as Record<string, unknown>;
      const wraps = wrapsByRecipient(envelope.wrappedKeys);
      const own = wraps.get(["user", device.userId].join("\0"));
      if (!own || own.recipientProof !== undefined) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "The recipient wrap is missing or already has a proof");
      }
      own.recipientProof = body.recipientProof;
      const encrypted = envelopeJson({ ...envelope, wrappedKeys: [...wraps.values()], syncRevision: body.syncRevision },
        spaceId, config.maxEnvelopeBytes, expected + 1);
      const revision = writeSpaceRevision(db, device.deviceId, spaceId, expected, encrypted, new Date().toISOString());
      return { revision };
    });
  });

  app.get("/api/v1/spaces/:spaceId/revisions", { preHandler: authenticate }, async (request) => {
    const row = getSpace(request);
    const rawAfter = (request.query as Record<string, unknown>).after ?? "0";
    const after = Number(rawAfter);
    if (!Number.isSafeInteger(after) || after < 0) throw new ApiFailure(400, "INVALID_REQUEST", "after is invalid");
    const revisions = db.db.prepare(`SELECT revision, envelope_json, payload_hash, envelope_hash, created_at, device_id
      FROM space_revisions WHERE space_id = ? AND revision > ? ORDER BY revision ASC`)
      .all(String(row.space_id), after) as Row[];
    return { revisions: revisions.map((revision) => {
      const json = String(revision.envelope_json);
      if (revision.envelope_hash !== sha256Base64Url(json)) {
        throw new ApiFailure(500, "INVALID_REQUEST", "Stored encrypted revision failed integrity verification");
      }
      return {
        revision: revision.revision,
        envelope: JSON.parse(json),
        payloadHash: revision.payload_hash,
        createdAt: revision.created_at,
        deviceId: revision.device_id,
      };
    }) };
  });

  app.get("/api/v1/staff-provisioning/:invitationId", async (request) => {
    const invitationId = uuid((request.params as Record<string, unknown>).invitationId, "invitationId");
    const row = authenticateProvisioning(request, invitationId, true);
    const result: Record<string, unknown> = { invitationId, state: row.state, organizationId: row.organization_id,
      userId: row.user_id, expiresAt: row.expires_at, protocolVersion: row.staff_protocol_version };
    if (row.state === "owner-provisioned" || row.state === "staff-wrapped") {
      result.ownerPublicKey = row.owner_public_key;
      result.encryptedOwnerBundle = JSON.parse(String(row.encrypted_owner_bundle_json));
      result.senderConfirmation = row.sender_confirmation;
    }
    if (row.state === "activated") {
      result.sharedSpaceId = row.shared_space_id;
      result.personalSpaceId = row.personal_space_id;
      result.sharedRevision = Number(row.expected_shared_revision) + 1;
    }
    return result;
  });

  // The body holds the whole shared vault, so the token is checked before the body is read instead of limiting its size.
  app.post("/api/v1/staff-provisioning/:invitationId/wrapped", { onRequest: async (request) => {
    authenticateProvisioning(request, uuid((request.params as Record<string, unknown>).invitationId, "invitationId"));
  } }, async (request) => {
    const invitationId = uuid((request.params as Record<string, unknown>).invitationId, "invitationId");
    const row = authenticateProvisioning(request, invitationId);
    if (row.state !== "owner-provisioned") throw new ApiFailure(409, "INVALID_REQUEST", "Staff provisioning state changed");
    const body = object(request.body); onlyKeys(body, ["sharedEnvelope", "personalEnvelope"]);
    const sharedSpaceId = String(row.shared_space_id); const personalSpaceId = String(row.personal_space_id);
    const expected = Number(row.expected_shared_revision);
    const shared = envelopeJson(body.sharedEnvelope, sharedSpaceId, config.maxEnvelopeBytes, expected + 1);
    const personal = envelopeJson(body.personalEnvelope, personalSpaceId, config.maxEnvelopeBytes, 1);
    const current = db.db.prepare("SELECT envelope_json, revision FROM spaces WHERE space_id = ? AND kind = 'shared'")
      .get(sharedSpaceId) as Row | undefined;
    if (!current || Number(current.revision) !== expected) {
      throw new ApiFailure(409, "REVISION_CONFLICT", "Shared Space has a newer revision", Number(current?.revision ?? 0));
    }
    assertSharedPayloadUnchanged(shared.json, String(current.envelope_json));
    const sharedObject = JSON.parse(shared.json) as Record<string, unknown>;
    const personalObject = JSON.parse(personal.json) as Record<string, unknown>;
    if (!hasRecipientWrap(sharedObject, "user", String(row.user_id)) ||
        !hasRecipientWrap(sharedObject, "organization-management", String(row.organization_id)) ||
        !hasRecipientWrap(personalObject, "user", String(row.user_id)) ||
        !hasRecipientWrap(personalObject, "organization-management", String(row.organization_id))) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Required encrypted key wraps are missing");
    }
    const personalWraps = personalObject.wrappedKeys as unknown[];
    if (!personalWraps.some((item) => JSON.stringify(item) === String(row.personal_management_wrap_json))) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Owner recovery wrap was changed");
    }
    const updated = db.db.prepare(`UPDATE staff_provisionings SET state = 'staff-wrapped',
      shared_envelope_json = ?, personal_envelope_json = ?, staff_wrapped_at = ?
      WHERE invitation_id = ? AND state = 'owner-provisioned' AND expires_at > ?`).run(
        shared.json, personal.json, new Date().toISOString(), invitationId, new Date().toISOString(),
      );
    if (updated.changes !== 1) throw new ApiFailure(409, "INVALID_REQUEST", "Staff provisioning state changed");
    return { invitationId, state: "staff-wrapped", expiresAt: row.expires_at };
  });

  app.get("/api/v1/owner/staff-provisioning/:invitationId", { preHandler: ownerOnly }, async (request) => {
    const invitationId = uuid((request.params as Record<string, unknown>).invitationId, "invitationId");
    const row = currentStaffProvisioning(invitationId);
    if (!row || row.organization_id !== request.device!.organizationId) throw new ApiFailure(404, "NOT_FOUND", "Staff provisioning not found");
    return { invitationId, state: row.state, organizationId: row.organization_id, userId: row.user_id,
      protocolVersion: row.staff_protocol_version, recipientConfirmation: row.recipient_confirmation,
      expiresAt: row.expires_at, newDevice: { deviceId: row.device_id, deviceName: row.device_name,
        clientType: row.client_type, publicKey: row.staff_public_key, staffSigningPublicKey: row.staff_signing_public_key }, sharedSpaceId: row.shared_space_id,
      expectedSharedRevision: row.expected_shared_revision, personalSpaceId: row.personal_space_id };
  });

  app.post("/api/v1/owner/staff-provisioning/:invitationId/provision", { preHandler: ownerOnly }, async (request) => {
    const invitationId = uuid((request.params as Record<string, unknown>).invitationId, "invitationId");
    const row = currentStaffProvisioning(invitationId);
    if (!row || row.organization_id !== request.device!.organizationId || row.state !== "key-ready") {
      throw new ApiFailure(404, "NOT_FOUND", "Staff provisioning not found");
    }
    const body = object(request.body); onlyKeys(body, ["ownerPublicKey", "encryptedOwnerBundle", "sharedSpaceId", "expectedSharedRevision", "personalSpaceId", "personalManagementWrappedKey",
      "protocolVersion", "recipientConfirmation", "senderConfirmation"]);
    const version = staffProtocolVersion(body.protocolVersion);
    if (version !== row.staff_protocol_version) throw new ApiFailure(409, "INVALID_REQUEST", "Staff provisioning version changed");
    let senderConfirmation: string | null = null;
    if (version === 2) {
      base64UrlBytes(body.recipientConfirmation, 32, "recipientConfirmation");
      if (body.recipientConfirmation !== row.recipient_confirmation) {
        throw new ApiFailure(409, "INVALID_REQUEST", "Staff provisioning claim changed");
      }
      senderConfirmation = base64UrlBytes(body.senderConfirmation, 32, "senderConfirmation");
    } else if (body.recipientConfirmation !== undefined || body.senderConfirmation !== undefined) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Version 2 staff confirmations require version 2");
    }
    const ownerPublicKey = p256PublicKey(body.ownerPublicKey, "ownerPublicKey");
    const sharedSpaceId = uuid(body.sharedSpaceId, "sharedSpaceId");
    const personalSpaceId = uuid(body.personalSpaceId, "personalSpaceId");
    const expected = Number(body.expectedSharedRevision);
    if (!Number.isSafeInteger(expected) || expected < 1) throw new ApiFailure(400, "INVALID_REQUEST", "expectedSharedRevision is invalid");
    const shared = db.db.prepare("SELECT revision FROM spaces WHERE space_id = ? AND organization_id = ? AND kind = 'shared'")
      .get(sharedSpaceId, request.device!.organizationId) as Row | undefined;
    if (!shared || Number(shared.revision) !== expected) throw new ApiFailure(409, "REVISION_CONFLICT", "Shared Space has a newer revision", Number(shared?.revision ?? 0));
    if (db.db.prepare("SELECT 1 FROM spaces WHERE owner_user_id = ? OR space_id = ?").get(String(row.user_id), personalSpaceId)) {
      throw new ApiFailure(409, "INVALID_REQUEST", "Personal Space already exists");
    }
    const encrypted = encryptedStaffBundleJson(body.encryptedOwnerBundle, ownerPublicKey, String(row.staff_public_key), version, config.maxEnvelopeBytes);
    const managementWrap = wrappedKeyJson(body.personalManagementWrappedKey, "organization-management", request.device!.organizationId);
    const now = new Date().toISOString();
    const updated = db.db.prepare(`UPDATE staff_provisionings SET state = 'owner-provisioned', owner_public_key = ?,
      encrypted_owner_bundle_json = ?, shared_space_id = ?, expected_shared_revision = ?, personal_space_id = ?, personal_management_wrap_json = ?, owner_provisioned_at = ?, sender_confirmation = ?
      WHERE invitation_id = ? AND state = 'key-ready' AND expires_at > ?`).run(
        ownerPublicKey, encrypted, sharedSpaceId, expected, personalSpaceId, managementWrap, now, senderConfirmation, invitationId, now,
      );
    if (updated.changes !== 1) throw new ApiFailure(409, "INVALID_REQUEST", "Staff provisioning state changed");
    return { invitationId, state: "owner-provisioned", expiresAt: row.expires_at };
  });

  app.post("/api/v1/owner/staff-provisioning/:invitationId/finalize", { preHandler: ownerOnly }, async (request) => {
    const invitationId = uuid((request.params as Record<string, unknown>).invitationId, "invitationId");
    const now = new Date().toISOString(); let sharedRevision = 0; let personalSpaceId = "";
    db.transaction(() => {
      const row = currentStaffProvisioning(invitationId);
      if (!row || row.organization_id !== request.device!.organizationId || row.state !== "staff-wrapped") {
        throw new ApiFailure(404, "NOT_FOUND", "Staff provisioning not found");
      }
      const sharedSpaceId = String(row.shared_space_id); personalSpaceId = String(row.personal_space_id);
      const current = db.db.prepare("SELECT * FROM spaces WHERE space_id = ? AND kind = 'shared'").get(sharedSpaceId) as Row | undefined;
      const expected = Number(row.expected_shared_revision);
      if (!current || Number(current.revision) !== expected) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Shared Space has a newer revision", Number(current?.revision ?? 0));
      }
      assertSharedKeyRotationNotPending(db, sharedSpaceId);
      const sharedJson = String(row.shared_envelope_json); assertSharedPayloadUnchanged(sharedJson, String(current.envelope_json));
      const sharedEncrypted = envelopeJson(JSON.parse(sharedJson), sharedSpaceId, config.maxEnvelopeBytes, expected + 1);
      const personalEncrypted = envelopeJson(JSON.parse(String(row.personal_envelope_json)), personalSpaceId, config.maxEnvelopeBytes, 1);
      sharedRevision = expected + 1;
      const changed = db.db.prepare(`UPDATE spaces SET revision = ?, envelope_json = ?, payload_hash = ?, envelope_hash = ?,
        updated_at = ?, updated_by_device_id = ? WHERE space_id = ? AND revision = ?`).run(
          sharedRevision, sharedEncrypted.json, sharedEncrypted.payloadHash, sharedEncrypted.envelopeHash, now,
          request.device!.deviceId, sharedSpaceId, expected,
        );
      if (changed.changes !== 1) throw new ApiFailure(409, "REVISION_CONFLICT", "Shared Space has a newer revision");
      db.db.prepare(`INSERT INTO space_revisions (space_id, revision, envelope_json, payload_hash, envelope_hash, created_at, device_id)
        VALUES (?, ?, ?, ?, ?, ?, ?)`).run(sharedSpaceId, sharedRevision, sharedEncrypted.json, sharedEncrypted.payloadHash,
          sharedEncrypted.envelopeHash, now, request.device!.deviceId);
      db.db.prepare("INSERT INTO space_members (space_id, user_id, permission) VALUES (?, ?, 'write')")
        .run(sharedSpaceId, String(row.user_id));
      db.db.prepare(`INSERT INTO spaces (space_id, organization_id, kind, owner_user_id, revision, envelope_json,
        payload_hash, envelope_hash, created_at, updated_at, updated_by_device_id)
        VALUES (?, ?, 'personal', ?, 1, ?, ?, ?, ?, ?, ?)`).run(personalSpaceId, String(row.organization_id), String(row.user_id),
          personalEncrypted.json, personalEncrypted.payloadHash, personalEncrypted.envelopeHash, now, now, request.device!.deviceId);
      db.db.prepare(`INSERT INTO space_revisions (space_id, revision, envelope_json, payload_hash, envelope_hash, created_at, device_id)
        VALUES (?, 1, ?, ?, ?, ?, ?)`).run(personalSpaceId, personalEncrypted.json, personalEncrypted.payloadHash,
          personalEncrypted.envelopeHash, now, request.device!.deviceId);
      db.db.prepare(`INSERT INTO devices (device_id, user_id, token_hash, name, scope, client_type, created_at)
        VALUES (?, ?, ?, ?, 'full', ?, ?)`).run(String(row.device_id), String(row.user_id),
          Buffer.from(row.provisioning_token_hash as Uint8Array), String(row.device_name), String(row.client_type), now);
      const user = db.db.prepare("UPDATE users SET status = 'active' WHERE user_id = ? AND status = 'invited'").run(String(row.user_id));
      if (user.changes !== 1) throw new ApiFailure(409, "INVALID_REQUEST", "Staff account state changed");
      const activated = db.db.prepare(`UPDATE staff_provisionings SET state = 'activated', activated_at = ?
        WHERE invitation_id = ? AND state = 'staff-wrapped' AND expires_at > ?`).run(now, invitationId, now);
      if (activated.changes !== 1) throw new ApiFailure(409, "INVALID_REQUEST", "Staff provisioning state changed");
    });
    return { invitationId, state: "activated", sharedRevision, personalSpaceId };
  });

  const recordStaffStatusEvent = (actor: AuthenticatedDevice, userId: string, action: "suspend" | "reactivate",
    details: Record<string, unknown>, now: string): void => {
    db.db.prepare(`INSERT INTO staff_status_events
      (event_id, organization_id, user_id, action, actor_user_id, actor_device_id, details_json, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(randomUUID(), actor.organizationId, userId, action, actor.userId, actor.deviceId,
      JSON.stringify(details), now);
  };

  app.get("/api/v1/owner/users", { preHandler: ownerOnly }, async (request) => {
    const rows = db.db.prepare(`SELECT user_id, display_name, email, role, status, created_at
      FROM users WHERE organization_id = ? ORDER BY created_at, user_id`)
      .all(request.device!.organizationId) as Row[];
    return { users: rows.map((row) => ({
      id: row.user_id, displayName: row.display_name, email: row.email,
      role: row.role, status: row.status, createdAt: row.created_at,
    })) };
  });

  app.get("/api/v1/owner/mirror-devices", { preHandler: ownerOnly }, async (request) => {
    const rows = db.db.prepare(`SELECT d.device_id, d.name, d.scope, d.created_at, d.revoked_at
      FROM devices d JOIN users u ON u.user_id = d.user_id
      WHERE u.organization_id = ? AND d.scope = 'mirror-read' ORDER BY d.created_at, d.device_id`)
      .all(request.device!.organizationId) as Row[];
    return { devices: rows.map((row) => ({
      id: row.device_id,
      name: row.name,
      scope: row.scope,
      createdAt: row.created_at,
      revokedAt: row.revoked_at,
    })) };
  });

  app.post("/api/v1/owner/mirror-devices", { preHandler: ownerOnly }, async (request, reply) => {
    const body = object(request.body);
    onlyKeys(body, ["name"]);
    const name = requiredString(body, "name", 128);
    const id = randomUUID();
    const token = `kvmr_${createSecret()}`;
    const createdAt = new Date().toISOString();
    db.db.prepare(`INSERT INTO devices (device_id, user_id, token_hash, name, scope, created_at)
      VALUES (?, ?, ?, ?, 'mirror-read', ?)`)
      .run(id, request.device!.userId, tokenHash(token), name, createdAt);
    return reply.status(201).send({
      device: { id, name, scope: "mirror-read", createdAt, revokedAt: null },
      token,
    });
  });

  app.post("/api/v1/owner/invitations", { preHandler: ownerOnly }, async (request, reply) => {
    const body = object(request.body);
    const version = staffProtocolVersion(body.protocolVersion);
    const email = requiredString(body, "email", 320).toLowerCase();
    const displayName = requiredString(body, "displayName", 128);
    const role = body.role ?? "member";
    if (role !== "member" && role !== "manager") throw new ApiFailure(400, "INVALID_REQUEST", "role is invalid");
    const organizationId = request.device!.organizationId;
    let userId: string = randomUUID();
    const invitationId = randomUUID();
    const code = createSecret();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + (version === 2 ? 15 : 24 * 60) * 60_000).toISOString();
    try {
      db.transaction(() => {
        const pending = version === 2 ? db.db.prepare(`SELECT user_id FROM users
          WHERE organization_id = ? AND email = ? AND status = 'invited'`).get(organizationId, email) as Row | undefined : undefined;
        if (pending) {
          userId = String(pending.user_id);
          const live = db.db.prepare(`SELECT 1 FROM invitations i LEFT JOIN staff_provisionings p ON p.invitation_id = i.invitation_id
            WHERE i.user_id = ? AND i.staff_protocol_version = 2 AND i.expires_at > ?
            AND (p.state IS NULL OR p.state IN ('key-ready', 'owner-provisioned', 'staff-wrapped'))`).get(userId, now.toISOString());
          if (live) throw new ApiFailure(409, "INVALID_REQUEST", "A staff invitation is already active");
          db.db.prepare(`UPDATE staff_provisionings SET state = 'cancelled', encrypted_owner_bundle_json = NULL,
            recipient_confirmation = NULL, sender_confirmation = NULL, shared_envelope_json = NULL, personal_envelope_json = NULL
            WHERE user_id = ? AND state IN ('key-ready', 'owner-provisioned', 'staff-wrapped')`).run(userId);
          db.db.prepare("UPDATE invitations SET expires_at = ? WHERE user_id = ? AND expires_at > ?")
            .run(now.toISOString(), userId, now.toISOString());
          db.db.prepare("UPDATE users SET display_name = ?, role = ? WHERE user_id = ?").run(displayName, role, userId);
        } else {
          // Only a new person is checked: someone invited before this rule can still be invited again.
          if (!EMAIL.test(email)) throw new ApiFailure(400, "INVALID_REQUEST", "email is invalid");
          db.db.prepare(`INSERT INTO users
            (user_id, organization_id, email, display_name, role, status, created_at)
            VALUES (?, ?, ?, ?, ?, 'invited', ?)`).run(userId, organizationId, email, displayName, role, now.toISOString());
          db.db.prepare(`INSERT INTO user_revocation_state
            (organization_id, user_id, revision, minimum_epoch, updated_at, row_sha256)
            VALUES (?, ?, 0, 0, ?, ?)`).run(organizationId, userId, now.toISOString(),
              revocationStateRowHash(organizationId, userId, 0, 0, now.toISOString()));
        }
        db.db.prepare(`INSERT INTO invitations
          (invitation_id, organization_id, user_id, code_hash, expires_at, created_at, staff_protocol_version)
          VALUES (?, ?, ?, ?, ?, ?, ?)`)
          .run(invitationId, organizationId, userId, tokenHash(code), expiresAt, now.toISOString(), version);
      });
    } catch (error) {
      if (String(error).includes("UNIQUE constraint failed")) {
        throw new ApiFailure(400, "INVALID_REQUEST", "A user with that email already exists");
      }
      throw error;
    }
    return reply.status(201).send({ id: invitationId, userId, code, expiresAt, protocolVersion: version });
  });

  app.get("/api/v1/owner/users/:userId/personal-space", { preHandler: ownerOnly }, async (request) => {
    const userId = uuid((request.params as Record<string, unknown>).userId, "userId");
    const row = db.db.prepare(`SELECT s.* FROM spaces s JOIN users u ON u.user_id = s.owner_user_id
      WHERE s.kind = 'personal' AND s.owner_user_id = ? AND u.organization_id = ?`)
      .get(userId, request.device!.organizationId) as Row | undefined;
    if (!row) throw new ApiFailure(404, "NOT_FOUND", "Personal space not found");
    return serializeSpace(row, true);
  });

  app.post("/api/v1/owner/users/:userId/suspend", { preHandler: ownerOnly }, async (request) => {
    const userId = uuid((request.params as Record<string, unknown>).userId, "userId");
    const now = new Date().toISOString();
    let revokedDeviceCount = 0;
    let removedMembershipCount = 0;
    const operationId = randomUUID();
    db.transaction(() => {
      const device = refreshRevocationActor(request);
      if (device.role !== "owner") throw new ApiFailure(403, "FORBIDDEN", "Owner access required");
      const target = db.db.prepare("SELECT organization_id, role, status FROM users WHERE user_id = ?")
        .get(userId) as Row | undefined;
      if (!target || target.organization_id !== device.organizationId || target.role === "owner" || userId === device.userId) {
        throw new ApiFailure(404, "NOT_FOUND", "Staff user not found");
      }
      if (target.status === "suspended") throw new ApiFailure(409, "INVALID_REQUEST", "Staff user is already suspended");
      const revokedDevices = db.db.prepare(`SELECT device_id FROM devices WHERE user_id = ?
        AND ((scope = 'full' AND revoked_at IS NULL) OR self_recovery_allowed = 1)
        ORDER BY device_id`).all(userId).map(row => String(row.device_id));
      const body = request.body === undefined ? {} : object(request.body);
      onlyKeys(body, ["history"]);
      appendDeviceRevocationOperation(body.history, device, "staff-suspend", userId, revokedDevices);
      const suspended = db.db.prepare("UPDATE users SET status = 'suspended' WHERE user_id = ? AND status != 'suspended'").run(userId);
      if (suspended.changes !== 1) throw new ApiFailure(409, "INVALID_REQUEST", "Staff account state changed");
      revokedDeviceCount = Number(db.db.prepare(`UPDATE devices SET revoked_at = ?
        WHERE user_id = ? AND scope = 'full' AND revoked_at IS NULL`).run(now, userId).changes);
      db.db.prepare("UPDATE devices SET self_recovery_allowed = 0 WHERE user_id = ? AND self_recovery_allowed = 1").run(userId);
      const removedMemberships = (db.db.prepare("SELECT space_id, permission FROM space_members WHERE user_id = ? ORDER BY space_id")
        .all(userId) as Row[]).map((row) => ({ spaceId: String(row.space_id), permission: String(row.permission) }));
      db.db.prepare(`INSERT INTO pending_shared_key_rotations (space_id, operation_id, revision)
        SELECT s.space_id, ?, s.revision FROM space_members m JOIN spaces s USING (space_id)
        WHERE m.user_id = ? AND s.organization_id = ? AND s.kind = 'shared'
        ON CONFLICT(space_id) DO UPDATE SET operation_id = excluded.operation_id, revision = excluded.revision`)
        .run(operationId, userId, device.organizationId);
      removedMembershipCount = Number(db.db.prepare("DELETE FROM space_members WHERE user_id = ?").run(userId).changes);
      recordStaffStatusEvent(device, userId, "suspend", { revokedDeviceCount, removedMembershipCount, removedMemberships, operationId }, now);
    });
    return { userId, status: "suspended", revokedDeviceCount, removedMembershipCount };
  });

  // Pair of the suspend endpoint: status back to active and the shared-space membership restored.
  // Revoked devices stay revoked; the Owner then starts a device pairing for the staff member
  // (POST /api/v1/devices/pair with targetUserId) so a fresh device token is issued.
  app.post("/api/v1/owner/users/:userId/reactivate", { preHandler: ownerOnly }, async (request) => {
    const userId = uuid((request.params as Record<string, unknown>).userId, "userId");
    const device = request.device!;
    const now = new Date().toISOString();
    let restoredMembershipCount = 0;
    db.transaction(() => {
      const target = db.db.prepare("SELECT organization_id, role, status FROM users WHERE user_id = ?")
        .get(userId) as Row | undefined;
      if (!target || target.organization_id !== device.organizationId || target.role === "owner" || userId === device.userId) {
        throw new ApiFailure(404, "NOT_FOUND", "Staff user not found");
      }
      if (target.status !== "suspended") throw new ApiFailure(409, "INVALID_REQUEST", "Staff user is not suspended");
      const reactivated = db.db.prepare("UPDATE users SET status = 'active' WHERE user_id = ? AND status = 'suspended'").run(userId);
      if (reactivated.changes !== 1) throw new ApiFailure(409, "INVALID_REQUEST", "Staff account state changed");
      // Restore exactly the memberships the matching suspend removed (recorded in the audit event).
      // Users suspended before the audit table existed fall back to the shared Space they were provisioned into.
      const lastSuspend = db.db.prepare(`SELECT details_json FROM staff_status_events
        WHERE user_id = ? AND action = 'suspend' ORDER BY created_at DESC, event_id DESC LIMIT 1`).get(userId) as Row | undefined;
      let memberships: Array<{ spaceId: string; permission: string }> = [];
      if (lastSuspend) {
        const details = JSON.parse(String(lastSuspend.details_json)) as { removedMemberships?: Array<{ spaceId: string; permission: string }> };
        memberships = details.removedMemberships ?? [];
      } else {
        const provisioning = db.db.prepare(`SELECT shared_space_id FROM staff_provisionings
          WHERE user_id = ? AND state = 'activated' AND shared_space_id IS NOT NULL ORDER BY created_at DESC LIMIT 1`).get(userId) as Row | undefined;
        if (provisioning) memberships = [{ spaceId: String(provisioning.shared_space_id), permission: "write" }];
      }
      const restoredMemberships: Array<{ spaceId: string; permission: string }> = [];
      for (const membership of memberships) {
        const permission = membership.permission === "read" ? "read" : "write";
        const space = db.db.prepare("SELECT kind FROM spaces WHERE space_id = ? AND organization_id = ?")
          .get(membership.spaceId, device.organizationId) as Row | undefined;
        if (!space || space.kind !== "shared") continue;
        assertSharedKeyRotationNotPending(db, membership.spaceId);
        const inserted = db.db.prepare("INSERT OR IGNORE INTO space_members (space_id, user_id, permission) VALUES (?, ?, ?)")
          .run(membership.spaceId, userId, permission);
        if (inserted.changes === 1) restoredMemberships.push({ spaceId: membership.spaceId, permission });
      }
      restoredMembershipCount = restoredMemberships.length;
      recordStaffStatusEvent(device, userId, "reactivate", { restoredMembershipCount, restoredMemberships }, now);
    });
    return { userId, status: "active", restoredMembershipCount, pairingRequired: true };
  });

  app.get("/api/v1/owner/users/:userId/status-events", { preHandler: ownerOnly }, async (request) => {
    const userId = uuid((request.params as Record<string, unknown>).userId, "userId");
    const target = db.db.prepare("SELECT organization_id FROM users WHERE user_id = ?").get(userId) as Row | undefined;
    if (!target || target.organization_id !== request.device!.organizationId) throw new ApiFailure(404, "NOT_FOUND", "Staff user not found");
    const rows = db.db.prepare(`SELECT event_id, action, actor_user_id, actor_device_id, details_json, created_at
      FROM staff_status_events WHERE user_id = ?
      UNION ALL SELECT p.pairing_id, 'device-recovery', d.user_id, p.initiated_by_device_id,
        json_object('deviceId', p.new_device_id), p.completed_at
      FROM device_pairings p JOIN devices d ON d.device_id = p.initiated_by_device_id
      WHERE p.user_id = ? AND p.state = 'completed' AND p.recovery_approval_json IS NOT NULL
      ORDER BY created_at, event_id`).all(userId, userId) as Row[];
    return { userId, events: rows.map((row) => ({ id: row.event_id, action: row.action, actorUserId: row.actor_user_id,
      actorDeviceId: row.actor_device_id, details: JSON.parse(String(row.details_json)) as Record<string, unknown>, createdAt: row.created_at })) };
  });

  app.post("/api/v1/owner/transfer", { preHandler: ownerOnly }, async (request, reply) => {
    const body = object(request.body); onlyKeys(body, ["targetUserId", "ownerPublicKey"]);
    const ownerPublicKey = p256PublicKey(body.ownerPublicKey, "ownerPublicKey");
    const targetUserId = uuid(body.targetUserId, "targetUserId"); const device = request.device!;
    const target = db.db.prepare("SELECT organization_id, role, status FROM users WHERE user_id = ?")
      .get(targetUserId) as Row | undefined;
    if (!target || target.organization_id !== device.organizationId || target.status !== "active" ||
        (target.role !== "member" && target.role !== "manager")) {
      throw new ApiFailure(404, "NOT_FOUND", "Transfer target not found");
    }
    if (!db.db.prepare("SELECT 1 FROM devices WHERE user_id = ? AND scope = 'full' AND revoked_at IS NULL").get(targetUserId)) {
      throw new ApiFailure(409, "INVALID_REQUEST", "Transfer target has no active full device");
    }
    const existing = db.db.prepare(`SELECT 1 FROM owner_transfers WHERE organization_id = ?
      AND state IN ('pending','target-ready','owner-provisioned','target-wrapped') AND expires_at > ?`)
      .get(device.organizationId, new Date().toISOString());
    if (existing) throw new ApiFailure(409, "INVALID_REQUEST", "An Owner transfer is already in progress");
    const transferId = randomUUID(); const transferCode = createSecret(); const now = new Date();
    const expiresAt = new Date(now.getTime() + 15 * 60_000).toISOString();
    db.db.prepare(`INSERT INTO owner_transfers (transfer_id, organization_id, old_owner_user_id, target_user_id,
      initiated_by_device_id, code_hash, state, expires_at, created_at, owner_public_key)
      VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`).run(transferId, device.organizationId, device.userId,
        targetUserId, device.deviceId, tokenHash(transferCode), expiresAt, now.toISOString(), ownerPublicKey);
    return reply.status(201).send({ transferId, transferCode, organizationId: device.organizationId,
      oldOwnerUserId: device.userId, targetUserId, expiresAt });
  });

  app.post("/api/v1/owner-transfer/:transferId/join", { preHandler: authenticate }, async (request) => {
    const transferId = uuid((request.params as Record<string, unknown>).transferId, "transferId");
    const device = request.device!;
    const body = object(request.body);
    onlyKeys(body, ["transferCode", "targetPublicKey", "targetDeviceId", "targetDeviceName", "recipientConfirmation", "targetSigningKey"]);
    if (device.scope !== "full") throw new ApiFailure(403, "FORBIDDEN", "Full device scope is required");
    const code = requiredString(body, "transferCode", 128);
    const targetPublicKey = p256PublicKey(body.targetPublicKey, "targetPublicKey");
    const targetDeviceId = uuid(body.targetDeviceId, "targetDeviceId");
    const targetDeviceName = requiredString(body, "targetDeviceName", 128);
    const confirmation = base64UrlBytes(body.recipientConfirmation, 32, "recipientConfirmation");
    const targetSigningKey = object(body.targetSigningKey);
    onlyKeys(targetSigningKey, ["keyId", "generation", "publicKey"]);
    if (targetDeviceId !== device.deviceId || targetSigningKey.generation !== 1) {
      throw new ApiFailure(400, "INVALID_REQUEST", "Successor signing key must belong to this device");
    }
    const signingKeyJson = JSON.stringify({ keyId: uuid(targetSigningKey.keyId, "targetSigningKey.keyId"),
      generation: 1, publicKey: base64UrlBytes(targetSigningKey.publicKey, 32, "targetSigningKey.publicKey") });
    const now = new Date().toISOString();
    const outcome = db.transaction(() => {
      const row = currentOwnerTransfer(transferId);
      if (!row || !row.owner_public_key || !["pending", "target-ready", "owner-provisioned", "target-wrapped"].includes(String(row.state)) ||
          row.target_user_id !== device.userId || row.organization_id !== device.organizationId ||
          !safeHashEqual(tokenHash(code), row.code_hash as Uint8Array)) {
        return "unavailable";
      }
      const binding = confirmedRecipientSigningKey(db, device);
      const registered = db.db.prepare(`SELECT signing_key_id, signing_generation FROM vault_recipient_keys
        WHERE device_id = ? AND user_id = ? AND organization_id = ?`).get(device.deviceId, device.userId, device.organizationId);
      if (!binding || binding.publicKey !== targetSigningKey.publicKey ||
          registered?.signing_key_id !== targetSigningKey.keyId || registered?.signing_generation !== 1) {
        throw new ApiFailure(403, "FORBIDDEN", "A confirmed successor signing key is required");
      }
      if (row.state !== "pending") {
        if (row.joined_by_device_id === device.deviceId && row.target_public_key === targetPublicKey &&
            row.target_device_id === targetDeviceId && row.target_device_name === targetDeviceName &&
            row.recipient_confirmation === confirmation && row.target_signing_key_json === signingKeyJson) return "joined";
        db.db.prepare(`UPDATE owner_transfers SET state = 'cancelled', encrypted_owner_bundle_json = NULL,
          wrapped_management_key_json = NULL, rotation_candidate_json = NULL, sender_confirmation = NULL WHERE transfer_id = ?`).run(transferId);
        return "cancelled";
      }
      db.db.prepare(`UPDATE owner_transfers SET state = 'target-ready', target_public_key = ?, target_ready_at = ?,
        target_device_id = ?, target_device_name = ?, joined_by_device_id = ?, recipient_confirmation = ?,
        target_signing_key_json = ? WHERE transfer_id = ?`)
        .run(targetPublicKey, now, targetDeviceId, targetDeviceName, device.deviceId, confirmation, signingKeyJson, transferId);
      return "joined";
    });
    if (outcome === "unavailable") throw new ApiFailure(404, "NOT_FOUND", "Owner transfer is invalid or expired");
    if (outcome === "cancelled") throw new ApiFailure(409, "INVALID_REQUEST", "Conflicting Owner transfer requests cancelled the transfer");
    return serializeOwnerTransfer(currentOwnerTransfer(transferId)!);
  });

  app.get("/api/v1/owner-transfer/:transferId", { preHandler: authenticate }, async (request) => {
    const transferId = uuid((request.params as Record<string, unknown>).transferId, "transferId");
    const row = currentOwnerTransfer(transferId); const device = request.device!;
    if (!row || row.target_user_id !== device.userId || row.organization_id !== device.organizationId || device.scope !== "full") {
      throw new ApiFailure(404, "NOT_FOUND", "Owner transfer not found");
    }
    return serializeOwnerTransfer(row);
  });

  app.get("/api/v1/owner-transfer/:transferId/rotation", { preHandler: authenticate }, async request => {
    const transferId = uuid((request.params as Record<string, unknown>).transferId, "transferId");
    const device = request.device!;
    return db.transaction(() => {
      const transfer = currentOwnerTransfer(transferId);
      if (!transfer || !["owner-provisioned", "target-wrapped"].includes(String(transfer.state)) ||
          transfer.organization_id !== device.organizationId || transfer.target_user_id !== device.userId ||
          transfer.joined_by_device_id !== device.deviceId || device.scope !== "full" ||
          !transfer.target_signing_key_json || !transfer.encrypted_owner_bundle_json || !transfer.sender_confirmation) {
        throw new ApiFailure(404, "NOT_FOUND", "Owner transfer not found");
      }
      const active = db.db.prepare(`SELECT 1 FROM devices d JOIN users u ON u.user_id = d.user_id
        WHERE d.device_id = ? AND d.user_id = ? AND u.organization_id = ? AND u.status = 'active'
          AND d.scope = 'full' AND d.revoked_at IS NULL AND d.token_hash = ?`)
        .get(device.deviceId, device.userId, device.organizationId, tokenHash(request.headers.authorization!.slice(7)));
      if (!active) throw new ApiFailure(404, "NOT_FOUND", "Owner transfer not found");
      const formerOwner = String(transfer.old_owner_user_id);
      const organization = db.db.prepare(`SELECT encrypted_management_key_json FROM organizations
        WHERE organization_id = ? AND owner_user_id = ?`).get(device.organizationId, formerOwner);
      if (!organization) throw new ApiFailure(409, "REVISION_CONFLICT", "Organization Owner changed");
      const management = unlockWrappedKey(JSON.parse(String(organization.encrypted_management_key_json)), "user", formerOwner);
      const spaces = db.db.prepare(`SELECT space_id, kind, owner_user_id, revision, envelope_json FROM spaces
        WHERE organization_id = ? ORDER BY space_id`).all(device.organizationId).map(space => {
        const kind = space.kind as "shared" | "personal";
        const ownerUserId = space.owner_user_id === null ? null : String(space.owner_user_id);
        const scope = { ...device, userId: ownerUserId ?? device.userId };
        const devices = readRotationRecipients(db, scope, String(space.space_id), kind)
          .filter(recipient => recipient.userId !== formerOwner);
        return { spaceId: String(space.space_id), kind, ownerUserId, revision: Number(space.revision),
          envelope: JSON.parse(String(space.envelope_json)), devices,
          excludedDeviceIds: devices.filter(recipient => !recipient.recipientKey).map(recipient => recipient.deviceId) };
      });
      const signingKey = JSON.parse(String(transfer.target_signing_key_json));
      const personal = spaces.find(space => space.kind === "personal" && space.ownerUserId === device.userId);
      const binding = personal?.devices.find(recipient => recipient.deviceId === device.deviceId)?.recipientKey;
      if (!binding || binding.claim.signingKeyId !== signingKey.keyId ||
          binding.claim.signingGeneration !== signingKey.generation || binding.signingPublicKey !== signingKey.publicKey) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Successor signing key changed");
      }
      return { managementGeneration: wrappedGeneration(management), spaces, trust: null };
    });
  });

  app.put("/api/v1/owner-transfer/:transferId/rotation", { preHandler: authenticate }, async request => {
    const transferId = uuid((request.params as Record<string, unknown>).transferId, "transferId");
    const device = request.device!;
    const body = object(request.body);
    onlyKeys(body, ["request", "record", "signature"]);
    const rotation = object(body.request);
    onlyKeys(rotation, ["spaces", "management", "trust"]);
    const record = requiredString(body, "record", config.maxEnvelopeBytes * 3);
    const signature = base64UrlBytes(body.signature, 64, "signature");
    const bytes = Buffer.from(record, "base64url");
    let fields: unknown;
    try {
      if (bytes.toString("base64url") !== record) throw new Error("Noncanonical rotation record");
      fields = JSON.parse(bytes.toString("utf8"));
    } catch {
      throw new ApiFailure(400, "INVALID_REQUEST", "Rotation record is invalid");
    }
    return db.transaction(() => {
      const row = currentOwnerTransfer(transferId);
      if (!row || !["owner-provisioned", "target-wrapped"].includes(String(row.state)) ||
          row.organization_id !== device.organizationId || row.target_user_id !== device.userId ||
          row.joined_by_device_id !== device.deviceId || device.scope !== "full" ||
          !row.target_signing_key_json || !row.encrypted_owner_bundle_json || !row.sender_confirmation) {
        throw new ApiFailure(404, "NOT_FOUND", "Owner transfer not found");
      }
      const signer = JSON.parse(String(row.target_signing_key_json));
      const binding = confirmedRecipientSigningKey(db, device);
      const registered = db.db.prepare(`SELECT r.signing_key_id, r.signing_generation FROM vault_recipient_keys r
        JOIN devices d ON d.device_id = r.device_id AND d.user_id = r.user_id
        JOIN users u ON u.user_id = r.user_id AND u.organization_id = r.organization_id
        WHERE r.device_id = ? AND r.user_id = ? AND r.organization_id = ? AND d.scope = 'full'
          AND d.revoked_at IS NULL AND u.status = 'active' AND d.token_hash = ?`)
        .get(device.deviceId, device.userId, device.organizationId, tokenHash(request.headers.authorization!.slice(7)));
      if (binding?.publicKey !== signer.publicKey || registered?.signing_key_id !== signer.keyId ||
          registered?.signing_generation !== signer.generation || !Array.isArray(fields) || fields.length !== 7 ||
          fields[0] !== "key-vault/vault-rotation-record/v1" || fields[1] !== transferId || fields[2] !== device.organizationId ||
          !isDeepStrictEqual(fields[3], [device.deviceId, signer.keyId, signer.generation]) ||
          !verifyRotationBytes(bytes, signature, signer.publicKey)) {
        throw new ApiFailure(403, "FORBIDDEN", "The verified successor key must sign the candidate");
      }
      const digest = createHash("sha256").update(bytes).digest("base64url");
      const candidate = JSON.stringify({ record, signature, rotationDigest: digest, request: rotation });
      if (row.rotation_candidate_json !== candidate) {
        db.db.prepare(`UPDATE owner_transfers SET state = 'target-wrapped', rotation_candidate_json = ?,
          wrapped_management_key_json = NULL, target_wrapped_at = ? WHERE transfer_id = ?`)
          .run(candidate, new Date().toISOString(), transferId);
      }
      return { rotationDigest: digest };
    });
  });

  app.post("/api/v1/owner-transfer/:transferId/wrapped", { preHandler: authenticate }, async (request) => {
    const transferId = uuid((request.params as Record<string, unknown>).transferId, "transferId");
    const device = request.device!; const row = currentOwnerTransfer(transferId);
    if (!row || !["owner-provisioned", "target-wrapped"].includes(String(row.state)) || row.target_user_id !== device.userId ||
        row.organization_id !== device.organizationId || device.scope !== "full" ||
        row.joined_by_device_id !== device.deviceId || !row.sender_confirmation) {
      throw new ApiFailure(404, "NOT_FOUND", "Owner transfer not found");
    }
    const body = object(request.body); onlyKeys(body, ["wrappedManagementKey"]);
    const wrapped = wrappedKeyJson(body.wrappedManagementKey, "user", device.userId);
    if (row.state === "target-wrapped") {
      if (row.wrapped_management_key_json === wrapped) return serializeOwnerTransfer(row);
      throw new ApiFailure(409, "INVALID_REQUEST", "Owner transfer already has a wrapped key");
    }
    const now = new Date().toISOString();
    const updated = db.db.prepare(`UPDATE owner_transfers SET state = 'target-wrapped', wrapped_management_key_json = ?,
      target_wrapped_at = ? WHERE transfer_id = ? AND state = 'owner-provisioned' AND expires_at > ?`)
      .run(wrapped, now, transferId, now);
    if (updated.changes !== 1) throw new ApiFailure(409, "INVALID_REQUEST", "Owner transfer state changed");
    return serializeOwnerTransfer(currentOwnerTransfer(transferId)!);
  });

  app.get("/api/v1/owner/transfer/:transferId", { preHandler: ownerOnly }, async (request) => {
    const transferId = uuid((request.params as Record<string, unknown>).transferId, "transferId");
    const row = currentOwnerTransfer(transferId);
    if (!row || row.organization_id !== request.device!.organizationId || row.old_owner_user_id !== request.device!.userId) {
      throw new ApiFailure(404, "NOT_FOUND", "Owner transfer not found");
    }
    return serializeOwnerTransfer(row);
  });

  app.post("/api/v1/owner/transfer/:transferId/provision", { preHandler: ownerOnly }, async (request) => {
    const transferId = uuid((request.params as Record<string, unknown>).transferId, "transferId");
    const body = object(request.body);
    onlyKeys(body, ["ownerPublicKey", "encryptedOwnerBundle", "recipientConfirmation", "senderConfirmation"]);
    const ownerPublicKey = p256PublicKey(body.ownerPublicKey, "ownerPublicKey");
    const recipientConfirmation = base64UrlBytes(body.recipientConfirmation, 32, "recipientConfirmation");
    const senderConfirmation = base64UrlBytes(body.senderConfirmation, 32, "senderConfirmation");
    db.transaction(() => {
      const row = currentOwnerTransfer(transferId);
      const device = request.device!;
      if (!row || !["target-ready", "owner-provisioned", "target-wrapped"].includes(String(row.state)) ||
          row.organization_id !== device.organizationId || row.old_owner_user_id !== device.userId ||
          row.initiated_by_device_id !== device.deviceId || row.owner_public_key !== ownerPublicKey ||
          row.recipient_confirmation !== recipientConfirmation) {
        throw new ApiFailure(404, "NOT_FOUND", "Owner transfer not found");
      }
      const encrypted = encryptedOwnerTransferJson(body.encryptedOwnerBundle, ownerPublicKey, String(row.target_public_key), config.maxEnvelopeBytes);
      if (row.state !== "target-ready") {
        if (row.encrypted_owner_bundle_json === encrypted && row.sender_confirmation === senderConfirmation) return;
        throw new ApiFailure(409, "INVALID_REQUEST", "Owner transfer already has an encrypted bundle");
      }
      db.db.prepare(`UPDATE owner_transfers SET state = 'owner-provisioned', encrypted_owner_bundle_json = ?,
        sender_confirmation = ?, owner_provisioned_at = ? WHERE transfer_id = ?`)
        .run(encrypted, senderConfirmation, new Date().toISOString(), transferId);
    });
    return serializeOwnerTransfer(currentOwnerTransfer(transferId)!);
  });

  app.post("/api/v1/owner/transfer/:transferId/finalize", { preHandler: ownerOnly }, async (request) => {
    const transferId = uuid((request.params as Record<string, unknown>).transferId, "transferId");
    const now = new Date().toISOString(); let revokedDeviceCount = 0; let mirrorRevokedCount = 0;
    const body = object(request.body);
    onlyKeys(body, ["rotationDigest", "signature", "history"]);
    db.transaction(() => {
      const device = refreshRevocationActor(request);
      if (device.role !== "owner") throw new ApiFailure(403, "FORBIDDEN", "Owner access required");
      const row = currentOwnerTransfer(transferId);
      if (!row || row.state !== "target-wrapped" || row.organization_id !== device.organizationId ||
          row.old_owner_user_id !== device.userId || row.initiated_by_device_id !== device.deviceId ||
          !row.sender_confirmation || !row.target_signing_key_json) {
        throw new ApiFailure(404, "NOT_FOUND", "Owner transfer not found");
      }
      if (!body.rotationDigest || !body.signature) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "A signed Owner transfer approval is required");
      }
      const digest = base64UrlBytes(body.rotationDigest, 32, "rotationDigest");
      const signature = base64UrlBytes(body.signature, 64, "signature");
      const candidate = JSON.parse(String(row.rotation_candidate_json ?? "{}"));
      if (candidate.rotationDigest !== digest) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "The approved rotation candidate changed");
      }
      const previous = activeRotationSigner(db, device.organizationId, device.deviceId);
      if (!previous) throw new ApiFailure(403, "FORBIDDEN", "A verified active Owner signing root is required");
      const targetKey = JSON.parse(String(row.target_signing_key_json));
      const successor = { ...device, userId: String(row.target_user_id), deviceId: String(row.joined_by_device_id) };
      const binding = confirmedRecipientSigningKey(db, successor);
      const registered = db.db.prepare(`SELECT r.signing_key_id, r.signing_generation FROM vault_recipient_keys r
        JOIN devices d ON d.device_id = r.device_id AND d.user_id = r.user_id
        WHERE r.device_id = ? AND r.user_id = ? AND r.organization_id = ?
          AND d.scope = 'full' AND d.revoked_at IS NULL`)
        .get(successor.deviceId, successor.userId, successor.organizationId);
      if (binding?.publicKey !== targetKey.publicKey || registered?.signing_key_id !== targetKey.keyId ||
          registered?.signing_generation !== targetKey.generation || previous.publicKey === targetKey.publicKey) {
        throw new ApiFailure(409, "REVISION_CONFLICT", "Successor signing key changed");
      }
      const reused = db.db.prepare(`SELECT 1 FROM owner_transfers WHERE organization_id = ? AND
        (json_extract(rotation_approval_json, '$.from.publicKey') = ? OR json_extract(rotation_approval_json, '$.to.publicKey') = ?)`)
        .get(device.organizationId, targetKey.publicKey, targetKey.publicKey);
      if (reused) throw new ApiFailure(409, "REVISION_CONFLICT", "An earlier Owner signing key cannot be reused");
      const approval = {
        transferId, organizationId: device.organizationId,
        from: { organizationId: device.organizationId, ownerUserId: device.userId, ...previous },
        to: { organizationId: device.organizationId, ownerUserId: successor.userId, deviceId: successor.deviceId, ...targetKey },
        rotationDigest: digest, signature,
      };
      if (!verifyRotationBytes(ownerRotationApprovalBytes(approval), signature, previous.publicKey)) {
        throw new ApiFailure(403, "FORBIDDEN", "The verified Owner key must sign the approval");
      }
      const target = db.db.prepare("SELECT role, status FROM users WHERE user_id = ? AND organization_id = ?")
        .get(String(row.target_user_id), device.organizationId) as Row | undefined;
      if (!target || target.status !== "active" || (target.role !== "member" && target.role !== "manager")) {
        throw new ApiFailure(409, "INVALID_REQUEST", "Transfer target account changed");
      }
      const revokedDevices = db.db.prepare(`SELECT device_id FROM devices
        WHERE user_id = ? AND (revoked_at IS NULL OR self_recovery_allowed = 1)
        ORDER BY device_id`).all(device.userId).map(row => String(row.device_id));
      appendDeviceRevocationOperation(body.history, device, "owner-transfer", successor.userId, revokedDevices, {
        id: transferId, digest, deviceId: successor.deviceId, keyId: targetKey.keyId, publicKey: targetKey.publicKey,
      });
      db.db.prepare("UPDATE users SET role = 'member' WHERE user_id = ? AND role = 'owner'").run(device.userId);
      const promoted = db.db.prepare("UPDATE users SET role = 'owner' WHERE user_id = ? AND role IN ('member','manager')")
        .run(String(row.target_user_id));
      if (promoted.changes !== 1) throw new ApiFailure(409, "INVALID_REQUEST", "Transfer target account changed");
      const organization = db.db.prepare(`UPDATE organizations SET owner_user_id = ?
        WHERE organization_id = ? AND owner_user_id = ?`).run(successor.userId, device.organizationId, device.userId);
      if (organization.changes !== 1) throw new ApiFailure(409, "INVALID_REQUEST", "Organization Owner changed");
      revokedDeviceCount = Number(db.db.prepare(`UPDATE devices SET revoked_at = ? WHERE user_id = ?
        AND scope = 'full' AND revoked_at IS NULL`).run(now, device.userId).changes);
      mirrorRevokedCount = Number(db.db.prepare(`UPDATE devices SET revoked_at = ? WHERE user_id = ?
        AND scope = 'mirror-read' AND revoked_at IS NULL`).run(now, device.userId).changes);
      db.db.prepare("UPDATE devices SET self_recovery_allowed = 0 WHERE user_id = ?").run(device.userId);
      db.db.prepare(`UPDATE owner_signing_roots SET user_id = ?, device_id = ?, signing_key_id = ?,
        key_generation = ?, public_key_base64url = ? WHERE organization_id = ?`)
        .run(successor.userId, successor.deviceId, targetKey.keyId, targetKey.generation, targetKey.publicKey, device.organizationId);
      commitOrganizationKeyRotation(db, successor, candidate.request, {
        operationId: transferId, requestHash: digest, signature: candidate.signature,
      }, device.userId);
      const completed = db.db.prepare(`UPDATE owner_transfers SET state = 'completed', completed_at = ?,
        rotation_candidate_json = NULL, encrypted_owner_bundle_json = NULL, rotation_approval_json = ?, rotation_generation = ?
        WHERE transfer_id = ? AND state = 'target-wrapped' AND expires_at > ?`).run(now, JSON.stringify(approval), candidate.request.management.expectedGeneration + 1, transferId, now);
      if (completed.changes !== 1) throw new ApiFailure(409, "INVALID_REQUEST", "Owner transfer state changed");
    });
    return { transferId, state: "completed", oldOwnerRole: "member", revokedDeviceCount, mirrorRevokedCount };
  });

  return app;
}
