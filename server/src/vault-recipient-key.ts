import { createPublicKey, ECDH, verify } from "node:crypto";
import type { AuthenticatedDevice, VaultDatabase } from "./database.js";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const IDENTITY_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export interface VaultRecipientKeyClaim {
  organizationId: string;
  userId: string;
  deviceId: string;
  signingKeyId: string;
  signingGeneration: number;
  recipientGeneration: number;
  recipientPublicKey: string;
}

type TrustedSigningBinding = Pick<VaultRecipientKeyClaim,
  "organizationId" | "userId" | "deviceId" | "signingKeyId" | "signingGeneration"> & {
  signingPublicKey: string;
};

function decode(value: unknown, size: number): Buffer | null {
  if (typeof value !== "string" || value.length !== Math.ceil(size * 4 / 3)) return null;
  const bytes = Buffer.from(value, "base64url");
  return bytes.length === size && bytes.toString("base64url") === value ? bytes : null;
}

function verifyDeviceSignature(message: Buffer, signingKey: unknown, signature: unknown): boolean {
  const raw = decode(signingKey, 32);
  const proof = decode(signature, 64);
  if (!raw || !proof) return false;
  try {
    const key = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: "der", type: "spki" });
    return verify(null, message, key, proof);
  } catch {
    return false;
  }
}

/** Runs inside registration's transaction. Every issuer must still be an active full device. */
export function confirmedRecipientSigningKey(db: VaultDatabase, device: AuthenticatedDevice):
  { publicKey: string; signingKeyId?: string } | null {
  const ownerRoot = db.db.prepare(`SELECT r.public_key_base64url, r.signing_key_id
    FROM owner_signing_roots r JOIN organizations o ON o.organization_id = r.organization_id AND o.owner_user_id = r.user_id
    JOIN users u ON u.user_id = r.user_id AND u.organization_id = r.organization_id
    JOIN devices d ON d.device_id = r.device_id AND d.user_id = r.user_id
    WHERE r.organization_id = ? AND r.user_id = ? AND r.device_id = ? AND r.key_generation = 1
      AND u.role = 'owner' AND u.status = 'active' AND d.scope = 'full' AND d.revoked_at IS NULL`);
  const root = db.db.prepare(`SELECT p.staff_signing_public_key FROM staff_provisionings p
    JOIN invitations i ON i.invitation_id = p.invitation_id
    WHERE p.organization_id = ? AND p.user_id = ? AND p.device_id = ? AND p.state = 'activated'
      AND i.staff_protocol_version = 2 AND p.activated_at IS NOT NULL
      AND p.recipient_confirmation IS NOT NULL AND p.sender_confirmation IS NOT NULL`);
  const recovery = db.db.prepare(`SELECT p.new_device_signing_public_key FROM device_pairings p
    JOIN devices d ON d.device_id = p.new_device_id AND d.user_id = p.user_id
    WHERE p.organization_id = ? AND p.user_id = ? AND p.new_device_id = ?
      AND p.pairing_mode = 'new-device' AND p.state = 'completed' AND p.completed_at IS NOT NULL
      AND p.recovery_approval_json IS NOT NULL AND p.recipient_confirmation IS NOT NULL
      AND p.sender_confirmation IS NOT NULL AND d.scope = 'full' AND d.revoked_at IS NULL`);
  const parent = db.db.prepare(`SELECT p.pairing_id, p.initiated_by_device_id, p.new_device_signing_public_key,
      p.device_certificate_json
    FROM device_pairings p JOIN devices issuer ON issuer.device_id = p.initiated_by_device_id AND issuer.user_id = p.user_id
    WHERE p.organization_id = ? AND p.user_id = ? AND p.new_device_id = ?
      AND p.pairing_mode = 'new-device' AND p.state = 'completed' AND p.completed_at IS NOT NULL
      AND p.recipient_confirmation IS NOT NULL AND p.sender_confirmation IS NOT NULL
      AND issuer.scope = 'full' AND issuer.revoked_at IS NULL`);
  const { organizationId, userId } = device;
  const visited = new Set<string>();
  function confirm(deviceId: string): { publicKey: string; signingKeyId?: string } | null {
    if (visited.size > 32 || visited.has(deviceId) || !IDENTITY_UUID.test(deviceId)) return null;
    visited.add(deviceId);
    const owner = ownerRoot.get(organizationId, userId, deviceId);
    if (owner && typeof owner.public_key_base64url === "string" && decode(owner.public_key_base64url, 32) &&
        typeof owner.signing_key_id === "string" && IDENTITY_UUID.test(owner.signing_key_id)) {
      return { publicKey: owner.public_key_base64url, signingKeyId: owner.signing_key_id };
    }
    const initial = root.get(organizationId, userId, deviceId)?.staff_signing_public_key;
    if (typeof initial === "string" && decode(initial, 32)) return { publicKey: initial };

    // The completion transaction validates the Owner proof and consumes it when it installs this device.
    const recovered = recovery.get(organizationId, userId, deviceId)?.new_device_signing_public_key;
    if (typeof recovered === "string" && decode(recovered, 32)) return { publicKey: recovered };

    const entry = parent.get(organizationId, userId, deviceId);
    if (typeof entry?.pairing_id !== "string" || !IDENTITY_UUID.test(entry.pairing_id) ||
        typeof entry.initiated_by_device_id !== "string" || typeof entry.new_device_signing_public_key !== "string" ||
        !decode(entry.new_device_signing_public_key, 32) || typeof entry.device_certificate_json !== "string") return null;
    let certificate: { issuerSigningGeneration?: unknown; signature?: unknown } | null;
    try {
      certificate = JSON.parse(entry.device_certificate_json);
    } catch {
      return null;
    }
    if (certificate?.issuerSigningGeneration !== 1) return null;
    const issuer = confirm(entry.initiated_by_device_id);
    if (issuer === null) return null;
    const message = Buffer.from(JSON.stringify(["key-vault/use-only-device-certificate/v1", organizationId, userId,
      entry.pairing_id, entry.initiated_by_device_id, 1, deviceId, 1, entry.new_device_signing_public_key]), "utf8");
    return verifyDeviceSignature(message, issuer.publicKey, certificate.signature) ? { publicKey: entry.new_device_signing_public_key } : null;
  }
  return confirm(device.deviceId);
}

/** Reads current full devices for a Space already checked to belong to this Owner. */
export function readRotationRecipients(db: VaultDatabase, owner: AuthenticatedDevice,
  spaceId: string, kind: "shared" | "personal") {
  const rows = db.db.prepare(`SELECT d.device_id, d.name, u.user_id, r.signing_key_id, r.signing_generation,
    r.recipient_generation, r.recipient_public_key, r.signature
    FROM devices d JOIN users u ON u.user_id = d.user_id
    LEFT JOIN vault_recipient_keys r ON r.device_id = d.device_id AND r.user_id = u.user_id
      AND r.organization_id = u.organization_id
    WHERE u.organization_id = ? AND u.status = 'active' AND d.scope = 'full' AND d.revoked_at IS NULL
      AND (u.user_id = ? OR (? = 'shared' AND EXISTS
        (SELECT 1 FROM space_members m WHERE m.space_id = ? AND m.user_id = u.user_id)))
    ORDER BY u.user_id, d.device_id`).all(owner.organizationId, owner.userId, kind, spaceId);
  return rows.map(row => {
    const deviceId = String(row.device_id);
    const userId = String(row.user_id);
    const device = { deviceId, userId, deviceName: String(row.name) };
    const claim = {
      organizationId: owner.organizationId, userId, deviceId,
      signingKeyId: String(row.signing_key_id), signingGeneration: Number(row.signing_generation),
      recipientGeneration: Number(row.recipient_generation), recipientPublicKey: String(row.recipient_public_key),
    };
    const signing = row.signing_key_id === null ? null
      : confirmedRecipientSigningKey(db, { ...owner, userId, deviceId });
    const recipientKey = signing && validateRecipientKeyProof(claim, row.signature, {
      ...claim, signingKeyId: signing.signingKeyId ?? claim.signingKeyId,
      signingGeneration: 1, signingPublicKey: signing.publicKey,
    }) ? { claim, signingPublicKey: signing.publicKey, signature: String(row.signature) } : null;
    return { ...device, recipientKey };
  });
}

export function validateRecipientKeyProof(
  claim: VaultRecipientKeyClaim,
  signature: unknown,
  trusted: TrustedSigningBinding,
): boolean {
  if (claim.organizationId !== trusted.organizationId || claim.userId !== trusted.userId ||
      claim.deviceId !== trusted.deviceId || claim.signingKeyId !== trusted.signingKeyId ||
      claim.signingGeneration !== trusted.signingGeneration) return false;
  if (![claim.organizationId, claim.userId, claim.deviceId, claim.signingKeyId].every((id) => IDENTITY_UUID.test(id)) ||
      !Number.isSafeInteger(claim.signingGeneration) || claim.signingGeneration < 1 ||
      !Number.isSafeInteger(claim.recipientGeneration) || claim.recipientGeneration < 1) return false;

  const point = decode(claim.recipientPublicKey, 65);
  if (point?.[0] !== 4) return false;

  try {
    const message = Buffer.from(JSON.stringify([
      "key-vault/vault-recipient-key/v1", claim.organizationId, claim.userId, claim.deviceId,
      claim.signingKeyId, claim.signingGeneration, claim.recipientGeneration, claim.recipientPublicKey,
    ]), "utf8");
    if (!verifyDeviceSignature(message, trusted.signingPublicKey, signature)) return false;
    return ECDH.convertKey(point, "prime256v1", undefined, "base64url", "uncompressed") === claim.recipientPublicKey;
  } catch {
    return false;
  }
}
