import { createHash } from "node:crypto";
import { verifyRotationBytes } from "./vault-rotation-proof.js";

export interface StaffDeviceRecoveryRequest {
  organizationId: string;
  pairingId: string;
  userId: string;
  devicePublicKey: string;
  transferPublicKey: string;
}

export interface StaffDeviceRecoveryProof {
  expiresAt: number;
  signature: string;
  sharedSpace?: { id: string; revision: number };
}

export function verifyStaffDeviceRecovery(request: StaffDeviceRecoveryRequest, approval: StaffDeviceRecoveryProof,
  ownerPublicKey: string, now: number): boolean {
  if (!Number.isSafeInteger(approval.expiresAt) || approval.expiresAt <= now || approval.expiresAt - now > 600_000) {
    return false;
  }
  const deviceKey = Buffer.from(request.devicePublicKey, "base64url");
  const transferKey = Buffer.from(request.transferPublicKey, "base64url");
  if (deviceKey.length !== 32 || deviceKey.toString("base64url") !== request.devicePublicKey ||
      transferKey.length !== 65 || transferKey[0] !== 4 || transferKey.toString("base64url") !== request.transferPublicKey) {
    return false;
  }
  const bytes = Buffer.from(JSON.stringify([
    "key-vault/staff-device-recovery/v1", request.organizationId, request.pairingId, request.userId,
    createHash("sha256").update(deviceKey).digest("hex"),
    createHash("sha256").update(transferKey).digest("hex"), approval.expiresAt,
    ...(approval.sharedSpace ? [[approval.sharedSpace.id, approval.sharedSpace.revision]] : []),
  ]), "utf8");
  return verifyRotationBytes(bytes, approval.signature, ownerPublicKey);
}
