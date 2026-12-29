import { createPublicKey, verify } from "node:crypto";
import { sha256Base64Url } from "./security.js";

type Change = [previous: number, current: number, hash: string];

export interface RotationSigner {
  deviceId: string;
  keyId: string;
  generation: number;
}

export interface RotationRecord {
  operationId: string;
  organizationId: string;
  signer: RotationSigner;
  management: Change | null;
  trust: null;
  spaces: Array<{
    spaceId: string;
    body: Change;
    deliveries: Array<[userId: string, deviceId: string, generation: number, hash: string]>;
    excludedDeviceIds: string[];
  }>;
}

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value && typeof value === "object") {
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(object[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

export function rotationDigest(value: unknown): string {
  return sha256Base64Url(canonicalJson(value));
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

type ApprovalSigner = RotationSigner & { ownerUserId: string; publicKey: string };
export function ownerRotationApprovalBytes(approval: {
  transferId: string; organizationId: string; from: ApprovalSigner; to: ApprovalSigner; rotationDigest: string;
}): Buffer {
  const fields = (signer: ApprovalSigner) =>
    [signer.ownerUserId, signer.deviceId, signer.keyId, signer.generation, signer.publicKey];
  return Buffer.from(JSON.stringify([
    "key-vault/owner-rotation-approval/v1", approval.organizationId, approval.transferId,
    fields(approval.from), fields(approval.to), approval.rotationDigest,
  ]));
}

export function rotationRecordBytes(record: RotationRecord): Buffer {
  const { operationId, organizationId, signer, management, trust, spaces } = record;
  const groups = [...spaces].sort((a, b) => compare(a.spaceId, b.spaceId)).map(space => [
    space.spaceId, space.body, [...space.deliveries].sort((a, b) => compare(a[1], b[1])),
    [...space.excludedDeviceIds].sort(),
  ]);
  return Buffer.from(JSON.stringify([
    "key-vault/vault-rotation-record/v1", operationId, organizationId,
    [signer.deviceId, signer.keyId, signer.generation], management, trust, groups,
  ]));
}

export function verifyRotationRecord(record: RotationRecord, signature: string, publicKey: string): boolean {
  return verifyRotationBytes(rotationRecordBytes(record), signature, publicKey);
}

export function verifyRotationBytes(bytes: Buffer, signature: string, publicKey: string): boolean {
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKey }, format: "jwk" });
    return verify(null, bytes, key, Buffer.from(signature, "base64url"));
  } catch {
    return false;
  }
}
