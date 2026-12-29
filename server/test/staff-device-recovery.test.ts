import { createECDH, createHash, generateKeyPairSync, sign } from "node:crypto";
import { expect, it } from "vitest";
import { recoveryApprovalBytes, recoveryDeviceKey } from "../../src/core/staffDeviceRecovery.js";
import { verifyStaffDeviceRecovery } from "../src/staff-device-recovery.js";

it("verifies a new staff device approval using the enrolled Owner key and a ten-minute limit", async () => {
  const owner = generateKeyPairSync("ed25519");
  const otherOwner = generateKeyPairSync("ed25519");
  const ownerPublicKey = owner.publicKey.export({ format: "jwk" }).x!;
  const devicePublicKey = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x!;
  const now = Date.UTC(2026, 11, 10);
  const expiresAt = now + 600_000;
  const transferKey = createECDH("prime256v1").generateKeys();
  const request = { organizationId: "organization", pairingId: "request", userId: "staff", devicePublicKey,
    transferPublicKey: transferKey.toString("base64url") };
  const { fingerprint } = await recoveryDeviceKey(devicePublicKey);
  const sharedSpace = { id: "shared", revision: 2 };
  const bytes = recoveryApprovalBytes({ ...request, devicePublicKeyFingerprint: fingerprint,
    transferPublicKeyFingerprint: createHash("sha256").update(transferKey).digest("hex"), expiresAt, sharedSpace });
  const approval = { expiresAt, signature: sign(null, bytes, owner.privateKey).toString("base64url"), sharedSpace };
  expect(verifyStaffDeviceRecovery(request, approval, ownerPublicKey, now)).toBe(true);
  expect(verifyStaffDeviceRecovery(request, { ...approval, sharedSpace: { ...sharedSpace, revision: 1 } }, ownerPublicKey, now)).toBe(false);
  expect(verifyStaffDeviceRecovery(request, approval, ownerPublicKey, now - 1)).toBe(false);
  expect(verifyStaffDeviceRecovery(request, approval, ownerPublicKey, expiresAt)).toBe(false);
  expect(verifyStaffDeviceRecovery({ ...request, pairingId: "other-request" }, approval, ownerPublicKey, now)).toBe(false);
  expect(verifyStaffDeviceRecovery({ ...request,
    transferPublicKey: createECDH("prime256v1").generateKeys().toString("base64url"),
  }, approval, ownerPublicKey, now)).toBe(false);
  expect(verifyStaffDeviceRecovery(request, approval, otherOwner.publicKey.export({ format: "jwk" }).x!, now)).toBe(false);
});
