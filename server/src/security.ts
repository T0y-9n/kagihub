import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

export function tokenHash(token: string): Buffer {
  return createHash("sha256").update(token, "utf8").digest();
}

export function safeHashEqual(actualHash: Buffer, storedHash: Uint8Array): boolean {
  const stored = Buffer.from(storedHash);
  if (stored.length !== actualHash.length) {
    const dummy = Buffer.alloc(actualHash.length);
    timingSafeEqual(actualHash, dummy);
    return false;
  }
  return timingSafeEqual(actualHash, stored);
}

export function createSecret(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

export function sha256Base64Url(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("base64url");
}
