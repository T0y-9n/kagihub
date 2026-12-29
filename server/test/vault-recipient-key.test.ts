import { createECDH, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { validateRecipientKeyProof } from "../src/vault-recipient-key.js";

function fixture() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const ecdh = createECDH("prime256v1");
  ecdh.generateKeys();
  const claim = {
    organizationId: randomUUID(), userId: randomUUID(), deviceId: randomUUID(), signingKeyId: randomUUID(),
    signingGeneration: 1, recipientGeneration: 1, recipientPublicKey: ecdh.getPublicKey("base64url"),
  };
  const signingPublicKey = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
  const authenticate = (value = claim, purpose = "key-vault/vault-recipient-key/v1") =>
    sign(null, Buffer.from(JSON.stringify([purpose, value.organizationId, value.userId, value.deviceId,
      value.signingKeyId, value.signingGeneration, value.recipientGeneration, value.recipientPublicKey]), "utf8"), privateKey).toString("base64url");
  const { organizationId, userId, deviceId, signingKeyId, signingGeneration } = claim;
  const trusted = { organizationId, userId, deviceId, signingKeyId, signingGeneration, signingPublicKey };
  return { claim, authenticate, trusted };
}

describe("vault recipient key proof", () => {
  it("accepts only a proof for the authenticated device and the selected signing key", () => {
    const { claim, authenticate, trusted } = fixture();
    const proof = authenticate();
    expect(validateRecipientKeyProof(claim, proof, trusted)).toBe(true);
    for (const mismatch of [
      { organizationId: randomUUID() }, { userId: randomUUID() }, { deviceId: randomUUID() },
      { signingKeyId: randomUUID() }, { signingGeneration: 2 },
    ]) {
      const changed = { ...claim, ...mismatch };
      expect(validateRecipientKeyProof(changed, authenticate(changed), trusted)).toBe(false);
    }
    expect(validateRecipientKeyProof({ ...claim, recipientGeneration: 2 }, proof, trusted)).toBe(false);
    expect(validateRecipientKeyProof(claim, proof, { ...trusted, signingPublicKey: fixture().trusted.signingPublicKey })).toBe(false);
  });

  it("rejects other signature purposes and a signed invalid point", () => {
    const { claim, authenticate, trusted } = fixture();
    const invalidPoint = Buffer.concat([Buffer.of(4), Buffer.alloc(64)]).toString("base64url");
    const invalid = { ...claim, recipientPublicKey: invalidPoint };
    expect(validateRecipientKeyProof(invalid, authenticate(invalid), trusted))
      .toBe(false);
    expect(validateRecipientKeyProof(claim, authenticate(claim, "key-vault/use-only-fill-key/v1"), trusted))
      .toBe(false);
  });
});
