// The rules both sides follow when the desktop hands its unlock to the extension: a signed answer that belongs
// to one request, and a six-digit number that both screens show. Real Web Crypto keys, no stand-ins.
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  createDesktopSigningKey, importDesktopSigningKey, pairingCode, pairingCommitment, randomToken, signDesktopAnswer, verifyDesktopAnswer,
} from "./desktop-trust.js";
import { generateFillKeyPair } from "./use-only.js";

async function request(step = "session") {
  const key = await generateFillKeyPair();
  return { type: "vault.session_request", step, challenge: randomToken(), device_fill_key_id: key.deviceFillKeyId, public_key_base64url: key.publicKeyBase64url };
}
async function desktop() {
  const stored = await createDesktopSigningKey();
  return { publicKey: stored.publicKey, privateKey: await importDesktopSigningKey(stored) };
}
const answer = (over = {}) => ({ schema_version: 1, request_id: crypto.randomUUID(), status: "consent_required", expires_at: Date.now() + 60_000, ...over });
const refused = /DESKTOP_ANSWER_UNTRUSTED/u;

test("an answer signed by the connected desktop for this request is accepted", async () => {
  const [asked, app] = [await request(), await desktop()];
  const signed = await signDesktopAnswer(asked, answer(), app);
  assert.equal((await verifyDesktopAnswer(asked, signed, app.publicKey)).status, "consent_required");
});

test("answers from another key, without a signature, for an earlier request, or past their time are refused", async () => {
  const [asked, app, other] = [await request(), await desktop(), await desktop()];
  const signed = await signDesktopAnswer(asked, answer(), app);
  await assert.rejects(verifyDesktopAnswer(asked, await signDesktopAnswer(asked, answer(), other), app.publicKey), refused);
  const { signature: _signature, ...unsigned } = signed;
  await assert.rejects(verifyDesktopAnswer(asked, unsigned, app.publicKey), refused);
  await assert.rejects(verifyDesktopAnswer({ ...asked, challenge: randomToken() }, signed, app.publicKey), refused);
  await assert.rejects(verifyDesktopAnswer(asked, signed, app.publicKey, signed.expires_at), refused);
});

test("changing any signed part breaks the signature", async () => {
  const [asked, app] = [await request(), await desktop()];
  const capsule = { ciphertext: "AAAA", nonce: "BBBB", sender_public_key: "CCCC" };
  const signed = await signDesktopAnswer(asked, answer({ status: "ok", capsule, app_nonce: randomToken() }), app);
  await verifyDesktopAnswer(asked, signed, app.publicKey);
  for (const changed of [
    { status: "pairing" }, { expires_at: signed.expires_at + 1 }, { app_nonce: randomToken() },
    { capsule: { ...capsule, ciphertext: "AAAB" } }, { capsule: { ...capsule, sender_public_key: "CCCD" } },
  ]) await assert.rejects(verifyDesktopAnswer(asked, { ...signed, ...changed }, app.publicKey), refused, JSON.stringify(changed));
  await assert.rejects(verifyDesktopAnswer({ ...asked, step: "pair_start" }, signed, app.publicKey), refused);
});

test("the number is six digits, equal for equal parts, and moves with each key and each random value", async () => {
  const [asked, app, other, otherRequest] = [await request(), await desktop(), await desktop(), await request()];
  const parts = { request: asked, appPublicKey: app.publicKey, extensionNonce: randomToken(), appNonce: randomToken() };
  const code = await pairingCode(parts);
  assert.match(code, /^\d{6}$/u);
  assert.equal(await pairingCode({ ...parts }), code);
  // One changed part can meet the same number once in a million, so the four numbers together must differ.
  const changed = await Promise.all([{ request: otherRequest }, { appPublicKey: other.publicKey }, { extensionNonce: randomToken() }, { appNonce: randomToken() }]
    .map((part) => pairingCode({ ...parts, ...part })));
  assert.ok(changed.filter((value) => value !== code).length >= 3, `${code} ${changed}`);
});

test("the sealed random value belongs to one extension key", async () => {
  const [asked, other, nonce] = [await request(), await request(), randomToken()];
  assert.equal(await pairingCommitment(asked, nonce), await pairingCommitment(asked, nonce));
  assert.notEqual(await pairingCommitment(asked, nonce), await pairingCommitment(other, nonce));
  assert.notEqual(await pairingCommitment(asked, nonce), await pairingCommitment(asked, randomToken()));
});
