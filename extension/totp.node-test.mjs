import test from "node:test";
import assert from "node:assert/strict";
import { base32Decode, generateTotpCode, hotp, isValidOtpAuthUri, parseOtpAuthUri } from "./totp.js";

import { KEEPASSXC_STEAM, RFC4226, RFC6238, SEED_ASCII, SEED_BASE32 } from "../test/fixtures/rfc-otp-vectors.mjs";

const encoder = new TextEncoder();
const SEED_SHA1 = encoder.encode(SEED_ASCII.SHA1);
const SEED_SHA256 = encoder.encode(SEED_ASCII.SHA256);
const SEED_SHA512 = encoder.encode(SEED_ASCII.SHA512);
const B32_SHA1 = SEED_BASE32.SHA1;
const B32_SHA256 = SEED_BASE32.SHA256;
const B32_SHA512 = SEED_BASE32.SHA512;
const PUBLIC_STEAM_URI = `otpauth://totp/Steam:test?secret=${KEEPASSXC_STEAM.base32}&issuer=Steam&algorithm=SHA1&digits=5&period=30&encoder=steam`;

test("Base32 decoding of the RFC seeds is exact", () => {
  assert.deepEqual(base32Decode(B32_SHA1), SEED_SHA1);
  assert.deepEqual(base32Decode(B32_SHA256), SEED_SHA256);
  assert.deepEqual(base32Decode(B32_SHA512), SEED_SHA512);
});

test("extension TOTP matches RFC 6238 Appendix B for SHA1, SHA256, and SHA512", async () => {
  for (const { seconds, SHA1: sha1, SHA256: sha256, SHA512: sha512 } of RFC6238) {
    const now = seconds * 1000;
    assert.equal((await generateTotpCode(`otpauth://totp/x?secret=${B32_SHA1}&digits=8`, now)).code, sha1, `SHA1 T=${seconds}`);
    assert.equal((await generateTotpCode(`otpauth://totp/x?secret=${B32_SHA256}&digits=8&algorithm=SHA256`, now)).code, sha256, `SHA256 T=${seconds}`);
    assert.equal((await generateTotpCode(`otpauth://totp/x?secret=${B32_SHA512}&digits=8&algorithm=SHA512`, now)).code, sha512, `SHA512 T=${seconds}`);
  }
});

test("extension HOTP matches RFC 4226 Appendix D six-digit values", async () => {
  for (let counter = 0; counter < RFC4226.length; counter += 1) assert.equal(await hotp(SEED_SHA1, counter, "SHA1", 6), RFC4226[counter]);
  const result = await generateTotpCode(`otpauth://totp/x?secret=${B32_SHA1}`, 59_000);
  assert.deepEqual(result, { code: "287082", remainingSeconds: 1, period: 30 });
});

test("extension TOTP makes seven-digit codes from the RFC 6238 Appendix B values", async () => {
  for (const vector of RFC6238) {
    for (const algorithm of ["SHA1", "SHA256", "SHA512"]) {
      const rfc6238Seed = SEED_BASE32[algorithm];
      const result = await generateTotpCode(`otpauth://totp/x?secret=${rfc6238Seed}&digits=7&algorithm=${algorithm}`, vector.seconds * 1000);
      assert.equal(result.code, vector[algorithm].slice(-7), `${algorithm} T=${vector.seconds}`);
    }
  }
});

test("extension accepts only TOTP URIs with safe parameters", () => {
  assert.equal(parseOtpAuthUri(`otpauth://totp/Issuer:me?secret=${B32_SHA1}&period=60&digits=8&algorithm=sha-512`).period, 60);
  for (const bad of [
    `otpauth://hotp/x?secret=${B32_SHA1}`, `https://x/?secret=${B32_SHA1}`, "otpauth://totp/x", `otpauth://totp/x?secret=${B32_SHA1}&digits=9`,
    `otpauth://totp/x?secret=${B32_SHA1}&period=5`, `otpauth://totp/x?secret=${B32_SHA1}&algorithm=MD5`,
    `otpauth://totp/x?secret=${B32_SHA1}&encoder=unknown`, `otpauth://totp/x?secret=${B32_SHA1}&encoder=steam&algorithm=SHA256`,
    `otpauth://totp/x?secret=${B32_SHA1}&encoder=steam&period=60`, `otpauth://totp/x?secret=${B32_SHA1}&encoder=steam&digits=6`,
    "otpauth://totp/x?secret=GEZD", "",
  ]) assert.equal(isValidOtpAuthUri(bad), false, bad);
  assert.equal(isValidOtpAuthUri(`otpauth://totp/x?secret=${B32_SHA1}`), true);
});

test("extension matches the public KeePassXC Steam Guard values", async () => {
  assert.equal(parseOtpAuthUri(PUBLIC_STEAM_URI).encoder, "steam");
  assert.equal((await generateTotpCode(PUBLIC_STEAM_URI, 1_511_200_518_000)).code, "FR8RV");
  assert.equal((await generateTotpCode(PUBLIC_STEAM_URI, 1_511_200_714_000)).code, "9P3VP");
});
