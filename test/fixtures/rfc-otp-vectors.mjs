// RFC 6238 Appendix B / RFC 4226 Appendix D test vectors, shared by the PWA core (src/core/totp.test.ts)
// and the extension (extension/totp.node-test.mjs) so both implementations are pinned to one source of truth.

/** ASCII seeds from the RFCs (20 / 32 / 64 bytes). */
export const SEED_ASCII = Object.freeze({
  SHA1: "12345678901234567890",
  SHA256: "12345678901234567890123456789012",
  SHA512: "1234567890123456789012345678901234567890123456789012345678901234",
});

/** The same seeds in Base32 (what an otpauth:// URI carries). */
export const SEED_BASE32 = Object.freeze({
  SHA1: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
  SHA256: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA",
  SHA512: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA",
});

/** RFC 6238 Appendix B: 8 digits, period 30, T0 = 0. */
export const RFC6238 = Object.freeze([
  { seconds: 59, SHA1: "94287082", SHA256: "46119246", SHA512: "90693936" },
  { seconds: 1111111109, SHA1: "07081804", SHA256: "68084774", SHA512: "25091201" },
  { seconds: 1111111111, SHA1: "14050471", SHA256: "67062674", SHA512: "99943326" },
  { seconds: 1234567890, SHA1: "89005924", SHA256: "91819424", SHA512: "93441116" },
  { seconds: 2000000000, SHA1: "69279037", SHA256: "90698825", SHA512: "38618901" },
  { seconds: 20000000000, SHA1: "65353130", SHA256: "77737706", SHA512: "47863826" },
]);

/** RFC 4226 Appendix D: 6-digit HOTP for counters 0-9 with the SHA1 seed. */
export const RFC4226 = Object.freeze(["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]);

// KeePassXC tests/TestTotp.cpp Steam Guard vector (a published test key, KeePassXC 2bc4c186808a877226d3ec5bc1ed247d0dccc70e).
// Shared by src/core/totp.test.ts and extension/totp.node-test.mjs, like the RFC vectors above.
export const KEEPASSXC_STEAM = Object.freeze({ base32: "63BEDWCQZKTQWPESARIERL5DTTQFCJTK" });
