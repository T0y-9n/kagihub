// The page side of "TOTP after fill": which inputs are one-time-code boxes, and the hard limits of the script
// (never submits or clicks, inserts only a numeric or Steam code, runs only in the top frame).
import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { runInNewContext } from "node:vm";

const source = await readFile(new URL("./totp-after-fill-content.js", import.meta.url), "utf8");
const context = {};
runInNewContext(source, context);
const { isOneTimeCodeField, isInsertableCode } = context.KeyVaultTotpAfterFillContent;

// A field as the content script describes it: attribute text only, never the value.
const field = (overrides = {}) => ({
  tag: "input", type: "text", autocomplete: "", name: "", id: "", ariaLabel: "", placeholder: "", labelText: "",
  inputMode: "", maxLength: -1, visible: true, disabled: false, readOnly: false, ...overrides,
});

test("autocomplete=one-time-code is a one-time-code box", () => {
  assert.equal(isOneTimeCodeField(field({ autocomplete: "one-time-code" })), true);
  assert.equal(isOneTimeCodeField(field({ autocomplete: "section-login one-time-code" })), true);
});

test("names and labels that say otp, 2fa, mfa, totp or verification code are one-time-code boxes", () => {
  for (const overrides of [
    { name: "otp" }, { id: "totp_code" }, { name: "twoFactorCode" }, { ariaLabel: "2FA code" }, { name: "mfa" },
    { placeholder: "Verification code" }, { labelText: "Authentication code" }, { labelText: "確認コード" },
    { labelText: "認証コード（6桁）" }, { labelText: "ワンタイムパスワード" }, { type: "tel", name: "code", maxLength: 6 },
    { name: "code", inputMode: "numeric" },
  ]) assert.equal(isOneTimeCodeField(field(overrides)), true, JSON.stringify(overrides));
});

test("postal, promo, coupon and country codes are not one-time-code boxes", () => {
  for (const overrides of [
    { name: "postal_code", maxLength: 7 }, { name: "zipcode", inputMode: "numeric" }, { labelText: "Promo code" },
    { name: "coupon_code", maxLength: 8 }, { name: "country_code", maxLength: 3 }, { labelText: "郵便番号" },
    { name: "invite_code", inputMode: "numeric" }, { name: "code" },
  ]) assert.equal(isOneTimeCodeField(field(overrides)), false, JSON.stringify(overrides));
});

test("login, hidden, disabled and read-only inputs are never picked", () => {
  assert.equal(isOneTimeCodeField(field({ type: "password", autocomplete: "current-password", name: "password" })), false);
  assert.equal(isOneTimeCodeField(field({ type: "email", name: "otp" })), false);
  assert.equal(isOneTimeCodeField(field({ type: "hidden", autocomplete: "one-time-code" })), false);
  assert.equal(isOneTimeCodeField(field({ autocomplete: "one-time-code", visible: false })), false);
  assert.equal(isOneTimeCodeField(field({ autocomplete: "one-time-code", disabled: true })), false);
  assert.equal(isOneTimeCodeField(field({ autocomplete: "one-time-code", readOnly: true })), false);
  assert.equal(isOneTimeCodeField(field({ tag: "textarea", name: "otp" })), false);
});

test("a one-digit box of a split code is not picked, so six digits never land in it", () => {
  assert.equal(isOneTimeCodeField(field({ autocomplete: "one-time-code", maxLength: 1 })), false);
  assert.equal(isOneTimeCodeField(field({ name: "otp-1", maxLength: 1 })), false);
  assert.equal(isOneTimeCodeField(field({ autocomplete: "one-time-code", maxLength: 6 })), true);
});

test("a word that merely contains the letters otp or mfa is not a one-time-code box", () => {
  assert.equal(isOneTimeCodeField(field({ name: "footprint" })), false);
  assert.equal(isOneTimeCodeField(field({ name: "comfa_note" })), false);
});

test("only a six-to-eight digit or five-letter Steam code is inserted", () => {
  for (const code of ["287082", "94287082", "2BCDF"]) assert.equal(isInsertableCode(code), true, code);
  for (const code of ["", "12345", "123456789", "abc123", "28708 2", null]) assert.equal(isInsertableCode(code), false, String(code));
});

test("the page script never submits, clicks or presses keys and starts only in the top frame", () => {
  assert.doesNotMatch(source, /\.submit\s*\(/u);
  assert.doesNotMatch(source, /requestSubmit/u);
  assert.doesNotMatch(source, /\.click\s*\(/u);
  assert.doesNotMatch(source, /KeyboardEvent/u);
  assert.match(source, /window\.top === globalThis\.window/u);
  // The insert button reacts only to the person's own click.
  assert.match(source, /event\.isTrusted/u);
});

test("the manifest runs the page script on HTTPS top documents only", async () => {
  const manifest = JSON.parse(await readFile(new URL("./manifest.json", import.meta.url), "utf8"));
  const entry = manifest.content_scripts.find((script) => script.js.includes("totp-after-fill-content.js"));
  assert.ok(entry, "the content script must be declared");
  assert.deepEqual(entry.matches, ["https://*/*"]);
  assert.notEqual(entry.all_frames, true);
  assert.notEqual(entry.world, "MAIN");
});
