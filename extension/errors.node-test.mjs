import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { ERROR_MESSAGES, FALLBACK_MESSAGE, errorMessage } from "./errors.js";

// Files whose error codes can reach the popup. Message types (KV_*), HTTP verbs, crypto algorithm names and state names are not error codes.
const ISSUING_FILES = ["background.js", "background/handoff.js", "background/app-pairing.js", "content.js", "auto-type-session.js", "auto-type-record.js", "app-grant.js", "desktop-connection.js", "desktop-trust.js"];
// Result names in the audit log are state names, not failure codes shown to people.
// ABCDEFGHJKLMNPQRSTUVWXYZ is the upper-case letter set of the new-password generator, not a code.
const NOT_ERROR_CODES = new Set(["DONE", "POST", "HMAC", "ECDH", "ECDSA", "TRUSTED_CONTEXTS", "DELIVERED", "FAILED", "DENIED", "ABCDEFGHJKLMNPQRSTUVWXYZ"]);

async function issuedCodes() {
  const codes = new Set();
  for (const file of ISSUING_FILES) {
    const text = await readFile(new URL(`./${file}`, import.meta.url), "utf8");
    for (const match of text.matchAll(/"([A-Z][A-Z0-9_]{3,})"/gu)) {
      const code = match[1];
      if (code.startsWith("KV_") || NOT_ERROR_CODES.has(code)) continue;
      codes.add(code);
    }
  }
  return codes;
}

test("every code issued by the worker, the page script and the state machine has Japanese wording (and nothing else does)", async () => {
  const issued = [...await issuedCodes()].sort();
  const defined = Object.keys(ERROR_MESSAGES).sort();
  assert.deepEqual(issued, defined);
});

test("the 14 codes the popup previously left unmapped are now worded", () => {
  for (const code of ["URL_NOT_ALLOWED", "TAB_CHANGED", "NO_ACTIVE_TAB", "STAGE_LIMIT", "FORM_NOT_FOUND", "MACRO_FAILED", "SUBMIT_FAILED", "CAPTURE_FAILED",
    "NO_MATCHING_RULE", "SUPERSEDED", "AMBIGUOUS_FORM", "AMBIGUOUS_START_FIELD", "FIELD_TYPE_MISMATCH", "INVALID_VALUE", "SUBMIT_NOT_CONFIRMED", "SUBMIT_TARGET_AMBIGUOUS"]) {
    assert.equal(typeof ERROR_MESSAGES[code], "string", code);
    assert.notEqual(ERROR_MESSAGES[code], FALLBACK_MESSAGE, code);
  }
});

test("messages are non-empty Japanese sentences and unknown codes fall back", () => {
  for (const [code, message] of Object.entries(ERROR_MESSAGES)) {
    assert.ok(message.length > 0 && /[぀-ヿ一-鿿]/u.test(message), code);
  }
  assert.equal(errorMessage("NOT_A_CODE"), FALLBACK_MESSAGE);
  assert.equal(errorMessage("ECDH"), FALLBACK_MESSAGE);
  assert.equal(errorMessage(undefined), FALLBACK_MESSAGE);
  assert.equal(errorMessage("constructor"), FALLBACK_MESSAGE);
  assert.equal(errorMessage("LOCKED"), ERROR_MESSAGES.LOCKED);
});

test("popup.js routes its wording through errors.js instead of a private switch", async () => {
  const popup = await readFile(new URL("./popup.js", import.meta.url), "utf8");
  assert.match(popup, /from "\.\/errors\.js"/u);
  assert.doesNotMatch(popup, /if \(reason === "AUTO_TYPE_RULE_REQUIRED"\) return "/u);
});
