// "TOTP after fill" memory in the worker: remember only "this credential was filled on this origin in this tab",
// for three minutes, over HTTPS top documents only. The code itself is never stored.
import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { extensionRuntimeFiles } from "../scripts/desktop/extension-runtime.mjs";
import {
  TOTP_AFTER_FILL_CLEAR_MS,
  TOTP_AFTER_FILL_DEFAULT_SETTINGS,
  TOTP_AFTER_FILL_STORE,
  TOTP_AFTER_FILL_TTL_MS,
  forgetTotpAfterFill,
  markTotpAfterFillCopied,
  normalizeTotpAfterFillSettings,
  pendingTotpAfterFill,
  pruneTotpAfterFill,
  rememberTotpAfterFill,
} from "./totp-after-fill.js";

const LOGIN = "https://bank-e2e.test/login";
const VERIFY = "https://bank-e2e.test/verify?step=2";
const NOW = 1_800_000_000_000;

test("remembers only the tab, origin, credential id and an expiry, never a value", () => {
  const state = rememberTotpAfterFill({}, { tabId: 7, url: LOGIN, credentialId: "credential-bank", copyCode: false }, NOW);
  assert.deepEqual(Object.keys(state), ["7"]);
  assert.deepEqual(Object.keys(state[7]).sort(), ["copied", "copyCode", "credentialId", "expiresAt", "origin"]);
  assert.equal(state[7].origin, "https://bank-e2e.test");
  assert.equal(state[7].credentialId, "credential-bank");
  assert.equal(state[7].expiresAt, NOW + TOTP_AFTER_FILL_TTL_MS);
  assert.equal(TOTP_AFTER_FILL_TTL_MS, 3 * 60_000);
  assert.equal(typeof TOTP_AFTER_FILL_STORE, "string");
});

test("the same origin after a navigation sees the remembered fill in the top frame", () => {
  const state = rememberTotpAfterFill({}, { tabId: 7, url: LOGIN, credentialId: "credential-bank", copyCode: false }, NOW);
  const found = pendingTotpAfterFill(state, { tabId: 7, url: VERIFY, frameId: 0 }, NOW + 60_000);
  assert.equal(found?.credentialId, "credential-bank");
});

test("the remembered fill expires after three minutes", () => {
  const state = rememberTotpAfterFill({}, { tabId: 7, url: LOGIN, credentialId: "credential-bank", copyCode: false }, NOW);
  assert.ok(pendingTotpAfterFill(state, { tabId: 7, url: VERIFY, frameId: 0 }, NOW + TOTP_AFTER_FILL_TTL_MS - 1));
  assert.equal(pendingTotpAfterFill(state, { tabId: 7, url: VERIFY, frameId: 0 }, NOW + TOTP_AFTER_FILL_TTL_MS), null);
  assert.deepEqual(pruneTotpAfterFill(state, NOW + TOTP_AFTER_FILL_TTL_MS), {});
});

test("another origin, another tab, an HTTP page or a child frame never sees it", () => {
  const state = rememberTotpAfterFill({}, { tabId: 7, url: LOGIN, credentialId: "credential-bank", copyCode: false }, NOW);
  assert.equal(pendingTotpAfterFill(state, { tabId: 7, url: "https://bank-e2e.test.evil.test/verify", frameId: 0 }, NOW), null);
  assert.equal(pendingTotpAfterFill(state, { tabId: 7, url: "https://other-e2e.test/verify", frameId: 0 }, NOW), null);
  assert.equal(pendingTotpAfterFill(state, { tabId: 8, url: VERIFY, frameId: 0 }, NOW), null);
  assert.equal(pendingTotpAfterFill(state, { tabId: 7, url: "http://bank-e2e.test/verify", frameId: 0 }, NOW), null);
  assert.equal(pendingTotpAfterFill(state, { tabId: 7, url: VERIFY, frameId: 3 }, NOW), null);
});

test("a fill on an HTTP or LAN page is not remembered", () => {
  assert.deepEqual(rememberTotpAfterFill({}, { tabId: 7, url: "http://192.168.1.10/login", credentialId: "credential-router", copyCode: true }, NOW), {});
  assert.deepEqual(rememberTotpAfterFill({}, { tabId: 7, url: "not a url", credentialId: "credential-bank", copyCode: true }, NOW), {});
});

test("forgetting a tab removes only that tab", () => {
  let state = rememberTotpAfterFill({}, { tabId: 7, url: LOGIN, credentialId: "credential-bank", copyCode: false }, NOW);
  state = rememberTotpAfterFill(state, { tabId: 9, url: "https://other-e2e.test/login", credentialId: "credential-other", copyCode: false }, NOW);
  assert.deepEqual(Object.keys(forgetTotpAfterFill(state, 7)), ["9"]);
});

test("copying is marked once with a clear deadline thirty seconds later", () => {
  const state = rememberTotpAfterFill({}, { tabId: 7, url: LOGIN, credentialId: "credential-bank", copyCode: true }, NOW);
  assert.equal(state[7].copyCode, true);
  assert.equal(state[7].copied, false);
  const copied = markTotpAfterFillCopied(state, 7, NOW + 1000);
  assert.equal(copied[7].copied, true);
  assert.equal(copied[7].clearAt, NOW + 1000 + TOTP_AFTER_FILL_CLEAR_MS);
  assert.equal(TOTP_AFTER_FILL_CLEAR_MS, 30_000);
});

test("copying the code is off unless the person turned it on", () => {
  assert.deepEqual(TOTP_AFTER_FILL_DEFAULT_SETTINGS, { copyCode: false });
  assert.deepEqual(normalizeTotpAfterFillSettings(undefined), { copyCode: false });
  assert.deepEqual(normalizeTotpAfterFillSettings({ copyCode: "yes" }), { copyCode: false });
  assert.deepEqual(normalizeTotpAfterFillSettings({ copyCode: 1 }), { copyCode: false });
  assert.deepEqual(normalizeTotpAfterFillSettings({ copyCode: true }), { copyCode: true });
});

test("the options page starts with the copy box unchecked", async () => {
  const [html, script] = await Promise.all([
    readFile(new URL("./options.html", import.meta.url), "utf8"),
    readFile(new URL("./options.js", import.meta.url), "utf8"),
  ]);
  const box = html.match(/<input id="totp-after-fill-copy"[^>]*>/u)?.[0];
  assert.ok(box, "the options page must have the copy checkbox");
  assert.doesNotMatch(box, /\bchecked\b/u);
  assert.match(script, /normalizeTotpAfterFillSettings/u);
});

test("the worker remembers fills only over HTTPS, answers only the top frame and uses session storage", async () => {
  const source = await readFile(new URL("./background.js", import.meta.url), "utf8");
  assert.match(source, /from "\.\/totp-after-fill\.js"/u);
  assert.match(source, /chrome\.storage\.session\.(?:get|set)\(\{?\s*\[?TOTP_AFTER_FILL_STORE/u);
  const handler = source.slice(source.indexOf("async function totpAfterFillForSender"), source.indexOf("// ---- end TOTP after fill ----"));
  assert.ok(handler.length > 0, "the sender check must exist");
  assert.match(handler, /sender\.frameId !== 0/u);
  assert.match(handler, /credential\.totp/u);
  // The page is told only through its own document.
  assert.match(source, /type: "KV_TOTP_AFTER_FILL_READY" \}, \{ documentId/u);
});

test("the packages ship both new extension files", () => {
  const files = extensionRuntimeFiles(fileURLToPath(new URL(".", import.meta.url)));
  assert.ok(files.includes("totp-after-fill.js"));
  assert.ok(files.includes("totp-after-fill-content.js"));
});
