import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";

test("content script submits or clicks only inside a human-confirmed submit step", async () => {
  const source = await readFile(new URL("./content.js", import.meta.url), "utf8");
  // Legacy raw form.submit() (which bypasses submit-event handlers) is still forbidden entirely.
  assert.doesNotMatch(source, /\.submit\s*\(/u);
  // requestSubmit/click/Enter exist now, but only within the submit branch that requires request.confirmed === true.
  const submitBranch = source.slice(source.indexOf('step.type === "submit"'), source.indexOf('} else if (step.type === "tab")'));
  assert.ok(submitBranch.length > 0, "the submit branch must exist");
  assert.match(submitBranch, /request\.confirmed !== true/u);
  assert.match(submitBranch, /requestSubmit\s*\(/u);
  assert.match(submitBranch, /KeyboardEvent/u);
  // No requestSubmit/click/KeyboardEvent may appear outside that confirmed submit branch.
  const outsideSubmit = source.replace(submitBranch, "");
  assert.doesNotMatch(outsideSubmit, /requestSubmit\s*\(/u);
  assert.doesNotMatch(outsideSubmit, /KeyboardEvent/u);
  assert.doesNotMatch(outsideSubmit, /\.click\s*\(/u);
});

test("content script accepts only numeric or Steam codes at the TOTP insertion boundary", async () => {
  const source = await readFile(new URL("./content.js", import.meta.url), "utf8");
  assert.match(source, /\^\(\?:\[0-9\]\{6,8\}\|\[23456789BCDFGHJKMNPQRTVWXY\]\{5\}\\?\)\$/u);
});

test("manifest grants required host access only to IPv4 loopback and the official Stripe input origin", async () => {
  const manifest = JSON.parse(await readFile(new URL("./manifest.json", import.meta.url), "utf8"));
  assert.deepEqual(manifest.host_permissions, ["http://127.0.0.1/*", "https://js.stripe.com/*"]);
  assert.equal(manifest.permissions.includes("activeTab"), true);
  assert.equal(manifest.permissions.includes("scripting"), true);
});

test("manifest exposes a Chromium-compatible Alt+Shift+K Auto-Type shortcut", async () => {
  const manifest = JSON.parse(await readFile(new URL("./manifest.json", import.meta.url), "utf8"));
  assert.equal(manifest.commands.autotype.suggested_key.default, "Alt+Shift+K");
  assert.equal(manifest.commands.autotype.description, "__MSG_commandAutoType__");
  for (const locale of ["ja", "en"]) {
    const messages = JSON.parse(await readFile(new URL(`./_locales/${locale}/messages.json`, import.meta.url), "utf8"));
    assert.equal(messages.commandAutoType.message.includes("Auto-Type"), true, locale);
  }
});

test("manifest public key pins the unpacked pilot extension id without shipping a private key", async () => {
  const manifest = JSON.parse(await readFile(new URL("./manifest.json", import.meta.url), "utf8"));
  const digest = createHash("sha256").update(Buffer.from(manifest.key, "base64")).digest().subarray(0, 16);
  const extensionId = [...digest].map((byte) => `${String.fromCharCode(97 + (byte >> 4))}${String.fromCharCode(97 + (byte & 15))}`).join("");
  assert.equal(extensionId, "ldpehloghmdpjckjofcmliembdjnhmkb");
  assert.equal(Object.hasOwn(manifest, "privateKey"), false);
});

test("manifest ships the four required PNG vault icons", async () => {
  const manifest = JSON.parse(await readFile(new URL("./manifest.json", import.meta.url), "utf8"));
  assert.deepEqual(manifest.icons, { "16": "icons/icon16.png", "32": "icons/icon32.png", "48": "icons/icon48.png", "128": "icons/icon128.png" });
  assert.deepEqual(manifest.action.default_icon, manifest.icons);
  for (const [size, path] of Object.entries(manifest.icons)) {
    const png = await readFile(new URL(path, import.meta.url));
    assert.equal(png.subarray(1, 4).toString("ascii"), "PNG");
    assert.equal(png.readUInt32BE(16), Number(size));
    assert.equal(png.readUInt32BE(20), Number(size));
    assert.equal(png[25], 6, `${path} must be RGBA`);
  }
});

test("background binds both manual and AI secret delivery to a captured document", async () => {
  const source = await readFile(new URL("./background.js", import.meta.url), "utf8");
  const sends = [...source.matchAll(/chrome\.tabs\.sendMessage\([\s\S]*?\);/gu)].map((match) => match[0]);
  const documentMessages = sends.filter((call) => !call.includes("KV_PASSWORD_CAPTURE_CONSENT"));
  assert.ok(documentMessages.length >= 9); // confirmed secret delivery, TOTP refresh, and recording messages
  assert.ok(documentMessages.every((call) => call.includes("documentId")));
});

test("password-capture failure notice is sent only to its originating document", async () => {
  const source = await readFile(new URL("./background.js", import.meta.url), "utf8");
  const start = source.indexOf("async function announceReadyPasswordCaptureFailureNotice");
  const end = source.indexOf("async function readPasswordCaptureFailureNoticeForSender", start);
  assert.ok(start >= 0 && end > start);
  const announce = source.slice(start, end);
  assert.match(announce, /chrome\.tabs\.sendMessage\(sender\.tab\.id,[\s\S]*?\{ documentId: sender\.documentId \}\)/u);
});

test("hotkey Auto-Type keeps LAN confirmation and declarative macro fallback fail-closed", async () => {
  const [background, content] = await Promise.all([
    readFile(new URL("./background.js", import.meta.url), "utf8"),
    readFile(new URL("./content.js", import.meta.url), "utf8"),
  ]);
  assert.match(background, /chrome\.commands\.onCommand/u);
  assert.match(background, /policy\.transport === "lan-http"/u);
  assert.match(background, /finalCapture\.documentId !== captured\.documentId/u);
  assert.match(background, /activeBeforeFill\?\.id !== tabId/u);
  assert.match(background, /observeExecutionDocument\(state\)/u);
  assert.match(background, /observed\.documentId !== state\.documentId \|\| observed\.url !== state\.url/u);
  assert.match(background, /matchingRules\.length !== 1/u);
  assert.match(background, /KV_AUTO_TYPE_MACRO_STEP/u);
  assert.match(content, /saved-declarative-macro/u);
  assert.match(content, /document\.visibilityState !== "visible"/u);
  assert.match(content, /FIELD_TYPE_MISMATCH/u);
  assert.match(content, /secretValuesIncluded: false/u);
});

test("LAN HTTP secret delivery requires an additional popup confirmation", async () => {
  const [background, popup] = await Promise.all([
    readFile(new URL("./background.js", import.meta.url), "utf8"),
    readFile(new URL("./popup.js", import.meta.url), "utf8"),
  ]);
  assert.match(background, /LAN_HTTP_CONFIRMATION_REQUIRED/u);
  assert.match(background, /request\.lanHttpConfirmed !== true/u);
  assert.match(background, /handle\.lanHttp && lanHttpConfirmed !== true/u);
  assert.match(popup, /このURLへ1回だけ入力/u);
  assert.match(popup, /single-label-dns/u);
});

test("the popup shows the Auto-Type key the browser really assigned", async () => {
  const popup = await readFile(new URL("./popup.html", import.meta.url), "utf8");
  const script = await readFile(new URL("./popup.js", import.meta.url), "utf8");
  assert.match(popup, /Auto-Type: <kbd id="autotype-key"><\/kbd>/u);
  assert.match(script, /chrome\.commands\.getAll\(\)/u);
});

test("concurrent popup polls serialize active-tab broker session binding", async () => {
  const background = await readFile(new URL("./background.js", import.meta.url), "utf8");
  assert.match(background, /let brokerBindingQueue = Promise\.resolve\(\)/u);
  assert.match(background, /brokerBindingQueue\.then\(async \(\) => \{[\s\S]*?await getLiveSession\(\)/u);
  assert.match(background, /brokerBindingQueue = operation\.then\(\(\) => undefined, \(\) => undefined\)/u);
});

test("approval commands are assigned to the extension page that owns them", async () => {
  const background = await readFile(new URL("./background.js", import.meta.url), "utf8");
  const popup = await readFile(new URL("./popup.js", import.meta.url), "utf8");
  const popupPolicy = background.match(/const popupOnlyMessages = new Set\(\[([\s\S]*?)\]\)/u);
  const optionsPolicy = background.match(/const optionsOnlyMessages = new Set\(\[([\s\S]*?)\]\)/u);
  assert.ok(popupPolicy && optionsPolicy);
  for (const name of [
    "KV_APP_PAIRING_PENDING", "KV_APP_PAIRING_APPROVE", "KV_APP_PAIRING_DENY",
    "KV_APP_HANDOFF_PENDING", "KV_APP_HANDOFF_CONTEXT", "KV_APP_HANDOFF_APPROVE", "KV_APP_HANDOFF_DENY",
    "KV_AI_PENDING", "KV_AI_APPROVAL_CONTEXT", "KV_AI_APPROVE", "KV_AI_DENY", "KV_AUTOTYPE_SUBMIT_CONFIRM",
    "KV_RECORD_START", "KV_RECORD_STOP", "KV_RECORD_SAVE", "KV_CANDIDATES",
  ]) assert.ok(popupPolicy[1].includes('"' + name + '"'), name);
  for (const name of ["KV_AI_PREPARE_SETTINGS_CHANGE", "KV_AI_SETTINGS_CHANGED"]) {
    assert.ok(optionsPolicy[1].includes('"' + name + '"'), name);
  }

  const listener = background.slice(background.indexOf("chrome.runtime.onMessage.addListener"));
  const dispatch = listener.slice(0, listener.indexOf("KV_TOTP_AFTER_FILL_STATUS"));
  assert.match(dispatch, /sender\.id !== chrome\.runtime\.id/u);
  assert.match(dispatch, /chrome\.runtime\.getURL\(page\)/u);
  assert.match(dispatch, /INVALID_REQUEST/u);
  assert.match(popup, /type: "KV_CANDIDATES", tabId: tab\.id/u);
  const candidates = listener.slice(listener.indexOf('type === "KV_CANDIDATES"'), listener.indexOf('type === "KV_USE_ONLY_FILL"'));
  assert.doesNotMatch(candidates, /request\.pageUrl/u);
  assert.match(candidates, /const pageUrl = captured\.url/u);
});
