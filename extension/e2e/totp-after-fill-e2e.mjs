// Real Chromium + the unpacked extension: "TOTP after fill".
// (1) Alt+Shift+K fills a login whose vault item has a TOTP; nothing is submitted.
// (2) The next page of the same origin asks for a one-time code: Key Vault offers it, and only a real (CDP mouse)
//     click puts the current code into the box. The form is still not submitted.
// (3) A page of another origin with the same kind of box gets no offer.
// The clipboard is not exercised here: this browser writes the real system clipboard of the machine running the test.
// No broker is needed (the session comes straight from a page message, as in extra-fields-e2e.mjs).
import assert from "node:assert/strict";
import { basename } from "node:path";
import { randomUUID } from "node:crypto";
import { attach, evaluate, launchChromium, makeCheckpoint, openTarget, pressAutoTypeHotkey, retry } from "./harness.mjs";
import { generateTotpCode } from "../totp.js";

const ORIGIN = "https://bank-e2e.test";
const OTHER_ORIGIN = "https://other-e2e.test";
const LOGIN_URL = `${ORIGIN}/login`;
const VERIFY_URL = `${ORIGIN}/login/verify`;
const OTHER_VERIFY_URL = `${OTHER_ORIGIN}/verify`;
const HOST_ID = "key-vault-totp-after-fill";
const checkpoint = makeCheckpoint("totp-after-fill-e2e");

// RFC 6238 Appendix B public test seed ("12345678901234567890"), base32.
const rfc6238Seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const TOTP_URI = `otpauth://totp/Bank:owner?secret=${rfc6238Seed}&issuer=Bank&algorithm=SHA1&digits=6&period=30`;
const USERNAME = `owner-${randomUUID().slice(0, 8)}`;
const LOGIN_SECRET = randomUUID();

const submitCounter = `<script>window.__submitCount=0;document.querySelector('form').addEventListener('submit',event=>{event.preventDefault();window.__submitCount+=1})</script>`;
const loginHtml = `<!doctype html><html><body><form id="login">
<label>ID <input id="username" name="loginId" autocomplete="username"></label>
<label>パスワード <input id="password" type="password" name="loginPw" autocomplete="current-password"></label>
<button type="submit">ログイン</button></form>${submitCounter}</body></html>`;
const verifyHtml = `<!doctype html><html><body><form id="verify"><p>認証アプリに表示された確認コードを入力してください。</p>
<label>確認コード <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></label>
<button type="submit">確認</button></form>${submitCounter}</body></html>`;

async function offerButtonCenter(page) {
  const { root } = await page.send("DOM.getDocument", { depth: 1 });
  const { nodeId } = await page.send("DOM.querySelector", { nodeId: root.nodeId, selector: `#${HOST_ID}` });
  if (!nodeId) return null;
  const { node } = await page.send("DOM.describeNode", { nodeId, depth: -1, pierce: true });
  const stack = [...(node.shadowRoots ?? []), ...(node.children ?? [])];
  while (stack.length) {
    const current = stack.shift();
    if (current.nodeName === "BUTTON" && (current.attributes ?? []).join(" ").includes("data-role insert")) {
      const { model } = await page.send("DOM.getBoxModel", { backendNodeId: current.backendNodeId });
      const [x1, y1, , , x3, y3] = model.content;
      return { x: (x1 + x3) / 2, y: (y1 + y3) / 2 };
    }
    stack.push(...(current.shadowRoots ?? []), ...(current.children ?? []));
  }
  return null;
}

async function main() {
  const clients = [];
  let chromium;
  try {
    chromium = await launchChromium({ profilePrefix: "key-vault-totp-after-fill-e2e-", clients });
    const { debugPort, extensionId, worker, executable } = chromium;
    checkpoint("Chromium started with the unpacked extension");
    await evaluate(worker, `chrome.storage.local.set({ keyVaultSettings: ${JSON.stringify({ appOrigin: ORIGIN, aiBrokerEnabled: false })} })`);
    assert.deepEqual(await evaluate(worker, `chrome.storage.local.get("totpAfterFillSettings").then((value) => value.totpAfterFillSettings ?? null)`), null);
    checkpoint("Copying the code after a fill is not turned on in a fresh profile");

    const page = await attach(await openTarget(debugPort, "about:blank"), clients, ["Page", "Runtime", "DOM"]);
    await page.send("Fetch.enable", { patterns: [{ urlPattern: `${ORIGIN}/*`, requestStage: "Request" }, { urlPattern: `${OTHER_ORIGIN}/*`, requestStage: "Request" }] });
    page.on("Fetch.requestPaused", (event) => {
      const url = event.request.url;
      const body = url.startsWith(VERIFY_URL) || url.startsWith(OTHER_VERIFY_URL) ? verifyHtml : loginHtml;
      void page.send("Fetch.fulfillRequest", {
        requestId: event.requestId, responseCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "text/html; charset=utf-8" }],
        body: Buffer.from(body).toString("base64"),
      });
    });
    await page.send("Page.navigate", { url: LOGIN_URL });
    await retry(async () => (await evaluate(page, "location.href")) === LOGIN_URL, "Login fixture did not load");

    const session = await evaluate(page, `new Promise((resolve) => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_SYNC_SESSION",
      credentials: [{
        id: "credential-bank", title: "銀行", space: "personal", path: "個人 / 銀行",
        username: USERNAME, password: LOGIN_SECRET, urls: [LOGIN_URL], idpOrigins: [], autoTypeRules: [], totp: TOTP_URI,
      }],
      expiresAt: Date.now() + 5 * 60_000,
    })}, resolve))`);
    assert.equal(session?.ok, true, `session was rejected: ${JSON.stringify(session)}`);
    checkpoint("Vault session with a TOTP item reached the extension");

    // (1) Fill the login.
    await pressAutoTypeHotkey(page, worker);
    await retry(async () => (await evaluate(page, `document.querySelector("#password").value`)) !== "", "Alt+Shift+K did not fill the login");
    assert.equal(await evaluate(page, `document.querySelector("#username").value === ${JSON.stringify(USERNAME)} && window.__submitCount === 0`), true);
    const remembered = await evaluate(worker, `chrome.storage.session.get("totpAfterFill").then((value) => JSON.stringify(value.totpAfterFill ?? {}))`);
    assert.equal(remembered.includes(TOTP_URI), false);
    assert.equal(remembered.includes(LOGIN_SECRET), false);
    const records = Object.values(JSON.parse(remembered));
    assert.equal(records.length, 1);
    assert.deepEqual(Object.keys(records[0]).sort(), ["copied", "copyCode", "credentialId", "expiresAt", "origin"]);
    assert.equal(records[0].origin, ORIGIN);
    assert.equal(records[0].credentialId, "credential-bank");
    assert.equal(records[0].copyCode, false);
    checkpoint("Login filled, nothing submitted; the worker remembered only origin and item, no secret");

    // (2) The verification page of the same origin.
    await page.send("Page.navigate", { url: VERIFY_URL });
    await retry(async () => (await evaluate(page, "location.href")) === VERIFY_URL, "Verify fixture did not load");
    const center = await retry(() => offerButtonCenter(page), "KagiHub did not offer the code on the same origin");
    assert.equal(await evaluate(page, `document.querySelector("#code").value`), "");
    checkpoint("The same-origin verification page shows the offer and the box is still empty");
    // A click the page synthesises is not a person: nothing is inserted.
    await evaluate(page, `document.getElementById(${JSON.stringify(HOST_ID)}).dispatchEvent(new MouseEvent("click", { bubbles: true, composed: true }))`);
    await new Promise((resolve) => setTimeout(resolve, 500));
    assert.equal(await evaluate(page, `document.querySelector("#code").value`), "");
    for (const type of ["mousePressed", "mouseReleased"]) await page.send("Input.dispatchMouseEvent", { type, x: center.x, y: center.y, button: "left", clickCount: 1 });
    const inserted = await retry(async () => { const value = await evaluate(page, `document.querySelector("#code").value`); return value || null; }, "The code was not inserted after the click");
    const now = Date.now();
    const accepted = await Promise.all([now - 30_000, now].map(async (at) => (await generateTotpCode(TOTP_URI, at)).code));
    assert.ok(accepted.includes(inserted), "the inserted code is not the current TOTP of the item");
    assert.equal(await evaluate(page, "window.__submitCount"), 0);
    checkpoint("A real click inserted the current code; the form was not submitted");

    // (3) Another origin with the same box.
    await page.send("Page.navigate", { url: OTHER_VERIFY_URL });
    await retry(async () => (await evaluate(page, "location.href")) === OTHER_VERIFY_URL, "Other-origin fixture did not load");
    await new Promise((resolve) => setTimeout(resolve, 1500));
    assert.equal(await evaluate(page, `Boolean(document.getElementById(${JSON.stringify(HOST_ID)}))`), false);
    assert.equal(await evaluate(page, `document.querySelector("#code").value`), "");
    checkpoint("Another origin with a one-time-code box got no offer");

    process.stdout.write(`PASS ${basename(executable)} TOTP after fill: same-origin offer + human click insert + other-origin refusal\n`);
  } finally {
    for (const client of clients) client.close();
    if (chromium) await chromium.shutdown().catch(() => undefined);
  }
}

await main();
