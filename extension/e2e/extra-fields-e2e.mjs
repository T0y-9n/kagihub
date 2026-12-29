// Real Chromium + the unpacked extension: Alt+Shift+K fills additional vault fields without a macro.
// (1) A bank login with ID, password and PIN (both secrets are password-type inputs).
// (2) A final-approval page asking for the 3rd and 8th digit of a 10-digit confirmation number: each box gets
//     one digit only.
// (3) The same approval page asking for an 11th digit: nothing is filled.
// (4) One password-type box asking for the 11th digit: the box is not mistaken for the password field.
// Every value is generated per run; no broker is needed (the session comes straight from a page message).
import assert from "node:assert/strict";
import { basename } from "node:path";
import { randomInt, randomUUID } from "node:crypto";
import { attach, evaluate, launchChromium, makeCheckpoint, openTarget, pressAutoTypeHotkey, retry, targets } from "./harness.mjs";

const ORIGIN = "https://shinkin-e2e.test";
const LOGIN_URL = `${ORIGIN}/login`;
const APPROVE_URL = `${ORIGIN}/transfer/approve`;
const OUT_OF_RANGE_URL = `${ORIGIN}/transfer/approve-11`;
const SINGLE_BOX_URL = `${ORIGIN}/transfer/approve-one`;
const checkpoint = makeCheckpoint("extra-fields-e2e");

const USERNAME = `owner-${randomUUID().slice(0, 8)}`;
const PASSWORD = randomUUID();
const PIN = String(randomInt(1000, 10000));
const CONFIRMATION = Array.from({ length: 10 }, () => String(randomInt(0, 10))).join("");

const loginHtml = `<!doctype html><html><body><form id="login">
<table><tr><th>ログインID</th><td><input id="username" name="loginId"></td></tr>
<tr><th>ログインパスワード</th><td><input id="password" type="password" name="loginPw"></td></tr>
<tr><th>暗証番号</th><td><input id="pin" type="password" name="pinNo" maxlength="4"></td></tr></table>
<button type="submit">ログイン</button></form>
<script>window.__submitCount=0;document.querySelector('form').addEventListener('submit',event=>{event.preventDefault();window.__submitCount+=1})</script></body></html>`;
const singleBoxHtml = `<!doctype html><html><body><form id="approve-one"><p>確認番号の11桁目を入力してください。</p>
<input id="digit" type="password" maxlength="1" size="2"><button type="submit">承認</button></form></body></html>`;
const approveHtml = (first, second) => `<!doctype html><html><body><form id="approve">
<p>振込の最終承認です。</p>
<div class="challenge"><p>確認番号の左から${first}番目と${second}番目の数字を入力してください。</p>
<input id="digit-a" type="password" maxlength="1" size="2"> <input id="digit-b" type="password" maxlength="1" size="2"></div>
<p><label>メモ <input id="memo" name="memo"></label></p>
<button type="submit">承認</button></form>
<script>window.__submitCount=0;document.querySelector('form').addEventListener('submit',event=>{event.preventDefault();window.__submitCount+=1})</script></body></html>`;

async function main() {
  const clients = [];
  let chromium;
  try {
    chromium = await launchChromium({ profilePrefix: "key-vault-extra-fields-e2e-", clients });
    const { debugPort, extensionId, worker, executable } = chromium;
    checkpoint("Chromium started with the unpacked extension");
    // The vault page that may hand a session to the extension is the configured app origin (here the fixture origin).
    await evaluate(worker, `chrome.storage.local.set({ keyVaultSettings: ${JSON.stringify({ appOrigin: ORIGIN, aiBrokerEnabled: false })} })`);

    const page = await attach(await openTarget(debugPort, "about:blank"), clients, ["Page", "Runtime"]);
    await page.send("Fetch.enable", { patterns: [{ urlPattern: `${ORIGIN}/*`, requestStage: "Request" }] });
    page.on("Fetch.requestPaused", (event) => {
      const url = event.request.url;
      const body = url.startsWith(SINGLE_BOX_URL) ? singleBoxHtml : url.startsWith(OUT_OF_RANGE_URL) ? approveHtml(3, 11) : url.startsWith(APPROVE_URL) ? approveHtml("３", 8) : loginHtml;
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
        id: "credential-shinkin", title: "信金", space: "personal", path: "個人 / 銀行 / 信金",
        username: USERNAME, password: PASSWORD, urls: [LOGIN_URL], idpOrigins: [], autoTypeRules: [],
        extraFields: [{ label: "PIN・暗証番号", value: PIN }, { label: "確認番号", value: CONFIRMATION }],
      }],
      expiresAt: Date.now() + 5 * 60_000,
    })}, resolve))`);
    assert.equal(session?.ok, true, `session was rejected: ${JSON.stringify(session)}`);
    checkpoint("Vault session with two additional fields reached the extension");

    // (1) ID + password + PIN with no Auto-Type rule.
    await pressAutoTypeHotkey(page, worker);
    const login = await retry(async () => {
      const state = await evaluate(page, `({username:document.querySelector("#username").value,password:document.querySelector("#password").value,pin:document.querySelector("#pin").value,submitCount:window.__submitCount})`);
      return state.pin !== "" && state.password !== "" ? state : null;
    }, "Alt+Shift+K did not fill the bank login");
    assert.deepEqual(login, { username: USERNAME, password: PASSWORD, pin: PIN, submitCount: 0 });
    checkpoint("Bank login: ID, password and 暗証番号 each went to their own input, nothing submitted");

    // (2) Final approval: 3rd and 8th digit (the 3rd written full-width).
    await page.send("Page.navigate", { url: APPROVE_URL });
    await retry(async () => (await evaluate(page, "location.href")) === APPROVE_URL, "Approval fixture did not load");
    await pressAutoTypeHotkey(page, worker);
    const approve = await retry(async () => {
      const state = await evaluate(page, `({a:document.querySelector("#digit-a").value,b:document.querySelector("#digit-b").value,memo:document.querySelector("#memo").value,submitCount:window.__submitCount})`);
      return state.a !== "" && state.b !== "" ? state : null;
    }, "Alt+Shift+K did not fill the digit challenge");
    assert.deepEqual(approve, { a: CONFIRMATION[2], b: CONFIRMATION[7], memo: "", submitCount: 0 });
    checkpoint("Digit challenge: box 1 got digit 3, box 2 got digit 8, the memo stayed empty");

    // (3) A position past the stored 10 digits is never guessed.
    await page.send("Page.navigate", { url: OUT_OF_RANGE_URL });
    await retry(async () => (await evaluate(page, "location.href")) === OUT_OF_RANGE_URL, "Out-of-range fixture did not load");
    await pressAutoTypeHotkey(page, worker);
    // Done = the chooser popup opened (or its notice is waiting) because nothing could be filled.
    await retry(async () => (await targets(debugPort)).some((target) => target.url.startsWith(`chrome-extension://${extensionId}/popup.html`)) ||
      (await evaluate(worker, `chrome.storage.session.get("autoTypeNotice").then((value) => value.autoTypeNotice ? 1 : 0)`)) === 1, "The extension did not report that it could not fill the page");
    const untouched = await evaluate(page, `({a:document.querySelector("#digit-a").value,b:document.querySelector("#digit-b").value})`);
    assert.deepEqual(untouched, { a: "", b: "" });
    checkpoint("11th digit asked: both boxes left empty and the chooser was opened instead");

    await page.send("Page.navigate", { url: SINGLE_BOX_URL });
    await retry(async () => (await evaluate(page, "location.href")) === SINGLE_BOX_URL, "Single-box fixture did not load");
    await evaluate(worker, `chrome.storage.session.remove("autoTypeNotice")`);
    for (const target of await targets(debugPort)) if (target.url.startsWith(`chrome-extension://${extensionId}/popup.html`)) await fetch(`http://127.0.0.1:${debugPort}/json/close/${target.id}`);
    await retry(async () => !(await targets(debugPort)).some((target) => target.url.startsWith(`chrome-extension://${extensionId}/popup.html`)), "The previous chooser popup did not close");
    await pressAutoTypeHotkey(page, worker);
    await retry(async () => (await targets(debugPort)).some((target) => target.url.startsWith(`chrome-extension://${extensionId}/popup.html`)) ||
      (await evaluate(worker, `chrome.storage.session.get("autoTypeNotice").then((value) => value.autoTypeNotice ? 1 : 0)`)) === 1, "The extension did not report the single-box page");
    // Give a wrong fill time to land before reading the box.
    await new Promise((resolve) => setTimeout(resolve, 1000));
    assert.equal(await evaluate(page, `document.querySelector("#digit").value`), "");
    checkpoint("A lone digit box asking for the 11th digit got neither a digit nor the password");

    process.stdout.write(`PASS ${basename(executable)} additional fields: login 暗証番号 + digit challenge + out-of-range refusal\n`);
  } finally {
    for (const client of clients) client.close();
    if (chromium) await chromium.shutdown().catch(() => undefined);
  }
}

await main();
