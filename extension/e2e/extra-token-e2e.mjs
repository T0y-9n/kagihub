// Real Chromium + the unpacked extension: an Auto-Type rule with {S:label} (KeePass {S:Field}) types one
// additional field.
// (1) "{USERNAME}{TAB}{PASSWORD}{TAB}{S:お客様番号}": the third box's heading does not name the field, so only
//     the rule can fill it.
// (2) A rule naming a field the session does not carry: that box stays empty and the person is told why.
// Every value is generated per run; no broker is needed.
import assert from "node:assert/strict";
import { basename } from "node:path";
import { randomUUID } from "node:crypto";
import { attach, evaluate, launchChromium, makeCheckpoint, openTarget, pressAutoTypeHotkey, retry, targets } from "./harness.mjs";

// Two origins, so each page has exactly one candidate login (one origin with two logins opens the chooser instead).
const CONTRACT_ORIGIN = "https://token-e2e.test";
const MISSING_ORIGIN = "https://token-missing-e2e.test";
const CONTRACT_URL = `${CONTRACT_ORIGIN}/contract/login`;
const MISSING_URL = `${MISSING_ORIGIN}/other/login`;
const checkpoint = makeCheckpoint("extra-token-e2e");

const USERNAME = `owner-${randomUUID().slice(0, 8)}`;
const PASSWORD = randomUUID();
const CUSTOMER = `C-${randomUUID().slice(0, 12)}`;

const loginHtml = `<!doctype html><html><body><form id="login">
<p><label>ログインID <input id="username" name="uid"></label></p>
<p><label>パスワード <input id="password" type="password" name="pw"></label></p>
<p><label>ご契約者コード <input id="code" name="code"></label></p>
<button type="submit">ログイン</button></form>
<script>window.__submitCount=0;document.querySelector('form').addEventListener('submit',event=>{event.preventDefault();window.__submitCount+=1})</script></body></html>`;

const rule = (id, url, sequence) => ({ id, urlRuleId: `${id}-url`, sequence, enabled: true, scopeUrl: url, scopeMode: "exact" });
const pageState = `({username:document.querySelector("#username").value,password:document.querySelector("#password").value,code:document.querySelector("#code").value,submitCount:window.__submitCount})`;

async function main() {
  const clients = [];
  let chromium;
  try {
    chromium = await launchChromium({ profilePrefix: "key-vault-extra-token-e2e-", clients });
    const { debugPort, extensionId, worker, executable } = chromium;
    checkpoint("Chromium started with the unpacked extension");
    // The worker target can be attached a moment before its extension globals exist; wait for them, then configure.
    await retry(async () => (await evaluate(worker, `typeof chrome !== "undefined" && typeof chrome.storage?.local?.set === "function"`)) === true, "Extension worker globals were not ready");
    await evaluate(worker, `chrome.storage.local.set({ keyVaultSettings: ${JSON.stringify({ appOrigin: CONTRACT_ORIGIN, aiBrokerEnabled: false })} })`);

    const page = await attach(await openTarget(debugPort, "about:blank"), clients, ["Page", "Runtime"]);
    await page.send("Fetch.enable", { patterns: [{ urlPattern: `${CONTRACT_ORIGIN}/*`, requestStage: "Request" }, { urlPattern: `${MISSING_ORIGIN}/*`, requestStage: "Request" }] });
    page.on("Fetch.requestPaused", (event) => void page.send("Fetch.fulfillRequest", {
      requestId: event.requestId, responseCode: 200,
      responseHeaders: [{ name: "Content-Type", value: "text/html; charset=utf-8" }],
      body: Buffer.from(loginHtml).toString("base64"),
    }));
    await page.send("Page.navigate", { url: CONTRACT_URL });
    await retry(async () => (await evaluate(page, "location.href")) === CONTRACT_URL, "Contract fixture did not load");
    await retry(async () => (await evaluate(page, `typeof chrome !== "undefined" && typeof chrome.runtime?.sendMessage === "function"`)) === true, "chrome.runtime was not ready on the fixture");

    const session = await evaluate(page, `new Promise((resolve) => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_SYNC_SESSION",
      credentials: [{
        id: "credential-contract", title: "契約サイト", space: "personal", path: "個人 / 契約",
        username: USERNAME, password: PASSWORD, urls: [CONTRACT_URL], idpOrigins: [],
        autoTypeRules: [rule("macro-contract", CONTRACT_URL, "{USERNAME}{TAB}{PASSWORD}{TAB}{S:お客様番号}")],
        extraFields: [{ label: "お客様番号", value: CUSTOMER }],
      }, {
        id: "credential-missing", title: "別サイト", space: "personal", path: "個人 / 別",
        username: USERNAME, password: PASSWORD, urls: [MISSING_URL], idpOrigins: [],
        autoTypeRules: [rule("macro-missing", MISSING_URL, "{USERNAME}{TAB}{PASSWORD}{TAB}{S:お客様番号}")],
      }],
      expiresAt: Date.now() + 5 * 60_000,
    })}, resolve))`);
    assert.equal(session?.ok, true, `session was rejected: ${JSON.stringify(session)}`);
    checkpoint("Vault session with an {S:お客様番号} rule reached the extension");

    // (1) The rule decides: ID, TAB, password, TAB, customer number. As a person does, the ID box is clicked
    // first
    // (with two plain text boxes the start field is otherwise ambiguous and the rule refuses to guess).
    await evaluate(page, `document.querySelector("#username").focus()`);
    await pressAutoTypeHotkey(page, worker);
    const filled = await retry(async () => {
      const state = await evaluate(page, pageState);
      return state.code !== "" ? state : null;
    }, "Alt+Shift+K did not type {S:お客様番号} into the third box");
    assert.deepEqual(filled, { username: USERNAME, password: PASSWORD, code: CUSTOMER, submitCount: 0 });
    checkpoint("{S:お客様番号} went into the third box after ID and password, nothing submitted");

    // (2) The rule names a field the session does not carry: nothing at all is typed (not even the ID) and the reason is shown.
    await page.send("Page.navigate", { url: MISSING_URL });
    await retry(async () => (await evaluate(page, "location.href")) === MISSING_URL, "Second fixture did not load");
    await evaluate(page, `document.querySelector("#username").focus()`);
    await pressAutoTypeHotkey(page, worker);
    const popupPrefix = `chrome-extension://${extensionId}/popup.html`;
    const reported = await retry(async () => {
      const popup = (await targets(debugPort)).find((target) => target.url.startsWith(popupPrefix));
      if (popup) {
        const client = await attach(popup, clients, ["Runtime"]);
        const text = await evaluate(client, "document.body.innerText");
        return /サイトへ入力する/u.test(text) ? `popup:${text.length}` : null;
      }
      const notice = await evaluate(worker, `chrome.storage.session.get("autoTypeNotice").then((value) => value.autoTypeNotice?.reason ?? "")`);
      return notice === "EXTRA_FIELD_NOT_FOUND" ? "notice" : null;
    }, "The extension did not report the missing field");
    assert.deepEqual(await evaluate(page, pageState), { username: "", password: "", code: "", submitCount: 0 });
    checkpoint(`A rule naming a field the session does not carry typed nothing and reported it (${reported.split(":")[0]})`);

    process.stdout.write(`PASS ${basename(executable)} Auto-Type {S:label}: typed in rule order, missing field refused\n`);
  } finally {
    for (const client of clients) client.close();
    if (chromium) await chromium.shutdown().catch(() => undefined);
  }
}

await main();
