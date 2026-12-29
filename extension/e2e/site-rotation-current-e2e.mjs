// Real Chromium + the product extension scripts: on a site's change-password form,
// the vault's current password goes into the "current password" box (autocomplete=current-password)
// together with the new one, as 1Password does.
// (1) Empty current box: it gets the vault's current value; both new boxes get the new value;
//     nothing is submitted.
// (2) A current box the person already typed into is left as typed; the new boxes are still filled.
// (3) Two current boxes: neither is filled (which one the site checks is unknown); the new boxes are
//     still filled.
// Every value is generated per run. The site origin gets host access only in this temporary copy of
// the extension.
import assert from "node:assert/strict";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { randomUUID } from "node:crypto";
import { attach, evaluate, extensionDirectory, launchChromium, makeCheckpoint, openTarget, retry } from "./harness.mjs";

const APP_ORIGIN = "https://kv-app-e2e.test";
const SITE_ORIGIN = "https://rotation-e2e.test";
const CHANGE_URL = `${SITE_ORIGIN}/account/password`;
const checkpoint = makeCheckpoint("site-rotation-current-e2e");

const USERNAME = `owner-${randomUUID().slice(0, 8)}`;
const CURRENT = randomUUID();
const NEXT = `${randomUUID()}-Aa1!`;
const TYPED = `typed-${randomUUID().slice(0, 8)}`;

const changeHtml = `<!doctype html><html><body><form method="post" id="change">
<p><label>今のパスワード <input type="password" autocomplete="current-password" name="old" id="old"></label></p>
<p><label>新しいパスワード <input type="password" autocomplete="new-password" name="next" id="next"></label></p>
<p><label>新しいパスワード（確認） <input type="password" autocomplete="new-password" name="repeat" id="repeat"></label></p>
<button type="submit">変更する</button></form>
<script>window.__submitCount=0;document.querySelector('form').addEventListener('submit',event=>{event.preventDefault();window.__submitCount+=1})</script></body></html>`;
const appHtml = "<!doctype html><html><body>vault</body></html>";
const boxes = `({old:document.querySelector("#old").value,next:document.querySelector("#next").value,repeat:document.querySelector("#repeat").value,submitCount:window.__submitCount})`;

function serve(client) {
  client.on("Fetch.requestPaused", (event) => void client.send("Fetch.fulfillRequest", {
    requestId: event.requestId, responseCode: 200,
    responseHeaders: [{ name: "Content-Type", value: "text/html; charset=utf-8" }],
    body: Buffer.from(event.request.url.startsWith(SITE_ORIGIN) ? changeHtml : appHtml).toString("base64"),
  }));
  return client.send("Fetch.enable", { patterns: [{ urlPattern: `${APP_ORIGIN}/*`, requestStage: "Request" }, { urlPattern: `${SITE_ORIGIN}/*`, requestStage: "Request" }] });
}

async function openPage(debugPort, clients, url) {
  const page = await attach(await openTarget(debugPort, "about:blank"), clients, ["Page", "Runtime"]);
  await serve(page);
  await page.send("Page.navigate", { url });
  await retry(async () => (await evaluate(page, "location.href + document.readyState")) === `${url}complete`, `${url} did not load`);
  return page;
}

async function main() {
  const clients = [];
  let chromium;
  // Host access for the site, as a person grants it after allowing access to the site; only this temporary
  // copy changes.
  const extensionPath = await mkdtemp(join(tmpdir(), "kv-rotation-current-"));
  try {
    await cp(extensionDirectory, extensionPath, { recursive: true });
    const manifestFile = join(extensionPath, "manifest.json");
    const manifest = JSON.parse(await readFile(manifestFile, "utf8"));
    manifest.host_permissions.push(`${SITE_ORIGIN}/*`);
    await writeFile(manifestFile, JSON.stringify(manifest));
    chromium = await launchChromium({ profilePrefix: "key-vault-rotation-current-e2e-", clients, extensionPath });
    const { debugPort, extensionId, worker, executable } = chromium;
    checkpoint("Chromium started with the extension scripts and host access to the trial site");
    await retry(async () => (await evaluate(worker, `typeof chrome !== "undefined" && typeof chrome.storage?.local?.set === "function"`)) === true, "Extension worker globals were not ready");
    await evaluate(worker, `chrome.storage.local.set({ keyVaultSettings: ${JSON.stringify({ appOrigin: APP_ORIGIN, aiBrokerEnabled: false })} })`);

    const app = await openPage(debugPort, clients, `${APP_ORIGIN}/`);
    await retry(async () => (await evaluate(app, `typeof chrome !== "undefined" && typeof chrome.runtime?.sendMessage === "function"`)) === true, "chrome.runtime was not ready on the app page");
    const send = (message) => evaluate(app, `new Promise((resolve) => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify(message)}, resolve))`);
    const session = await send({
      type: "KV_SYNC_SESSION",
      credentials: [{ id: "entry-rotation", title: "変更の試験サイト", space: "personal", path: "個人 / 試験",
        username: USERNAME, password: CURRENT, urls: [`${SITE_ORIGIN}/login`], idpOrigins: [], autoTypeRules: [] }],
      expiresAt: Date.now() + 5 * 60_000,
    });
    assert.equal(session?.ok, true, `session was rejected: ${JSON.stringify(session)}`);
    checkpoint("Vault session reached the extension");

    const deliver = async () => {
      const base = { origin: SITE_ORIGIN, purpose: "password", mode: "change", rotationId: `rotation-${randomUUID()}`, entryId: "entry-rotation" };
      const prepared = await send({ type: "KV_SITE_ROTATION_PREPARE", ...base });
      assert.equal(prepared?.ok, true, `prepare was refused: ${JSON.stringify(prepared)}`);
      return send({ type: "KV_SITE_ROTATION_FILL", ...base, ticket: prepared.ticket, next: NEXT, previous: CURRENT });
    };

    // (1) Empty current box: current value, new value twice, no submit.
    const site = await openPage(debugPort, clients, CHANGE_URL);
    assert.equal((await deliver())?.ok, true);
    assert.deepEqual(await evaluate(site, boxes), { old: CURRENT, next: NEXT, repeat: NEXT, submitCount: 0 });
    checkpoint("The current-password box got the vault's current value and both new boxes the new one; nothing submitted");

    // (2) The person already typed into the current box: it stays as typed.
    await site.send("Page.navigate", { url: `${CHANGE_URL}?again=1` });
    await retry(async () => (await evaluate(site, "location.search + document.readyState")) === "?again=1complete", "Change form did not reload");
    await evaluate(site, `document.querySelector("#old").value = ${JSON.stringify(TYPED)}; true`);
    assert.equal((await deliver())?.ok, true);
    assert.deepEqual(await evaluate(site, boxes), { old: TYPED, next: NEXT, repeat: NEXT, submitCount: 0 });
    checkpoint("A current-password box the person typed into was left as typed");

    // (3) Two current-password boxes: which one the site checks is unknown, so both stay empty; the new boxes are filled.
    await site.send("Page.navigate", { url: `${CHANGE_URL}?twice=1` });
    await retry(async () => (await evaluate(site, "location.search + document.readyState")) === "?twice=1complete", "Change form did not reload");
    await evaluate(site, `(() => { const second = document.querySelector("#old").cloneNode(); second.id = "old2"; second.name = "old2";
      document.querySelector("#old").after(second); return true; })()`);
    assert.equal((await deliver())?.ok, true);
    assert.deepEqual(await evaluate(site, `[document.querySelector("#old").value, document.querySelector("#old2").value, document.querySelector("#next").value]`), ["", "", NEXT]);
    checkpoint("Two current-password boxes were both left empty; the new password still went in");

    process.stdout.write(`PASS ${basename(executable)} site password change: current box filled from the vault, typed value kept\n`);
  } finally {
    for (const client of clients) client.close();
    if (chromium) await chromium.shutdown().catch(() => undefined);
    await rm(extensionPath, { recursive: true, force: true });
  }
}

await main();
