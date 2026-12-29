import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { basename } from "node:path";
import { attach, closeTarget, evaluate, launchChromium, makeCheckpoint, openAutoTypeFallbackPopup, openTarget, retry } from "./harness.mjs";
import { startLoopbackTestProxy } from "./loopback-test-proxy.mjs";

const checkpoint = makeCheckpoint("browser-fill-preferences-e2e");
const USERNAME = `operator-${randomUUID().slice(0, 8)}`;
const SECRET = randomUUID();

function startSite() {
  let iframeSubmits = 0;
  const server = createServer((request, response) => {
    const host = String(request.headers.host ?? "").split(":")[0];
    if (request.url === "/frame-hit") {
      iframeSubmits += 1;
      response.writeHead(204).end();
      return;
    }
    response.setHeader("content-type", "text/html; charset=utf-8");
    if (host === "child.vault.local" && request.url === "/frame") {
      response.end(`<!doctype html><html><body><form><input id="frame-secret" type="password"><button type="submit">送信</button></form>
        <script>document.querySelector("form").addEventListener("submit",event=>{event.preventDefault();fetch("/frame-hit",{method:"POST"})})</script></body></html>`);
      return;
    }
    if (host === "vault.local" && request.url === "/login") {
      response.end(`<!doctype html><html><body>
        <form id="login"><input id="account" autocomplete="username"><input id="secret" type="password"><button id="login-submit" type="submit">送信</button></form>
        <form id="other"><input id="other-secret" type="password"><button id="other-submit" type="submit">別の送信</button></form>
        <iframe id="foreign" src="http://child.vault.local:${server.address().port}/frame"></iframe>
        <script>window.__mainSubmits=0;window.__otherSubmits=0;
          document.querySelector("#login").addEventListener("submit",event=>{event.preventDefault();window.__mainSubmits+=1});
          document.querySelector("#other").addEventListener("submit",event=>{event.preventDefault();window.__otherSubmits+=1})</script></body></html>`);
      return;
    }
    if (host === "vault.local" && request.url === "/default") {
      response.end(`<!doctype html><html><body><form><input id="account" autocomplete="username"><input id="secret" type="password"><button type="submit">送信</button></form>
        <script>window.__submits=0;document.querySelector("form").addEventListener("submit",event=>{event.preventDefault();window.__submits+=1})</script></body></html>`);
      return;
    }
    if (host === "child.vault.local" && request.url === "/login") {
      response.end(`<!doctype html><html><body><form><input id="account" autocomplete="username"><input id="secret" type="password"><button type="submit">送信</button></form></body></html>`);
      return;
    }
    response.end("<!doctype html><html><body>session source</body></html>");
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port, iframeSubmits: () => iframeSubmits }));
  });
}

async function main() {
  const site = await startSite();
  const proxy = await startLoopbackTestProxy([site.port], { mappedHosts: ["vault.local", "child.vault.local"] });
  const clients = [];
  let chromium;
  try {
    chromium = await launchChromium({ profilePrefix: "key-vault-browser-fill-preferences-", clients, headless: true, loopbackProxy: proxy.url });
    const { debugPort, extensionId, worker, executable } = chromium;
    const appOrigin = `http://127.0.0.1:${site.port}`;
    const loginUrl = `http://vault.local:${site.port}/login`;
    const defaultUrl = `http://vault.local:${site.port}/default`;
    const childUrl = `http://child.vault.local:${site.port}/login`;
    const registeredOrigin = `http://vault.local:${site.port}/registered`;
    const registeredOnAnotherPort = `http://vault.local:${site.port === 65535 ? site.port - 1 : site.port + 1}/registered`;
    const registeredWithAnotherScheme = `https://vault.local:${site.port}/registered`;
    await retry(async () => evaluate(worker, `typeof chrome !== "undefined" && Boolean(chrome.storage?.local)`), "Extension worker did not become ready");
    await evaluate(worker, `chrome.storage.local.set({ keyVaultSettings: ${JSON.stringify({ appOrigin, aiBrokerEnabled: false })} })`);

    const page = await attach(await openTarget(debugPort, `${appOrigin}/sync`), clients, ["Page", "Runtime"]);
    const session = await evaluate(page, `new Promise(resolve => chrome.runtime.sendMessage(${JSON.stringify(extensionId)}, ${JSON.stringify({
      type: "KV_SYNC_SESSION",
      credentials: [
        { id: "exact-entry", title: "管理画面", space: "personal", path: "個人 / 管理画面", username: USERNAME, password: SECRET,
          urls: [registeredOrigin], idpOrigins: [], autoTypeRules: [], browserFill: { mode: "exactHost" } },
        { id: "other-port", title: "別のポート", space: "personal", path: "個人 / 別のポート", username: USERNAME, password: SECRET,
          urls: [registeredOnAnotherPort], idpOrigins: [], autoTypeRules: [], browserFill: { mode: "exactHost" } },
        { id: "other-scheme", title: "別の接続方式", space: "personal", path: "個人 / 別の接続方式", username: USERNAME, password: SECRET,
          urls: [registeredWithAnotherScheme], idpOrigins: [], autoTypeRules: [], browserFill: { mode: "exactHost" } },
        { id: "default-entry", title: "既定", space: "personal", path: "個人 / 既定", username: USERNAME, password: SECRET,
          urls: [defaultUrl], idpOrigins: [], autoTypeRules: [] },
      ],
      expiresAt: Date.now() + 5 * 60_000,
    })}, resolve))`);
    assert.equal(session?.ok, true, `session was rejected: ${JSON.stringify(session)}`);
    checkpoint("Browser session reached the unpacked extension");

    const chooseLanCandidate = async (title, excludedTitles = []) => {
      const target = await openAutoTypeFallbackPopup(page, debugPort, extensionId, worker);
      const popup = await attach(target, clients, ["Page", "Runtime"]);
      await retry(async () => evaluate(popup, `(title => [...document.querySelectorAll(".candidate strong")].some(item=>item.textContent===title))(${JSON.stringify(title)})`), `candidate was absent: ${title}`);
      const titles = await evaluate(popup, `[...document.querySelectorAll(".candidate strong")].map(item => item.textContent)`);
      for (const excludedTitle of excludedTitles) {
        assert.ok(!titles.includes(excludedTitle), `Unexpected candidate: ${excludedTitle}`);
      }
      await evaluate(popup, `(title => [...document.querySelectorAll(".candidate")].find(item=>item.querySelector("strong")?.textContent===title).click())(${JSON.stringify(title)})`);
      await retry(async () => evaluate(popup, `Boolean(document.querySelector(".manual-lan-confirmation .approve"))`), "LAN confirmation did not render");
      await evaluate(popup, `document.querySelector(".manual-lan-confirmation .approve").click()`);
      return target;
    };

    await page.send("Page.navigate", { url: loginUrl });
    await retry(async () => (await evaluate(page, "location.href")) === loginUrl && (await evaluate(page, `document.querySelector("#foreign")?.contentWindow !== null`)), "Login page did not load");
    await evaluate(page, `document.querySelector("#account").focus()`);
    const exactPopupTarget = await chooseLanCandidate("管理画面", ["別のポート", "別の接続方式"]);
    const readLoginState = () => evaluate(page, `({account:document.querySelector("#account").value,secret:document.querySelector("#secret").value,other:document.querySelector("#other-secret").value,main:window.__mainSubmits,otherSubmits:window.__otherSubmits})`);
    try {
      await retry(async () => (await readLoginState()).secret === SECRET, "Exact-host entry did not fill its form");
    } catch (error) {
      const notice = await evaluate(worker, `chrome.storage.session.get(["autoTypeNotice", "vaultSession"])`);
      throw new Error(`${error.message}; page=${JSON.stringify(await readLoginState())}; notice=${JSON.stringify(notice)}`, { cause: error });
    }
    // Key-Vault never submits after a fill: give a stray submit time to happen, then check none did.
    await new Promise(resolve => setTimeout(resolve, 1_000));
    assert.deepEqual(await readLoginState(), { account: USERNAME, secret: SECRET, other: "", main: 0, otherSubmits: 0 });
    assert.equal(site.iframeSubmits(), 0);
    await closeTarget(debugPort, exactPopupTarget.id);
    checkpoint("Exact origin excluded other ports and schemes, and filled without submitting any form");

    await page.send("Page.navigate", { url: defaultUrl });
    await retry(async () => (await evaluate(page, "location.href")) === defaultUrl, "Default page did not load");
    const defaultPopupTarget = await chooseLanCandidate("既定");
    const defaultState = await retry(async () => {
      const state = await evaluate(page, `({account:document.querySelector("#account").value,secret:document.querySelector("#secret").value,submits:window.__submits})`);
      return state.secret ? state : null;
    }, "Default entry did not fill");
    assert.deepEqual(defaultState, { account: USERNAME, secret: SECRET, submits: 0 });
    await closeTarget(debugPort, defaultPopupTarget.id);
    checkpoint("Default treatment filled without submitting");

    await page.send("Page.navigate", { url: childUrl });
    await retry(async () => (await evaluate(page, "location.href")) === childUrl, "Child-host page did not load");
    const childTarget = await openAutoTypeFallbackPopup(page, debugPort, extensionId, worker);
    const childPopup = await attach(childTarget, clients, ["Page", "Runtime"]);
    await retry(async () => evaluate(childPopup, `document.querySelector("#status")?.textContent !== ""`), "Child-host popup did not render");
    assert.equal(await evaluate(childPopup, `document.querySelectorAll(".candidate").length`), 0);
    await closeTarget(debugPort, childTarget.id);
    assert.deepEqual(await evaluate(page, `({account:document.querySelector("#account").value,secret:document.querySelector("#secret").value})`), { account: "", secret: "" });
    checkpoint("Exact-host entry stayed out of the child host");

    process.stdout.write(`OK ${basename(executable)} browser fill preferences\n`);
  } finally {
    for (const client of clients) client.close();
    if (chromium) await chromium.shutdown().catch(() => undefined);
    await proxy.close().catch(() => undefined);
    await new Promise(resolve => site.server.close(resolve));
  }
}

await main();
