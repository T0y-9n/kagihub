// A browser test must be isolated from the installed broker and native messaging host.
import assert from "node:assert/strict";
import { createServer as createHttpServer } from "node:http";
import { createServer } from "node:net";
import test from "node:test";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { assertDefaultBrokerBlocked, chromeExecutable, evaluate, extensionDirectory, isolatedExtensionCopy, launchChromium } from "./harness.mjs";

const DEFAULT_BROKER_PORT = 7341;

// The installed Key-Vault registers a native messaging host (link.ryuko.keyvault.fill) that answers only the
// production extension ID. A test browser carrying that ID reached the real desktop app and put a "link this
// extension to the desktop unlock?" question on the user's screen five times (2026-12-05 19:54-19:58).
// The test copy must therefore load without the manifest key, so Chromium gives it an ID of its own.
test("the extension a test browser loads carries no manifest key, so it never gets the production ID", async () => {
  const parent = await mkdtemp(join(tmpdir(), "kv-guard-copy-"));
  try {
    const copy = await isolatedExtensionCopy(extensionDirectory, parent);
    const manifest = JSON.parse(await readFile(join(copy, "manifest.json"), "utf8"));
    assert.equal(Object.hasOwn(manifest, "key"), false, "the test copy must not keep the production key");
    const source = JSON.parse(await readFile(join(extensionDirectory, "manifest.json"), "utf8"));
    assert.equal(manifest.version, source.version, "everything but the key stays as shipped");
    assert.deepEqual(manifest.content_scripts, source.content_scripts);
  } finally {
    await rm(parent, { recursive: true, force: true });
  }
});

/** Holds 127.0.0.1:7341 with a socket that drops every connection, unless something already listens there. */
async function occupyDefaultBrokerPort() {
  const server = createServer((socket) => socket.destroy());
  const held = await new Promise((resolve, reject) => {
    server.once("error", (error) => error.code === "EADDRINUSE" ? resolve(false) : reject(error));
    server.listen(DEFAULT_BROKER_PORT, "127.0.0.1", () => resolve(true));
  });
  return { release: () => held ? new Promise((resolve) => server.close(resolve)) : Promise.resolve() };
}

test("a loopbackHost launch refuses to start a browser while this test does not hold 127.0.0.1:7341", async () => {
  // Someone else holds 7341 (a live broker, or the stand-in below when nothing runs there).
  const other = await occupyDefaultBrokerPort();
  try {
    // process.execPath is not a browser: if the harness started it, the launch would fail on the
    // missing debug port, not on the 7341 check this test wants.
    await assert.rejects(
      launchChromium({ profilePrefix: "kv-guard-host-", clients: [], executable: process.execPath, loopbackHost: "guard.test", headless: true }),
      /7341/,
    );
  } finally {
    await other.release();
  }
});

test("a launch with neither a proxy nor a host mapping routes the extension through a proxy that refuses 7341", async (t) => {
  let executable;
  try { executable = chromeExecutable(); } catch { t.skip("Chromium 系のブラウザーが見つからない"); return; }
  const clients = [];
  const chromium = await launchChromium({ profilePrefix: "kv-guard-default-", clients, executable, headless: true });
  let checkError;
  try {
    assert.ok(chromium.loopbackProxy, "the harness must start its own loopback proxy");
    await assertDefaultBrokerBlocked(chromium.debugPort, chromium.loopbackProxy);
    t.diagnostic(`7341: denied=${chromium.loopbackProxy.deniedCount(DEFAULT_BROKER_PORT)} forwarded=${chromium.loopbackProxy.forwardedCount(DEFAULT_BROKER_PORT)}`);
  } catch (error) {
    checkError = error;
  }
  for (const client of clients) client.close?.();
  // A failed check must not be hidden behind a shutdown problem, so the check's error goes first.
  try { await chromium.shutdown(); } catch (error) { if (!checkError) throw error; }
  if (checkError) throw checkError;
});

test("a launch refuses to let 127.0.0.1:7341 bypass the proxy", async () => {
  await assert.rejects(
    launchChromium({ profilePrefix: "kv-guard-direct-", clients: [], executable: process.execPath, headless: true, directPorts: [DEFAULT_BROKER_PORT] }),
    /7341/,
  );
});

// The broker hands its bootstrap token only to a connection owned by a Chromium-family browser, so the
// test's own broker port has to be reached by the browser itself, not through the harness proxy (node).
test("a port the test names as direct is reached by the browser itself, not through the proxy", async (t) => {
  let executable;
  try { executable = chromeExecutable(); } catch { t.skip("Chromium 系のブラウザーが見つからない"); return; }
  let hits = 0;
  const server = createHttpServer((request, response) => { hits += 1; response.writeHead(200, { "Access-Control-Allow-Origin": "*" }); response.end("ok"); });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const clients = [];
  let chromium;
  let checkError;
  try {
    chromium = await launchChromium({ profilePrefix: "kv-guard-direct-ok-", clients, executable, headless: true, directPorts: [port] });
    const text = await evaluate(chromium.worker, `fetch("http://127.0.0.1:${port}/").then((response) => response.text())`);
    assert.equal(text, "ok");
    assert.ok(hits > 0, "the direct port's server must see the browser's request");
    assert.equal(chromium.loopbackProxy.forwardedCount(port), 0, "the direct port must not go through the proxy");
    assert.ok(chromium.loopbackProxy.deniedCount(DEFAULT_BROKER_PORT) >= 0);
  } catch (error) {
    checkError = error;
  }
  for (const client of clients) client.close?.();
  try { if (chromium) await chromium.shutdown(); } catch (error) { if (!checkError) throw error; }
  await new Promise((resolve) => server.close(resolve));
  if (checkError) throw checkError;
});
