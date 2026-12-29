// Shared parts of the extension E2E harnesses (chromium-e2e.mjs, mail-thunder-handoff-e2e.mjs):
// Chromium launch/shutdown with an isolated profile, a minimal CDP client, target helpers and `retry`.
// Real browser, real extension, real broker only; nothing here fakes a component.
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { startLoopbackTestProxy } from "./loopback-test-proxy.mjs";
import { endProfileProcesses } from "./profile-processes.mjs";
import { enableDevelopmentAppOrigins } from "../../scripts/build-development-extension.mjs";
export { endProfileProcesses };

// The live broker's default port (the one Mail-Thunder's broker listens on). The extension asks it
// for the one-shot bootstrap token as soon as it is installed, so no test browser may ever reach it.
export const DEFAULT_BROKER_PORT = 7341;

// The ID the manifest key pins for the shipped extension. The installed Key-Vault's native messaging host
// answers only this ID, so a test browser must never run the extension under it.
const PRODUCTION_EXTENSION_ID = "ldpehloghmdpjckjofcmliembdjnhmkb";

/**
 * Copies the unpacked extension into `parent` with the manifest key removed and returns the copy's path.
 * Without the key Chromium derives the ID from the copy's path, which no native host on this PC allows.
 */
export async function isolatedExtensionCopy(source, parent, developmentAppOrigins = true) {
  const target = join(parent, "extension-under-test");
  await cp(source, target, { recursive: true, filter: (path) => !/[\\/](e2e|node_modules)([\\/]|$)/u.test(path.slice(source.length)) });
  const manifestPath = join(target, "manifest.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  delete manifest.key;
  if (developmentAppOrigins) enableDevelopmentAppOrigins(manifest);
  await writeFile(manifestPath, JSON.stringify(manifest, null, 2));
  return target;
}
let defaultBrokerPortHolds = 0;

/**
 * Holds 127.0.0.1:7341 with a socket that drops every connection, for a test that must map a host
 * name straight to loopback (no proxy). Returns null when something else already listens there:
 * the caller must then not start a browser. Call the returned function to let the port go.
 */
export async function holdDefaultBrokerPort() {
  const guard = createServer((socket) => socket.destroy());
  const held = await new Promise((resolvePromise, reject) => {
    guard.once("error", (error) => error.code === "EADDRINUSE" ? resolvePromise(false) : reject(error));
    guard.listen(DEFAULT_BROKER_PORT, "127.0.0.1", () => resolvePromise(true));
  });
  if (!held) return null;
  defaultBrokerPortHolds += 1;
  let released = false;
  return async () => {
    if (released) return;
    released = true;
    defaultBrokerPortHolds -= 1;
    await new Promise((resolvePromise) => guard.close(() => resolvePromise()));
  };
}

export const scriptDirectory = dirname(fileURLToPath(import.meta.url));
export const extensionDirectory = resolve(scriptDirectory, "..");
export const workspaceDirectory = resolve(extensionDirectory, "..");
export const brokerDist = resolve(workspaceDirectory, "broker", "dist");
export const TARGET_TIMEOUT_MS = Number(process.env.KV_E2E_TARGET_TIMEOUT_MS ?? 20_000);
if (!Number.isSafeInteger(TARGET_TIMEOUT_MS) || TARGET_TIMEOUT_MS <= 0) throw new Error("Invalid KV_E2E_TARGET_TIMEOUT_MS");
export const EXTENSION_NAME = "鍵ハブ自動入力";

/** Thrown inside a `retry` task to stop retrying immediately (the condition can never become true). */
export class FatalError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = "FatalError";
  }
}

export function makeCheckpoint(prefix) {
  return (message) => { process.stdout.write(`[${prefix}] ${message}\n`); };
}

export function chromeExecutable() {
  const configured = process.env.KV_E2E_CHROMIUM?.trim();
  const candidates = configured ? [configured] : process.platform === "win32"
    ? [
        "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
        "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
      ]
    : ["google-chrome", "chromium", "chromium-browser", "microsoft-edge"];
  const selected = process.platform === "win32" ? candidates.find((candidate) => existsSync(candidate)) : candidates[0];
  if (!selected) throw new Error("Chromium executable was not found. Set KV_E2E_CHROMIUM to Chrome for Testing, Edge, or Chromium.");
  return selected;
}

export async function freePort() {
  const server = createServer();
  await new Promise((resolvePromise, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolvePromise));
  const address = server.address();
  assert(address && typeof address !== "string");
  await new Promise((resolvePromise) => server.close(resolvePromise));
  return address.port;
}

/**
 * Polls `task` (every 100 ms, up to `timeoutMs`) until it returns a truthy value. A thrown `FatalError`
 * aborts the loop at once; any other error is remembered and reported if the deadline passes.
 */
export async function retry(task, message, timeoutMs = TARGET_TIMEOUT_MS) {
  const started = Date.now();
  let lastError;
  while (Date.now() - started < timeoutMs) {
    try {
      const value = await task();
      if (value) return value;
    } catch (error) {
      if (error instanceof FatalError) throw new Error(`${message}: ${error.message}`, { cause: error });
      lastError = error;
    }
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 100));
  }
  throw new Error(`${message}${lastError ? `: ${lastError.message}` : ""}`);
}

export async function json(url, init) {
  const response = await fetch(url, init);
  if (!response.ok) throw new Error(`${response.status} ${response.statusText}`);
  return response.json();
}

export async function assertDefaultBrokerBlocked(debugPort, proxy) {
  const previousDenials = proxy.deniedCount(DEFAULT_BROKER_PORT);
  // Startup now uses native messaging. Drive a read-only navigation without waiting on the extension worker.
  const target = await openTarget(debugPort, `http://127.0.0.1:${DEFAULT_BROKER_PORT}/__kv_test_isolation__`);
  try {
    await retry(
      () => proxy.deniedCount(DEFAULT_BROKER_PORT) > previousDenials,
      "Chromium's test proxy did not refuse the default broker port",
    );
    if (proxy.forwardedCount(DEFAULT_BROKER_PORT) !== 0) {
      throw new FatalError("Chromium's test proxy forwarded a connection to the default broker port");
    }
  } finally {
    await ensureTargetClosed(debugPort, target.id);
  }
}

export class Cdp {
  #socket;
  #nextId = 1;
  #pending = new Map();
  #listeners = new Map();

  constructor(url) {
    this.#socket = new WebSocket(url);
    this.#socket.addEventListener("message", (event) => {
      const message = JSON.parse(String(event.data));
      if (message.id) {
        const pending = this.#pending.get(message.id);
        this.#pending.delete(message.id);
        clearTimeout(pending?.timer);
        if (message.error) pending?.reject(new Error(message.error.message));
        else pending?.resolve(message.result);
        return;
      }
      for (const listener of this.#listeners.get(message.method) ?? []) listener(message.params ?? {});
    });
    this.#socket.addEventListener("close", () => {
      for (const pending of this.#pending.values()) {
        clearTimeout(pending.timer);
        // The error was made in send(), so its stack names the test line that was waiting, and the message the target.
        pending.error.message = `CDP target closed during ${pending.method} (${url})`;
        pending.reject(pending.error);
      }
      this.#pending.clear();
    });
  }

  async open() {
    if (this.#socket.readyState === WebSocket.OPEN) return;
    await once(this.#socket, "open");
  }

  send(method, params = {}) {
    const id = this.#nextId++;
    // Made here, before any await, so a later failure carries the caller's stack instead of only the socket's.
    const error = new Error(`CDP ${method} failed`);
    return new Promise((resolvePromise, reject) => {
      const timer = setTimeout(() => {
        this.#pending.delete(id);
        error.message = `CDP ${method} timed out`;
        reject(error);
      }, TARGET_TIMEOUT_MS);
      this.#pending.set(id, { resolve: resolvePromise, reject, timer, method, error });
      this.#socket.send(JSON.stringify({ id, method, params }));
    });
  }

  on(method, listener) {
    const listeners = this.#listeners.get(method) ?? [];
    listeners.push(listener);
    this.#listeners.set(method, listeners);
  }

  close() {
    this.#socket.close();
  }
}

export async function evaluate(client, expression) {
  const result = await client.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description ?? result.exceptionDetails.text ?? "Runtime evaluation failed");
  return result.result?.value;
}

export async function targets(debugPort) {
  return json(`http://127.0.0.1:${debugPort}/json/list`);
}

export async function openTarget(debugPort, url) {
  return json(`http://127.0.0.1:${debugPort}/json/new?${encodeURIComponent(url)}`, { method: "PUT" });
}

export async function closeTarget(debugPort, targetId) {
  await fetch(`http://127.0.0.1:${debugPort}/json/close/${encodeURIComponent(targetId)}`);
  await retry(async () => !(await targets(debugPort)).some((target) => target.id === targetId), "Chromium target did not close", 5000);
}

export async function ensureTargetClosed(debugPort, targetId) {
  if ((await targets(debugPort)).some((target) => target.id === targetId)) await closeTarget(debugPort, targetId);
}

/** Opens a CDP session to `target`, enables the given domains and registers it for cleanup. */
export async function attach(target, clients, domains = ["Runtime"]) {
  const client = new Cdp(target.webSocketDebuggerUrl);
  clients.push(client);
  await client.open();
  for (const domain of domains) await client.send(`${domain}.enable`);
  return client;
}

/**
 * The ID Chromium gives an unpacked extension without a manifest key: SHA-256 of its absolute path
 * (UTF-16LE on Windows, drive letter upper-cased), first 16 bytes written in the a-p alphabet.
 */
export function unpackedExtensionId(path) {
  const absolute = resolve(path);
  const normalized = process.platform === "win32" ? absolute.replace(/^[a-z]:/u, (drive) => drive.toUpperCase()) : absolute;
  const bytes = process.platform === "win32" ? Buffer.from(normalized, "utf16le") : Buffer.from(normalized, "utf8");
  return [...createHash("sha256").update(bytes).digest().subarray(0, 16)]
    .map((byte) => "abcdefghijklmnop"[byte >> 4] + "abcdefghijklmnop"[byte & 15]).join("");
}

export async function installedExtension(debugPort, extensionPath) {
  // The test copy has no manifest key, so Chromium names it from its path. Other component workers may run too.
  const expectedId = unpackedExtensionId(extensionPath);
  let workers = []
  return retry(async () => {
    workers = (await targets(debugPort)).filter((target) => target.type === "service_worker").map(target => target.url)
    if (!workers.includes(`chrome-extension://${expectedId}/background.js`)) return null;
    return { id: expectedId, name: EXTENSION_NAME, state: "ENABLED" };
  }, `Chromium did not start extension ${expectedId}; workers=${JSON.stringify(workers)}`);
}

export function popupUrl(extensionId) {
  return `chrome-extension://${extensionId}/popup.html`;
}

async function newPopupTarget(debugPort, extensionId, existing, message) {
  return retry(
    async () => (await targets(debugPort)).find((target) => target.url === popupUrl(extensionId) && !existing.has(target.id)),
    message,
  );
}

async function popupTargetIds(debugPort, extensionId) {
  return new Set((await targets(debugPort)).filter((target) => target.url === popupUrl(extensionId)).map((target) => target.id));
}

/**
 * Focuses the normal browser window(s). The off-screen test window can lose OS focus after a popup target closes,
 * which makes chrome.tabs.query({ currentWindow / lastFocusedWindow: true }) empty in the worker and
 * chrome.action.openPopup() fail; a human pressing the hotkey or clicking the popup always has the window focused.
 */
export async function focusBrowserWindow(worker) {
  await evaluate(worker, `chrome.windows.getAll().then((windows) => Promise.all(windows.filter((window) => window.type === "normal").map((window) => chrome.windows.update(window.id, { focused: true }))))`).catch(() => undefined);
}

export async function openActionPopup(worker, debugPort, extensionId) {
  const existing = await popupTargetIds(debugPort, extensionId);
  await focusBrowserWindow(worker);
  // The openPopup() call into the worker has been seen to give no answer for 20 s (busy PC, 12-01, 1 run in 6), so it
  // is started but not awaited; whether a popup really opened is what newPopupTarget checks.
  // The outcome is kept in the worker so a failure can say what openPopup() itself answered.
  // On a busy PC (12-04, 1 run in 6 with vitest alongside) Chromium refused with "Failed to open popup." while the
  // normal window had focus; it gives no reason. A person would press again, so a refused call is pressed again.
  const outcomes = [];
  const started = Date.now();
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    await evaluate(worker, `(globalThis.__kvOpenPopupOutcome = "pending",
      chrome.action.openPopup().then(() => { globalThis.__kvOpenPopupOutcome = "resolved"; },
        (error) => { globalThis.__kvOpenPopupOutcome = "rejected: " + String(error?.message ?? error); }), true)`);
    let outcome = "pending";
    const opened = await retry(async () => {
      const target = (await targets(debugPort)).find((item) => item.url === popupUrl(extensionId) && !existing.has(item.id));
      if (target) return { target };
      outcome = await evaluate(worker, "globalThis.__kvOpenPopupOutcome ?? 'unknown'").catch(() => "worker unreachable");
      return outcome.startsWith("rejected") ? { refused: true } : null;
    }, "The extension action popup did not open", Math.max(1000, TARGET_TIMEOUT_MS - (Date.now() - started))).catch(() => null);
    if (opened?.target) return opened.target;
    outcomes.push(outcome);
    if (!opened?.refused) break;
    process.stderr.write(`[harness] openPopup was refused (${outcome}); pressing again (${attempt + 1}/3)\n`);
    await focusBrowserWindow(worker);
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 300));
  }
  const windows = await evaluate(worker, `chrome.windows.getAll().then((all) => all.map((window) => window.type + (window.focused ? "*" : "")).join(","))`).catch(() => "unknown");
  throw new Error(`The extension action popup did not open (openPopup: ${outcomes.join(" / ")}; windows: ${windows})`);
}

/** Alt+Shift+K (the `autotype` command) dispatched into `page`; with `worker` the browser window is focused first. */
export async function pressAutoTypeHotkey(page, worker = null) {
  if (worker) await focusBrowserWindow(worker);
  await page.send("Input.dispatchKeyEvent", { type: "rawKeyDown", key: "K", code: "KeyK", windowsVirtualKeyCode: 75, nativeVirtualKeyCode: 75, modifiers: 9 });
  await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: "K", code: "KeyK", windowsVirtualKeyCode: 75, nativeVirtualKeyCode: 75, modifiers: 9 });
}

/** Types `text` into the focused element of `page` as trusted key events (one keyDown/keyUp per character). */
export async function typeText(page, text) {
  for (const character of text) {
    await page.send("Input.dispatchKeyEvent", { type: "keyDown", text: character, unmodifiedText: character, key: character });
    await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: character });
  }
}

/** Presses Enter in the focused element of `page` (trusted; triggers implicit form submission). */
export async function pressEnter(page) {
  await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", text: "\r", unmodifiedText: "\r", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
  await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
}

export async function openAutoTypeFallbackPopup(page, debugPort, extensionId, worker = null) {
  const existing = await popupTargetIds(debugPort, extensionId);
  await pressAutoTypeHotkey(page, worker);
  return newPopupTarget(debugPort, extensionId, existing, "Auto-Type fallback popup did not open");
}

/**
 * Spawns Chromium with the unpacked extension in a fresh profile, waits for remote debugging, verifies the
 * extension is enabled and its service worker is running. Returns everything a harness needs plus `shutdown()`.
 */
export async function launchChromium({ profilePrefix, clients, headless = false, visible = false, withExtension = true, developmentAppOrigins = true, executable = chromeExecutable(), extensionPath = extensionDirectory, alongside = [], loopbackHost, loopbackProxy, directPorts = [], preferences, certificateSpkiPins = [], language = "ja" }) {
  if (loopbackHost && loopbackProxy) throw new Error("Choose one isolated loopback routing mode.");
  // directPorts: loopback ports the browser reaches itself, past the proxy. The test's own broker needs
  // this, because the broker hands its bootstrap token only to a connection a browser process owns.
  for (const port of directPorts) {
    if (!Number.isInteger(port) || port <= 0 || port > 65535) throw new Error(`directPorts must hold TCP ports, not ${port}.`);
    if (port === DEFAULT_BROKER_PORT) throw new FatalError(`127.0.0.1:${DEFAULT_BROKER_PORT} may never bypass the test proxy: it is where a live broker listens.`);
  }
  if (!Array.isArray(certificateSpkiPins) || certificateSpkiPins.some(pin => typeof pin !== "string" || !/^[A-Za-z0-9+/]{43}=$/u.test(pin))) {
    throw new Error("certificateSpkiPins must contain base64 SHA-256 pins.");
  }
  if (loopbackProxy) {
    const proxy = new URL(loopbackProxy);
    if (proxy.protocol !== "socks5:" || proxy.hostname !== "127.0.0.1" || !proxy.port) {
      throw new Error("The test browser proxy must listen on IPv4 loopback.");
    }
  }
  // A host mapping sends loopback traffic straight out, so 7341 must be held by this test.
  if (withExtension && loopbackHost && defaultBrokerPortHolds === 0) {
    throw new FatalError(`A loopbackHost launch needs holdDefaultBrokerPort(): without it the extension could reach a live broker on 127.0.0.1:${DEFAULT_BROKER_PORT}.`);
  }
  // With neither routing mode, route the browser through a proxy that refuses 7341 and passes every
  // other loopback port, so the test still runs while Mail-Thunder's broker is up.
  let ownProxy = null;
  if (withExtension && !loopbackHost && !loopbackProxy) {
    ownProxy = await startLoopbackTestProxy("any");
    loopbackProxy = ownProxy.url;
  }
  const debugPort = await freePort();
  const profileDirectory = await mkdtemp(join(tmpdir(), profilePrefix));
  // `alongside` holds folders of other extensions. The one loaded last wins a setting that both want.
  // Load a copy without the manifest key inside the throwaway profile, so the test extension gets its own ID
  // and the installed Key-Vault's native host (which answers only the production ID) never hears from it.
  if (withExtension) extensionPath = await isolatedExtensionCopy(extensionPath, profileDirectory, developmentAppOrigins);
  // A test can start the fresh profile with its own browser settings (for example the save prompt already off).
  if (preferences) {
    await mkdir(join(profileDirectory, "Default"), { recursive: true });
    await writeFile(join(profileDirectory, "Default", "Preferences"), JSON.stringify(preferences));
  }
  const browser = spawn(executable, [
    ...(headless ? ["--headless=new"] : []),
    // The extension follows the browser language, so the tests fix it instead of taking the PC's.
    `--lang=${language}`,
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-component-update",
    ...(certificateSpkiPins.length ? [`--ignore-certificate-errors-spki-list=${certificateSpkiPins.join(",")}`] : []),
    `--remote-debugging-port=${debugPort}`,
    `--user-data-dir=${profileDirectory}`,
    ...(loopbackProxy ? [`--proxy-server=${loopbackProxy}`, `--proxy-bypass-list=${["<-loopback>", ...directPorts.map((port) => `127.0.0.1:${port}`)].join(";")}`] :
      loopbackHost ? ["--no-proxy-server", `--host-resolver-rules=MAP ${loopbackHost} 127.0.0.1`] : []),
    ...(withExtension ? [`--load-extension=${[extensionPath, ...alongside].join(",")}`] : ["--disable-extensions"]),
    `--window-position=${visible ? "80,80" : "-32000,-32000"}`,
    "--window-size=900,700",
    "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"], windowsHide: !visible });
  // If this node process is killed before shutdown() runs (a shell `timeout`, a crash), Windows leaves the browser
  // running; the detached guardian ends it and removes the profile once this process is gone (2026-12-03 PC freeze).
  const guardian = spawn(process.execPath, [join(scriptDirectory, "browser-guardian.mjs")], {
    detached: true, stdio: "ignore", windowsHide: true,
    env: { ...process.env, KV_GUARD_PARENT: String(process.pid), KV_GUARD_PROFILE: profileDirectory },
  });
  guardian.on("error", () => undefined);
  guardian.unref();
  let browserStderr = "";
  browser.stderr.on("data", (chunk) => { browserStderr += String(chunk).slice(-4000); });

  // `beforeRemove` sees the closed profile directory before it is deleted.
  const shutdown = async ({ beforeRemove } = {}) => {
    const problems = [];
    if (!browser.killed && browser.exitCode === null) {
      const exitedPromise = once(browser, "exit").then(() => true);
      try {
        const version = await json(`http://127.0.0.1:${debugPort}/json/version`);
        const browserClient = new Cdp(version.webSocketDebuggerUrl);
        await browserClient.open();
        await browserClient.send("Browser.close");
        browserClient.close();
      } catch {
        if (process.platform !== "win32") browser.kill();
      }
      // The browser must actually exit; a lingering process would keep the profile locked and hide a hang.
      const exited = await Promise.race([exitedPromise, new Promise((resolvePromise) => setTimeout(() => resolvePromise(false), 10_000))]);
      if (!exited && process.platform === "win32" && Number.isSafeInteger(browser.pid) && browser.exitCode === null) {
        try {
          // This exact process was spawned above with a newly-created user-data-dir; close only its isolated tree.
          execFileSync("taskkill.exe", ["/PID", String(browser.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
          const treeExited = await Promise.race([exitedPromise, new Promise((resolvePromise) => setTimeout(() => resolvePromise(false), 5_000))]);
          if (!treeExited) problems.push("Isolated Chromium process tree did not exit after forced cleanup");
        } catch (error) {
          // taskkill status 128: a process of the tree vanished while taskkill walked it, because the
          // browser was already closing. On a loaded PC (CPU at 100 %) Edge took about 20 s from
          // Browser.close to its exit event (2026-12-01 measured), so wait for that event instead of
          // reporting a cleanup failure.
          const goneAlready = error?.status === 128 &&
            await Promise.race([exitedPromise, new Promise((resolvePromise) => setTimeout(() => resolvePromise(false), 15_000))]);
          if (!goneAlready) problems.push(`Isolated Chromium process tree could not be closed after Browser.close timed out (taskkill status ${error?.status ?? "?"}, browser exitCode ${browser.exitCode})`);
        }
      } else if (!exited) {
        browser.kill("SIGKILL");
        const killed = await Promise.race([exitedPromise, new Promise((resolvePromise) => setTimeout(() => resolvePromise(false), 5_000))]);
        if (!killed) problems.push("Chromium did not exit after forced cleanup");
      }
    }
    // The main process exiting does not mean the browser is gone: on a loaded PC its renderer and helper processes
    // stayed alive holding the profile (EBUSY) and this process's stderr pipe, so node never exited and the shell
    // timeout that cut it off left them running (2026-12-03: over 200 test browser processes when the PC froze).
    // Every process of the profile carries its directory on the command line; end them all and wait until none is left.
    const lingering = await endProfileProcesses(profileDirectory);
    if (lingering.length > 0) problems.push(`${lingering.length} processes of the test browser profile did not exit: ${lingering.join(", ")}`);
    let inspectionError;
    if (beforeRemove && problems.length === 0) {
      try { await beforeRemove(profileDirectory); } catch (error) { inspectionError = error; }
    }
    await rm(profileDirectory, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 }).catch((error) => {
      process.stderr.write(`Temporary browser profile cleanup was deferred: ${error.code ?? "UNKNOWN"}\n`);
    });
    if (ownProxy) await ownProxy.close();
    if (problems.length > 0) throw new Error(problems.join("; "));
    if (inspectionError) throw inspectionError;
  };

  try {
    try {
      await retry(() => targets(debugPort), "Chromium remote debugging did not start");
    } catch (error) {
      throw new Error(`${error instanceof Error ? error.message : String(error)}\n${browserStderr}`, { cause: error });
    }
    if (!withExtension) return { executable, browser, debugPort, profileDirectory, shutdown, loopbackProxy: ownProxy };
    // The extension was loaded at startup with --load-extension. Verify its exact manifest ID and live worker below;
    // Chrome for Testing does not expose Extensions.loadUnpacked through its DevTools protocol.
    const installed = await installedExtension(debugPort, extensionPath).catch((error) => { throw new Error(`${error.message}\n${browserStderr}`); });
    if (installed.state !== "ENABLED") throw new Error(`Unpacked extension is not enabled: ${installed.disableReasons?.join(", ") || installed.state}`);
    const extensionId = installed.id;
    assert.match(extensionId, /^[a-p]{32}$/);
    // Stop before the popup wakes the extension: with the production ID it would reach the real desktop app.
    if (extensionId === PRODUCTION_EXTENSION_ID) throw new FatalError("The test extension loaded with the production ID; it could reach the installed KagiHub.");
    // Opening the popup once wakes the MV3 service worker so its target can be attached.
    const bootstrapPopup = await openTarget(debugPort, popupUrl(extensionId));
    const workerTarget = await retry(
      async () => (await targets(debugPort)).find((target) => target.type === "service_worker" && target.url === `chrome-extension://${extensionId}/background.js`),
      "The extension service worker did not start",
    );
    await closeTarget(debugPort, bootstrapPopup.id);
    const worker = await attach(workerTarget, clients, ["Runtime"]);
    return { executable, browser, debugPort, profileDirectory, extensionId, worker, shutdown, stderr: () => browserStderr, loopbackProxy: ownProxy };
  } catch (error) {
    await shutdown().catch(() => undefined);
    throw error;
  }
}

/** Stops a child process started with `spawn`; failing to exit within `timeoutMs` is an error, not a silent skip. */
export async function stopProcess(child, name, timeoutMs = 3000) {
  if (!child || child.exitCode !== null) return;
  child.kill();
  const exited = await Promise.race([once(child, "exit").then(() => true), new Promise((resolvePromise) => setTimeout(() => resolvePromise(false), timeoutMs))]);
  if (!exited) { child.kill("SIGKILL"); throw new Error(`${name} did not exit within ${timeoutMs} ms`); }
}
