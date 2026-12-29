import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { authCanonical, classifyAutofillUrl, exactAllowedPageMatch, handoffCandidates, isValidIntegrationToken, lookalikeVaultEntries, metadataForActiveOrigin, normalizeAppOrigin, normalizeLoopbackBrokerUrl, sanitizeCredentialMetadata, validateCredential } from "./security.js";
import { createHmac } from "node:crypto";

test("the release extension permits a configured HTTPS origin and rejects HTTP", async () => {
  const manifest = JSON.parse(await readFile(new URL("./manifest.json", import.meta.url), "utf8"));
  assert.deepEqual(manifest.externally_connectable.matches, ["https://*/*"]);
  assert.equal(normalizeAppOrigin("http://localhost:5173"), "");
  assert.equal(normalizeAppOrigin("http://127.0.0.1:5173"), "");
  assert.equal(normalizeAppOrigin("https://vault.example.test:8443/"), "https://vault.example.test:8443");
  assert.equal(normalizeAppOrigin("http://localhost:5173", true), "http://localhost:5173");
  assert.equal(normalizeAppOrigin("ftp://localhost/", true), "");
  assert.equal(normalizeAppOrigin("https://user@vault.example.test/"), "");
});

test("broker URL is restricted to HTTP loopback", () => {
  assert.equal(normalizeLoopbackBrokerUrl("http://127.0.0.1:7341"), "http://127.0.0.1:7341");
  assert.equal(normalizeLoopbackBrokerUrl("http://localhost:7341"), "");
  assert.equal(normalizeLoopbackBrokerUrl("https://127.0.0.1:7341"), "");
  assert.equal(normalizeLoopbackBrokerUrl("http://127.0.0.1.evil.test:7341"), "");
});

test("pairing token must decode to exactly 32 bytes", () => {
  assert.equal(isValidIntegrationToken("A".repeat(43)), true);
  assert.equal(isValidIntegrationToken("A".repeat(42)), false);
  assert.equal(isValidIntegrationToken("!".repeat(43)), false);
});

test("credential boundary keeps only an allowed sign-in provider and display label", () => {
  const base = {
    id: "sso", title: "Docs", space: "personal", path: "個人 / Docs",
    username: String(), password: String(), urls: ["https://docs.example.test/login"],
    autoTypeRules: [], totp: String(), idpOrigins: [],
  };
  assert.deepEqual(validateCredential({ ...base, signInWith: { provider: "google", accountLabel: "仕事用" } })?.signInWith,
    { provider: "google", accountLabel: "仕事用" });
  assert.deepEqual(handoffCandidates([{ ...base, signInWith: { provider: "google", accountLabel: "仕事用" } }],
    { email: String(), hosts: ["docs.example.test"] }), []);
  assert.equal(validateCredential({ ...base, signInWith: { provider: "unknown", accountLabel: "仕事用" } }), null);
  assert.equal(validateCredential({ ...base, signInWith: { provider: "google", accountEntryId: "account" } }), null);
});

test("broker metadata contains only local id and normalized allowed origins", () => {
  const metadata = sanitizeCredentialMetadata({ id: "id", title: "n8n", space: "shared", path: "顧客 / n8n", username: "owner@example.jp", password: "secret", urls: ["https://example.test/login", "https://example.test/other", "http://192.168.1.20/login", "http://unsafe.test"] });
  assert.equal("username" in metadata, false);
  assert.equal("usernameHint" in metadata, false);
  assert.equal("password" in metadata, false);
  assert.equal("title" in metadata, false);
  assert.equal("path" in metadata, false);
  assert.equal("space" in metadata, false);
  assert.deepEqual(metadata, { id: "id", origins: ["https://example.test", "http://192.168.1.20"] });
});

test("AI target requires an exact allowed scheme, host, and port", () => {
  assert.equal(exactAllowedPageMatch("https://example.test/login", "https://example.test/login"), true);
  assert.equal(exactAllowedPageMatch("http://example.test/login", "https://example.test/login"), false);
  assert.equal(exactAllowedPageMatch("http://192.168.1.20/other", "http://192.168.1.20/login"), true);
  assert.equal(exactAllowedPageMatch("http://192.168.1.20:8080/login", "http://192.168.1.20/login"), false);
});

test("LAN HTTP policy accepts only the shared fixture allowlist", async () => {
  const fixtures = JSON.parse(await readFile(new URL("./lan-origin-fixtures.json", import.meta.url), "utf8"));
  for (const fixture of fixtures) {
    const result = classifyAutofillUrl(fixture.url);
    assert.equal(result.allowed, fixture.allowed, fixture.url);
    if (fixture.allowed) {
      assert.equal(result.origin, fixture.origin, fixture.url);
      assert.equal(result.transport, fixture.transport, fixture.url);
      if (fixture.risk) assert.equal(result.risk, fixture.risk, fixture.url);
    }
  }
});

test("registration exposes at most ten ids for the active origin only", () => {
  const credentials = Array.from({ length: 14 }, (_, index) => ({ id: `id-${index}`, urls: [index === 13 ? "https://other.test" : `https://example.test/login/${index}`] }));
  const entries = metadataForActiveOrigin(credentials, "https://example.test");
  assert.equal(entries.length, 10);
  assert.ok(entries.every((entry) => entry.origins.length === 1 && entry.origins[0] === "https://example.test"));
  assert.ok(entries.every((entry) => !entry.id.includes("13")));
});

test("browser auth canonical codec matches the broker fixture", async () => {
  const fixture = JSON.parse(await readFile(new URL("../broker/auth-fixtures.json", import.meta.url), "utf8"));
  const challenge = fixture.challenge;
  const fields = [1, "request", challenge.clientKind, challenge.bootId, challenge.challengeNonce, challenge.clientNonce, challenge.expiresAt, fixture.method, fixture.path, fixture.bodySha256];
  const proof = createHmac("sha256", Buffer.from(fixture.token, "base64url")).update(authCanonical(fields)).digest("base64url");
  assert.equal(proof, fixture.requestProof);
});

test("browser broker authentication bounds both unauthenticated response phases", async () => {
  const source = await readFile(new URL("./security.js", import.meta.url), "utf8");
  assert.match(source, /new AbortController\(\)/u);
  assert.match(source, /size > limit/u);
  assert.match(source, /BROKER_RESPONSE_TOO_LARGE/u);
  assert.doesNotMatch(source, /Authorization\s*:/u);
});

test("local-app handoff candidates match exact credential hosts and username email", async () => {
  const { handoffCandidates, isLoopbackDeliverUrl } = await import("./security.js");
  const credentials = [
    { id: "a", title: "Mail", space: "personal", path: "個人 / Mail", username: "user@example.com", password: "x", urls: ["https://mail.example.com/login"], autoTypeRules: [] },
    { id: "b", title: "Other", space: "shared", path: "共有 / Other", username: "someone@other.test", password: "y", urls: ["https://other.test"], autoTypeRules: [] },
    { id: "c", title: "EmailOnly", space: "shared", path: "共有 / EmailOnly", username: "User@Example.com", password: "z", urls: ["https://unrelated.test"], autoTypeRules: [] },
    { id: "d", title: "PublicHttp", space: "shared", path: "共有 / PublicHttp", username: "n", password: "w", urls: ["http://example.com/login"], autoTypeRules: [] },
  ];
  const matches = handoffCandidates(credentials, { email: "user@example.com", hosts: ["imap.example.com", "smtp.example.com", "mail.example.com"] });
  assert.deepEqual(handoffCandidates(credentials, { email: "", hosts: ["example.com"] }), []);
  assert.deepEqual(matches.map((item) => [item.credential.id, item.matchReason, item.siteOrigin]), [
    ["a", "host+email", "https://mail.example.com"],
    ["c", "email", null],
  ]);
  assert.equal(isLoopbackDeliverUrl("http://127.0.0.1:8123/v1/keyvault/deliver"), true);
  assert.equal(isLoopbackDeliverUrl("http://localhost:8123/v1/keyvault/deliver"), false);
  assert.equal(isLoopbackDeliverUrl("http://127.0.0.1/v1/keyvault/deliver"), false);
});

test("app unlock discovery prefers an exact profile hint, then the registered app name", async () => {
  const { handoffCandidates } = await import("./security.js");
  const credentials = [
    { id: "profile", title: "Desktop", path: "個人 / Apps / Desktop", username: "", password: "value-not-real", urls: [], searchHints: ["desktop", "PC-PRIME-CORE"] },
    { id: "app", title: "Mail-Thunder", path: "個人 / Apps / Mail-Thunder", username: "", password: "other-not-real", urls: [], searchHints: ["mail-thunder"] },
  ];
  const matches = handoffCandidates(credentials, { email: "", hosts: [], profileHint: "ＰＣ－ＰＲＩＭＥ－ＣＯＲＥ" }, { appUnlock: true, appName: "Mail-Thunder" });
  assert.deepEqual(matches.map((item) => [item.credential.id, item.matchReason]), [["profile", "profile"]]);
  const appFallback = handoffCandidates(credentials, { email: "", hosts: [], profileHint: "missing" }, { appUnlock: true, appName: "Mail-Thunder" });
  assert.deepEqual(appFallback.map((item) => [item.credential.id, item.matchReason]), [["app", "app"]]);
  assert.deepEqual(handoffCandidates(credentials, { email: "", hosts: [], profileHint: "PC-PRIME-CORE" }), [], "profileHint is inert outside app_unlock discovery");
  assert.equal(JSON.stringify(matches).includes("value-not-real"), true, "the unlocked session owns delivery values");
  assert.equal(JSON.stringify(matches.map(({ credential: _credential, ...item }) => item)).includes("value-not-real"), false);
});

test("bootstrap token is taken from the real broker bridge once and rejected otherwise", async () => {
  const { decodeBrokerToken } = await import("../broker/dist/config.js");
  const { createHttpBridge, listenHttpBridge } = await import("../broker/dist/http-bridge.js");
  const { BrokerStore } = await import("../broker/dist/store.js");
  const tokenText = Buffer.alloc(32, 3).toString("base64url");
  const { createServer } = await import("node:net");
  const probe = createServer();
  await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const port = probe.address().port;
  await new Promise((resolve) => probe.close(resolve));
  const extensionOrigin = `chrome-extension://${"f".repeat(32)}`;
  // Node is not a browser; the broker would refuse it (broker/test/spoof-redteam.test.ts). This case tests the client parsing.
  const bridge = createHttpBridge({ port, token: decodeBrokerToken(tokenText), extensionOrigin, allowNonBrowserBootstrap: true }, new BrokerStore());
  await listenHttpBridge(bridge, port);
  const endpoint = "http://127.0.0.1:" + port + "/v1/auth/bootstrap";
  const post = () => fetch(endpoint, {
    method: "POST", headers: { Origin: extensionOrigin, "Content-Type": "application/json" }, body: "{}",
  });
  try {
    const response = await post();
    assert.equal(response.status, 200);
    const value = await response.json();
    assert.equal(value.version, 1);
    assert.match(value.token, /^[A-Za-z0-9_-]{43}$/u);
    assert.notEqual(value.token, tokenText);
    assert.equal((await post()).status, 404);
  } finally {
    await new Promise((resolve) => bridge.close(resolve));
  }
});

test("loopback deliverUrl policy matches the shared fixture (same vectors as broker/test/app-handoff.test.ts)", async () => {
  const { isLoopbackDeliverUrl } = await import("./security.js");
  const fixtures = JSON.parse(await readFile(new URL("./loopback-deliver-fixtures.json", import.meta.url), "utf8"));
  assert.ok(fixtures.length >= 15);
  for (const fixture of fixtures) assert.equal(isLoopbackDeliverUrl(fixture.url), fixture.loopback, fixture.url);
});

// Never stay silent when there is no candidate. The real defense is that candidates are offered only on the
// registered origin, and that already works. What was added is only a warning, so that silence does not
// lead the person to type the password in by hand.
test("a page with no candidate names the vault entry whose host it resembles", () => {
  const vault = [
    { id: "bank", title: "銀行", path: "共有 / 銀行", username: "user@example.test", password: "x", urls: ["https://microsoft.com/login"] },
    { id: "mail", title: "メール", path: "個人 / メール", username: "user@example.test", password: "x", urls: ["https://mail.example.jp/webmail"] },
  ];
  // Look-alike characters (rn -> m)
  const confusable = lookalikeVaultEntries(vault, "https://rnicrosoft.com/login");
  assert.equal(confusable.length, 1);
  assert.equal(confusable[0].id, "bank");
  assert.equal(confusable[0].expectedHost, "microsoft.com");
  // One character off
  assert.equal(lookalikeVaultEntries(vault, "https://microsotf.com/login")[0]?.id, "bank");
  // The registered host swallowed as leading labels of another domain
  assert.equal(lookalikeVaultEntries(vault, "https://mail.example.jp.secure-login.test/")[0]?.id, "mail");
  // Punycode cannot be judged by eye, so always report it when it is close
  assert.equal(lookalikeVaultEntries(vault, "https://xn--mirosoft-x2a.com/login")[0]?.id, "bank");
  // No warning for the real host or its subdomains (those appear as normal candidates)
  assert.deepEqual(lookalikeVaultEntries(vault, "https://microsoft.com/login"), []);
  assert.deepEqual(lookalikeVaultEntries(vault, "https://login.microsoft.com/"), []);
  // Do not raise suspicion on every unrelated site
  assert.deepEqual(lookalikeVaultEntries(vault, "https://news.example.org/"), []);
});

test("native bootstrap accepts the versioned scoped credential only", async () => {
  const { tokenFromNativeAnswer, isFirefoxExtensionUrl } = await import("./security.js");
  const token = "H".repeat(43);
  assert.equal(tokenFromNativeAnswer({ token, version: 3 }), token);
  assert.equal(tokenFromNativeAnswer({ token, version: 2 }), null);
  assert.equal(tokenFromNativeAnswer({ token }), null);
  assert.equal(tokenFromNativeAnswer({ token, extra: 1 }), null);
  assert.equal(tokenFromNativeAnswer({ token: "short" }), null);
  assert.equal(tokenFromNativeAnswer({ applied: false, result_code: "INVALID_REQUEST" }), null);
  assert.equal(tokenFromNativeAnswer(null), null);
  assert.equal(tokenFromNativeAnswer([token]), null);
  assert.equal(isFirefoxExtensionUrl("moz-extension://3f2a9c4e-8b1d-4e6f-9a7c-2d5b8e1f0a63/"), true);
  assert.equal(isFirefoxExtensionUrl("chrome-extension://ldpehloghmdpjckjofcmliembdjnhmkb/"), false);
});

// Real parts: the built native host process, Native Messaging framing, and a CurrentUser DPAPI token file.
test("the browser worker rejects a token request sent directly to the Node native host", { skip: process.platform !== "win32", timeout: 60_000 }, async () => {
  const { NATIVE_BOOTSTRAP_REQUEST, tokenFromNativeAnswer } = await import("./security.js");
  const { execFileSync, spawn } = await import("node:child_process");
  const { mkdtemp, mkdir, rm, writeFile } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const token = "Ff".repeat(21) + "x";
  const localAppData = await mkdtemp(join(tmpdir(), "kv-ext-firefox-token-"));
  try {
    const state = join(localAppData, "com.ryuko.keyvault", "native-state");
    await mkdir(state, { recursive: true });
    const seal = "$ErrorActionPreference='Stop';Add-Type -AssemblyName System.Security;" +
      "$p=[Text.Encoding]::UTF8.GetBytes($env:KV_TEST_TOKEN);" +
      "[Console]::Out.Write([Convert]::ToBase64String([System.Security.Cryptography.ProtectedData]::Protect($p,$null,'CurrentUser')))";
    const sealed = execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(seal, "utf16le").toString("base64")],
      { windowsHide: true, env: { ...process.env, KV_TEST_TOKEN: token } });
    await writeFile(join(state, "broker-token"), sealed);
    const ask = (browser) => new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [new URL("../broker/dist/fill-host.js", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")], {
        env: { ...process.env, LOCALAPPDATA: localAppData, KV_FILL_HOST_BROWSER: browser }, windowsHide: true,
      });
      let bytes = Buffer.alloc(0);
      child.stdout.on("data", (chunk) => {
        bytes = Buffer.concat([bytes, chunk]);
        if (bytes.length >= 4 && bytes.length >= 4 + bytes.readUInt32LE(0)) {
          resolve(JSON.parse(bytes.subarray(4, 4 + bytes.readUInt32LE(0)).toString("utf8")));
          child.kill();
        }
      });
      child.once("error", reject);
      const body = Buffer.from(JSON.stringify(NATIVE_BOOTSTRAP_REQUEST));
      const header = Buffer.alloc(4); header.writeUInt32LE(body.length, 0);
      child.stdin.write(Buffer.concat([header, body]));
    });
    assert.equal(tokenFromNativeAnswer(await ask("firefox")), null);
    assert.equal(tokenFromNativeAnswer(await ask("")), null, "a Chromium launch must not hand the token out");
  } finally {
    await rm(localAppData, { recursive: true, force: true });
  }
});

test("a pairing key arriving on its own never turns the connection back on after a person turned it off", async () => {
  const { brokerSwitchAfterSave, settingsWithBootstrapToken } = await import("./security.js");
  const token = "A".repeat(43);
  const fresh = settingsWithBootstrapToken({ appOrigin: "", aiBrokerEnabled: false, integrationToken: "" }, token, "http://127.0.0.1:7341");
  assert.equal(fresh.aiBrokerEnabled, true, "a new install still connects by itself");
  const off = { ...fresh, integrationToken: "", ...brokerSwitchAfterSave(fresh, false) };
  const again = settingsWithBootstrapToken(off, token, "http://127.0.0.1:7341");
  assert.equal(again.aiBrokerEnabled, false);
  assert.equal(again.integrationToken, token);
  assert.equal({ ...off, ...brokerSwitchAfterSave(off, false) }.aiBrokerTurnedOff, true, "saving something else keeps it off");
  assert.deepEqual(brokerSwitchAfterSave(off, true), { aiBrokerEnabled: true, aiBrokerTurnedOff: false });
  assert.equal(brokerSwitchAfterSave({ aiBrokerEnabled: false }, false).aiBrokerTurnedOff, false, "a box that was never on was not turned off");
});

test("the app address may be left empty when saving, but a wrong one is refused", async () => {
  const { appOriginToSave } = await import("./security.js");
  assert.equal(appOriginToSave("  "), "");
  assert.equal(appOriginToSave("https://vault.example.test/x"), "https://vault.example.test");
  assert.equal(appOriginToSave("http://vault.example.test"), null);
});

test("a passkey request may only name its own site or a parent of it", async () => {
  const { passkeyRpIdMatches } = await import("./security.js");
  assert.equal(passkeyRpIdMatches("https://login.example.test", "example.test"), true);
  assert.equal(passkeyRpIdMatches("https://example.test", "example.test"), true);
  assert.equal(passkeyRpIdMatches("https://example.test", "login.example.test"), false);
  assert.equal(passkeyRpIdMatches("https://badexample.test", "example.test"), false);
  assert.equal(passkeyRpIdMatches("https://example.test", "test"), false);
  assert.equal(passkeyRpIdMatches("https://example.test", undefined), false);
});

test("a desktop that never answers is asked less and less often", async () => {
  const { nextBootstrapTry } = await import("./security.js");
  let state = null;
  const waits = [];
  for (let index = 0; index < 8; index += 1) { state = nextBootstrapTry(state, 1000); waits.push((state.notBefore - 1000) / 60_000); }
  assert.deepEqual(waits, [1, 2, 4, 8, 10, 10, 10, 10]);
});
