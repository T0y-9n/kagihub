import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";

// Edge runs the same unpacked extension as Chrome. Two things decide whether it can reach the native
// host: Edge computes the extension id from the manifest `key` exactly as Chrome does, so every place
// that names the allowed caller must hold that one id; and Edge reads its own registry key
// (HKCU\Software\Microsoft\Edge\NativeMessagingHosts), which the app must write and the uninstaller remove.
const read = (path) => readFile(new URL(path, import.meta.url), "utf8");

async function pinnedId() {
  const manifest = JSON.parse(await read("./manifest.json"));
  const digest = createHash("sha256").update(Buffer.from(manifest.key, "base64")).digest().subarray(0, 16);
  return [...digest].map((byte) => `${String.fromCharCode(97 + (byte >> 4))}${String.fromCharCode(97 + (byte & 15))}`).join("");
}

test("every allowed-caller declaration names the id Chrome and Edge derive from the manifest key", async () => {
  const id = await pinnedId();
  const origin = `chrome-extension://${id}/`;
  const hostTemplate = JSON.parse(await read("../broker/native-messaging/link.ryuko.keyvault.fill.json"));
  assert.deepEqual(hostTemplate.allowed_origins, [origin]);
  assert.match(await read("../broker/src/fill-host.ts"), new RegExp(`OFFICIAL_EXTENSION_ID = '${id}'`, "u"));
  assert.match(await read("../src-tauri/src/native_fill_host.rs"), new RegExp(`EXTENSION_ORIGIN: &str = "${origin}"`, "u"));
  assert.match(await read("../broker/src/windows-mcp-launcher.ts"), new RegExp(`KV_BROKER_EXTENSION_ORIGIN = 'chrome-extension://${id}'`, "u"));
  assert.match(await read("../scripts/windows/payload/Common.ps1"), new RegExp(`KeyVaultExtensionId = '${id}'`, "u"));
});

test("the desktop registers the native host for Chrome and Edge and the uninstaller removes both", async () => {
  const rust = await read("../src-tauri/src/native_fill_host.rs");
  const browsers = rust.match(/for browser in \[([^\]]*)\]/u);
  assert.ok(browsers, "the registration loop must name its browsers");
  assert.deepEqual(Array.from(browsers[1].matchAll(/"([^"]+)"/gu), (match) => match[1]), ["Google\\\\Chrome", "Microsoft\\\\Edge"]);
  assert.match(rust, /\{registry_root\}\\\\\{browser\}\\\\NativeMessagingHosts\\\\\{HOST_NAME\}/u);

  const hooks = await read("../src-tauri/windows/native-host-hooks.nsh");
  const preuninstall = (hooks.split("!macro NSIS_HOOK_PREUNINSTALL")[1]?.split("!macroend")[0] ?? "")
    .split(/\r?\n/u).map((line) => line.trim());
  for (const browser of ["Google\\Chrome", "Microsoft\\Edge"]) {
    // Whole-line match: a commented-out line (";" prefix) must not count as removal.
    assert.ok(preuninstall.includes(`DeleteRegKey HKCU "Software\\${browser}\\NativeMessagingHosts\\link.ryuko.keyvault.fill"`), browser);
  }
});
