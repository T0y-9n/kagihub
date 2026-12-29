// Reloads this unpacked extension when a newer Key-Vault setup has replaced its files on disk.
// Chrome keeps running the files an unpacked extension loaded until the extension is reloaded or
// the browser restarts, so a fix shipped in a new setup never ran while Chrome stayed open.
// The fingerprint covers manifest.json, the content scripts it declares, and the service worker
// with every module it imports. It is kept in chrome.storage.session, which Chrome clears when the
// extension reloads or the browser restarts, i.e. exactly when the files are loaded afresh.

export const LOADED_FILES_KEY = "kvLoadedFilesFingerprint";

const IMPORT_PATTERN = /(?:\bimport\s*\(\s*|\bfrom\s*|\bimport\s+)["'](\.{1,2}\/[^"']+)["']/gu;

async function readOwnFile(path) {
  const response = await fetch(chrome.runtime.getURL(path), { cache: "no-store" });
  if (!response.ok) throw new Error(`SELF_RELOAD_READ ${path} ${response.status}`);
  return response.text();
}

/** Paths are relative to the extension root, without a leading "./". */
function resolveImport(fromPath, specifier) {
  const base = new URL(fromPath, "https://extension.invalid/");
  return new URL(specifier, base).pathname.slice(1);
}

export async function loadedFilesFingerprint() {
  const manifest = chrome.runtime.getManifest();
  const pending = [manifest.background?.service_worker,
    ...(manifest.content_scripts ?? []).flatMap((script) => [...(script.js ?? []), ...(script.css ?? [])])].filter(Boolean);
  const texts = new Map([["manifest.json", await readOwnFile("manifest.json")]]);
  while (pending.length) {
    const path = pending.shift();
    if (texts.has(path)) continue;
    const text = await readOwnFile(path);
    texts.set(path, text);
    if (path.endsWith(".js")) for (const match of text.matchAll(IMPORT_PATTERN)) pending.push(resolveImport(path, match[1]));
  }
  const joined = [...texts.keys()].sort().map((path) => `${path}\u0000${texts.get(path)}`).join("\u0000");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(joined));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Records the fingerprint of the files just loaded, or reloads when the files on disk differ. */
export async function reloadIfFilesReplaced() {
  // An extension installed from a store is updated by the browser itself.
  if (chrome.runtime.getManifest().update_url) return "store";
  const now = await loadedFilesFingerprint();
  const loaded = (await chrome.storage.session.get(LOADED_FILES_KEY))[LOADED_FILES_KEY];
  if (!loaded) {
    await chrome.storage.session.set({ [LOADED_FILES_KEY]: now });
    return "recorded";
  }
  if (loaded === now) return "same";
  chrome.runtime.reload();
  return "reloading";
}
