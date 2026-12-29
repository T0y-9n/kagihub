// ---- Generated passwords the vault has not taken yet ----
// The app may already have changed the mailbox to a password only this extension knows, so losing it locks the
// owner out. chrome.storage.session is the working copy, but closing the browser empties it, so the same records
// are also kept in chrome.storage.local, sealed with AES-GCM.
//
// The key is a non-extractable CryptoKey in IndexedDB. That keeps the value out of every readable file and
// export; it does not protect against someone who can run code as this extension or copy the whole browser
// profile. The sealed copy exists only until the vault acknowledges the records.

import { ROTATION_STAGED_KEY, validateStagedRecord } from "../password-rotation.js";

export const ROTATION_SEALED_KEY = "rotationStagedSealed";
const KEY_DB = "kv-rotation";
const KEY_ID = "staged";
const CONTEXT = new TextEncoder().encode("key-vault:rotation-staged:v1");

const encode = (bytes) => btoa(String.fromCharCode(...bytes));
const decode = (text) => Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
const settled = (request) => new Promise((resolve, reject) => {
  request.onsuccess = () => resolve(request.result);
  request.onerror = () => reject(request.error);
});

async function withKeys(mode, run) {
  const opening = indexedDB.open(KEY_DB, 1);
  opening.onupgradeneeded = () => opening.result.createObjectStore("keys");
  const database = await settled(opening);
  try {
    const transaction = database.transaction("keys", mode);
    const done = new Promise((resolve, reject) => {
      transaction.oncomplete = resolve;
      transaction.onabort = transaction.onerror = () => reject(transaction.error);
    });
    const [result] = await Promise.all([settled(run(transaction.objectStore("keys"))), done]);
    return result;
  } finally { database.close(); }
}

const readKey = () => withKeys("readonly", (keys) => keys.get(KEY_ID));

async function readOrCreateKey() {
  const existing = await readKey();
  if (existing) return existing;
  const created = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  // The key must be stored before anything is sealed with it.
  await withKeys("readwrite", (keys) => keys.put(created, KEY_ID));
  return created;
}

async function seal(records) {
  const key = await readOrCreateKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = new TextEncoder().encode(JSON.stringify(records));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: CONTEXT }, key, plain));
  return { version: 1, iv: encode(iv), ciphertext: encode(ciphertext) };
}

/** Throws when the key store cannot be read (try again later); returns [] when the copy can never be opened. */
async function unseal(sealed) {
  if (sealed.version !== 1 || typeof sealed.iv !== "string" || typeof sealed.ciphertext !== "string") return [];
  const key = await readKey();
  if (!key) return [];
  try {
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: decode(sealed.iv), additionalData: CONTEXT }, key, decode(sealed.ciphertext));
    return JSON.parse(new TextDecoder().decode(plain));
  } catch { return []; }
}

const valid = (value) => (Array.isArray(value) ? value : []).map(validateStagedRecord).filter(Boolean);

/** The staged records. Callers run one at a time: handoff.js holds its record lock around every use. */
export function createRotationStore({ storage, localStorageArea }) {
  return {
    async read() {
      const working = (await storage.get(ROTATION_STAGED_KEY))[ROTATION_STAGED_KEY];
      if (Array.isArray(working)) return valid(working);
      // No working copy: the browser or the extension was restarted since the last write.
      const sealed = (await localStorageArea.get(ROTATION_SEALED_KEY))[ROTATION_SEALED_KEY];
      if (!sealed) return [];
      const records = valid(await unseal(sealed));
      await storage.set({ [ROTATION_STAGED_KEY]: records });
      return records;
    },
    /** Resolves only when the records would survive a restart. */
    async write(records) {
      if (records.length) await localStorageArea.set({ [ROTATION_SEALED_KEY]: await seal(records) });
      else await localStorageArea.remove(ROTATION_SEALED_KEY);
      await storage.set({ [ROTATION_STAGED_KEY]: records });
    },
  };
}
