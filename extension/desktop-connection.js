// The extension's side of its connection to the desktop app (the rules are in desktop-trust.js).
// Connecting is always started by the person, from the settings page: an extension that is not connected asks the
// desktop for nothing, so a program that answers in the desktop's place never gets chosen silently.
import { isToken, pairingCode, pairingCommitment, randomToken, verifyDesktopAnswer } from "./desktop-trust.js";

/** How long the number waits for the person's answer. */
export const PAIRING_LIFETIME_MS = 2 * 60_000;

/**
 * @param {object} deps
 * @param {(message: object) => Promise<any>} deps.send the native host
 * @param {() => Promise<{deviceFillKeyId: string, publicKeyBase64url: string, privateKey: CryptoKey}>} deps.loadFillKey
 * @param {{get: () => Promise<string|undefined>, set: (key: string) => Promise<unknown>}} deps.trustedApp the desktop's public key
 * @param {{get: () => Promise<any>, set: (value: object|null) => Promise<unknown>}} deps.waiting the number not answered yet
 */
export function createDesktopConnection({ send, loadFillKey, trustedApp, waiting }) {
  async function ask(step, extra = {}) {
    const key = await loadFillKey();
    const request = {
      type: "vault.session_request", step, challenge: randomToken(),
      device_fill_key_id: key.deviceFillKeyId, public_key_base64url: key.publicKeyBase64url, ...extra,
    };
    const answer = await send(request).catch(() => { throw new Error("DESKTOP_NOT_INSTALLED"); });
    // The native host itself says these two, so they carry no signature. Neither hands over anything.
    if (answer?.status === "locked") throw new Error("DESKTOP_LOCKED");
    if (answer?.status === "timeout") throw new Error("DESKTOP_NO_ANSWER");
    return { key, request, answer };
  }

  return {
    connected: async () => isToken(await trustedApp.get()),

    /** The signed "ok" answer of the connected desktop, with the key that opens its capsule. */
    async session() {
      const appPublicKey = await trustedApp.get();
      if (!isToken(appPublicKey)) throw new Error("DESKTOP_NOT_CONNECTED");
      const { key, request, answer } = await ask("session");
      const genuine = await verifyDesktopAnswer(request, answer, appPublicKey);
      if (genuine.status !== "ok") throw new Error(genuine.status === "denied" ? "DESKTOP_DENIED" : "DESKTOP_NOT_CONNECTED");
      return { answer: genuine, key };
    },

    /** Agrees on the number with whoever answers. Nothing is trusted until `finish(true)`. */
    async start() {
      await waiting.set(null);
      const nonce = randomToken();
      const key = await loadFillKey();
      const commitment = await pairingCommitment({ device_fill_key_id: key.deviceFillKeyId, public_key_base64url: key.publicKeyBase64url }, nonce);
      const first = await ask("pair_start", { commitment });
      const appPublicKey = first.answer?.app_public_key;
      const started = await verifyDesktopAnswer(first.request, first.answer, appPublicKey);
      if (started.status !== "pairing" || !isToken(started.app_nonce)) throw new Error("DESKTOP_DENIED");
      const second = await ask("pair_confirm", { nonce });
      const confirmed = await verifyDesktopAnswer(second.request, second.answer, appPublicKey);
      if (confirmed.status !== "consent_required") throw new Error("DESKTOP_DENIED");
      const code = await pairingCode({ request: second.request, appPublicKey, extensionNonce: nonce, appNonce: started.app_nonce });
      await waiting.set({ appPublicKey, code, expiresAt: Date.now() + PAIRING_LIFETIME_MS });
      return { code };
    },

    /** The person compared the two numbers. Only the number they were shown can be accepted. */
    async finish(same, code) {
      const pending = await waiting.get();
      await waiting.set(null);
      if (!same) return;
      if (!pending || pending.code !== code || !(pending.expiresAt > Date.now()) || !isToken(pending.appPublicKey)) throw new Error("DESKTOP_PAIRING_EXPIRED");
      await trustedApp.set(pending.appPublicKey);
    },
  };
}
