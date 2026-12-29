import test from "node:test";
import assert from "node:assert/strict";
import { partitionSignInWithMatches, signInWithNotice } from "./sign-in-with.js";

test("sign-in-with matches are excluded from ordinary autofill candidates", () => {
  const matches = [
    { credential: { id: "sso", signInWith: { provider: "google", accountLabel: "仕事用" } }, score: 100 },
    { credential: { id: "ordinary" }, score: 80 },
  ];
  const partitioned = partitionSignInWithMatches(matches);
  assert.deepEqual(partitioned.autofill.map(({ credential }) => credential.id), ["ordinary"]);
  assert.deepEqual(partitioned.signInWith.map(({ credential }) => credential.id), ["sso"]);
});

test("notice is status text only and does not describe an action", () => {
  assert.deepEqual(signInWithNotice({ provider: "google", accountLabel: "仕事用" }), {
    type: "KV_SIGN_IN_WITH_NOTICE",
    role: "status",
    message: "Google でログインしてください",
  });
});

test("content script accepts only the status notice descriptor", async () => {
  await import("./sign-in-with-content.js");
  const descriptor = globalThis.KeyVaultSignInWithContent.noticeDescriptor({
    type: "KV_SIGN_IN_WITH_NOTICE", role: "status", message: "Google でログインしてください",
  });
  assert.deepEqual(descriptor, { role: "status", textContent: "Google でログインしてください" });
  assert.equal(globalThis.KeyVaultSignInWithContent.noticeDescriptor({ role: "button", message: "押す" }), null);
});

test("a login through an unlisted service is described without naming it", async () => {
  const { signInWithNotice } = await import("./sign-in-with.js");
  assert.equal(signInWithNotice({ provider: "other" }).message, "この項目は別のサービスのアカウントでログインします");
  assert.equal(signInWithNotice({ provider: "google" }).message, "Google でログインしてください");
});
