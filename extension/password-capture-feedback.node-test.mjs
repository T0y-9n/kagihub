import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { runInNewContext } from "node:vm";
import test from "node:test";

const context = {};
runInNewContext(await readFile(new URL("./password-capture-feedback.js", import.meta.url), "utf8"), context);
const failure = context.__keyVaultPasswordCaptureFeedback?.failure;

test("explains how to connect a configured vault before retrying an unsaved login", () => {
  assert.equal(typeof failure, "function", "capture feedback helper must be available");
  const notice = failure({ error: "VAULT_NOT_BOUND", appConfigured: true });
  assert.equal(notice.kind, "vault-not-bound");
  const message = notice.message;
  assert.match(message, /保存されていません/u);
  assert.match(message, /鍵ハブを開いて解錠/u);
  assert.match(message, /ブラウザ自動入力/u);
  assert.match(message, /拡張機能ID/u);
  assert.match(message, /再度ログイン/u);
});

test("explains where to configure the app URL when the extension is not configured", () => {
  const notice = failure({ error: "VAULT_NOT_BOUND", appConfigured: false });
  assert.match(notice.message, /拡張の「接続設定」/u);
  assert.match(notice.message, /鍵ハブのURL/u);
  assert.match(notice.message, /ブラウザ自動入力/u);
  assert.match(notice.message, /再度ログイン/u);
});

test("shows the queue-limit explanation only when no browser notification was delivered", () => {
  assert.equal(typeof failure, "function", "capture feedback helper must be available");
  const notice = failure({ error: "CAPTURE_QUEUE_FULL" }, 10);
  assert.equal(notice.kind, "queue-full");
  assert.match(notice.message, /10件/u);
  assert.equal(failure({ error: "CAPTURE_QUEUE_FULL", notificationDelivered: true }, 10), null);
});

test("does not invent capture guidance for unrelated failures", () => {
  assert.equal(typeof failure, "function", "capture feedback helper must be available");
  assert.equal(failure({ error: "SITE_NOT_ALLOWED" }), null);
});

test("explains that an unexpected capture processing failure did not save the login", () => {
  const notice = failure({ error: "CAPTURE_FAILED", detail: "fixture-private-diagnostic" });

  assert.equal(notice?.kind, "capture-failed");
  assert.match(notice?.message ?? "", /保存されていません/u);
  assert.equal((notice?.message ?? "").includes("fixture-private-diagnostic"), false);
});
