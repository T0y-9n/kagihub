import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { isDeepStrictEqual } from "node:util";
import { runInNewContext } from "node:vm";
import test from "node:test";

const context = { FormData, URL };
runInNewContext(await readFile(new URL("./password-capture-fields.js", import.meta.url), "utf8"), context);
const selectPasswordSubmission = fields => {
  const result = context.__keyVaultPasswordCaptureFields.selectPasswordSubmission(fields);
  return result === null ? null : JSON.parse(JSON.stringify(result));
};
const readSelectedPasswordSubmission = (fields, selection, formData) => {
  const result = context.__keyVaultPasswordCaptureFields.readSelectedPasswordSubmission(fields, selection, formData);
  return result === null ? null : JSON.parse(JSON.stringify(result));
};
const assertSensitiveResult = (actual, expected, message) => assert.ok(isDeepStrictEqual(actual, expected), message);
const assertNoCandidate = actual => assert.ok(actual === null, "candidate must not be created");
test("credential comparison failures omit the compared values", () => {
  let failure;
  try {
    assertSensitiveResult({ username: "generated-account", password: "generated-password" },
      { username: "different-account", password: "different-password" }, "submitted values did not match");
  } catch (error) {
    failure = error;
  }
  assert.ok(failure instanceof Error, "comparison failure must remain an assertion error");
  assert.ok(failure.message.includes("submitted values did not match"), "comparison failure must keep its fixed diagnostic");
  assert.ok(failure.actual === false && failure.expected === true, "comparison error must retain only boolean result values");
  assert.ok(!failure.message.includes("generated-password") && !failure.message.includes("different-password"), "comparison diagnostic must not reveal form values");
});
test("selects one named login id and password without reading field values", () => {
  const fields = [
    { type: "email", name: "account", autocomplete: "username", value: "user@example.test", order: 0, visible: true },
    { type: "password", name: "password", autocomplete: "current-password", value: "generated-login-test", order: 1, visible: true },
  ];
  assertSensitiveResult(selectPasswordSubmission(fields), { usernameIndex: 0, passwordIndexes: [1], passwordKind: "current" }, "only field indexes may leave the selector");
  assert.ok(fields[1].value === "generated-login-test", "password field value changed");
});

test("selects only the new-password fields and ignores the old password", () => {
  const fields = [
    { type: "password", name: "old", autocomplete: "current-password", value: "old-test-value", order: 0, visible: true },
    { type: "password", name: "password", autocomplete: "new-password", value: "new-test-value", order: 1, visible: true },
    { type: "password", name: "confirm", autocomplete: "new-password", value: "new-test-value", order: 2, visible: true },
  ];
  assertSensitiveResult(selectPasswordSubmission(fields), { usernameIndex: null, passwordIndexes: [1, 2], passwordKind: "new" }, "only new-password field indexes may leave the selector");
});

test("does not treat a password-change form as login when its new-password field is unusable", () => {
  const oldPassword = { type: "password", name: "old", autocomplete: "current-password", value: "generated-old-value", order: 0, visible: true };
  const hiddenNewPassword = { type: "password", name: "new", autocomplete: "new-password", value: "generated-new-value", order: 1, visible: false };
  const readOnlyNewPassword = { ...hiddenNewPassword, visible: true, readOnly: true };
  const autofilledNewPassword = { ...hiddenNewPassword, visible: true, autofilled: true };

  for (const newPassword of [hiddenNewPassword, readOnlyNewPassword, autofilledNewPassword]) {
    assertNoCandidate(selectPasswordSubmission([oldPassword, newPassword]));
  }
});

test("ignores OTP fields and refuses ambiguous password or account fields", () => {
  assertNoCandidate(selectPasswordSubmission([
    { type: "text", name: "account", autocomplete: "username", value: "user", order: 0, visible: true },
    { type: "password", name: "password", autocomplete: "one-time-code", value: "123456", order: 1, visible: true },
  ]));
  assertNoCandidate(selectPasswordSubmission([
    { type: "text", name: "account", autocomplete: "username", value: "user", order: 0, visible: true },
    { type: "password", name: "password1", autocomplete: "", value: "one", order: 1, visible: true },
    { type: "password", name: "password2", autocomplete: "", value: "two", order: 2, visible: true },
  ]));
  assertNoCandidate(selectPasswordSubmission([
    { type: "email", name: "account1", autocomplete: "username", value: "one", order: 0, visible: true },
    { type: "text", name: "account2", autocomplete: "username", value: "two", order: 1, visible: true },
    { type: "password", name: "password", autocomplete: "current-password", value: "pass", order: 2, visible: true },
  ]));
});

test("ignores a Japanese one-time-password field", () => {
  assertNoCandidate(selectPasswordSubmission([
    { type: "password", name: "password", label: "ワンタイムパスワード", autocomplete: "", value: "generated-test-value", order: 0, visible: true },
  ]));
});

test("ignores a Japanese old-password field", () => {
  assertNoCandidate(selectPasswordSubmission([
    { type: "password", name: "password", label: "旧パスワード", autocomplete: "", value: "generated-test-value", order: 0, visible: true },
  ]));
});

test("ignores an old-password field whose name puts the old marker in parentheses", () => {
  assertNoCandidate(selectPasswordSubmission([
    { type: "password", name: "パスワード（旧）", label: "", autocomplete: "", value: "generated-test-value", order: 0, visible: true },
  ]));
});

test("ignores a disposable one-time-password field", () => {
  assertNoCandidate(selectPasswordSubmission([
    { type: "password", name: "使い捨てパスワード", label: "", autocomplete: "", value: "generated-test-value", order: 0, visible: true },
  ]));
});

test("keeps a new-password field when its instructions mention the old password", () => {
  assertSensitiveResult(selectPasswordSubmission([
    { type: "password", name: "new_password", label: "旧パスワードとは異なるものを入力。ワンタイムコードとは別です", autocomplete: "new-password", value: "generated-test-value", order: 0, visible: true },
  ]), { usernameIndex: null, passwordIndexes: [0], passwordKind: "new" }, "new-password field selection changed");
});

test("does not accept hidden, disabled, empty, or oversized fields", () => {
  const validId = { type: "text", name: "account", autocomplete: "username", value: "user", order: 0, visible: true };
  const validPass = { type: "password", name: "password", autocomplete: "current-password", value: "pass", order: 1, visible: true };
  assertNoCandidate(selectPasswordSubmission([validId, { ...validPass, disabled: true }]));
  assertNoCandidate(selectPasswordSubmission([validId, { ...validPass, visible: false }]));
  const selection = { usernameIndex: 0, passwordIndexes: [1], passwordKind: "current" };
  const empty = new FormData(); empty.set("account", "user"); empty.set("password", "");
  assertNoCandidate(readSelectedPasswordSubmission([validId, validPass], selection, empty));
  const oversized = new FormData(); oversized.set("account", "user"); oversized.set("password", "x".repeat(10_001));
  assertNoCandidate(readSelectedPasswordSubmission([validId, validPass], selection, oversized));
});

test("does not recapture KagiHub autofill values", () => {
  assertNoCandidate(selectPasswordSubmission([
    { type: "email", name: "account", autocomplete: "username", value: "generated-user", order: 0, visible: true, autofilled: true },
    { type: "password", name: "password", autocomplete: "current-password", value: "generated-password", order: 1, visible: true, autofilled: true },
  ]));
});

test("selects only field indexes so callers can read no other form values", () => {
  const submittedAccount = `submitted-account-${randomUUID()}`;
  const submittedPassword = `submitted-password-${randomUUID()}`;
  assertSensitiveResult(selectPasswordSubmission([
    { type: "text", autocomplete: "", value: "unrelated-secret", order: 0, visible: true },
    { type: "email", name: "account", autocomplete: "username", value: "account", order: 1, visible: true },
    { type: "password", name: "password", autocomplete: "current-password", value: "password", order: 2, visible: true },
  ]), { usernameIndex: 1, passwordIndexes: [2], passwordKind: "current" }, "only selected field indexes may leave the selector");
  const formData = new FormData(); formData.set("account", submittedAccount); formData.set("password", submittedPassword);
  const forbidden = { name: "not-submitted", get value() { throw new Error("unselected field must remain unread"); } };
  assertSensitiveResult(readSelectedPasswordSubmission([
    forbidden, { name: "account" }, { name: "password" },
  ], { usernameIndex: 1, passwordIndexes: [2], passwordKind: "current" }, formData), {
    username: submittedAccount, password: submittedPassword, passwordKind: "current",
  }, "selected values did not match the submitted form data");
});

test("does not select an unnamed password field that is absent from native form data", () => {
  assertNoCandidate(selectPasswordSubmission([
    { type: "password", name: "", autocomplete: "current-password", value: "not-submitted", order: 0, visible: true },
  ]));
});

test("does not produce a candidate when selected values are absent from native form data", () => {
  const fields = [
    { type: "email", name: "account", autocomplete: "username", value: "live-account", order: 0, visible: true },
    { type: "password", name: "password", autocomplete: "current-password", value: "live-password", order: 1, visible: true },
  ];
  const formData = new FormData(); formData.set("account", "live-account");
  assertNoCandidate(readSelectedPasswordSubmission(fields, { usernameIndex: 0, passwordIndexes: [1], passwordKind: "current" }, formData));
});
