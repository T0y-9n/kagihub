import test from "node:test";
import assert from "node:assert/strict";
import {
  MAILBOX_PASSWORD_POLICY, ROTATION_PURPOSE, ROTATION_REPORT_WINDOW_MS,
  foldRotationOutcomes, generateFromClasses, generateMailboxPassword, stageRotationRecord,
  toDurableRecord, unresolvedNotice, validateBrokerRotation, validateStagedRecord,
} from "./password-rotation.js";
import { validatePendingHandoff } from "./background/handoff.js";

// Everything here runs against the real Web Crypto RNG of this Node process - no injected byte source.

const HANDOFF = "a".repeat(43);
const OTHER_HANDOFF = "b".repeat(43);

test("generated mailbox passwords satisfy the XServer panel constraints", () => {
  // https://www.xserver.ne.jp/manual/man_mail_bulkadd.php : 8 to 32 half-width characters,
// letters, digits and ! # $ % = ~ ^ | : _ [ ] { } . + - * /
  const allowed = new Set([...MAILBOX_PASSWORD_POLICY.classes.join("")]);
  assert.equal(MAILBOX_PASSWORD_POLICY.classes.join(""), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%=~^|:_[]{}.+-*/");
  assert.ok(MAILBOX_PASSWORD_POLICY.length >= 8 && MAILBOX_PASSWORD_POLICY.length <= 32);
  const seen = new Set();
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const password = generateMailboxPassword();
    assert.equal(password.length, MAILBOX_PASSWORD_POLICY.length);
    assert.ok([...password].every((character) => allowed.has(character)), `unexpected character in generated password`);
    for (const characters of MAILBOX_PASSWORD_POLICY.classes) {
      assert.ok([...password].some((character) => characters.includes(character)), "every character class must appear at least once");
    }
    assert.equal(seen.has(password), false, "generated passwords must not repeat");
    seen.add(password);
  }
});

test("the shared generator core rejects impossible requests and covers its whole alphabet", () => {
  assert.throws(() => generateFromClasses([], 10), /INVALID_CHARACTER_CLASSES/);
  assert.throws(() => generateFromClasses(["abc", ""], 10), /INVALID_CHARACTER_CLASSES/);
  assert.throws(() => generateFromClasses(["ab", "cd"], 1), /INVALID_LENGTH/);
  const observed = new Set();
  for (let attempt = 0; attempt < 400; attempt += 1) for (const character of generateFromClasses(["abc", "XYZ"], 6)) observed.add(character);
  assert.deepEqual([...observed].sort().join(""), "XYZabc");
});

test("a rotation handoff carries a second matcher whose email may be empty", () => {
  const now = 1_000;
  const base = {
    handoffId: HANDOFF, appId: "mail-thunder", displayName: "Mail-Thunder", requestId: "r1",
    purpose: ROTATION_PURPOSE, match: { email: "user@example.com", hosts: ["mail.example.com"] },
    apiMatch: { email: "", hosts: ["api.xserver.ne.jp"] }, createdAt: now, expiresAt: now + 120_000,
  };
  assert.deepEqual(validatePendingHandoff(base, now).apiMatch, { email: "", hosts: ["api.xserver.ne.jp"] });
  assert.equal(validatePendingHandoff({ ...base, apiMatch: undefined }, now).apiMatch, null);
  // an empty matcher would ask the human to pick from the whole vault
  assert.equal(validatePendingHandoff({ ...base, apiMatch: { email: "", hosts: [] } }, now), null);
  // only a rotation has a second matcher
  assert.equal(validatePendingHandoff({ ...base, purpose: "mail_account" }, now), null);
  assert.equal(validatePendingHandoff({ ...base, purpose: "something_else" }, now), null);
  assert.equal(validatePendingHandoff({ ...base, match: { email: "", hosts: [] } }, now), null);
});

test("broker rotation entries are accepted only in the fixed state set and carry no secret", () => {
  const valid = { handoffId: HANDOFF, appId: "mail-thunder", displayName: "Mail-Thunder", state: "ROTATION_PENDING", deliveredAt: 10, resolvedAt: null, verified: null };
  assert.deepEqual(validateBrokerRotation(valid), valid);
  assert.equal(validateBrokerRotation({ ...valid, state: "DELIVERED" }), null);
  assert.equal(validateBrokerRotation({ ...valid, handoffId: "short" }), null);
  assert.equal(validateBrokerRotation({ ...valid, deliveredAt: "10" }), null);
  assert.equal("newPassword" in validateBrokerRotation({ ...valid, newPassword: "leak" }), false);
});

test("staged records validate their shape and lose the value once the vault holds it", () => {
  const record = stageRotationRecord({ handoffId: HANDOFF, credentialId: "entry-1", credentialPath: "個人 / メール", newPassword: generateMailboxPassword(), stagedAt: 5 });
  assert.equal(record.outcome, null);
  assert.deepEqual(validateStagedRecord(record), record);
  assert.equal(validateStagedRecord({ ...record, newPassword: "short" }), null);
  assert.equal(validateStagedRecord({ ...record, outcome: "cancel" }), null);
  const durable = toDurableRecord(record);
  assert.equal(durable.newPassword, null);
  assert.equal(durable.handoffId, record.handoffId);
  assert.equal(JSON.stringify(durable).includes(record.newPassword), false);
});

// Personal and shared items can share an id; the record keeps the space the item was chosen from all the way
// to the vault, including after the value is dropped from the durable copy.
test("staged and durable records keep the space of the chosen item", () => {
  const record = stageRotationRecord({ handoffId: HANDOFF, credentialId: "entry-1", credentialPath: "共有 / メール", targetSpace: "shared", newPassword: generateMailboxPassword(), stagedAt: 5 });
  assert.equal(record.targetSpace, "shared");
  assert.equal(validateStagedRecord(record)?.targetSpace, "shared");
  assert.equal(toDurableRecord(record).targetSpace, "shared");
  assert.equal(validateStagedRecord(toDurableRecord(record))?.targetSpace, "shared");
  assert.equal(validateStagedRecord({ ...record, targetSpace: "team" }), null);
});

test("promote and rollback are folded in from the broker, and 24 h with no report is unresolved", () => {
  const stagedAt = 1_000_000;
  const records = [
    stageRotationRecord({ handoffId: HANDOFF, credentialId: "entry-1", credentialPath: "個人 / メール", newPassword: generateMailboxPassword(), stagedAt }),
    stageRotationRecord({ handoffId: OTHER_HANDOFF, credentialId: "entry-2", credentialPath: "個人 / メール2", newPassword: generateMailboxPassword(), stagedAt }),
  ];
  const rotation = (handoffId, state) => ({ handoffId, appId: "mail-thunder", displayName: "Mail-Thunder", state, deliveredAt: stagedAt, resolvedAt: null, verified: null });

  const promoted = foldRotationOutcomes(records, [rotation(HANDOFF, "ROTATION_PROMOTED"), rotation(OTHER_HANDOFF, "ROTATION_ROLLED_BACK")], stagedAt + 1000);
  assert.deepEqual(promoted.records.map((item) => item.outcome), ["promote", "rollback"]);
  assert.equal(promoted.resolved.length, 2);
  assert.deepEqual(promoted.unresolved, []);

  // still pending well inside the window: nothing is decided and nothing is shown to the human
  const waiting = foldRotationOutcomes(records, [rotation(HANDOFF, "ROTATION_PENDING")], stagedAt + 60_000);
  assert.deepEqual(waiting.records.map((item) => item.outcome), [null, null]);
  assert.deepEqual(waiting.unresolved, []);

  // the broker declared it unresolved, and the local clock agrees once the window has passed
  const stale = foldRotationOutcomes(records, [rotation(HANDOFF, "ROTATION_UNRESOLVED")], stagedAt + 1000);
  assert.deepEqual(stale.unresolved.map((item) => item.handoffId), [HANDOFF]);
  const aged = foldRotationOutcomes(records, [], stagedAt + ROTATION_REPORT_WINDOW_MS);
  assert.deepEqual(aged.unresolved.map((item) => item.handoffId), [HANDOFF, OTHER_HANDOFF]);
  assert.deepEqual(aged.records.map((item) => item.outcome), [null, null]);

  // a resolved record is never re-opened by a later poll that no longer lists it
  const forgotten = foldRotationOutcomes(promoted.records, [], stagedAt + 1000);
  assert.deepEqual(forgotten.records.map((item) => item.outcome), ["promote", "rollback"]);
  assert.deepEqual(forgotten.unresolved, []);
});

test("the unresolved notice names the entry and the wait, never the value", () => {
  const stagedAt = 2_000_000;
  const newPassword = generateMailboxPassword();
  const records = [stageRotationRecord({ handoffId: HANDOFF, credentialId: "entry-1", credentialPath: "個人 / メール", newPassword, stagedAt })];
  assert.deepEqual(unresolvedNotice(records, null, stagedAt + 60_000), []);
  const notice = unresolvedNotice(records, null, stagedAt + ROTATION_REPORT_WINDOW_MS + 3 * 60 * 60 * 1000);
  assert.deepEqual(notice, [{ handoffId: HANDOFF, credentialPath: "個人 / メール", stagedAt, hoursWaiting: 27 }]);
  assert.equal(JSON.stringify(notice).includes(newPassword), false);
  assert.deepEqual(unresolvedNotice(records, "entry-2", stagedAt + ROTATION_REPORT_WINDOW_MS), []);
  assert.deepEqual(unresolvedNotice(records.map((item) => ({ ...item, outcome: "promote" })), null, stagedAt + ROTATION_REPORT_WINDOW_MS), []);
});
