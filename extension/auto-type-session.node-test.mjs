import test from "node:test";
import assert from "node:assert/strict";
import { parseAutoTypeSequence } from "./auto-type.js";
import {
  SESSION_LIMITS, acceptObservedDocument, beginTransition, completeWithoutSubmit, createAutoTypeExecution, describeStage,
  firstInsertPurpose, requestSubmitConfirmation, resolveSubmitConfirmation, stageInputSteps, stageSubmitStep, trackWindow,
} from "./auto-type-session.js";

const T0 = 1_700_000_000_000;
const RP = "https://app.example.test/login";
const IDP = "https://accounts.google.com";

function start(sequence = "{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}", idpOrigins = [IDP]) {
  return createAutoTypeExecution({
    executionId: "exec-1", credentialId: "cred-1", ruleId: "rule-1", steps: parseAutoTypeSequence(sequence),
    tabId: 7, windowId: 1, documentId: "doc-1", url: RP, idpOrigins, now: T0,
  });
}

function drive(state, observed, now) {
  const confirm = requestSubmitConfirmation(state, observed, now);
  assert.equal(confirm.ok, true, confirm.error);
  const resolved = resolveSubmitConfirmation(confirm.state, "exec-1", true, now);
  assert.equal(resolved.ok, true, resolved.error);
  const transition = beginTransition(resolved.state, now);
  assert.equal(transition.ok, true);
  return { confirm, resolved, transition };
}

test("three-stage ID -> password -> TOTP flow confirms every submit and re-detects fields per stage", () => {
  let state = start();
  assert.equal(state.stages.length, 3);
  assert.deepEqual(state.approvedOrigins, ["https://app.example.test", IDP]);
  assert.equal(firstInsertPurpose(state.stages[0]), "username");
  assert.deepEqual(stageInputSteps(state), [{ type: "insert", purpose: "username" }]);
  assert.deepEqual(stageSubmitStep(state), { type: "submit", mode: "enter" });

  let run = drive(state, { documentId: "doc-1", url: RP }, T0 + 1000);
  assert.deepEqual(run.confirm.state.awaiting, { stageNumber: 1, totalStages: 3, origin: "https://app.example.test", url: RP, mode: "enter", expiresAt: T0 + 1000 + SESSION_LIMITS.confirmTimeoutMilliseconds });
  assert.equal(run.transition.state.phase, "transition");
  let accepted = acceptObservedDocument(run.transition.state, { tabId: 7, windowId: 1, documentId: "doc-2", url: `${RP}/password` }, T0 + 2000);
  assert.equal(accepted.ok, true, accepted.error);
  state = accepted.state;
  assert.equal(state.stageIndex, 1);
  assert.equal(firstInsertPurpose(state.stages[1]), "password");
  assert.equal(describeStage(state).stageNumber, 2);

  run = drive(state, { documentId: "doc-2", url: `${RP}/password` }, T0 + 3000);
  accepted = acceptObservedDocument(run.transition.state, { tabId: 7, windowId: 1, documentId: "doc-2", url: `${RP}/password` }, T0 + 3500);
  assert.equal(accepted.ok, true, "same-document (SPA) transition is accepted");
  state = accepted.state;
  assert.equal(firstInsertPurpose(state.stages[2]), "totp");

  run = drive(state, { documentId: "doc-2", url: `${RP}/password` }, T0 + 4000);
  assert.equal(run.transition.state.phase, "done");
});

test("a cancelled or expired confirmation aborts without submitting", () => {
  const state = start();
  const confirm = requestSubmitConfirmation(state, { documentId: "doc-1", url: RP }, T0);
  assert.equal(resolveSubmitConfirmation(confirm.state, "exec-1", false, T0).state.phase, "aborted");
  assert.equal(resolveSubmitConfirmation(confirm.state, "exec-other", true, T0).error, "NOT_AWAITING");
  const late = resolveSubmitConfirmation(confirm.state, "exec-1", true, T0 + SESSION_LIMITS.confirmTimeoutMilliseconds);
  assert.equal(late.error, "EXPIRED");
  assert.equal(late.state.abortReason, "EXPIRED");
  assert.equal(requestSubmitConfirmation(state, { documentId: "doc-9", url: RP }, T0).error, "TAB_CHANGED");
});

test("the whole execution is bounded to 60 seconds and 4 stages", () => {
  const state = start();
  assert.equal(requestSubmitConfirmation(state, { documentId: "doc-1", url: RP }, T0 + SESSION_LIMITS.maxExecutionMilliseconds).error, "EXPIRED");
  assert.throws(() => parseAutoTypeSequence("{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}{TAB}{USERNAME}"), /DUPLICATE_FIELD|STAGE_LIMIT/u);
  assert.equal(SESSION_LIMITS.maxStages, 4);
  const { transition } = drive(state, { documentId: "doc-1", url: RP }, T0);
  const timedOut = acceptObservedDocument(transition.state, { tabId: 7, windowId: 1, documentId: "doc-2", url: RP }, T0 + SESSION_LIMITS.transitionTimeoutMilliseconds);
  assert.equal(timedOut.error, "EXPIRED");
});

test("transitions stay inside the approved origin set (rule origin + idpOrigins)", () => {
  const { transition } = drive(start(), { documentId: "doc-1", url: RP }, T0);
  const idp = acceptObservedDocument(transition.state, { tabId: 7, windowId: 1, documentId: "doc-2", url: `${IDP}/signin/v2/identifier` }, T0 + 500);
  assert.equal(idp.ok, true, "IdP origin listed on the entry is accepted");
  const evil = acceptObservedDocument(transition.state, { tabId: 7, windowId: 1, documentId: "doc-3", url: "https://accounts.google.com.evil.test/" }, T0 + 500);
  assert.equal(evil.error, "ORIGIN_NOT_APPROVED");
  assert.equal(evil.state.phase, "aborted");
  const plain = drive(start("{USERNAME}{ENTER}{PASSWORD}", []), { documentId: "doc-1", url: RP }, T0).transition;
  assert.equal(acceptObservedDocument(plain.state, { tabId: 7, windowId: 1, documentId: "doc-2", url: `${IDP}/` }, T0 + 500).error, "ORIGIN_NOT_APPROVED");
});

test("a window opened during a confirmed transition is tracked; other windows are not", () => {
  const { resolved, transition } = drive(start(), { documentId: "doc-1", url: RP }, T0);
  assert.equal(trackWindow(start(), 55).windowIds.length, 1, "no tracking while still typing");
  assert.deepEqual(trackWindow(resolved.state, 55).windowIds, [1, 55], "tracked from the moment the submit is dispatched");
  const tracked = trackWindow(transition.state, 55);
  const consent = acceptObservedDocument(tracked, { tabId: 99, windowId: 55, documentId: "doc-popup", url: `${IDP}/o/oauth2/auth` }, T0 + 800);
  assert.equal(consent.ok, true, consent.error);
  assert.equal(consent.state.tabId, 99);
  assert.equal(acceptObservedDocument(transition.state, { tabId: 99, windowId: 77, documentId: "doc-x", url: `${IDP}/` }, T0 + 800).error, "WINDOW_NOT_TRACKED");
});

test("a sequence without a trailing submit completes after the last insert", () => {
  const single = start("{USERNAME}{TAB}{PASSWORD}", []);
  assert.equal(stageSubmitStep(single), null);
  assert.equal(completeWithoutSubmit(single).state.phase, "done");
  const two = start("{USERNAME}{ENTER}{PASSWORD}", []);
  assert.equal(completeWithoutSubmit(two).error, "INVALID_PHASE");
  const second = acceptObservedDocument(drive(two, { documentId: "doc-1", url: RP }, T0).transition.state, { tabId: 7, windowId: 1, documentId: "doc-2", url: RP }, T0 + 100).state;
  assert.equal(completeWithoutSubmit(second).state.phase, "done");
});
