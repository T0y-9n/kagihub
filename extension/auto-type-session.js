// Multi-stage Auto-Type state machine (no chrome.* here so it can be tested in node).
//
// Phases: stage -> confirm -> submitting -> transition -> stage ... -> done | aborted
//   stage       : inserting into the current top document (insert / tab / wait steps)
//   confirm     : the stage ends with {ENTER}/{NEXT}; a human must click the send button in the popup
//   submitting  : the confirmed submit step is being dispatched to the page
//   transition  : waiting for the next stage's field to appear (same document, a new
//                 document in the same tab, or a window opened during this transition)
//
// Every observed document must belong to the approved origin set: the rule's scope
// origin plus the entry's idpOrigins. Stages are capped at 4 and the whole run at 60 s.

import { AUTO_TYPE_LIMITS, splitAutoTypeStages } from "./auto-type.js";

export const SESSION_LIMITS = Object.freeze({
  maxStages: AUTO_TYPE_LIMITS.maxStages,
  maxExecutionMilliseconds: AUTO_TYPE_LIMITS.maxExecutionMilliseconds,
  transitionTimeoutMilliseconds: 10000,
  confirmTimeoutMilliseconds: 30000,
});

function originOf(url) {
  try { return new URL(url).origin; } catch { return ""; }
}

export function createAutoTypeExecution({ executionId, credentialId, ruleId, steps, tabId, windowId, documentId, url, idpOrigins = [], now = Date.now() }) {
  const stages = splitAutoTypeStages(steps);
  if (stages.length === 0 || stages.length > SESSION_LIMITS.maxStages) throw new Error("STAGE_LIMIT");
  const scopeOrigin = originOf(url);
  if (!scopeOrigin) throw new Error("INVALID_URL");
  return Object.freeze({
    executionId, credentialId, ruleId, stages, stageIndex: 0, phase: "stage",
    tabId, windowIds: Object.freeze([windowId]), documentId, url,
    approvedOrigins: Object.freeze([...new Set([scopeOrigin, ...idpOrigins])]),
    startedAt: now, deadline: now + SESSION_LIMITS.maxExecutionMilliseconds,
    awaiting: null, transitionDeadline: null, abortReason: null,
  });
}

export function isExpired(state, now = Date.now()) {
  return now >= state.deadline;
}

export function originApproved(state, url) {
  const origin = originOf(url);
  return origin !== "" && state.approvedOrigins.includes(origin);
}

export function currentStage(state) {
  return state.stages[state.stageIndex] ?? [];
}

export function stageInputSteps(state) {
  return currentStage(state).filter((step) => step.type !== "submit");
}

export function stageSubmitStep(state) {
  const last = currentStage(state).at(-1);
  return last?.type === "submit" ? last : null;
}

export function firstInsertPurpose(stage) {
  return stage.find((step) => step.type === "insert")?.purpose ?? null;
}

export function describeStage(state) {
  return { stageNumber: state.stageIndex + 1, totalStages: state.stages.length, origin: originOf(state.url), url: state.url };
}

function next(state, patch) {
  return Object.freeze({ ...state, ...patch });
}

export function abortExecution(state, reason) {
  return next(state, { phase: "aborted", abortReason: reason, awaiting: null, transitionDeadline: null });
}

/** Called when the current stage's input steps are done and it ends with a submit. */
export function requestSubmitConfirmation(state, observed, now = Date.now()) {
  if (state.phase !== "stage") return { ok: false, error: "INVALID_PHASE" };
  if (isExpired(state, now)) return { ok: false, error: "EXPIRED", state: abortExecution(state, "EXPIRED") };
  const submit = stageSubmitStep(state);
  if (!submit) return { ok: false, error: "NO_SUBMIT_STEP" };
  if (observed.documentId !== state.documentId || observed.url !== state.url) return { ok: false, error: "TAB_CHANGED", state: abortExecution(state, "TAB_CHANGED") };
  const awaiting = { ...describeStage(state), mode: submit.mode, expiresAt: Math.min(state.deadline, now + SESSION_LIMITS.confirmTimeoutMilliseconds) };
  return { ok: true, state: next(state, { phase: "confirm", awaiting }) };
}

/** The human clicked send (approved=true) or cancel in the popup. */
export function resolveSubmitConfirmation(state, executionId, approved, now = Date.now()) {
  if (state.phase !== "confirm" || state.executionId !== executionId) return { ok: false, error: "NOT_AWAITING" };
  if (!approved) return { ok: false, error: "USER_CANCELLED", state: abortExecution(state, "USER_CANCELLED") };
  if (isExpired(state, now) || state.awaiting.expiresAt <= now) return { ok: false, error: "EXPIRED", state: abortExecution(state, "EXPIRED") };
  return { ok: true, submit: stageSubmitStep(state), state: next(state, { phase: "submitting", awaiting: null }) };
}

/** The submit step was dispatched; wait for the next stage (or finish when none remains). */
export function beginTransition(state, now = Date.now()) {
  if (state.phase !== "submitting") return { ok: false, error: "INVALID_PHASE" };
  if (state.stageIndex + 1 >= state.stages.length) return { ok: true, state: next(state, { phase: "done", transitionDeadline: null }) };
  return { ok: true, state: next(state, { phase: "transition", transitionDeadline: Math.min(state.deadline, now + SESSION_LIMITS.transitionTimeoutMilliseconds) }) };
}

/** A browser window opened while a confirmed stage is transitioning (OAuth consent popup). */
export function trackWindow(state, windowId) {
  if (!["submitting", "transition"].includes(state.phase) || typeof windowId !== "number" || state.windowIds.includes(windowId)) return state;
  return next(state, { windowIds: Object.freeze([...state.windowIds, windowId]) });
}

/**
 * A top document became observable after a submit. It is accepted only when it is
 * in the original tab or a tracked window, its origin is approved, and time remains.
 */
export function acceptObservedDocument(state, observed, now = Date.now()) {
  if (state.phase !== "transition") return { ok: false, error: "INVALID_PHASE" };
  if (isExpired(state, now) || (state.transitionDeadline !== null && now >= state.transitionDeadline)) return { ok: false, error: "EXPIRED", state: abortExecution(state, "EXPIRED") };
  const sameTab = observed.tabId === state.tabId;
  const trackedWindow = state.windowIds.includes(observed.windowId);
  if (!sameTab && !trackedWindow) return { ok: false, error: "WINDOW_NOT_TRACKED" };
  if (!originApproved(state, observed.url)) return { ok: false, error: "ORIGIN_NOT_APPROVED", state: abortExecution(state, "ORIGIN_NOT_APPROVED") };
  return { ok: true, state: next(state, {
    phase: "stage", stageIndex: state.stageIndex + 1, tabId: observed.tabId, documentId: observed.documentId, url: observed.url,
    windowIds: trackedWindow || sameTab ? state.windowIds : Object.freeze([...state.windowIds, observed.windowId]), transitionDeadline: null,
  }) };
}

/** The final stage ended with an insert (no submit): execution is complete. */
export function completeWithoutSubmit(state) {
  if (state.phase !== "stage" || stageSubmitStep(state) || state.stageIndex + 1 !== state.stages.length) return { ok: false, error: "INVALID_PHASE" };
  return { ok: true, state: next(state, { phase: "done" }) };
}
