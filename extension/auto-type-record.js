// Auto-Type recording: turns the *structure* of a login the human (or an AI driving the browser) performed
// into the declarative DSL of auto-type.js. No chrome.* here so it can be tested in node.
//
// The page script reports only structure: which kind of field received focus (classified from
// type/autocomplete/name/id/label/placeholder), that *something* was typed into it, Tab/Enter, a submit
// click, and the worker adds document transitions (documentId change -> stage boundary, origin set).
// Typed characters are never part of an event, so a recording cannot contain a secret.
//
// Event shapes (time stamps `at` are assigned by the worker on receipt):
//   { kind: "focus", field: { type, autocomplete, name, id, label, placeholder, inputmode }, at }
//   { kind: "input", at }                       something was typed/pasted into the focused field
//   { kind: "tab", at } | { kind: "enter", at } key presses on a credential field
//   { kind: "submit", at }                      a submit control was clicked or a form submitted
//   { kind: "navigate", url, documentId, hasCredentialFields, at }  a new top document was observed

import { AUTO_TYPE_LIMITS, parseAutoTypeSequence, splitAutoTypeStages } from "./auto-type.js";

export const RECORD_LIMITS = Object.freeze({
  maxDurationMilliseconds: AUTO_TYPE_LIMITS.maxExecutionMilliseconds,
  maxStages: AUTO_TYPE_LIMITS.maxStages,
  maxEvents: 200,
  waitRoundingMilliseconds: 250,
  maxLabelLength: 64,
});

const TEXT_LIKE = new Set(["text", "email", "tel", "url", "search"]);
const OTP_LIKE = new Set(["text", "tel", "number", "password", "search"]);
const OTP_HINT = /(?:otp|totp|one.?time|verification.?code|mfa|2fa|authenticator|確認コード|認証コード|ワンタイム)/iu;
const USERNAME_HINT = /(?:user|email|login|account|acct|mail|id|name|ユーザ|メール|アカウント|ログイン)/iu;
// Paths that typically mean "the login finished" when a form-less document appears there.
const SUCCESS_PATH = /\/(?:dashboard|home|inbox|mypage|console|account|app|welcome)(?:\/|$)/iu;

function text(value) {
  return typeof value === "string" ? value.slice(0, 256) : "";
}

/** username | password | totp | null for a field descriptor (never the field's value). */
export function classifyField(field) {
  if (!field || typeof field !== "object") return null;
  const type = (text(field.type) || "text").toLowerCase();
  const autocomplete = text(field.autocomplete).toLowerCase();
  const hints = `${text(field.name)} ${text(field.id)} ${text(field.label)} ${text(field.placeholder)} ${autocomplete}`;
  const otp = autocomplete === "one-time-code" || OTP_HINT.test(hints);
  if (otp) return OTP_LIKE.has(type) ? "totp" : null;
  if (type === "password") return "password";
  if (!TEXT_LIKE.has(type)) return null;
  if (type === "email" || ["username", "email", "tel"].includes(autocomplete) || USERNAME_HINT.test(hints)) return "username";
  return null;
}

function originOf(url) {
  try { return new URL(url).origin; } catch { return ""; }
}

/** scopeUrl for the rule: the first document without query/fragment; only https can become a rule. */
export function scopeUrlOf(url) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:") return null;
    parsed.search = ""; parsed.hash = ""; parsed.username = ""; parsed.password = "";
    return parsed.toString();
  } catch { return null; }
}

/** True when a navigate event means the login is over (no login fields, or a known post-login path). */
export function isCompletionDocument(event) {
  if (!event || event.kind !== "navigate") return false;
  if (event.hasCredentialFields === false) return true;
  try { return SUCCESS_PATH.test(new URL(event.url).pathname); } catch { return false; }
}

export function isRecordingExpired(startedAt, now = Date.now()) {
  return now - startedAt >= RECORD_LIMITS.maxDurationMilliseconds;
}

function roundWait(milliseconds) {
  const unit = RECORD_LIMITS.waitRoundingMilliseconds;
  const rounded = Math.ceil(milliseconds / unit) * unit;
  return Math.min(AUTO_TYPE_LIMITS.maxWaitMilliseconds, rounded);
}

/**
 * Builds the DSL from a recording. Returns { ok: true, sequence, stageCount, steps, scopeUrl, scopeMode,
 * origins, idpOrigins } or { ok: false, error, reason? }. Rules:
 *   - an insert token is emitted the first time something is typed into a classified field (one per purpose);
 *   - a focus move between classified fields inside one stage becomes {TAB} (mouse or keyboard alike);
 *   - Enter on a field ends the stage with {ENTER}; a submit click/form submit ends it with {NEXT};
 *     a submit that follows an Enter in the same stage is the same submission and is ignored;
 *   - a document transition after a submit contributes its origin and, when the page took 250 ms or more
 *     to appear, a {WAIT:n} (rounded up to 250 ms, capped by the DSL limits) at the start of the next stage.
 */
export function buildMacroFromRecording(events, scopeUrl) {
  if (!Array.isArray(events)) return { ok: false, error: "RECORD_EMPTY" };
  const scope = scopeUrlOf(scopeUrl);
  if (!scope) return { ok: false, error: "RECORD_SCOPE_NOT_HTTPS" };
  const scopeOrigin = originOf(scope);
  const tokens = [];
  const inserted = new Set();
  const origins = new Set([scopeOrigin]);
  let currentPurpose = null;
  let stageHasInsert = false;
  let stageClosed = false;
  let stages = 1;
  let lastSubmitAt = null;
  let pendingWait = 0;
  let totalWait = 0;
  for (const event of events) {
    if (!event || typeof event !== "object") continue;
    if (event.kind === "focus") {
      currentPurpose = classifyField(event.field);
    } else if (event.kind === "input") {
      if (!currentPurpose || inserted.has(currentPurpose)) continue;
      if (stageClosed) {
        stageClosed = false;
        if (pendingWait >= AUTO_TYPE_LIMITS.minWaitMilliseconds && totalWait + pendingWait <= AUTO_TYPE_LIMITS.maxTotalWaitMilliseconds) {
          tokens.push(`{WAIT:${pendingWait}}`);
          totalWait += pendingWait;
        }
        pendingWait = 0;
      } else if (stageHasInsert) tokens.push("{TAB}");
      tokens.push(`{${currentPurpose.toUpperCase()}}`);
      inserted.add(currentPurpose);
      stageHasInsert = true;
    } else if (event.kind === "enter" || event.kind === "submit") {
      if (!stageHasInsert || stageClosed) continue;
      tokens.push(event.kind === "enter" ? "{ENTER}" : "{NEXT}");
      stageHasInsert = false; stageClosed = true; stages += 1;
      lastSubmitAt = typeof event.at === "number" ? event.at : null;
      if (stages > RECORD_LIMITS.maxStages) return { ok: false, error: "RECORD_STAGE_LIMIT" };
    } else if (event.kind === "navigate") {
      const origin = originOf(event.url);
      if (origin.startsWith("https://")) origins.add(origin);
      if (stageClosed && lastSubmitAt !== null && typeof event.at === "number" && event.at - lastSubmitAt >= RECORD_LIMITS.waitRoundingMilliseconds) pendingWait = roundWait(event.at - lastSubmitAt);
    }
  }
  if (tokens.length === 0) return { ok: false, error: "RECORD_EMPTY" };
  const sequence = tokens.join("");
  let steps;
  try { steps = parseAutoTypeSequence(sequence); }
  catch (error) { return { ok: false, error: "RECORD_INVALID", reason: String(error?.message ?? error), sequence }; }
  const stageCount = splitAutoTypeStages(steps).length;
  const originList = [...origins];
  return {
    ok: true, sequence, steps, stageCount, scopeUrl: scope, scopeMode: "exact",
    origins: originList, idpOrigins: originList.filter((origin) => origin !== scopeOrigin).slice(0, AUTO_TYPE_LIMITS.maxIdpOrigins),
  };
}

/**
 * A page that navigates from its own submit handler can replace the document before its submit (or Enter)
 * report reaches the worker, and the worker may already have attached to the next document. That report
 * still closes the stage it came from, so it goes just before the latest transition, stamped no later than it.
 * Returns the new event list, or null when the event cannot be a late stage close (no transition, other kind).
 */
export function insertLateStageClose(events, event) {
  if (!Array.isArray(events) || (event?.kind !== "submit" && event?.kind !== "enter")) return null;
  const transition = events.findLastIndex((item) => item?.kind === "navigate");
  if (transition < 0) return null;
  const at = typeof event.at === "number" && typeof events[transition].at === "number" ? Math.min(event.at, events[transition].at) : event.at;
  return [...events.slice(0, transition), { ...event, at }, ...events.slice(transition)];
}

/** Human-readable summary for the popup: which purposes were captured and how many stages so far. */
export function summarizeRecording(events) {
  const purposes = [];
  let stages = 1;
  let currentPurpose = null;
  let stageHasInsert = false;
  for (const event of Array.isArray(events) ? events : []) {
    if (event?.kind === "focus") currentPurpose = classifyField(event.field);
    else if (event?.kind === "input" && currentPurpose && !purposes.includes(currentPurpose)) { purposes.push(currentPurpose); stageHasInsert = true; }
    else if ((event?.kind === "enter" || event?.kind === "submit") && stageHasInsert) { stages += 1; stageHasInsert = false; }
  }
  return { purposes, stages: Math.min(stages, RECORD_LIMITS.maxStages) };
}
