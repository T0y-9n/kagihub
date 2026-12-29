import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { RECORD_LIMITS, buildMacroFromRecording, classifyField, insertLateStageClose, isCompletionDocument, isRecordingExpired, scopeUrlOf, summarizeRecording } from "./auto-type-record.js";
import { parseAutoTypeSequence, splitAutoTypeStages } from "./auto-type.js";

const T0 = 1_700_000_000_000;
const LOGIN = "https://app.example.test/login?next=%2Fhome#top";
const focus = (field, at) => ({ kind: "focus", field, at });
const input = (at) => ({ kind: "input", at });
const nav = (url, at, hasCredentialFields = true, documentId = `doc-${at}`) => ({ kind: "navigate", url, documentId, hasCredentialFields, at });
const USER = { type: "text", autocomplete: "username", name: "account", id: "account" };
const PASS = { type: "password", name: "password", id: "password" };
const OTP = { type: "text", autocomplete: "one-time-code", name: "otp", id: "otp", inputmode: "numeric" };

test("classifies fields from structure only (type / autocomplete / name / id / label / placeholder)", () => {
  assert.equal(classifyField(USER), "username");
  assert.equal(classifyField({ type: "email" }), "username");
  assert.equal(classifyField({ type: "text", name: "user_name" }), "username");
  assert.equal(classifyField({ type: "text", label: "メールアドレス" }), "username");
  assert.equal(classifyField(PASS), "password");
  assert.equal(classifyField(OTP), "totp");
  assert.equal(classifyField({ type: "password", placeholder: "確認コード" }), "totp");
  assert.equal(classifyField({ type: "text", name: "q", placeholder: "search" }), null);
  assert.equal(classifyField({ type: "checkbox", name: "remember" }), null);
  assert.equal(classifyField({ type: "hidden", name: "username" }), null);
  assert.equal(classifyField(null), null);
});

test("two-stage login typed by hand (ID -> 次へ click -> new document -> password -> Enter) becomes {USERNAME}{NEXT}{PASSWORD}{ENTER}", () => {
  const events = [
    focus(USER, T0 + 100), input(T0 + 300), { kind: "submit", at: T0 + 1200 },
    nav("https://app.example.test/login/password", T0 + 1300),
    focus(PASS, T0 + 1500), input(T0 + 1700), { kind: "enter", at: T0 + 2500 },
    { kind: "submit", at: T0 + 2501 },
    nav("https://app.example.test/home", T0 + 2800, false),
  ];
  const built = buildMacroFromRecording(events, LOGIN);
  assert.equal(built.ok, true, built.error);
  assert.equal(built.sequence, "{USERNAME}{NEXT}{PASSWORD}{ENTER}");
  assert.equal(built.stageCount, 2);
  assert.equal(built.scopeUrl, "https://app.example.test/login");
  assert.equal(built.scopeMode, "exact");
  assert.deepEqual(built.origins, ["https://app.example.test"]);
  assert.deepEqual(built.idpOrigins, []);
  assert.deepEqual(splitAutoTypeStages(parseAutoTypeSequence(built.sequence)), built.steps && splitAutoTypeStages(built.steps));
  assert.deepEqual(summarizeRecording(events), { purposes: ["username", "password"], stages: 3 });
});

// The page's own submit handler can move to the next document at once; the worker may attach to that document
// before the old document's submit report arrives. That report still closes the stage it came from.
test("a submit reported by the replaced document after the transition is placed before that transition", () => {
  const recorded = [focus(USER, T0 + 100), input(T0 + 300), nav("https://app.example.test/login/password", T0 + 1300)];
  const placed = insertLateStageClose(recorded, { kind: "submit", at: T0 + 1350 });
  assert.deepEqual(placed.map((event) => event.kind), ["focus", "input", "submit", "navigate"]);
  assert.equal(placed[2].at, T0 + 1300, "the late report cannot be older than the transition it caused");
  const events = [...placed, focus(PASS, T0 + 1500), input(T0 + 1700), { kind: "enter", at: T0 + 2500 }];
  assert.equal(buildMacroFromRecording(events, LOGIN).sequence, "{USERNAME}{NEXT}{PASSWORD}{ENTER}");
  // Typing after the transition is not reordered: only the stage boundary moves.
  const typedAlready = [...recorded, focus(PASS, T0 + 1400), input(T0 + 1450)];
  assert.deepEqual(insertLateStageClose(typedAlready, { kind: "submit", at: T0 + 1500 }).map((event) => event.kind), ["focus", "input", "submit", "navigate", "focus", "input"]);
  // Without a transition there is no replaced document, so a report from another document is refused.
  assert.equal(insertLateStageClose([focus(USER, 1), input(2)], { kind: "submit", at: 3 }), null);
  assert.equal(insertLateStageClose(recorded, { kind: "input", at: T0 + 1350 }), null, "only a stage close may arrive late");
});

test("single-page login: focus moves become {TAB}, corrections do not duplicate inserts, no submit keeps the last stage open", () => {
  const events = [focus(USER, 1), input(2), input(3), focus(PASS, 4), input(5), focus(USER, 6), input(7), focus(PASS, 8), input(9)];
  const built = buildMacroFromRecording(events, "https://app.example.test/login");
  assert.equal(built.ok, true, built.error);
  assert.equal(built.sequence, "{USERNAME}{TAB}{PASSWORD}");
  assert.equal(built.stageCount, 1);
});

test("three stages with an IdP document and a slow transition: origin set and rounded {WAIT} inside the limits", () => {
  const events = [
    focus(USER, T0), input(T0 + 10), { kind: "enter", at: T0 + 500 },
    nav("https://accounts.idp.test/password", T0 + 500 + 1_120), // 1120 ms -> {WAIT:1250}
    focus(PASS, T0 + 3000), input(T0 + 3100), { kind: "submit", at: T0 + 3500 },
    nav("https://accounts.idp.test/otp", T0 + 3500 + 4000), // 4000 ms -> capped at 2000
    focus(OTP, T0 + 9000), input(T0 + 9100), { kind: "enter", at: T0 + 9500 },
    nav("https://app.example.test/dashboard", T0 + 9700),
  ];
  const built = buildMacroFromRecording(events, "https://app.example.test/login");
  assert.equal(built.ok, true, built.error);
  assert.equal(built.sequence, "{USERNAME}{ENTER}{WAIT:1250}{PASSWORD}{NEXT}{WAIT:2000}{TOTP}{ENTER}");
  assert.equal(built.stageCount, 3);
  assert.deepEqual(built.origins, ["https://app.example.test", "https://accounts.idp.test"]);
  assert.deepEqual(built.idpOrigins, ["https://accounts.idp.test"]);
  assert.equal(isCompletionDocument(events.at(-1)), true);
});

test("a fast transition (< 50 ms) adds no {WAIT}; an http origin is never an IdP origin", () => {
  const events = [focus(USER, 1), input(2), { kind: "submit", at: 10 }, nav("http://192.168.1.1/next", 20), focus(PASS, 30), input(40)];
  const built = buildMacroFromRecording(events, "https://app.example.test/login");
  assert.equal(built.sequence, "{USERNAME}{NEXT}{PASSWORD}");
  assert.deepEqual(built.idpOrigins, []);
});

test("failure modes: nothing typed, unclassified fields only, too many stages, non-https scope", () => {
  assert.equal(buildMacroFromRecording([], "https://a.test/login").error, "RECORD_EMPTY");
  assert.equal(buildMacroFromRecording([focus({ type: "text", name: "q" }, 1), input(2)], "https://a.test/login").error, "RECORD_EMPTY");
  assert.equal(buildMacroFromRecording([{ kind: "submit", at: 1 }, focus(PASS, 2), input(3)], "https://a.test/login").sequence, "{PASSWORD}");
  const fourSubmits = [focus(USER, 1), input(2), { kind: "enter", at: 3 }, focus(PASS, 4), input(5), { kind: "enter", at: 6 },
    focus(OTP, 7), input(8), { kind: "enter", at: 9 }, focus({ type: "text", name: "user2" }, 10)];
  // The fourth submit can only come from a field whose purpose was already inserted: it is ignored, so 3 stages + trailing remain valid.
  assert.equal(buildMacroFromRecording([...fourSubmits, input(11), { kind: "enter", at: 12 }], "https://a.test/login").sequence, "{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}");
  assert.equal(buildMacroFromRecording([focus(USER, 1), input(2)], "http://a.test/login").error, "RECORD_SCOPE_NOT_HTTPS");
  assert.equal(scopeUrlOf("http://a.test/login"), null);
  assert.equal(scopeUrlOf("https://u:p@a.test/login?x=1#y"), "https://a.test/login");
});

test("time limit and completion detection", () => {
  assert.equal(isRecordingExpired(T0, T0 + RECORD_LIMITS.maxDurationMilliseconds - 1), false);
  assert.equal(isRecordingExpired(T0, T0 + RECORD_LIMITS.maxDurationMilliseconds), true);
  assert.equal(RECORD_LIMITS.maxDurationMilliseconds, 60_000);
  assert.equal(RECORD_LIMITS.maxStages, 4);
  assert.equal(isCompletionDocument(nav("https://a.test/login/step2", 1, true)), false);
  assert.equal(isCompletionDocument(nav("https://a.test/login/step2", 1, false)), true);
  assert.equal(isCompletionDocument(nav("https://a.test/home", 1, true)), true);
  assert.equal(isCompletionDocument({ kind: "input", at: 1 }), false);
});

test("the recorder in content.js never reads a field value and reports structure only", async () => {
  const source = await readFile(new URL("./content.js", import.meta.url), "utf8");
  const start = source.indexOf("// ---- Recording mode");
  const end = source.indexOf("// ---- End recording mode");
  assert.ok(start > 0 && end > start, "recording section markers must exist");
  const recorder = source.slice(start, end);
  assert.doesNotMatch(recorder, /\.value\b/u);
  assert.doesNotMatch(recorder, /event\.key\b(?!\s*===\s*"(?:Enter|Tab)")/u);
  assert.doesNotMatch(recorder, /\.data\b|clipboardData|\.text\b/u);
  assert.match(recorder, /fieldDescriptor/u);
});
