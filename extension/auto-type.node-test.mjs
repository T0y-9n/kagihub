import test from "node:test";
import assert from "node:assert/strict";
import { autoTypeRuleMatchesUrl, parseAutoTypeSequence, splitAutoTypeStages, validateAutoTypeRules, validateIdpOrigins } from "./auto-type.js";

const rule = (partial = {}) => ({
  id: "macro-1", urlRuleId: "url-1", sequence: "{USERNAME}{TAB}{WAIT:50}{PASSWORD}", enabled: true,
  scopeUrl: "https://portal.example/service/login", scopeMode: "exact", ...partial,
});

test("extension parser accepts only the core Auto-Type token contract", () => {
  assert.deepEqual(parseAutoTypeSequence(rule().sequence), [
    { type: "insert", purpose: "username" }, { type: "tab" }, { type: "wait", milliseconds: 50 }, { type: "insert", purpose: "password" },
  ]);
  for (const sequence of ["literal{USERNAME}", "{USERNAME}{CLICK}{PASSWORD}", "{USERNAME}{TAB}{PASSWORD}{PASSWORD}", "{WAIT:50}{PASSWORD}", "{USERNAME}{WAIT:2001}{TAB}{PASSWORD}",
    "{ENTER}{USERNAME}", "{USERNAME}{ENTER}{ENTER}{PASSWORD}", "{USERNAME}{TAB}{ENTER}", "{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}{TOTP}",
    "{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}{USERNAME}{ENTER}{PASSWORD}", "{USERNAME}{PASSWORD}{ENTER}"]) {
    assert.throws(() => parseAutoTypeSequence(sequence), sequence);
  }
});

test("extension parser accepts multi-stage ENTER/NEXT/TOTP sequences and splits them into confirmable stages", () => {
  const steps = parseAutoTypeSequence("{USERNAME}{ENTER}{WAIT:500}{PASSWORD}{NEXT}{TOTP}{ENTER}");
  assert.deepEqual(steps, [
    { type: "insert", purpose: "username" }, { type: "submit", mode: "enter" },
    { type: "wait", milliseconds: 500 }, { type: "insert", purpose: "password" }, { type: "submit", mode: "next" },
    { type: "insert", purpose: "totp" }, { type: "submit", mode: "enter" },
  ]);
  assert.deepEqual(splitAutoTypeStages(steps).map((stage) => stage.length), [2, 3, 2]);
  assert.equal(splitAutoTypeStages(parseAutoTypeSequence("{USERNAME}{TAB}{PASSWORD}{ENTER}{TOTP}")).length, 2);
  assert.equal(splitAutoTypeStages(parseAutoTypeSequence("{USERNAME}{TAB}{PASSWORD}")).length, 1);
  assert.equal(validateAutoTypeRules([rule({ sequence: "{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}" })])[0].steps.length, 6);
});

test("extension parser reads {S:label} exactly like the app (one additional field, focus and once-only rules)", () => {
  assert.deepEqual(parseAutoTypeSequence("{USERNAME}{TAB}{PASSWORD}{TAB}{S:暗証番号}{ENTER}"), [
    { type: "insert", purpose: "username" }, { type: "tab" }, { type: "insert", purpose: "password" }, { type: "tab" },
    { type: "insert", purpose: "extra", label: "暗証番号" }, { type: "submit", mode: "enter" },
  ]);
  for (const sequence of ["{S:}", "{S: 暗証番号}", "{S:暗証番号 }", `{S:${"長".repeat(101)}}`, "{S:a\tb}",
    "{PASSWORD}{S:暗証番号}", "{S:暗証番号}{TAB}{S:暗証番号}", "{s:暗証番号}"]) {
    assert.throws(() => parseAutoTypeSequence(sequence), sequence);
  }
  assert.equal(parseAutoTypeSequence("{S:暗証番号}{TAB}{S:確認番号}").length, 3);
});

test("IdP origins are HTTPS origins only", () => {
  assert.deepEqual(validateIdpOrigins(["https://accounts.google.com/", "https://accounts.google.com", "https://login.microsoftonline.com"]), ["https://accounts.google.com", "https://login.microsoftonline.com"]);
  assert.deepEqual(validateIdpOrigins(undefined), []);
  for (const bad of [["http://accounts.google.com"], ["https://accounts.google.com/o/oauth2"], ["https://a.example?x=1"], ["https://u:p@a.example"], "https://a.example", new Array(11).fill("https://a.example")]) {
    assert.throws(() => validateIdpOrigins(bad), JSON.stringify(bad));
  }
});

test("extension accepts only strict HTTPS exact or non-root path-prefix rules", () => {
  assert.equal(validateAutoTypeRules([rule()])[0].steps.length, 4);
  assert.equal(validateAutoTypeRules([rule({ scopeMode: "path-prefix", scopeUrl: "https://portal.example/service" })])[0].scopeUrl, "https://portal.example/service");
  for (const candidate of [
    rule({ scopeUrl: "http://192.168.1.2/login" }),
    rule({ scopeUrl: "https://portal.example/login?next=x" }),
    rule({ scopeMode: "path-prefix", scopeUrl: "https://portal.example/" }),
    { ...rule(), provider: "ai" },
  ]) assert.throws(() => validateAutoTypeRules([candidate]));
});

test("scope matching is exact and path-boundary aware", () => {
  const exact = validateAutoTypeRules([rule()])[0];
  assert.equal(autoTypeRuleMatchesUrl(exact, "https://portal.example/service/login#field"), true);
  assert.equal(autoTypeRuleMatchesUrl(exact, "https://portal.example/service/login?next=x"), false);
  const prefix = validateAutoTypeRules([rule({ scopeMode: "path-prefix", scopeUrl: "https://portal.example/service" })])[0];
  assert.equal(autoTypeRuleMatchesUrl(prefix, "https://portal.example/service/login?next=x"), true);
  assert.equal(autoTypeRuleMatchesUrl(prefix, "https://portal.example/service-other"), false);
  assert.equal(autoTypeRuleMatchesUrl(prefix, "https://evil.example/service"), false);
});

test("multiple declarations stay distinguishable so background can fail closed", () => {
  const rules = validateAutoTypeRules([rule(), rule({ id: "macro-2", urlRuleId: "url-2", scopeMode: "path-prefix", scopeUrl: "https://portal.example/service" })]);
  assert.equal(rules.filter((candidate) => autoTypeRuleMatchesUrl(candidate, "https://portal.example/service/login")).length, 2);
});
