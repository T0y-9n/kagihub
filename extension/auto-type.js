export const AUTO_TYPE_LIMITS = Object.freeze({
  maxRulesPerEntry: 8,
  maxSequenceLength: 512,
  maxSteps: 24,
  maxTabs: 4,
  minWaitMilliseconds: 50,
  maxWaitMilliseconds: 2000,
  maxTotalWaitMilliseconds: 5000,
  maxStages: 4,
  maxExecutionMilliseconds: 60000,
  maxIdpOrigins: 10,
});

const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const RULE_KEYS = new Set(["id", "urlRuleId", "sequence", "enabled", "scopeUrl", "scopeMode"]);
const INSERT_TOKENS = { USERNAME: "username", PASSWORD: "password", TOTP: "totp" };
const SUBMIT_TOKENS = { ENTER: "enter", NEXT: "next" };
// {S:label}: one additional field marked for filling into sites, by its exact label (same rule as
// src/core/autoType.ts).
const EXTRA_LABEL = /^(?![\s])[^\p{Cc}{}]{1,100}(?<![\s])$/u;

// Grammar (identical to src/core/autoType.ts): {USERNAME} {PASSWORD} {TOTP} {S:label} {TAB} {WAIT:ms} {ENTER} {NEXT}.
// A submit token ends a stage; the extension asks for one popup click before running it.
export function parseAutoTypeSequence(sequence) {
  if (typeof sequence !== "string" || sequence.length === 0 || sequence.length > AUTO_TYPE_LIMITS.maxSequenceLength) throw new Error("INVALID_SEQUENCE");
  const steps = [];
  const inserted = new Set();
  const insertedLabels = new Set();
  let index = 0; let tabs = 0; let totalWait = 0; let stageInserts = 0; let stageTabs = 0; let stages = 1;
  while (index < sequence.length) {
    if (sequence[index] !== "{") throw new Error("UNSUPPORTED_LITERAL");
    const close = sequence.indexOf("}", index + 1);
    if (close < 0) throw new Error("UNTERMINATED_TOKEN");
    const token = sequence.slice(index + 1, close);
    if (token.includes("{")) throw new Error("NESTED_TOKEN");
    if (Object.hasOwn(INSERT_TOKENS, token)) {
      const purpose = INSERT_TOKENS[token];
      if (inserted.has(purpose)) throw new Error("DUPLICATE_FIELD");
      if (stageInserts > 0 && stageTabs === 0) throw new Error("FOCUS_MOVE_REQUIRED");
      inserted.add(purpose); stageInserts += 1; steps.push({ type: "insert", purpose });
    } else if (token.startsWith("S:")) {
      const label = token.slice(2);
      if (!EXTRA_LABEL.test(label)) throw new Error("INVALID_EXTRA_LABEL");
      if (insertedLabels.has(label)) throw new Error("DUPLICATE_FIELD");
      if (stageInserts > 0 && stageTabs === 0) throw new Error("FOCUS_MOVE_REQUIRED");
      insertedLabels.add(label); stageInserts += 1; steps.push({ type: "insert", purpose: "extra", label });
    } else if (token === "TAB") {
      tabs += 1; stageTabs += 1;
      if (tabs > AUTO_TYPE_LIMITS.maxTabs) throw new Error("TOO_MANY_TABS");
      steps.push({ type: "tab" });
    } else if (Object.hasOwn(SUBMIT_TOKENS, token)) {
      if (steps.findLast((step) => step.type !== "wait")?.type !== "insert") throw new Error("SUBMIT_WITHOUT_FIELD");
      stages += 1;
      if (stages > AUTO_TYPE_LIMITS.maxStages) throw new Error("STAGE_LIMIT");
      stageInserts = 0; stageTabs = 0;
      steps.push({ type: "submit", mode: SUBMIT_TOKENS[token] });
    } else {
      const wait = /^WAIT:([1-9][0-9]*)$/u.exec(token);
      if (!wait) throw new Error("UNSUPPORTED_TOKEN");
      const milliseconds = Number(wait[1]);
      if (!Number.isSafeInteger(milliseconds) || milliseconds < AUTO_TYPE_LIMITS.minWaitMilliseconds || milliseconds > AUTO_TYPE_LIMITS.maxWaitMilliseconds) throw new Error("INVALID_WAIT");
      totalWait += milliseconds;
      if (totalWait > AUTO_TYPE_LIMITS.maxTotalWaitMilliseconds) throw new Error("WAIT_LIMIT");
      steps.push({ type: "wait", milliseconds });
    }
    if (steps.length > AUTO_TYPE_LIMITS.maxSteps) throw new Error("STEP_LIMIT");
    index = close + 1;
  }
  const last = steps.at(-1);
  if (steps[0]?.type !== "insert" || (last?.type !== "insert" && last?.type !== "submit")) throw new Error("FIELD_BOUNDARY_REQUIRED");
  return steps;
}

// Stage = steps up to and including one submit; the last stage may end with an insert.
export function splitAutoTypeStages(steps) {
  const stages = [[]];
  for (const step of steps) {
    stages.at(-1).push(step);
    if (step.type === "submit") stages.push([]);
  }
  if (stages.at(-1).length === 0) stages.pop();
  return stages;
}

export function validateIdpOrigins(value) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > AUTO_TYPE_LIMITS.maxIdpOrigins) throw new Error("INVALID_IDP_ORIGINS");
  return [...new Set(value.map((candidate) => {
    if (typeof candidate !== "string" || candidate.length > 2048) throw new Error("INVALID_IDP_ORIGIN");
    const parsed = new URL(candidate);
    if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.search || parsed.hash || (parsed.pathname !== "/" && parsed.pathname !== "")) throw new Error("INVALID_IDP_ORIGIN");
    return parsed.origin;
  }))];
}

function normalizeScope(value, mode) {
  if (mode !== "exact" && mode !== "path-prefix") throw new Error("INVALID_SCOPE_MODE");
  const parsed = new URL(value);
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.search || parsed.hash || String(value).includes("?") || String(value).includes("#")) throw new Error("INVALID_SCOPE_URL");
  if (mode === "path-prefix" && parsed.pathname === "/") throw new Error("ROOT_PREFIX_FORBIDDEN");
  return parsed.toString();
}

export function validateAutoTypeRules(value) {
  if (!Array.isArray(value) || value.length > AUTO_TYPE_LIMITS.maxRulesPerEntry) throw new Error("INVALID_RULES");
  const rules = value.map((candidate) => {
    if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) throw new Error("INVALID_RULE");
    if (Object.keys(candidate).length !== RULE_KEYS.size || Object.keys(candidate).some((key) => !RULE_KEYS.has(key))) throw new Error("UNSUPPORTED_RULE_FIELD");
    if (!SAFE_ID.test(candidate.id) || !SAFE_ID.test(candidate.urlRuleId) || typeof candidate.sequence !== "string" ||
        typeof candidate.enabled !== "boolean" || typeof candidate.scopeUrl !== "string" || candidate.scopeUrl.length > 2048 ||
        typeof candidate.scopeMode !== "string") throw new Error("INVALID_RULE_FIELD");
    const steps = parseAutoTypeSequence(candidate.sequence);
    return {
      id: candidate.id,
      urlRuleId: candidate.urlRuleId,
      sequence: candidate.sequence,
      enabled: candidate.enabled,
      scopeUrl: normalizeScope(candidate.scopeUrl, candidate.scopeMode),
      scopeMode: candidate.scopeMode,
      steps,
    };
  });
  if (new Set(rules.map((rule) => rule.id)).size !== rules.length) throw new Error("DUPLICATE_RULE_ID");
  if (new Set(rules.map((rule) => rule.urlRuleId)).size !== rules.length) throw new Error("DUPLICATE_SCOPE_RULE");
  return rules;
}

function normalizedPath(pathname) {
  return pathname === "/" ? "/" : pathname.replace(/\/+$/u, "");
}

export function autoTypeRuleMatchesUrl(rule, pageUrl) {
  try {
    const page = new URL(pageUrl);
    if (page.protocol !== "https:" || page.username || page.password) return false;
    const expected = new URL(rule.scopeUrl);
    if (rule.scopeMode === "exact") {
      page.hash = "";
      return page.toString() === expected.toString();
    }
    if (rule.scopeMode !== "path-prefix" || page.origin !== expected.origin) return false;
    const expectedPath = normalizedPath(expected.pathname);
    const pagePath = normalizedPath(page.pathname);
    return pagePath === expectedPath || pagePath.startsWith(`${expectedPath}/`);
  } catch {
    return false;
  }
}
