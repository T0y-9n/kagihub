import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { EQUIVALENT_SITE_SCORE, equivalentHostMatches, equivalentSiteScore, validateEquivalentHosts } from "./equivalent-domains.js";
import { validateCredential } from "./security.js";

const base = { id: "apple", title: "Apple ID", space: "personal", path: "個人 / Apple ID", username: "u", password: "p", urls: ["https://appleid.apple.com/"] };

test("equivalent hosts are optional, lower-case host names only, and limited in number", () => {
  assert.deepEqual(validateEquivalentHosts(undefined), []);
  assert.deepEqual(validateEquivalentHosts(["icloud.com", "me.com"]), ["icloud.com", "me.com"]);
  assert.equal(validateEquivalentHosts("icloud.com"), null);
  assert.equal(validateEquivalentHosts(["ICLOUD.com"]), null);
  assert.equal(validateEquivalentHosts(["https://icloud.com/"]), null);
  assert.equal(validateEquivalentHosts(["com"]), null);
  assert.equal(validateEquivalentHosts(["127.0.0.1"]), null);
  assert.equal(validateEquivalentHosts(Array.from({ length: 51 }, (_, index) => `h${index}.example.test`)), null);
});

test("a credential keeps valid equivalent hosts and is refused with bad ones", () => {
  assert.deepEqual(validateCredential({ ...base, equivalentHosts: ["icloud.com"] }).equivalentHosts, ["icloud.com"]);
  assert.deepEqual(validateCredential(base).equivalentHosts, []);
  assert.equal(validateCredential({ ...base, equivalentHosts: ["*.icloud.com"] }), null);
});

test("an https page on an equivalent host or its subdomain matches; look-alikes and plain http do not", () => {
  assert.equal(equivalentHostMatches("https://www.icloud.com/login", ["icloud.com"]), true);
  assert.equal(equivalentHostMatches("https://icloud.com/", ["icloud.com"]), true);
  assert.equal(equivalentHostMatches("https://evilicloud.com/", ["icloud.com"]), false);
  assert.equal(equivalentHostMatches("https://icloud.com.evil.test/", ["icloud.com"]), false);
  assert.equal(equivalentHostMatches("http://icloud.com/", ["icloud.com"]), false);
  assert.equal(equivalentHostMatches("not a url", ["icloud.com"]), false);
});

test("the equivalent-site score sits below the identity-provider (70) and same-host (80) scores", () => {
  assert.ok(EQUIVALENT_SITE_SCORE > 0 && EQUIVALENT_SITE_SCORE < 70);
  assert.equal(equivalentSiteScore({ equivalentHosts: ["icloud.com"] }, "https://www.icloud.com/"), EQUIVALENT_SITE_SCORE);
  assert.equal(equivalentSiteScore({ equivalentHosts: [] }, "https://www.icloud.com/"), 0);
  assert.equal(equivalentSiteScore({}, "https://www.icloud.com/"), 0);
});

test("the background candidate score (used for the list and for the fill itself) counts equivalent sites", () => {
  const source = readFileSync(new URL("./background.js", import.meta.url), "utf8");
  const body = source.slice(source.indexOf("function credentialScore("), source.indexOf("function scoreUrl("));
  assert.match(body, /equivalentSiteScore\(credential, pageUrl\)/u);
});
