import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { runInNewContext } from "node:vm";

// The scripts below run inside web pages. Their decisions are plain functions, taken here from the shipped
// source and run as they are; how a real page lays its fields out is not covered by this file.
async function shipped(file, ...names) {
  const source = (await readFile(new URL(`./${file}`, import.meta.url), "utf8")).replaceAll("\r\n", "\n");
  const parts = names.map((name) => {
    const start = source.indexOf(`\n  const ${name} = `);
    const close = ["\n  };\n", "\n  }\n"].map((mark) => source.indexOf(mark, start)).filter((at) => at > 0);
    assert.ok(start > 0 && close.length > 0, `${file} must define ${name}`);
    return `${source.slice(start, Math.min(...close))}\n  };\n`;
  });
  return runInNewContext(`${parts.join("")}\n;({ ${names.join(", ")} })`);
}

const box = (left, top, width = 200, height = 30) => ({ left, top, right: left + width, bottom: top + height });

test("a field scrolled out of the window can be filled, one parked outside the page cannot", async () => {
  for (const file of ["content.js", "structured-fill.js"]) {
    const { withinPage } = await shipped(file, "withinPage");
    assert.equal(withinPage(box(10, 5000), 0, 0), true, "below the window");
    assert.equal(withinPage(box(10, -900), 0, 1000), true, "above the window after scrolling");
    assert.equal(withinPage(box(-9999, 10), 0, 0), false);
    assert.equal(withinPage(box(10, -9999), 0, 300), false);
  }
});

test("fields on screen are preferred, and the others are used only when none is on screen", async () => {
  const { preferOnScreen } = await shipped("content.js", "preferOnScreen");
  const onScreen = (field) => field.startsWith("in");
  assert.deepEqual([...preferOnScreen(["in1", "out1"], onScreen)], ["in1"]);
  assert.deepEqual([...preferOnScreen(["out1", "out2"], onScreen)], ["out1", "out2"]);
});

test("the ID goes next to the password and never into the search box of the page header", async () => {
  const { pickUsername } = await shipped("content.js", "pickUsername");
  const row = (rank, extra = {}) => ({ rank, active: false, search: false, beforePassword: true, ...extra });
  assert.equal(pickUsername([row(4, { search: true }), row(4)], false), 1);
  assert.equal(pickUsername([row(4), row(4)], false), 1, "without a form, the text box closest before the password");
  assert.equal(pickUsername([row(4, { search: true })], false), -1);
  assert.equal(pickUsername([row(4, { beforePassword: false })], false), -1);
  assert.equal(pickUsername([row(4), row(1)], true), 1, "an e-mail box wins over a plain text box");
  assert.equal(pickUsername([row(4), row(4)], true), 0, "inside a form the first one, as before");
  assert.equal(pickUsername([row(0), row(4, { active: true })], true), 1, "the box the person is in");
});

test("on a page that asks for the ID first, only one clear ID box is accepted", async () => {
  const { pickLoneUsername } = await shipped("content.js", "pickLoneUsername");
  const row = (rank, extra = {}) => ({ rank, active: false, search: false, ...extra });
  assert.equal(pickLoneUsername([row(1)]), 0);
  assert.equal(pickLoneUsername([row(1), row(0)]), 1, "a box marked as the user name wins");
  assert.equal(pickLoneUsername([row(1), row(1)]), -1);
  assert.equal(pickLoneUsername([row(4)]), -1, "an unnamed text box says nothing about being an ID");
  assert.equal(pickLoneUsername([row(2, { search: true })]), -1);
});

test("card fields are not guessed from parts of other words", async () => {
  const { cardRoleOf, wordsOf } = await shipped("structured-fill.js", "wordsOf", "cardRoleOf");
  const role = (value) => cardRoleOf(wordsOf(value));
  for (const other of ["express shipping", "explain", "expected date", "確認コード", "申込期限", "口座名義"]) assert.equal(role(other), null, other);
  assert.equal(role("cardExpiry"), "cc-exp");
  assert.equal(role("ccexp"), "cc-exp");
  assert.equal(role("exp-date"), "cc-exp");
  assert.equal(role("expMonth"), "cc-exp-month");
  assert.equal(role("有効期限"), "cc-exp");
  assert.equal(role("期限"), "cc-exp");
  assert.equal(role("カード確認コード"), "cc-csc");
  assert.equal(role("セキュリティコード"), "cc-csc");
  assert.equal(role("cardCvc"), "cc-csc");
  assert.equal(role("名義"), "cc-name");
  assert.equal(role("クレジットカード名義"), "cc-name");
  assert.equal(role("cardNumber"), "cc-number");
});

test("address fields are not guessed from parts of other words", async () => {
  const { identityRoleOf, wordsOf } = await shipped("structured-fill.js", "wordsOf", "identityRoleOf");
  const role = (value) => identityRoleOf(wordsOf(value));
  for (const other of ["hotel", "statement", "capacity"]) assert.equal(role(other), null, other);
  assert.equal(role("billingState"), "address-level1");
  assert.equal(role("ship_city"), "address-level2");
  assert.equal(role("telNo"), "tel");
  assert.equal(role("tel1"), "tel");
  assert.equal(role("telephone"), "tel");
  assert.equal(role("電話番号"), "tel");
  assert.equal(role("name"), "name");
  assert.equal(role("lastName"), "family-name");
  assert.equal(role("e-mail"), "email");
});

test("fields the page declares are filled first and undeclared ones only in the same form", async () => {
  const { fillOrder } = await shipped("structured-fill.js", "fillOrder");
  const guessedElsewhere = { field: { form: "newsletter" }, declared: false };
  const guessed = { field: { form: "order" }, declared: false };
  const declared = { field: { form: "order" }, declared: true };
  assert.deepEqual([...fillOrder([guessedElsewhere, guessed, declared])], [declared, guessed]);
  assert.deepEqual([...fillOrder([guessedElsewhere, guessed])], [guessedElsewhere, guessed]);
});

test("a passkey request the vault cannot honour in full is left to the browser", async () => {
  const { leaveToBrowser } = await shipped("passkey-page.js", "leaveToBrowser");
  const create = (extra = {}) => leaveToBrowser("create", { publicKey: { rp: { id: "example.test" }, ...extra } }, "login.example.test");
  const get = (extra = {}, options = {}) => leaveToBrowser("get", { publicKey: { rpId: "example.test", ...extra }, ...options }, "login.example.test");
  assert.equal(create(), false);
  assert.equal(create({ excludeCredentials: [], authenticatorSelection: { authenticatorAttachment: "platform", residentKey: "required" }, attestation: "none", extensions: { credProps: true } }), false);
  assert.equal(create({ excludeCredentials: [{ type: "public-key", id: new Uint8Array(4) }] }), true);
  assert.equal(create({ authenticatorSelection: { authenticatorAttachment: "cross-platform" } }), true);
  assert.equal(create({ attestation: "enterprise" }), true);
  assert.equal(create({ extensions: { prf: {} } }), true);
  assert.equal(create({ rp: { id: "other.test" } }), true);
  assert.equal(create({ rp: { id: "ample.test" } }), true);
  assert.equal(get(), false);
  assert.equal(get({ rpId: undefined }), false);
  assert.equal(get({}, { mediation: "conditional" }), true);
  assert.equal(get({}, { signal: AbortSignal.abort() }), true);
  assert.equal(get({ extensions: { largeBlob: { read: true } } }), true);
});
