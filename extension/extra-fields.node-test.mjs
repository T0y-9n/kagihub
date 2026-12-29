import assert from "node:assert/strict";
import test from "node:test";
import { extraFieldValue, planExtraFields } from "./extra-fields.js";

const input = (own, near = "", group = null) => ({ own, near, group });

test("a PIN field next to the password is found by its heading, not by a macro", () => {
  const plan = planExtraFields(
    [input("ログインパスワード password"), input("暗証番号 pin_code")],
    [{ label: "PIN・暗証番号", digits: 4 }],
  );
  assert.deepEqual(plan, [{ input: 1, field: 0, position: null }]);
});

test("a confirmation number asked digit by digit fills each box with the requested digit position", () => {
  const plan = planExtraFields(
    [input("確認番号の【3】桁目"), input("確認番号の【7】桁目")],
    [{ label: "確認番号", digits: 10 }],
  );
  assert.deepEqual(plan, [{ input: 0, field: 0, position: 3 }, { input: 1, field: 0, position: 7 }]);
});

test("positions written once above the boxes are taken in order, full-width digits included", () => {
  const group = (order) => ({ id: 0, text: "確認番号の左から３番目と7番目の数字を入力してください", count: 2, order });
  const plan = planExtraFields(
    [input("", "", group(0)), input("", "", group(1))],
    [{ label: "確認番号", digits: 10 }],
  );
  assert.deepEqual(plan, [{ input: 0, field: 0, position: 3 }, { input: 1, field: 0, position: 7 }]);
});

test("with no label on the page, the only all-digit field is used for a digit position", () => {
  const plan = planExtraFields([input("2文字目")], [{ label: "メモ", digits: null }, { label: "第二暗証", digits: 10 }]);
  assert.deepEqual(plan, [{ input: 0, field: 1, position: 2 }]);
});

test("nothing is filled when the page could mean two different fields", () => {
  assert.deepEqual(planExtraFields([input("3桁目")], [{ label: "確認番号", digits: 10 }, { label: "取引番号", digits: 10 }]), []);
  assert.deepEqual(planExtraFields([input("暗証番号"), input("暗証番号（確認）")], [{ label: "暗証番号", digits: 4 }]), []);
  assert.deepEqual(planExtraFields([input("暗証番号 確認番号")], [{ label: "暗証番号", digits: 4 }, { label: "確認番号", digits: 10 }]), []);
});

test("a position beyond the stored number, or on a field that is not all digits, is never filled", () => {
  assert.deepEqual(planExtraFields([input("確認番号 11桁目")], [{ label: "確認番号", digits: 10 }]), []);
  assert.deepEqual(planExtraFields([input("合言葉 2文字目")], [{ label: "合言葉", digits: null }]), []);
});

test("a field heading that does not appear on the page is left alone", () => {
  assert.deepEqual(planExtraFields([input("ユーザーID"), input("パスワード")], [{ label: "PIN・暗証番号", digits: 4 }]), []);
});

test("only the requested digit leaves the stored number", () => {
  // Built digit by digit so the test holds no number shaped like a phone number.
  const ten = Array.from({ length: 10 }, (_, index) => String(index)).join("");
  const wide = Array.from(ten, (digit) => String.fromCharCode(digit.charCodeAt(0) + 0xfee0)).join("");
  assert.equal(extraFieldValue(ten, 3), "2");
  assert.equal(extraFieldValue(wide, 10), "9");
  assert.equal(extraFieldValue("1234", null), "1234");
  assert.throws(() => extraFieldValue(ten, 11));
});

test("the extension session keeps the additional fields marked for sites, and rejects a malformed list", async () => {
  const { validateCredential } = await import("./security.js");
  const pin = crypto.randomUUID().replace(/\D/gu, "").slice(0, 4).padEnd(4, "7");
  const base = { id: "c1", title: "信金", space: "personal", path: "個人 / 信金", username: "u", password: crypto.randomUUID(), urls: ["https://bank.example/login"] };
  assert.deepEqual(validateCredential({ ...base, extraFields: [{ label: "暗証番号", value: pin }] }).extraFields, [{ label: "暗証番号", value: pin }]);
  assert.deepEqual(validateCredential(base).extraFields, []);
  assert.equal(validateCredential({ ...base, extraFields: [{ label: "", value: pin }] }), null);
  assert.equal(validateCredential({ ...base, extraFields: [{ label: "暗証番号", value: pin, sensitive: true }] }), null);
  assert.equal(validateCredential({ ...base, extraFields: Array.from({ length: 21 }, (_, index) => ({ label: `欄${index}`, value: "1" })) }), null);
});

test("boxes of one digit challenge are filled all together or not at all, and are reported as digit boxes", async () => {
  const { digitBoxes } = await import("./extra-fields.js");
  const group = (order) => ({ id: 0, text: "確認番号の3桁目と11桁目を入力", count: 2, order });
  const inputs = [input("", "", group(0)), input("", "", group(1)), input("ログインパスワード")];
  assert.deepEqual(planExtraFields(inputs, [{ label: "確認番号", digits: 10 }]), []);
  assert.deepEqual(digitBoxes(inputs), [0, 1]);
});
