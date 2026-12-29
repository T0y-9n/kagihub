import assert from "node:assert/strict";
import test from "node:test";
import { badgeTitle } from "./background/handoff.js";

// A pending request expires in about two minutes and the popup only opens when
// the person clicks the icon, so the tooltip has to say what is waiting.
test("an idle icon says nothing beyond the product name", () => {
  assert.equal(badgeTitle(0, 0), "鍵ハブ");
});

test("a waiting handoff names itself, its count and the deadline", () => {
  const title = badgeTitle(0, 1);
  assert.match(title, /資格情報の受け渡し 1件/u);
  assert.match(title, /承認待ち/u);
  assert.match(title, /期限切れ/u, "the two-minute limit must be visible");
});

test("both kinds of request are listed rather than collapsed into one number", () => {
  const title = badgeTitle(2, 3);
  assert.match(title, /受け渡し 3件/u);
  assert.match(title, /入力依頼 2件/u);
});

// A request held across a lock cannot be answered from the popup: the vault has to
// be opened first. Saying "waiting for approval" would send the person to a popup that can only
// answer LOCKED, which is exactly the dead end this hold was added to remove.
test("a held request asks for the vault to be unlocked, not for approval", () => {
  const title = badgeTitle(0, 1, true);
  assert.match(title, /解錠/u);
  assert.doesNotMatch(title, /承認待ち/u);
  assert.match(title, /期限切れ/u, "the deadline still applies while it waits");
});

test("an idle icon stays quiet even while the vault is locked", () => {
  assert.equal(badgeTitle(0, 0, true), "鍵ハブ");
});

test("browser password candidates are visible without claiming they are approval requests", () => {
  const title = badgeTitle(0, 0, true, 0, 2);
  assert.match(title, /ブラウザーのログイン情報の保存候補 2件/u);
  assert.match(title, /鍵ハブを開いて確認/u);
  assert.doesNotMatch(title, /期限切れ/u);
});
