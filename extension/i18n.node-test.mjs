import assert from "node:assert/strict";
import test from "node:test";
import { t } from "./i18n.js";

// Same rule as the app's t() (src/i18n/translate.ts): the number, then the word for one or for any other number.
test("writes one and many apart with {name|one|many}", () => {
  assert.equal(t("about {hours|hour|hours} ago", { hours: 1 }), "about 1 hour ago");
  assert.equal(t("about {hours|hour|hours} ago", { hours: 0 }), "about 0 hours ago");
  assert.equal(t("about {hours|hour|hours} ago", { hours: 12 }), "about 12 hours ago");
});

test("fills plain placeholders and leaves an unknown name as it is written", () => {
  assert.equal(t("{name}: {count|step|steps}", { name: "A|B", count: 2 }), "A|B: 2 steps");
  assert.equal(t("{missing} {other|step|steps} {constructor}", { count: 2 }), "{missing} {other|step|steps} {constructor}");
});
