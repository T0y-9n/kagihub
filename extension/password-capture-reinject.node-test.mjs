import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { runInNewContext } from "node:vm";
import test from "node:test";

// 2026-12-04 19:18: the user's chrome://extensions showed
// "Uncaught SyntaxError: Identifier 'MAX_FIELD_COUNT' has already been declared" four times.
// background.js registers these files to load with each page and, when the worker starts, also
// injects them into the tabs already open. A tab that loaded them at page start got them twice in
// the same isolated world, and a top-level const cannot be declared twice there.
for (const name of ["password-capture-fields.js", "password-capture-feedback.js", "password-capture-content.js"]) {
  test(`${name} can be injected twice into the same page`, async () => {
    const source = await readFile(new URL(`./${name}`, import.meta.url), "utf8");
    const context = { FormData, URL, window: {}, setTimeout, clearTimeout };
    context.window.top = context.window;
    runInNewContext(source, context);
    assert.doesNotThrow(() => runInNewContext(source, context));
  });
}

test("the second injection keeps the helpers the first one published", async () => {
  const source = await readFile(new URL("./password-capture-fields.js", import.meta.url), "utf8");
  const context = { FormData, URL };
  runInNewContext(source, context);
  const first = context.__keyVaultPasswordCaptureFields;
  runInNewContext(source, context);
  assert.equal(context.__keyVaultPasswordCaptureFields, first);
  assert.equal(typeof first.selectPasswordSubmission, "function");
});
