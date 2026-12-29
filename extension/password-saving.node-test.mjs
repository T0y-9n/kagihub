import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

test("browser settings control only asks for privacy when chosen", async () => {
  const manifest = JSON.parse(await readFile(new URL("./manifest.json", import.meta.url), "utf8"));
  assert.ok(manifest.optional_permissions?.includes("privacy"));
  assert.ok(!manifest.permissions.includes("privacy"));
});

test("only enabled controllable settings can be stopped, and only owned settings can be released", async () => {
  const { savingControls } = await import("./password-saving.js");
  const expected = [
    ["controllable_by_this_extension", true, true, false],
    ["controllable_by_this_extension", false, false, false],
    ["controlled_by_this_extension", false, false, true],
    ["controlled_by_this_extension", true, true, true],
    ["controlled_by_other_extensions", true, false, false],
    ["not_controllable", false, false, false],
    ["unknown", true, false, false],
  ];
  for (const [levelOfControl, value, stop, release] of expected) {
    const controls = savingControls({ levelOfControl, value });
    assert.equal(controls.stop, stop, levelOfControl);
    assert.equal(controls.release, release, levelOfControl);
  }
});
