// The extension asks the desktop for its session at most once at a time, and waits after a failure
// before asking again (so a locked desktop is not asked on every getLiveSession call).
import assert from "node:assert/strict";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { createDesktopSessionRequestGate } from "./desktop-session.js";

test("concurrent callers share one request", async () => {
  const gate = createDesktopSessionRequestGate(50);
  let calls = 0;
  const work = async () => { calls += 1; await delay(20); return { ok: calls }; };
  const [first, second] = await Promise.all([gate.run(work), gate.run(work)]);
  assert.equal(calls, 1);
  assert.deepEqual(first, { ok: 1 });
  assert.equal(second, first);
});

test("after a failure, asking again waits for the retry delay", async () => {
  const gate = createDesktopSessionRequestGate(80);
  let calls = 0;
  const failing = async () => { calls += 1; throw new Error("DESKTOP_SESSION_UNAVAILABLE"); };
  assert.equal(await gate.run(failing), null);
  assert.equal(await gate.run(failing), null);
  assert.equal(calls, 1, "a second ask inside the delay must not reach the native host");
  await delay(100);
  assert.equal(await gate.run(async () => { calls += 1; return "session"; }), "session");
  assert.equal(calls, 2);
});

test("a success does not hold back the next ask", async () => {
  const gate = createDesktopSessionRequestGate(10_000);
  let calls = 0;
  await gate.run(async () => { calls += 1; return "a"; });
  await gate.run(async () => { calls += 1; return "b"; });
  assert.equal(calls, 2);
});
