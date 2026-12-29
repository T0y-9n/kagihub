// 2026-12-03 23:01 the user's PC froze and rebooted; 45 test browsers were found left over from KV browser
// tests that had been cut off by a timeout. On Windows a killed node process does not take its spawned browser
// with it, and a node:test test that times out never reaches its `finally`. These tests end a real hung browser
// test both ways and require that no process of its browser and no profile directory is left afterwards.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const fixture = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "hung-browser-test.mjs");

/** Process ids whose command line names `profileDirectory` (every Chromium process of that profile carries it). */
function processesUsing(profileDirectory) {
  if (process.platform === "win32") {
    const out = execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command",
      "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($env:KV_PROBE_PROFILE) } | ForEach-Object { $_.ProcessId }"],
    { encoding: "utf8", windowsHide: true, env: { ...process.env, KV_PROBE_PROFILE: profileDirectory } });
    return out.split(/\s+/u).filter(Boolean).map(Number);
  }
  try {
    return execFileSync("pgrep", ["-f", "--", profileDirectory], { encoding: "utf8" }).split(/\s+/u).filter(Boolean).map(Number);
  } catch { return []; }
}

/** Last-resort cleanup so a red run of this test does not itself leave browsers behind. */
function killAll(pids) {
  for (const pid of pids) { try { process.kill(pid, "SIGKILL"); } catch { /* already gone */ } }
}

async function startHungTest(args, mode) {
  // The parent may itself run under node --test; its NODE_TEST_CONTEXT must not reach the fixture.
  const { NODE_TEST_CONTEXT: _ignored, ...env } = process.env;
  const child = spawn(process.execPath, [...args, fixture], { stdio: ["ignore", "pipe", "pipe"], windowsHide: true, env: { ...env, KV_HUNG_MODE: mode } });
  let output = "";
  child.stderr.on("data", (chunk) => { output += chunk; });
  const profile = await new Promise((resolvePromise, reject) => {
    const timer = setTimeout(() => reject(new Error(`the hung test did not start a browser:\n${output}`)), 60_000);
    child.stdout.on("data", (chunk) => {
      output += chunk;
      const line = /PROFILE (\{.*\})/u.exec(output);
      if (line) { clearTimeout(timer); resolvePromise(JSON.parse(line[1])); }
    });
    child.once("exit", () => { clearTimeout(timer); reject(new Error(`the hung test exited before starting a browser:\n${output}`)); });
  });
  return { child, profile, output: () => output };
}

/** Waits up to `ms` for every process of the profile to be gone; returns what is still there. */
async function leftAfter(profileDirectory, ms) {
  const started = Date.now();
  let pids = processesUsing(profileDirectory);
  while (pids.length > 0 && Date.now() - started < ms) {
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 1_000));
    pids = processesUsing(profileDirectory);
  }
  return pids;
}

test("killing the node process of a running browser test leaves no browser and no profile behind", { timeout: 180_000 }, async () => {
  const { child, profile } = await startHungTest([], "plain");
  assert.ok(processesUsing(profile.profileDirectory).length > 0, "the browser was not running before the kill");
  child.kill("SIGKILL");
  await once(child, "exit");
  const left = await leftAfter(profile.profileDirectory, 30_000);
  try {
    assert.deepEqual(left, [], `${left.length} browser processes of ${profile.profileDirectory} outlived the killed test`);
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 3_000));
    assert.equal(existsSync(profile.profileDirectory), false, "the profile directory was left behind");
  } finally {
    killAll(processesUsing(profile.profileDirectory));
  }
});

test("a node:test browser test that times out and is then cut off leaves no browser behind", { timeout: 180_000 }, async () => {
  const { child, profile, output } = await startHungTest(["--test", "--test-reporter=tap"], "node-test");
  // node:test marks the 2 s test as failed but cannot cancel its body, so the run would wait for the browser
  // forever; give it a moment to report, then cut it off as a shell `timeout` would.
  const exited = await Promise.race([once(child, "exit").then(() => true), new Promise((r) => setTimeout(() => r(false), 15_000))]);
  if (!exited) { child.kill("SIGKILL"); await once(child, "exit"); }
  assert.match(output(), /timed out|cancelled|# fail 1/u, "the fixture test did not time out");
  const left = await leftAfter(profile.profileDirectory, 30_000);
  try {
    assert.deepEqual(left, [], `${left.length} browser processes of ${profile.profileDirectory} outlived the timed-out test`);
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 3_000));
    assert.equal(existsSync(profile.profileDirectory), false, "the profile directory was left behind");
  } finally {
    killAll(processesUsing(profile.profileDirectory));
  }
});
