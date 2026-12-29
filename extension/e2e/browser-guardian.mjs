// Runs beside one test browser, detached from the test's node process. Windows does not end a spawned browser when
// the node process that spawned it is killed (a shell `timeout`, a crashed or cut-off test run), and nothing in
// that process can run any more. This process waits for that node process to go and then ends every process of
// the browser's profile and removes the profile. When the test shuts the browser down itself, the profile
// directory disappears and this process just exits.
//   env KV_GUARD_PARENT   pid of the node process that launched the browser
//   env KV_GUARD_PROFILE  the browser's profile directory (inside the OS temp directory)
import { existsSync } from "node:fs";
import { rm } from "node:fs/promises";
import { assertTestProfile, killProfileProcesses, processesUsingProfile } from "./profile-processes.mjs";

const parent = Number(process.env.KV_GUARD_PARENT);
const profile = process.env.KV_GUARD_PROFILE;
if (!Number.isSafeInteger(parent) || parent <= 0) throw new Error("KV_GUARD_PARENT must be a process id");
assertTestProfile(profile);

const pause = (ms) => new Promise((resolvePromise) => setTimeout(resolvePromise, ms));
const alive = (pid) => {
  try { process.kill(pid, 0); return true; } catch (error) { return error?.code === "EPERM"; }
};

while (alive(parent)) {
  if (!existsSync(profile)) process.exit(0); // the test shut its browser down and removed the profile
  await pause(1_000);
}

// The test process is gone. End the browser (renderers and helpers too) and wait until nothing holds the profile.
for (let round = 0; round < 20; round += 1) {
  if (processesUsingProfile(profile).length === 0) break;
  killProfileProcesses(profile);
  await pause(1_000);
}
await rm(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 500 });
