// Finds and ends every process of one test browser profile. Each Chromium process of a profile (browser, renderer,
// GPU, utility, crashpad) carries the profile directory on its command line, so the directory names the whole
// browser even after its main process is gone and `taskkill /T` can no longer walk the tree from it.
// Only directories inside the OS temp directory are accepted, so this can never reach the person's own browser.
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { relative, resolve, sep } from "node:path";

/** Throws unless `profileDirectory` is an absolute directory below the OS temp directory (where tests make profiles). */
export function assertTestProfile(profileDirectory) {
  const inside = typeof profileDirectory === "string" ? relative(resolve(tmpdir()), resolve(profileDirectory)) : "";
  if (!inside || inside === ".." || inside.startsWith(`..${sep}`) || resolve(profileDirectory) !== profileDirectory) {
    throw new Error(`Not a test browser profile inside the temp directory: ${profileDirectory}`);
  }
}

/** Ids of the processes whose command line names `profileDirectory`. */
export function processesUsingProfile(profileDirectory) {
  assertTestProfile(profileDirectory);
  if (process.platform === "win32") {
    const out = execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command",
      "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($env:KV_TEST_PROFILE) } | ForEach-Object { $_.ProcessId }"],
    { encoding: "utf8", windowsHide: true, env: { ...process.env, KV_TEST_PROFILE: profileDirectory } });
    return out.split(/\s+/u).filter(Boolean).map(Number).filter((pid) => pid !== process.pid);
  }
  try {
    return execFileSync("pgrep", ["-f", "--", profileDirectory], { encoding: "utf8" }).split(/\s+/u).filter(Boolean).map(Number)
      .filter((pid) => pid !== process.pid);
  } catch (error) {
    if (error?.status === 1) return []; // pgrep: nothing matched
    throw error;
  }
}

/** Ends every process of the profile; returns the ids it signalled. */
export function killProfileProcesses(profileDirectory) {
  const pids = processesUsingProfile(profileDirectory);
  for (const pid of pids) {
    try { process.kill(pid, "SIGKILL"); } catch { /* exited between the listing and the kill */ }
  }
  return pids;
}

/**
 * Ends every process whose command line names `profileDirectory` (a test browser's own profile) and waits up to
 * `timeoutMs` for them to be gone. Returns the ids still running after that; an empty list means the browser is gone.
 */
export async function endProfileProcesses(profileDirectory, timeoutMs = 15_000) {
  const started = Date.now();
  let left = processesUsingProfile(profileDirectory);
  while (left.length > 0) {
    killProfileProcesses(profileDirectory);
    if (Date.now() - started >= timeoutMs) break;
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 500));
    left = processesUsingProfile(profileDirectory);
  }
  return left;
}
