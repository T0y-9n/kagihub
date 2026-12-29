// A browser test that never finishes, as the KV browser tests did on 2026-12-03 when the PC was loaded: it starts
// a real Chromium through the harness, prints where its profile lives, and then waits forever. The parent test
// (harness-orphan.node-test.mjs) ends it the way it ended that night, and counts what is left of the browser.
//   node hung-browser-test.mjs            the node process is killed from outside (Git Bash `timeout`, a crash)
//   KV_HUNG_MODE=node-test node --test hung-browser-test.mjs   the same body inside node:test with a 2 s timeout
import test from "node:test";
import { launchChromium } from "../harness.mjs";

async function hang() {
  const clients = [];
  const browser = await launchChromium({ profilePrefix: "kv-orphan-probe-", clients, withExtension: false });
  process.stdout.write(`PROFILE ${JSON.stringify({ profileDirectory: browser.profileDirectory, pid: browser.browser.pid })}\n`);
  try {
    await new Promise(() => undefined);
  } finally {
    for (const client of clients) client.close();
    await browser.shutdown();
  }
}

if (process.env.KV_HUNG_MODE === "node-test") {
  test("a browser test that times out", { timeout: 2_000 }, hang);
} else {
  await hang();
}
