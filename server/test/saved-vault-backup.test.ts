import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { it } from "vitest";

const run = promisify(execFile);
const project = fileURLToPath(new URL("../../", import.meta.url));

it("runs the saved vault backup cases against Chromium IndexedDB", async () => {
  try {
    await run(process.execPath, ["--test", "test/saved-vault-backup.browser.mjs"], {
      cwd: project,
      timeout: 65_000,
      windowsHide: true,
    });
  } catch (error) {
    const { stdout, stderr } = error as { stdout?: string; stderr?: string };
    throw new Error([stdout, stderr].filter(Boolean).join("\n") || "Chromium backup test failed", { cause: error });
  }
}, 70_000);
