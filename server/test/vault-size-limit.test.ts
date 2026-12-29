import { randomBytes } from "node:crypto";
import { afterEach, expect, it } from "vitest";
import { saveLocalEntryHistoryLimit, trimLocalEntryHistory } from "../../src/storage/vaultPersistence.ts";
import { cleanUp, setUp } from "./synced-vault.ts";

afterEach(cleanUp);

// Node has no network state of its own.
Object.defineProperty(navigator, "onLine", { value: true, configurable: true });

// The server of this fixture takes 256 KiB. Each saved change leaves the version before it in the history.
const LIMIT = 256 * 1024;
const text = (size: number) => randomBytes(size / 2).toString("hex");

it("says nothing while the Vault has room", async () => {
  const vault = await setUp();
  await vault.save({ title: "Small", description: text(2_000) });
  const result = await vault.sync();
  expect(result.state).toBe("synced");
  expect(result.sizeWarning).toBeUndefined();
}, 60_000);

it("warns before the limit, says so at the limit, and goes on once old versions are gone", async () => {
  const vault = await setUp();
  let item = await vault.save({ title: "Growing", description: text(50_000) });
  let result = await vault.sync();
  expect(result.sizeWarning).toBeUndefined();

  const seen: string[] = [];
  for (let change = 0; change < 12 && result.state === "synced"; change++) {
    item = await vault.save({ title: "Growing", description: text(20_000) }, item);
    result = await vault.sync();
    seen.push(result.sizeWarning ? (result.sizeWarning.blocked ? "blocked" : "near") : "quiet");
    if (result.sizeWarning && !result.sizeWarning.blocked) {
      expect(result.sizeWarning.space).toBe("personal");
      expect(result.sizeWarning.limit).toBe(LIMIT);
      expect(result.sizeWarning.used).toBeGreaterThanOrEqual(LIMIT * 0.8);
      expect(result.sizeWarning.used).toBeLessThanOrEqual(LIMIT);
    }
  }
  expect(seen).toContain("near");
  expect(seen.at(-1)).toBe("blocked");
  expect(result.state).toBe("error");
  expect(result.label).toBe("金庫が大きすぎて同期できません");
  expect(result.sizeWarning).toMatchObject({ space: "personal", blocked: true });

  // What the message tells the person to do: keep fewer versions, then tidy up.
  const fewer = await saveLocalEntryHistoryLimit(vault.entries, vault.session, "personal", 5);
  const { session, removed } = await trimLocalEntryHistory("personal", fewer);
  expect(removed).toBeGreaterThan(0);
  vault.use(session);
  const again = await vault.sync();
  expect(again.state).toBe("synced");
  expect(again.sizeWarning).toBeUndefined();
  expect((await vault.served()).Growing).toBe(item.description);
}, 60_000);
