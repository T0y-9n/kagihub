// "Recently used": the extension fills on its own, so the vault app only learns that an item was used
// when the extension tells it. The worker keeps `{ id, at }` (item id and ISO instant, no secret) in
// chrome.storage.session until the vault app takes them with KV_FILL_USES.

export const FILL_USES_STORE = "kvFillUses";
export const FILL_USES_LIMIT = 500;

const instant = (value) => (typeof value === "string" ? Date.parse(value) : Number.NaN);
const valid = (item) => item && typeof item.id === "string" && item.id !== "" && Number.isFinite(instant(item.at));

/** One use per item, the later instant winning, newest first, at most FILL_USES_LIMIT. */
export function appendFillUse(list, id, at) {
  const byId = new Map();
  const add = (item) => {
    if (!valid(item)) return;
    const kept = byId.get(item.id);
    if (!kept || instant(kept.at) < instant(item.at)) byId.set(item.id, { id: item.id, at: item.at });
  };
  for (const item of Array.isArray(list) ? list : []) add(item);
  add({ id, at });
  return [...byId.values()].sort((left, right) => instant(right.at) - instant(left.at)).slice(0, FILL_USES_LIMIT);
}
