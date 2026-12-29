export function savingControls({ levelOfControl, value }) {
  const owned = levelOfControl === "controlled_by_this_extension";
  return {
    stop: value === true && (owned || levelOfControl === "controllable_by_this_extension"),
    release: owned,
  };
}
