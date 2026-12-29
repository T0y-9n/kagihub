import { t } from "./i18n.js";

const PROVIDER_LABELS = new Map([
  ["google", "Google"], ["apple", "Apple"], ["microsoft", "Microsoft"], ["github", "GitHub"],
  ["facebook", "Facebook"], ["line", "LINE"], ["x", "X"], ["yahoo-japan", "Yahoo! JAPAN"],
]);

export function partitionSignInWithMatches(matches) {
  const autofill = [];
  const signInWith = [];
  for (const match of matches) (match?.credential?.signInWith ? signInWith : autofill).push(match);
  return { autofill, signInWith };
}

export function signInWithNotice(signInWith) {
  if (signInWith?.provider === "other") return { type: "KV_SIGN_IN_WITH_NOTICE", role: "status", message: t("この項目は別のサービスのアカウントでログインします") };
  const label = PROVIDER_LABELS.get(signInWith?.provider);
  if (!label) return null;
  return { type: "KV_SIGN_IN_WITH_NOTICE", role: "status", message: t("{label} でログインしてください", { label }) };
}
