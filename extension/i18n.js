// Translation for the extension's own pages and its service worker.
//
// Same idea as the app (src/i18n/index.ts): the Japanese text itself is the key, and en.js holds the English.
// The language is the browser's: Japanese stays Japanese, every other language gets English.
// password-rules.js is also bundled into the app, where chrome.i18n does not exist; there the language
// is the one the app set on <html lang>. With neither (node tests) the text stays Japanese.
//
// Classic content scripts cannot import this module. They use chrome.i18n.getMessage with _locales/.
import { en } from "./en.js";

export function uiLanguage() {
  const language = globalThis.chrome?.i18n?.getUILanguage?.() || globalThis.document?.documentElement?.lang || "ja";
  return language.toLowerCase().split("-")[0] === "ja" ? "ja" : "en";
}

/**
 * Translate one text, filling {name} placeholders from `values`. A text without English stays Japanese.
 * English also writes {count|item|items}: the number, then the word for one or for any other number.
 */
export function t(text, values) {
  const translated = uiLanguage() === "en" && Object.hasOwn(en, text) ? en[text] : text;
  if (!values) return translated;
  return translated.replace(/\{(\w+)(?:\|([^{}|]*)\|([^{}|]*))?\}/gu, (whole, name, one, many) => {
    if (!Object.hasOwn(values, name)) return whole;
    return one === undefined ? String(values[name]) : `${values[name]} ${Number(values[name]) === 1 ? one : many}`;
  });
}

const TRANSLATED_ATTRIBUTES = ["placeholder", "title", "aria-label"];

/** Translate the texts written in popup.html and options.html. Called once, before the page fills in its own texts. */
export function translatePage(root = document) {
  if (uiLanguage() === "ja") return;
  root.documentElement.lang = "en";
  const walker = root.createTreeWalker(root.documentElement, 4 /* NodeFilter.SHOW_TEXT */);
  while (walker.nextNode()) {
    const node = walker.currentNode;
    const key = node.data.replace(/\s+/gu, " ").trim();
    if (!Object.hasOwn(en, key)) continue;
    const [, before, after] = /^(\s*)[\s\S]*?(\s*)$/u.exec(node.data);
    node.data = `${before}${en[key]}${after}`;
  }
  for (const name of TRANSLATED_ATTRIBUTES) {
    for (const element of root.querySelectorAll(`[${name}]`)) element.setAttribute(name, t(element.getAttribute(name)));
  }
}
