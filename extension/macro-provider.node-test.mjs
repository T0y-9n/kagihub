import test from "node:test";
import assert from "node:assert/strict";
import { detectOllamaModels, normalizeMacroProvider } from "./macro-provider.js";
import { readFile } from "node:fs/promises";

test("macro provider selection fails closed to none", () => {
  assert.equal(normalizeMacroProvider("claude-code"), "claude-code");
  assert.equal(normalizeMacroProvider("ollama"), "ollama");
  assert.equal(normalizeMacroProvider("custom-url"), "none");
});

test("Ollama detection sends no secret and bounds model metadata", async () => {
  let request;
  const encoder = new TextEncoder();
  const models = await detectOllamaModels(async (url, init) => {
    request = { url, init };
    return new Response(encoder.encode(JSON.stringify({ models: [{ name: "qwen3:8b" }, { name: "qwen3:8b" }] })), { status: 200, headers: { "content-type": "application/json" } });
  });
  assert.deepEqual(models, ["qwen3:8b"]);
  assert.equal(request.url, "http://127.0.0.1:11434/api/tags");
  assert.equal(request.init.credentials, "omit");
  assert.equal("authorization" in Object.fromEntries(Object.entries(request.init.headers).map(([key, value]) => [key.toLowerCase(), value])), false);
});

test("Ollama detection rejects oversized unauthenticated metadata", async () => {
  await assert.rejects(() => detectOllamaModels(async () => new Response("{}", { status: 200, headers: { "content-length": String(128 * 1024 + 1) } })), /OLLAMA_RESPONSE_TOO_LARGE/u);
});

test("the settings page offers no AI provider and no cloud URL or API-key input", async () => {
  const [html, script] = await Promise.all([
    readFile(new URL("./options.html", import.meta.url), "utf8"),
    readFile(new URL("./options.js", import.meta.url), "utf8"),
  ]);
  assert.doesNotMatch(html, /Claude Code|Cursor|ChatGPT|Ollama/u);
  assert.doesNotMatch(html, /(?:id|name)="(?:api-key|provider-url)"/iu);
  assert.doesNotMatch(script, /apiKey|providerUrl/u);
});
