const OLLAMA_TAGS_URL = "http://127.0.0.1:11434/api/tags";
const MAX_OLLAMA_RESPONSE_BYTES = 128 * 1024;

export const MACRO_PROVIDERS = Object.freeze(["none", "claude-code", "cursor", "chatgpt", "ollama"]);

export function normalizeMacroProvider(value) {
  return MACRO_PROVIDERS.includes(value) ? value : "none";
}

export async function detectOllamaModels(fetchImplementation = fetch) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2000);
  try {
    const response = await fetchImplementation(OLLAMA_TAGS_URL, {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      signal: controller.signal,
      headers: { Accept: "application/json" },
    });
    if (!response.ok) throw new Error("OLLAMA_UNAVAILABLE");
    const declared = response.headers.get("content-length");
    if (declared && (!/^\d+$/.test(declared) || Number(declared) > MAX_OLLAMA_RESPONSE_BYTES)) throw new Error("OLLAMA_RESPONSE_TOO_LARGE");
    const reader = response.body?.getReader();
    if (!reader) throw new Error("OLLAMA_INVALID_RESPONSE");
    const chunks = []; let length = 0;
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      length += next.value.length;
      if (length > MAX_OLLAMA_RESPONSE_BYTES) { await reader.cancel(); throw new Error("OLLAMA_RESPONSE_TOO_LARGE"); }
      chunks.push(next.value);
    }
    const bytes = new Uint8Array(length); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    let value;
    try { value = JSON.parse(new TextDecoder().decode(bytes)); } catch { throw new Error("OLLAMA_INVALID_RESPONSE"); }
    if (!value || !Array.isArray(value.models)) throw new Error("OLLAMA_INVALID_RESPONSE");
    return [...new Set(value.models.slice(0, 100).map((model) => model?.name).filter((name) => typeof name === "string" && name.length > 0 && name.length <= 200))];
  } finally {
    clearTimeout(timer);
  }
}
