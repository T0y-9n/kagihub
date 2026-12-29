import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";

const TOKEN = "A".repeat(43);

describe("server production configuration", () => {
  it("accepts exact HTTPS origins and loopback HTTP without duplicates", () => {
    expect(loadConfig({ KV_ALLOWED_ORIGINS: "https://vault.example.test,https://vault.example.test" }).allowedOrigins)
      .toEqual(["https://vault.example.test"]);
    expect(loadConfig({ KV_ALLOWED_ORIGINS: "http://127.0.0.1:5173" }).allowedOrigins)
      .toEqual(["http://127.0.0.1:5173"]);
  });

  it("rejects wildcard, non-loopback HTTP, paths, and credentialed origins", () => {
    for (const origin of [
      "*",
      "http://vault.example.test",
      "https://vault.example.test/path",
      "https://user:pass@vault.example.test",
    ]) expect(() => loadConfig({ KV_ALLOWED_ORIGINS: origin })).toThrow();
  });

  it("requires canonical 256-bit Base64URL bootstrap tokens", () => {
    const base = {
      KV_BOOTSTRAP_MANAGEMENT_KEY_JSON: "{}",
      KV_ALLOWED_ORIGINS: "https://vault.example.test",
    };
    expect(() => loadConfig({ ...base, KV_BOOTSTRAP_OWNER_TOKEN: "x".repeat(32) })).toThrow();
    expect(loadConfig({ ...base, KV_BOOTSTRAP_OWNER_TOKEN: TOKEN }).bootstrap?.ownerDeviceToken).toBe(TOKEN);
  });

  it("reads which proxies may state the client address", () => {
    const trusted = (value?: string) => loadConfig({ KV_TRUST_PROXY: value }).trustProxy;
    expect(trusted()).toBe(false);
    expect(trusted("")).toBe(false);
    expect(trusted("false")).toBe(false);
    expect(trusted("true")).toBe(true);
    expect(trusted("1")).toBe(1);
    expect(trusted("127.0.0.1, 172.16.0.0/12,::1")).toEqual(["127.0.0.1", "172.16.0.0/12", "::1"]);
    for (const value of ["yes", "0", "-1", "1.5", "proxy.example.test", "10.0.0.0/33", "127.0.0.1,,"]) {
      expect(() => trusted(value), value).toThrow("KV_TRUST_PROXY");
    }
  });
});
