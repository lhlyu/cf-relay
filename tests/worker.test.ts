import { describe, expect, test } from "bun:test";
// @ts-expect-error Built JS bundle has no .d.ts
import worker from "../dist/_worker.js";
import { sha224 } from "../src/utils/common.ts";

// Polyfill Cloudflare Workers' non-standard crypto.subtle.digest("MD5", ...) in Bun test runtime
const originalDigest = crypto.subtle.digest.bind(crypto.subtle);
crypto.subtle.digest = (async (algorithm: AlgorithmIdentifier, data: BufferSource) => {
  const name = typeof algorithm === "string" ? algorithm : algorithm?.name;
  if (name?.toUpperCase() === "MD5") {
    const bytes =
      data instanceof ArrayBuffer
        ? new Uint8Array(data)
        : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    const hasher = new Bun.CryptoHasher("md5");
    hasher.update(bytes);
    const out = hasher.digest();
    return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
  }
  return originalDigest(algorithm, data);
}) as typeof crypto.subtle.digest;

function createMockKV() {
  const store = new Map<string, string>();
  return {
    get: async (key: string) => store.get(key) ?? null,
    put: async (key: string, value: string) => {
      store.set(key, value);
    },
    delete: async (key: string) => {
      store.delete(key);
    },
    list: async () => ({
      keys: [...store.keys()].map((name) => ({ name })),
      list_complete: true,
      cacheStatus: null as string | null,
    }),
  } as unknown as KVNamespace;
}

function createMockCtx() {
  const tasks: Promise<unknown>[] = [];
  return {
    waitUntil(p: Promise<unknown>) {
      tasks.push(p.catch(() => {}));
    },
    passThroughOnException() {},
    flush: () => Promise.allSettled(tasks),
  } as unknown as ExecutionContext & { flush(): Promise<unknown> };
}

function createCfRequest(url: string, init?: RequestInit, cf?: Record<string, unknown>) {
  const req = new Request(url, init) as Request & { cf?: Record<string, unknown> };
  if (cf !== undefined) {
    Object.defineProperty(req, "cf", { value: cf, configurable: true });
  }
  return req;
}

const TEST_HOST = "node.example.com";
const TEST_ORIGIN = `https://${TEST_HOST}`;
const DEFAULT_CF = { colo: "HKG", asn: 4134, country: "HK", asOrganization: "Test ISP" };

describe("dist/_worker.js smoke tests", () => {
  test("exports default fetch handler", () => {
    expect(typeof worker.fetch).toBe("function");
  });

  test("computes standard SHA-224 digest for ASCII and UTF-8 inputs", () => {
    const expectedUtf8 = new Bun.CryptoHasher("sha224").update("测试").digest("hex");
    expect(sha224("abc")).toBe("23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
    expect(sha224("测试")).toBe(expectedUtf8);
  });

  test("serves Simplified Chinese nginx camouflage page on / even when request.cf is absent", async () => {
    const req = createCfRequest(`${TEST_ORIGIN}/`);
    const ctx = createMockCtx();
    const res = await worker.fetch(req, { ADMIN: "test-pass", KV: createMockKV() }, ctx);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('lang="zh-CN"');
    expect(html).toContain("欢迎使用 nginx！");
  });

  test("redirects unauthenticated access to /admin/config.json to /login", async () => {
    const req = createCfRequest(`${TEST_ORIGIN}/admin/config.json`, undefined, DEFAULT_CF);
    const ctx = createMockCtx();
    const res = await worker.fetch(req, { ADMIN: "test-pass", KV: createMockKV() }, ctx);
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/login");
  });

  test("redirects quick subscription path /<KEY> to /sub?token=...", async () => {
    const req = createCfRequest(`${TEST_ORIGIN}/my-quick-key`, undefined, DEFAULT_CF);
    const ctx = createMockCtx();
    const res = await worker.fetch(
      req,
      { ADMIN: "test-pass", KEY: "my-quick-key", KV: createMockKV() },
      ctx,
    );
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toMatch(/^\/sub\?token=[0-9a-f]{32}$/);
  });

  test("supports admin login, reading and saving config.json with mock KV", async () => {
    const kv = createMockKV();
    const env = { ADMIN: "test-pass", KV: kv };
    const ctx = createMockCtx();

    const loginReq = createCfRequest(
      `${TEST_ORIGIN}/login`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          "User-Agent": "bun-test",
        },
        body: "password=test-pass",
      },
      DEFAULT_CF,
    );
    const loginRes = await worker.fetch(loginReq, env, ctx);
    expect(loginRes.status).toBe(200);
    const setCookie = loginRes.headers.get("set-cookie");
    expect(setCookie).toBeTruthy();
    const cookieHeader = setCookie!.split(";")[0];

    const cfgReq = createCfRequest(
      `${TEST_ORIGIN}/admin/config.json`,
      { headers: { Cookie: cookieHeader, "User-Agent": "bun-test" } },
      DEFAULT_CF,
    );
    const cfgRes = await worker.fetch(cfgReq, env, ctx);
    expect(cfgRes.status).toBe(200);
    const cfg = (await cfgRes.json()) as Record<string, any>;
    expect(cfg.HOSTS).toContain(TEST_HOST);
    expect(cfg.UUID).toMatch(/^[0-9a-f-]{36}$/);

    // Save modified config and verify persistence
    cfg.ALPN = "h2";
    const saveReq = createCfRequest(
      `${TEST_ORIGIN}/admin/config.json`,
      {
        method: "POST",
        headers: {
          Cookie: cookieHeader,
          "User-Agent": "bun-test",
          "Content-Type": "application/json",
        },
        body: JSON.stringify(cfg),
      },
      DEFAULT_CF,
    );
    const saveRes = await worker.fetch(saveReq, env, ctx);
    expect(saveRes.status).toBe(200);

    const reloadRes = await worker.fetch(cfgReq, env, ctx);
    const reloaded = (await reloadRes.json()) as Record<string, any>;
    expect(reloaded.ALPN).toBe("h2");
    await ctx.flush();
  });

  test("does not leak CMCC single-dial state into subsequent requests", async () => {
    const kv = createMockKV();
    const env = { ADMIN: "test-pass", KV: kv };
    const ctx = createMockCtx();

    // First request from CMCC (AS9808)
    const cmccReq = createCfRequest(`${TEST_ORIGIN}/`, undefined, {
      colo: "HKG",
      asn: 9808,
      asOrganization: "China Mobile",
    });
    expect((await worker.fetch(cmccReq, env, ctx)).status).toBe(200);

    // Subsequent request from China Telecom (AS4134) should still work cleanly
    const ctReq = createCfRequest(`${TEST_ORIGIN}/`, undefined, DEFAULT_CF);
    expect((await worker.fetch(ctReq, env, ctx)).status).toBe(200);
    await ctx.flush();
  });
});
