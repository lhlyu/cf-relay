import { describe, expect, test } from "bun:test";
// @ts-expect-error Built JS bundle has no .d.ts
import worker from "../dist/_worker.js";
import { parseTrojanFallbackAddress, parseTrojanRequest, parseVlessRequest } from "../src/protocols/parsers.ts";
import { parseSocks5Account, resolveProxyContext } from "../src/upstream/connector.ts";
import {
  base64SecretDecode,
  base64SecretEncode,
  compileWildcardPatterns,
  concatByteArrays,
  findHttpHeaderEnd,
  normalizeToArray,
  randomizePath,
  replaceWildcardChars,
  resolveSocks5Whitelist,
  sha224,
  sha224Bytes,
  TEXT_ENCODER,
  timingSafeEqualString,
  withTimeout,
} from "../src/utils/common.ts";
import { loadConfigJson } from "../src/utils/config.ts";
import { detectCarrier, patchClashSubscription, patchSingboxSubscription, patchSurgeSubscription } from "../src/utils/subscription.ts";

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

  test("isolates concurrent loadConfigJson calls across different hosts and KVs", async () => {
    const kvA = createMockKV();
    const kvB = createMockKV();
    const [cfgA, cfgB] = await Promise.all([
      loadConfigJson({ KV: kvA }, "a.example.com", "11111111-1111-4111-8111-111111111111", "UA-A"),
      loadConfigJson({ KV: kvB }, "b.example.com", "22222222-2222-4222-8222-222222222222", "UA-B"),
    ]);
    expect(cfgA.HOST).toBe("a.example.com");
    expect(cfgA.UUID).toBe("11111111-1111-4111-8111-111111111111");
    expect(cfgB.HOST).toBe("b.example.com");
    expect(cfgB.UUID).toBe("22222222-2222-4222-8222-222222222222");
  });
});

describe("core utilities and security", () => {
  test("sha224Bytes matches UTF-8 bytes of sha224 hex and caches consistently", () => {
    const hex = sha224("test-secret-token");
    const bytes = sha224Bytes("test-secret-token");
    expect(bytes).toEqual(TEXT_ENCODER.encode(hex));
    expect(sha224Bytes("test-secret-token")).toBe(bytes);
  });

  test("base64SecretEncode and base64SecretDecode round-trip UTF-8 text", () => {
    const secret = "11111111-1111-4111-8111-111111111111";
    const payload = JSON.stringify({ type: "socks5", hostname: "proxy.example.com", port: 1080, note: "测试" });
    const encoded = base64SecretEncode(payload, secret);
    expect(base64SecretDecode(encoded, secret)).toBe(payload);
  });

  test("timingSafeEqualString compares strings strictly", () => {
    expect(timingSafeEqualString("abc123", "abc123")).toBe(true);
    expect(timingSafeEqualString("abc123", "abc124")).toBe(false);
    expect(timingSafeEqualString("abc", "abcd")).toBe(false);
    expect(timingSafeEqualString(null, "abc")).toBe(false);
  });

  test("withTimeout resolves normally and rejects on timeout", async () => {
    expect(await withTimeout(Promise.resolve("ok"), 200, "timeout")).toBe("ok");
    await expect(
      withTimeout(new Promise((resolve) => setTimeout(() => resolve("late"), 200)), 15, "timed out"),
    ).rejects.toThrow("timed out");
  });

  test("findHttpHeaderEnd locates CRLFCRLF boundary", () => {
    const raw = TEXT_ENCODER.encode("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
    const end = findHttpHeaderEnd(raw);
    expect(end).toBeGreaterThan(0);
    expect(new TextDecoder().decode(raw.subarray(end))).toBe("OK");
    expect(findHttpHeaderEnd(TEXT_ENCODER.encode("incomplete header"))).toBe(-1);
  });

  test("compileWildcardPatterns escapes dots and resolveSocks5Whitelist tracks env changes", () => {
    const patterns = compileWildcardPatterns(["scholar.google.com", "*.example.com"]);
    expect(patterns.some((p) => p.test("scholar.google.com"))).toBe(true);
    expect(patterns.some((p) => p.test("scholarXgoogleXcom"))).toBe(false);
    expect(patterns.some((p) => p.test("api.example.com"))).toBe(true);

    const first = resolveSocks5Whitelist("custom1.example.com");
    expect(first.list).toContain("custom1.example.com");
    const second = resolveSocks5Whitelist("custom2.example.com");
    expect(second.list).toContain("custom2.example.com");
    expect(second.list).not.toContain("custom1.example.com");
  });

  test("normalizeToArray, randomizePath, and replaceWildcardChars handle edge cases", () => {
    expect(normalizeToArray("a.example.com\n\tb.example.com,,'c.example.com'")).toEqual([
      "a.example.com",
      "b.example.com",
      "c.example.com",
    ]);
    expect(normalizeToArray("")).toEqual([]);
    expect(randomizePath("/")).toMatch(/^\/[a-z0-9.-]+(?:\/[a-z0-9.-]+){0,2}$/);
    expect(randomizePath("/?ed=2560")).toMatch(/^\/.+\?ed=2560$/);
    expect(replaceWildcardChars("*.example.com")).toMatch(/^[a-z0-9]{3,16}\.example\.com$/);
    expect(replaceWildcardChars("plain.example.com")).toBe("plain.example.com");
  });
});

describe("protocol parsers and proxy routing", () => {
  const testUuid = "11111111-1111-4111-8111-111111111111";

  test("parseVlessRequest parses domain target and rejects mismatched UUID", () => {
    const uuidBytes = new Uint8Array([
      0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    ]);
    const domain = TEXT_ENCODER.encode("example.com");
    const payload = TEXT_ENCODER.encode("hello");
    const packet = concatByteArrays(
      new Uint8Array([0]),
      uuidBytes,
      new Uint8Array([0, 1, 0x01, 0xbb, 2, domain.byteLength]),
      domain,
      payload,
    );

    const parsed = parseVlessRequest(packet, testUuid);
    expect(parsed.hasError).toBe(false);
    expect(parsed.hostname).toBe("example.com");
    expect(parsed.port).toBe(443);
    expect(parsed.isUDP).toBe(false);
    expect(new TextDecoder().decode(parsed.rawClientData)).toBe("hello");

    const badUuid = parseVlessRequest(packet, "22222222-2222-4222-8222-222222222222");
    expect(badUuid.hasError).toBe(true);
  });

  test("parseTrojanRequest parses TCP request and validates password hash", () => {
    const hashBytes = sha224Bytes(testUuid);
    const domain = TEXT_ENCODER.encode("example.com");
    const body = TEXT_ENCODER.encode("GET /");
    const packet = concatByteArrays(
      hashBytes,
      new Uint8Array([0x0d, 0x0a, 1, 3, domain.byteLength]),
      domain,
      new Uint8Array([0x01, 0xbb, 0x0d, 0x0a]),
      body,
    );

    const parsed = parseTrojanRequest(packet, testUuid);
    expect(parsed.hasError).toBe(false);
    expect(parsed.hostname).toBe("example.com");
    expect(parsed.port).toBe(443);
    expect(parsed.isUDP).toBe(false);
    expect(new TextDecoder().decode(parsed.rawClientData)).toBe("GET /");

    const badPass = parseTrojanRequest(packet, "wrong-pass");
    expect(badPass.hasError).toBe(true);
  });

  test("parseTrojanFallbackAddress and parseSocks5Account validate formats", () => {
    expect(parseTrojanFallbackAddress("fallback.example.com:8443")).toEqual({
      hostname: "fallback.example.com",
      port: 8443,
    });
    expect(parseTrojanFallbackAddress("[2001:db8::1]:443")).toEqual({
      hostname: "[2001:db8::1]",
      port: 443,
    });
    expect(() => parseTrojanFallbackAddress("https://bad.example.com")).toThrow();

    expect(parseSocks5Account("user:pass@proxy.example.com:1080")).toEqual({
      username: "user",
      password: "pass",
      hostname: "proxy.example.com",
      port: 1080,
    });
    expect(parseSocks5Account(`${btoa("u:p")}@[2001:db8::2]:1081`)).toEqual({
      username: "u",
      password: "p",
      hostname: "[2001:db8::2]",
      port: 1081,
    });
  });

  test("resolveProxyContext decodes chain proxy and query/path proxy directives", async () => {
    const chainToken = base64SecretEncode(
      JSON.stringify({ type: "socks5", hostname: "chain.example.com", port: 1080, username: "u", password: "p" }),
      testUuid,
    );
    const chainCtx = await resolveProxyContext(new URL(`${TEST_ORIGIN}/video/${chainToken}`), testUuid);
    expect(chainCtx.proxyType).toBe("socks5");
    expect(chainCtx.proxyGlobal).toBe(true);
    expect(chainCtx.proxyParams.hostname).toBe("chain.example.com");

    const proxyIpCtx = await resolveProxyContext(new URL(`${TEST_ORIGIN}/proxyip=1.2.3.4:443`), testUuid);
    expect(proxyIpCtx.proxyIp).toBe("1.2.3.4:443");
    expect(proxyIpCtx.proxyFallback).toBe(false);
  });
});

describe("subscription helpers and hot-patches", () => {
  test("detectCarrier classifies CN carriers and defaults to cf", () => {
    expect(detectCarrier({ cf: { country: "CN", asn: 4134, asOrganization: "Chinanet" } })).toBe("ct");
    expect(detectCarrier({ cf: { country: "CN", asn: 4837, asOrganization: "China Unicom" } })).toBe("cu");
    expect(detectCarrier({ cf: { country: "CN", asn: 9808, asOrganization: "China Mobile" } })).toBe("cmcc");
    expect(detectCarrier({ cf: { country: "US", asn: 4134 } })).toBe("cf");
  });

  test("patchSurgeSubscription handles missing sni safely and patches valid trojan lines", () => {
    const raw = [
      "#!MANAGED-CONFIG https://old.example.com/sub",
      "NodeA = trojan, 1.2.3.4, 443, password=test, sni=node.example.com, skip-cert-verify=false",
      "NodeB = trojan, 1.2.3.4, 443, password=test",
    ].join("\n");
    const patched = patchSurgeSubscription(raw, "https://node.example.com/sub?token=abc&surge", {
      随机路径: false,
      完整节点路径: "/?ed=2560",
      跳过证书验证: false,
      优选订阅生成: { SUBUpdateTime: 3 },
    });
    expect(patched).toContain("#!MANAGED-CONFIG https://node.example.com/sub?token=abc&surge interval=10800 strict=false");
    expect(patched).toContain('ws=true, ws-path=/?ed=2560, ws-headers=Host:"node.example.com"');
    expect(patched).toContain("NodeB = trojan, 1.2.3.4, 443, password=test");
  });

  test("patchClashSubscription and patchSingboxSubscription patch target nodes cleanly", async () => {
    const uuid = "11111111-1111-4111-8111-111111111111";
    const clashYaml = [
      "mode: Rule",
      "proxies:",
      `  - {name: N1, type: vless, server: 1.2.3.4, port: 443, uuid: ${uuid}, network: grpc}`,
    ].join("\n");
    const patchedClash = patchClashSubscription(clashYaml, {
      UUID: uuid,
      传输协议: "grpc",
      gRPCUserAgent: "CustomAgent/1.0",
      HOSTS: ["node.example.com"],
    });
    expect(patchedClash).toContain("mode: rule");
    expect(patchedClash).toContain('grpc-user-agent: "CustomAgent/1.0"');

    const sbJson = JSON.stringify({
      outbounds: [{ tag: "proxy", type: "vless", uuid, server: "1.2.3.4", server_port: 443 }],
    });
    const patchedSb = JSON.parse(
      await patchSingboxSubscription(sbJson, { UUID: uuid, Fingerprint: "chrome", ECH: false }),
    );
    expect(patchedSb.outbounds[0].tls.utls).toEqual({ enabled: true, fingerprint: "chrome" });
  });
});
