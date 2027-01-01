import type { RuntimeState } from "./types.ts";

export const VERSION = "2026-12-15 15:09:14";
export const ADMIN_STATIC_ORIGIN = "https://edt-pages.github.io";
export const EDT_VERSION_CODE = Number(String(VERSION).replace(/\D+/g, ""));

export const WS_EARLY_DATA_MAX_BYTES = 8 * 1024;
export const WS_EARLY_DATA_MAX_HEADER_LENGTH = Math.ceil((WS_EARLY_DATA_MAX_BYTES * 4) / 3) + 4;
export const UPLINK_COALESCE_TARGET_BYTES = 20 * 1024;
export const UPLINK_QUEUE_MAX_BYTES = 16 * 1024 * 1024;
export const UPLINK_QUEUE_MAX_ITEMS = 4096;
export const DOWNLINK_GRAIN_PACKET_BYTES = 32 * 1024;
export const DOWNLINK_GRAIN_TAIL_THRESHOLD = 512;
export const DOWNLINK_GRAIN_LOW_WATERMARK = Math.max(4096, DOWNLINK_GRAIN_TAIL_THRESHOLD * 12);
export const DOWNLINK_GRAIN_MAX_WAIT_ROUNDS = 4;
export const DEFAULT_TCP_CONCURRENT_DIAL = 2;
export const DEFAULT_PROXY_CONCURRENT_DIAL = 1;

export const SIGNATURE_TOKENS = [
  (Proxy.name + "IP").toUpperCase(),
  (String.fromCharCode(67, 109) + URL.name[2] + "i" + URL.name[0]).toLowerCase(),
  String(2407 * 300 - 10).split("").reverse().join(""),
];

export const AGGREGATE_SUB_UA =
  "v2rayN/edge" + "tunnel (https://github.com/" + SIGNATURE_TOKENS[1] + "/edge" + "tunnel)";

export const DEFAULT_SOCKS5_WHITELIST: readonly string[] = [
  "*tapecontent.net",
  "*cloudatacdn.com",
  "*loadshare.org",
  "*cdn-centaurus.com",
  "scholar.google.com",
];

export const runtimeState: RuntimeState = {
  cachedSocks5WhitelistKey: null,
  cachedSocks5Whitelist: null,
  cachedSocks5WhitelistPatterns: null,
  debugLogging: false,
  socks5Whitelist: [...DEFAULT_SOCKS5_WHITELIST],
  tcpConcurrentDialCount: DEFAULT_TCP_CONCURRENT_DIAL,
  proxyConcurrentDialCount: DEFAULT_PROXY_CONCURRENT_DIAL,
  preloadRaceDial: false,
};
