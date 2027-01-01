import { DEFAULT_SOCKS5_WHITELIST, runtimeState } from "../state.ts";

export const TEXT_ENCODER = new TextEncoder();
export const TEXT_DECODER = new TextDecoder();

const HEX_TABLE: readonly string[] = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

export function bytesToHex(bytes: Uint8Array): string {
	let hex = "";
	for (let i = 0; i < bytes.byteLength; i++) {
		hex += HEX_TABLE[bytes[i]];
	}
	return hex;
}

export function toUint8Array(data: any): Uint8Array<ArrayBuffer> {
	if (data instanceof Uint8Array) return data as Uint8Array<ArrayBuffer>;
	if (data instanceof ArrayBuffer) return new Uint8Array(data);
	if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer as ArrayBuffer, data.byteOffset, data.byteLength);
	return new Uint8Array(data || 0);
}

export function getByteLength(data: any): number {
	if (!data) return 0;
	if (typeof data.byteLength === "number") return data.byteLength;
	if (typeof data.length === "number") return data.length;
	return 0;
}

export function concatByteArrays(...chunkList: any[]): Uint8Array<ArrayBuffer> {
	if (!chunkList || chunkList.length === 0) return new Uint8Array(0);
	if (chunkList.length === 1) return toUint8Array(chunkList[0]);
	const chunks = new Array<Uint8Array<ArrayBuffer>>(chunkList.length);
	let total = 0;
	for (let i = 0; i < chunkList.length; i++) {
		const chunk = toUint8Array(chunkList[i]);
		chunks[i] = chunk;
		total += chunk.byteLength;
	}
	const result = new Uint8Array(total);
	let offset = 0;
	for (let i = 0; i < chunks.length; i++) {
		const c = chunks[i];
		result.set(c, offset);
		offset += c.byteLength;
	}
	return result;
}

export function findHttpHeaderEnd(data: Uint8Array): number {
	const limit = data.byteLength - 4;
	for (let i = 0; i <= limit; i++) {
		if (data[i] === 0x0d && data[i + 1] === 0x0a && data[i + 2] === 0x0d && data[i + 3] === 0x0a) {
			return i + 4;
		}
	}
	return -1;
}

export async function withTimeout<T = any>(promise: Promise<T> | any, timeoutMs: number, message: string): Promise<T> {
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		return await Promise.race([
			promise,
			new Promise<never>((_, reject) => {
				timer = setTimeout(() => reject(new Error(message)), timeoutMs);
			}),
		]);
	} finally {
		if (timer !== undefined) clearTimeout(timer);
	}
}

export function isTruthyEnv(value: unknown): boolean {
	if (value === true || value === 1) return true;
	const normalized = String(value ?? "").trim().toLowerCase();
	return normalized === "1" || normalized === "true";
}

export function getErrorMessage(error: unknown): string {
	if (error instanceof Error) return error.message;
	return String(error);
}

export function escapeRegExp(text: string): string {
	return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function compileWildcardPatterns(patterns: readonly string[]): RegExp[] {
	return patterns.map((pattern) => {
		const escaped = pattern
			.split("*")
			.map((segment) => escapeRegExp(segment))
			.join(".*");
		return new RegExp(`^${escaped}$`, "i");
	});
}

export function resolveSocks5Whitelist(envValue?: string): { list: string[]; patterns: RegExp[] } {
	const cacheKey = envValue ? String(envValue) : "";
	if (
		runtimeState.cachedSocks5WhitelistKey === cacheKey &&
		runtimeState.cachedSocks5Whitelist !== null &&
		runtimeState.cachedSocks5WhitelistPatterns !== null
	) {
		return {
			list: runtimeState.cachedSocks5Whitelist,
			patterns: runtimeState.cachedSocks5WhitelistPatterns,
		};
	}
	const list = cacheKey
		? [...new Set([...DEFAULT_SOCKS5_WHITELIST, ...normalizeToArray(cacheKey)])]
		: [...DEFAULT_SOCKS5_WHITELIST];
	const patterns = compileWildcardPatterns(list);
	runtimeState.cachedSocks5WhitelistKey = cacheKey;
	runtimeState.cachedSocks5Whitelist = list;
	runtimeState.cachedSocks5WhitelistPatterns = patterns;
	runtimeState.socks5Whitelist = list;
	return { list, patterns };
}

export function shuffleArray<T>(items: readonly T[]): T[] {
	const arr = [...items];
	for (let i = arr.length - 1; i > 0; i--) {
		const j = Math.floor(Math.random() * (i + 1));
		const tmp = arr[i];
		arr[i] = arr[j];
		arr[j] = tmp;
	}
	return arr;
}

export function timingSafeEqualString(a: string | null | undefined, b: string | null | undefined): boolean {
	if (typeof a !== "string" || typeof b !== "string") return false;
	const lenA = a.length;
	const lenB = b.length;
	const maxLen = Math.max(lenA, lenB);
	let diff = lenA ^ lenB;
	for (let i = 0; i < maxLen; i++) {
		diff |= (i < lenA ? a.charCodeAt(i) : 0) ^ (i < lenB ? b.charCodeAt(i) : 0);
	}
	return diff === 0;
}

function bytesToBinaryString(bytes: Uint8Array): string {
	const chunkSize = 0x8000;
	if (bytes.byteLength <= chunkSize) {
		return String.fromCharCode(...bytes);
	}
	const parts: string[] = [];
	for (let i = 0; i < bytes.byteLength; i += chunkSize) {
		parts.push(String.fromCharCode(...bytes.subarray(i, Math.min(i + chunkSize, bytes.byteLength))));
	}
	return parts.join("");
}

export function base64SecretEncode(plaintext: string, secret: string): string {
	const data = TEXT_ENCODER.encode(plaintext);
	const key = TEXT_ENCODER.encode(secret);
	const mixed = new Uint8Array(data.length);
	const keyLen = key.length || 1;
	for (let i = 0; i < data.length; i++) {
		mixed[i] = data[i] ^ (key[i % keyLen] || 0);
	}
	return btoa(bytesToBinaryString(mixed));
}

export function base64SecretDecode(encoded: string, secret: string): string {
	const binary = atob(encoded);
	const mixed = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		mixed[i] = binary.charCodeAt(i);
	}
	const key = TEXT_ENCODER.encode(secret);
	const data = new Uint8Array(mixed.length);
	const keyLen = key.length || 1;
	for (let i = 0; i < mixed.length; i++) {
		data[i] = mixed[i] ^ (key[i % keyLen] || 0);
	}
	return TEXT_DECODER.decode(data);
}

export function log(...args: any[]): void {
	if (runtimeState.debugLogging) console.log(...args);
}

export function maskSensitiveValue(inputText: string, prefixLength = 3, suffixLength = 2): string {
	if (!inputText || typeof inputText !== "string") return inputText;
	if (inputText.length <= prefixLength + suffixLength) return inputText;
	const prefixStr = inputText.slice(0, prefixLength);
	const suffixStr = inputText.slice(-suffixLength);
	const wildcardCount = inputText.length - prefixLength - suffixLength;
	return `${prefixStr}${"*".repeat(wildcardCount)}${suffixStr}`;
}

export async function doubleMd5(inputText: string): Promise<string> {
	const firstHashBuf = await crypto.subtle.digest("MD5", TEXT_ENCODER.encode(inputText));
	const firstHashHex = bytesToHex(new Uint8Array(firstHashBuf));
	const secondHashBuf = await crypto.subtle.digest("MD5", TEXT_ENCODER.encode(firstHashHex.slice(7, 27)));
	return bytesToHex(new Uint8Array(secondHashBuf));
}

const COMMON_PATH_SEGMENTS: readonly string[] = [
	"about", "account", "acg", "act", "activity", "ad", "ads", "ajax", "album", "albums", "anime", "api", "app", "apps",
	"archive", "archives", "article", "articles", "ask", "auth", "avatar", "bbs", "bd", "blog", "blogs", "book", "books",
	"bt", "buy", "cart", "category", "categories", "cb", "channel", "channels", "chat", "china", "city", "class", "classify",
	"clip", "clips", "club", "cn", "code", "collect", "collection", "comic", "comics", "community", "company", "config",
	"contact", "content", "course", "courses", "cp", "data", "detail", "details", "dh", "directory", "discount", "discuss",
	"dl", "dload", "doc", "docs", "document", "documents", "doujin", "download", "downloads", "drama", "edu", "en", "ep",
	"episode", "episodes", "event", "events", "f", "faq", "favorite", "favourites", "favs", "feedback", "file", "files",
	"film", "films", "forum", "forums", "friend", "friends", "game", "games", "gif", "go", "go.html", "go.php", "group",
	"groups", "help", "home", "hot", "htm", "html", "image", "images", "img", "index", "info", "intro", "item", "items",
	"ja", "jp", "jump", "jump.html", "jump.php", "jumping", "knowledge", "lang", "lesson", "lessons", "lib", "library",
	"link", "links", "list", "live", "lives", "m", "mag", "magnet", "mall", "manhua", "map", "member", "members", "message",
	"messages", "mobile", "movie", "movies", "music", "my", "new", "news", "note", "novel", "novels", "online", "order",
	"out", "out.html", "out.php", "outbound", "p", "page", "pages", "pay", "payment", "pdf", "photo", "photos", "pic", "pics",
	"picture", "pictures", "play", "player", "playlist", "post", "posts", "product", "products", "program", "programs",
	"project", "qa", "question", "rank", "ranking", "read", "readme", "redirect", "redirect.html", "redirect.php", "reg",
	"register", "res", "resource", "retrieve", "sale", "search", "season", "seasons", "section", "seller", "series",
	"service", "services", "setting", "settings", "share", "shop", "show", "shows", "site", "soft", "sort", "source",
	"special", "star", "stars", "static", "stock", "store", "stream", "streaming", "streams", "student", "study", "tag",
	"tags", "task", "teacher", "team", "tech", "temp", "test", "thread", "tool", "tools", "topic", "topics", "torrent",
	"trade", "travel", "tv", "txt", "type", "u", "upload", "uploads", "url", "urls", "user", "users", "v", "version",
	"videos", "view", "vip", "vod", "watch", "web", "wenku", "wiki", "work", "www", "zh", "zh-cn", "zh-tw", "zip",
];

export function randomizePath(fullNodePath = "/"): string {
	const count = Math.floor(Math.random() * 3) + 1;
	const chosen: string[] = [];
	const used = new Set<number>();
	const len = COMMON_PATH_SEGMENTS.length;
	while (chosen.length < count) {
		const idx = Math.floor(Math.random() * len);
		if (!used.has(idx)) {
			used.add(idx);
			chosen.push(COMMON_PATH_SEGMENTS[idx]);
		}
	}
	const randomPrefix = chosen.join("/");
	if (fullNodePath === "/") return `/${randomPrefix}`;
	return `/${randomPrefix + fullNodePath.replace("/?", "?")}`;
}

const WILDCARD_CHARSET = "abcdefghijklmnopqrstuvwxyz0123456789";

export function replaceWildcardChars(rawContent: any): any {
	if (typeof rawContent !== "string" || !rawContent.includes("*")) return rawContent;
	const charsetLen = WILDCARD_CHARSET.length;
	return rawContent.replace(/\*/g, () => {
		const targetLen = Math.floor(Math.random() * 14) + 3;
		let s = "";
		for (let i = 0; i < targetLen; i++) s += WILDCARD_CHARSET[Math.floor(Math.random() * charsetLen)];
		return s;
	});
}

interface DohCacheEntry {
	data: string[];
	expiresAt: number;
}

const dohCache = new Map<string, DohCacheEntry>();
const dohInFlight = new Map<string, Promise<any[]>>();
const DOH_CACHE_MAX_ENTRIES = 256;
const DOH_RECORD_TYPE_MAP: Record<string, number> = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, SRV: 33, HTTPS: 65 };

function encodeDnsDomain(name: string): Uint8Array {
	const clean = name.endsWith(".") ? name.slice(0, -1) : name;
	const parts = clean.split(".");
	const encodedParts: Uint8Array[] = [];
	let total = 1;
	for (const label of parts) {
		const enc = TEXT_ENCODER.encode(label);
		encodedParts.push(enc);
		total += 1 + enc.byteLength;
	}
	const result = new Uint8Array(total);
	let off = 0;
	for (const enc of encodedParts) {
		result[off++] = enc.byteLength;
		result.set(enc, off);
		off += enc.byteLength;
	}
	result[off] = 0;
	return result;
}

function evictDohCacheIfNeeded(): void {
	if (dohCache.size < DOH_CACHE_MAX_ENTRIES) return;
	const now = Date.now();
	for (const [key, entry] of dohCache) {
		if (now >= entry.expiresAt) dohCache.delete(key);
	}
	if (dohCache.size >= DOH_CACHE_MAX_ENTRIES) {
		const oldestKey = dohCache.keys().next().value;
		if (oldestKey !== undefined) dohCache.delete(oldestKey);
	}
}

export async function queryDoh(domainName: string, dnsRecordType: string, dohEndpoint = "https://cloudflare-dns.com/dns-query"): Promise<any[]> {
	const normalizedDomain = String(domainName || "").trim().toLowerCase().replace(/\.$/, "");
	const normalizedRecordType = String(dnsRecordType || "").trim().toUpperCase();
	if (!normalizedDomain) return [];
	const cacheKey = `${dohEndpoint}|${normalizedDomain}:${normalizedRecordType}`;
	const qtype = DOH_RECORD_TYPE_MAP[normalizedRecordType] || 1;
	const currentTimestampMs = Date.now();
	const cachedEntry = dohCache.get(cacheKey);
	if (cachedEntry && currentTimestampMs < cachedEntry.expiresAt) {
		log(`[DoH查询] 命中缓存 ${domainName} ${dnsRecordType} via ${dohEndpoint}`);
		return cachedEntry.data.map((data) => ({ type: qtype, data }));
	}
	if (cachedEntry) dohCache.delete(cacheKey);

	const existingTask = dohInFlight.get(cacheKey);
	if (existingTask) return existingTask;

	const task = (async () => {
		const startTimeMs = performance.now();
		log(`[DoH查询] 开始查询 ${domainName} ${dnsRecordType} via ${dohEndpoint}`);
		try {
			const qname = encodeDnsDomain(normalizedDomain);
			const query = new Uint8Array(12 + qname.length + 4);
			const qview = new DataView(query.buffer);
			qview.setUint16(0, crypto.getRandomValues(new Uint16Array(1))[0]);
			qview.setUint16(2, 0x0100);
			qview.setUint16(4, 1);
			query.set(qname, 12);
			qview.setUint16(12 + qname.length, qtype);
			qview.setUint16(12 + qname.length + 2, 1);

			log(`[DoH查询] 发送查询报文 ${domainName} via ${dohEndpoint} (type=${qtype}, ${query.length}字节)`);
			const response = await fetch(dohEndpoint, {
				method: "POST",
				headers: {
					"Content-Type": "application/dns-message",
					Accept: "application/dns-message",
				},
				body: query,
			});
			if (!response.ok) {
				console.warn(`[DoH查询] 请求失败 ${domainName} ${dnsRecordType} via ${dohEndpoint} 响应代码:${response.status}`);
				return [];
			}

			const buf = new Uint8Array(await response.arrayBuffer());
			if (buf.byteLength < 12) return [];
			const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
			const qdcount = dv.getUint16(4);
			const ancount = dv.getUint16(6);
			log(`[DoH查询] 收到响应 ${domainName} ${dnsRecordType} via ${dohEndpoint} (${buf.length}字节, ${ancount}条应答)`);

			const decodeDnsName = (pos: number): [string, number] => {
				const labels: string[] = [];
				let p = pos;
				let jumped = false;
				let endPos = -1;
				let safe = 128;
				while (p < buf.length && safe-- > 0) {
					const len = buf[p];
					if (len === 0) {
						if (!jumped) endPos = p + 1;
						break;
					}
					if ((len & 0xc0) === 0xc0) {
						if (p + 1 >= buf.length) break;
						if (!jumped) endPos = p + 2;
						p = ((len & 0x3f) << 8) | buf[p + 1];
						jumped = true;
						continue;
					}
					if (p + 1 + len > buf.length) break;
					labels.push(TEXT_DECODER.decode(buf.subarray(p + 1, p + 1 + len)));
					p += len + 1;
				}
				if (endPos === -1) endPos = p + 1;
				return [labels.join("."), endPos];
			};

			let offset = 12;
			for (let i = 0; i < qdcount && offset < buf.length; i++) {
				const [, end] = decodeDnsName(offset);
				offset = end + 4;
			}

			const answers: Array<{ name: string; type: number; TTL: number; data: string; rdata: Uint8Array }> = [];
			for (let i = 0; i < ancount && offset < buf.length; i++) {
				const [name, nameEnd] = decodeDnsName(offset);
				offset = nameEnd;
				if (offset + 10 > buf.length) break;
				const type = dv.getUint16(offset);
				offset += 4; // TYPE + CLASS
				const ttl = dv.getUint32(offset);
				offset += 4;
				const rdlen = dv.getUint16(offset);
				offset += 2;
				if (offset + rdlen > buf.length) break;
				const rdata = buf.subarray(offset, offset + rdlen);
				const rdataStart = offset;
				offset += rdlen;

				let data: string;
				if (type === 1 && rdlen === 4) {
					data = `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`;
				} else if (type === 28 && rdlen === 16) {
					const segs: string[] = [];
					for (let j = 0; j < 16; j += 2) segs.push(((rdata[j] << 8) | rdata[j + 1]).toString(16));
					data = segs.join(":");
				} else if (type === 16) {
					let tOff = 0;
					const parts: string[] = [];
					while (tOff < rdlen) {
						const tLen = rdata[tOff++];
						if (tOff + tLen > rdlen) break;
						parts.push(TEXT_DECODER.decode(rdata.subarray(tOff, tOff + tLen)));
						tOff += tLen;
					}
					data = parts.join("");
				} else if (type === 5) {
					const [cname] = decodeDnsName(rdataStart);
					data = cname;
				} else {
					data = bytesToHex(rdata);
				}
				answers.push({ name, type, TTL: ttl, data, rdata });
			}

			const elapsedMs = (performance.now() - startTimeMs).toFixed(2);
			log(`[DoH查询] 查询完成 ${domainName} ${dnsRecordType} via ${dohEndpoint} ${elapsedMs}ms 共${answers.length}条结果${answers.length > 0 ? "\n" + answers.map((a, i) => `  ${i + 1}. ${a.name} type=${a.type} TTL=${a.TTL} data=${a.data}`).join("\n") : ""}`);

			const matchedRecords = answers.filter((answer) => answer.type === qtype);
			const minTtlSeconds = matchedRecords.length > 0 ? Math.min(...matchedRecords.map((a) => a.TTL)) : 0;
			const cacheTtlSec = Math.max(minTtlSeconds, 5 * 60);
			const cacheExpiresAt = Date.now() + cacheTtlSec * 1000;
			const cachedData = matchedRecords.map((answer) => answer.data);
			if (cachedData.length > 0 || answers.length === 0) {
				evictDohCacheIfNeeded();
				dohCache.set(cacheKey, { data: cachedData, expiresAt: cacheExpiresAt });
				log(`[DoH查询] 写入缓存 ${domainName} ${dnsRecordType} TTL=${cacheTtlSec}s${cachedData.length === 0 ? "（空结果）" : ""}`);
			}
			return answers;
		} catch (error) {
			const elapsedMs = (performance.now() - startTimeMs).toFixed(2);
			console.error(`[DoH查询] 查询失败 ${domainName} ${dnsRecordType} via ${dohEndpoint} ${elapsedMs}ms:`, error);
			return [];
		} finally {
			dohInFlight.delete(cacheKey);
		}
	})();

	dohInFlight.set(cacheKey, task);
	return task;
}

export function normalizeToArray(rawContent: any): string[] {
	if (rawContent === null || rawContent === undefined) return [];
	let replacedText = String(rawContent).replace(/[\t"'\r\n]+/g, ",").replace(/,+/g, ",");
	if (replacedText.startsWith(",")) replacedText = replacedText.slice(1);
	if (replacedText.endsWith(",")) replacedText = replacedText.slice(0, -1);
	if (!replacedText) return [];
	return replacedText.split(",");
}

export async function getCloudflareUsage(Email: any, GlobalAPIKey: any, AccountID: any, APIToken: any) {
	const API = "https://api.cloudflare.com/client/v4";
	const sum = (a: any) => a?.reduce((t: number, i: any) => t + (i?.sum?.requests || 0), 0) || 0;
	const cfg = { "Content-Type": "application/json" };

	try {
		if (!AccountID && (!Email || !GlobalAPIKey)) return { success: false, pages: 0, workers: 0, total: 0, max: 100000 };

		if (!AccountID) {
			const r = await fetch(`${API}/accounts`, {
				method: "GET",
				headers: { ...cfg, "X-AUTH-EMAIL": Email, "X-AUTH-KEY": GlobalAPIKey },
			});
			if (!r.ok) throw new Error(`账户获取失败: ${r.status}`);
			const d: any = await r.json();
			if (!d?.result?.length) throw new Error("未找到账户");
			const idx = d.result.findIndex((a: any) => a.name?.toLowerCase().startsWith(Email.toLowerCase()));
			AccountID = d.result[idx >= 0 ? idx : 0]?.id;
		}

		const now = new Date();
		now.setUTCHours(0, 0, 0, 0);
		const hdr = APIToken
			? { ...cfg, Authorization: `Bearer ${APIToken}` }
			: { ...cfg, "X-AUTH-EMAIL": Email, "X-AUTH-KEY": GlobalAPIKey };

		const res = await fetch(`${API}/graphql`, {
			method: "POST",
			headers: hdr,
			body: JSON.stringify({
				query: `query getBillingMetrics($AccountID: String!, $filter: AccountWorkersInvocationsAdaptiveFilter_InputObject) {
					viewer { accounts(filter: {accountTag: $AccountID}) {
						pagesFunctionsInvocationsAdaptiveGroups(limit: 1000, filter: $filter) { sum { requests } }
						workersInvocationsAdaptive(limit: 10000, filter: $filter) { sum { requests } }
					} }
				}`,
				variables: { AccountID, filter: { datetime_geq: now.toISOString(), datetime_leq: new Date().toISOString() } },
			}),
		});

		if (!res.ok) throw new Error(`查询失败: ${res.status}`);
		const result: any = await res.json();
		if (result.errors?.length) throw new Error(result.errors[0].message);

		const acc = result?.data?.viewer?.accounts?.[0];
		if (!acc) throw new Error("未找到账户数据");

		const pages = sum(acc.pagesFunctionsInvocationsAdaptiveGroups);
		const workers = sum(acc.workersInvocationsAdaptive);
		const total = pages + workers;
		const max = 100000;
		log(`统计结果 - Pages: ${pages}, Workers: ${workers}, 总计: ${total}, 上限: 100000`);
		return { success: true, pages, workers, total, max };
	} catch (error) {
		console.error("获取使用量错误:", getErrorMessage(error));
		return { success: false, pages: 0, workers: 0, total: 0, max: 100000 };
	}
}

const SHA224_K = new Uint32Array([
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA224_INIT = new Uint32Array([
	0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
	0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
]);

const SHA224_CACHE = new Map<string, { hex: string; bytes: Uint8Array }>();

function computeSha224Hex(input: string): string {
	const msg = TEXT_ENCODER.encode(input);
	const msgLen = msg.byteLength;
	const bitLen = msgLen * 8;
	const paddedLen = (((msgLen + 9 + 63) >> 6) << 6);
	const padded = new Uint8Array(paddedLen);
	padded.set(msg, 0);
	padded[msgLen] = 0x80;

	const view = new DataView(padded.buffer);
	view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
	view.setUint32(paddedLen - 4, bitLen >>> 0, false);

	const h = new Uint32Array(SHA224_INIT);
	const w = new Uint32Array(64);

	for (let offset = 0; offset < paddedLen; offset += 64) {
		for (let j = 0; j < 16; j++) {
			w[j] = view.getUint32(offset + j * 4, false);
		}
		for (let j = 16; j < 64; j++) {
			const w15 = w[j - 15];
			const w2 = w[j - 2];
			const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
			const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
			w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
		}
		let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], h0 = h[7];
		for (let j = 0; j < 64; j++) {
			const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
			const ch = (e & f) ^ (~e & g);
			const t1 = (h0 + S1 + ch + SHA224_K[j] + w[j]) >>> 0;
			const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
			const maj = (a & b) ^ (a & c) ^ (b & c);
			const t2 = (S0 + maj) >>> 0;
			h0 = g; g = f; f = e; e = (d + t1) >>> 0;
			d = c; c = b; b = a; a = (t1 + t2) >>> 0;
		}
		h[0] = (h[0] + a) >>> 0;
		h[1] = (h[1] + b) >>> 0;
		h[2] = (h[2] + c) >>> 0;
		h[3] = (h[3] + d) >>> 0;
		h[4] = (h[4] + e) >>> 0;
		h[5] = (h[5] + f) >>> 0;
		h[6] = (h[6] + g) >>> 0;
		h[7] = (h[7] + h0) >>> 0;
	}

	let hex = "";
	for (let i = 0; i < 7; i++) {
		const val = h[i];
		hex += HEX_TABLE[(val >>> 24) & 0xff] + HEX_TABLE[(val >>> 16) & 0xff] + HEX_TABLE[(val >>> 8) & 0xff] + HEX_TABLE[val & 0xff];
	}
	return hex;
}

function getCachedSha224Entry(input: string): { hex: string; bytes: Uint8Array } {
	const key = String(input);
	let cached = SHA224_CACHE.get(key);
	if (cached) return cached;
	const hex = computeSha224Hex(key);
	cached = { hex, bytes: TEXT_ENCODER.encode(hex) };
	if (SHA224_CACHE.size >= 32) SHA224_CACHE.clear();
	SHA224_CACHE.set(key, cached);
	return cached;
}

export function sha224(s: string): string {
	return getCachedSha224Entry(s).hex;
}

export function sha224Bytes(s: string): Uint8Array {
	return getCachedSha224Entry(s).bytes;
}

const IPV4_ADDRESS_REGEX = /^(25[0-5]|2[0-4]\d|[01]?\d\d?)\.(25[0-5]|2[0-4]\d|[01]?\d\d?)\.(25[0-5]|2[0-4]\d|[01]?\d\d?)\.(25[0-5]|2[0-4]\d|[01]?\d\d?)$/;
const IPV6_ADDRESS_REGEX = /^\[?(?:[a-fA-F0-9]{0,4}:){1,7}[a-fA-F0-9]{0,4}\]?$/;

function parseHostPortString(str: string): [string, number] {
	let addrStr = str;
	let portValue = 443;
	if (str.includes("]:")) {
		const parts = str.split("]:");
		addrStr = parts[0] + "]";
		portValue = parseInt(parts[1], 10) || portValue;
	} else if ((str.match(/:/g) || []).length === 1 && !str.startsWith("[")) {
		const colonIndex = str.lastIndexOf(":");
		addrStr = str.slice(0, colonIndex);
		portValue = parseInt(str.slice(colonIndex + 1), 10) || portValue;
	}
	return [addrStr, portValue];
}

function parseTxtProxyRecords(txtData: string[]): Array<[string, number]> {
	return txtData
		.flatMap((data) => {
			if (data.startsWith('"') && data.endsWith('"')) data = data.slice(1, -1);
			return data.replace(/\\010/g, ",").replace(/\n/g, ",").split(",").map((s) => s.trim()).filter(Boolean);
		})
		.map((prefix) => parseHostPortString(prefix));
}

export async function resolveAddressPort(
	proxyIP: any,
	targetDomain = "dash.cloudflare.com",
	UUID = "00000000-0000-4000-8000-000000000000",
): Promise<Array<[string, number]>> {
	const proxyIpList = normalizeToArray(String(proxyIP || "").toLowerCase());

	const resolvedGroups = await Promise.all(proxyIpList.map(async (singleProxyIP): Promise<Array<[string, number]>> => {
		let [addrStr, portValue] = parseHostPortString(singleProxyIP);

		if (singleProxyIP.includes(".tp")) {
			const tpMatch = singleProxyIP.match(/\.tp(\d+)/);
			if (tpMatch) portValue = parseInt(tpMatch[1], 10);
		}

		if (IPV4_ADDRESS_REGEX.test(addrStr) || IPV6_ADDRESS_REGEX.test(addrStr)) {
			log(`[反代解析] ${addrStr} 为IP地址，直接使用`);
			return [[addrStr, portValue]];
		}

		const [txtRecords, aRecords] = await Promise.all([
			queryDoh(addrStr, "TXT"),
			queryDoh(addrStr, "A"),
		]);

		const txtData = txtRecords.filter((r: any) => r.type === 16).map((r: any) => r.data);
		const txtAddresses = parseTxtProxyRecords(txtData);
		if (txtAddresses.length > 0) {
			log(`[反代解析] ${addrStr} 使用TXT记录，共${txtAddresses.length}个结果`);
			return txtAddresses;
		}

		const ipv4List = aRecords.filter((r: any) => r.type === 1).map((r: any) => r.data);
		if (ipv4List.length > 0) {
			log(`[反代解析] ${addrStr} 未获取到TXT记录，使用A记录，共${ipv4List.length}个结果`);
			return ipv4List.map((ip: string) => [ip, portValue]);
		}

		const aaaaRecords = await queryDoh(addrStr, "AAAA");
		const ipv6List = aaaaRecords.filter((r: any) => r.type === 28).map((r: any) => `[${r.data}]`);
		if (ipv6List.length > 0) {
			log(`[反代解析] ${addrStr} 未获取到TXT和A记录，使用AAAA记录，共${ipv6List.length}个结果`);
			return ipv6List.map((ip: string) => [ip, portValue]);
		}

		log(`[反代解析] ${addrStr} 未获取到TXT、A和AAAA记录，保留原域名`);
		return [[addrStr, portValue]];
	}));

	const allProxyIps = resolvedGroups.flat();
	const sortedItems = allProxyIps.sort((a, b) => a[0].localeCompare(b[0]));
	const targetRootDomain = targetDomain.includes(".") ? targetDomain.split(".").slice(-2).join(".") : targetDomain;
	let randomSeed = [...(targetRootDomain + UUID)].reduce((a, c) => a + c.charCodeAt(0), 0);
	log(`[反代解析] 随机种子: ${randomSeed}\n目标站点: ${targetRootDomain}`);
	const shuffledList = [...sortedItems].sort(() => (randomSeed = (randomSeed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff - 0.5);
	const parseResult = shuffledList.slice(0, 8);
	log(`[反代解析] 解析完成 总数: ${parseResult.length}个\n${parseResult.map(([ip, port], index) => `${index + 1}. ${ip}:${port}`).join("\n")}`);
	return parseResult;
}
