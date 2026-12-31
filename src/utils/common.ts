import { runtimeState } from "../state.ts";

export function base64SecretEncode(plaintext: string, secret: string) {
	const encoder = new TextEncoder();
	const data = encoder.encode(plaintext);
	const key = encoder.encode(secret);
	const mixed = new Uint8Array(data.length);

	for (let i = 0; i < data.length; i++) {
		mixed[i] = data[i] ^ key[i % key.length];
	}

	// 将 Uint8Array 转换为可被 btoa 处理的字符串
	let binary = '';
	for (let i = 0; i < mixed.length; i++) {
		binary += String.fromCharCode(mixed[i]);
	}
	return btoa(binary);
}

export function base64SecretDecode(encoded: string, secret: string) {
	const binary = atob(encoded);
	const mixed = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		mixed[i] = binary.charCodeAt(i);
	}

	const encoder = new TextEncoder();
	const key = encoder.encode(secret);
	const data = new Uint8Array(mixed.length);

	for (let i = 0; i < mixed.length; i++) {
		data[i] = mixed[i] ^ key[i % key.length];
	}

	const decoder = new TextDecoder();
	return decoder.decode(data);
}

export function log(...args: any[]) {
	if (runtimeState.debugLogging) console.log(...args);
}

export function maskSensitiveValue(inputText: string, prefixLength = 3, suffixLength = 2) {
	if (!inputText || typeof inputText !== 'string') return inputText;
	if (inputText.length <= prefixLength + suffixLength) return inputText; // 如果长度太短，直接返回

	const prefixStr = inputText.slice(0, prefixLength);
	const suffixStr = inputText.slice(-suffixLength);
	const wildcardCount = inputText.length - prefixLength - suffixLength;

	return `${prefixStr}${'*'.repeat(wildcardCount)}${suffixStr}`;
}

export async function doubleMd5(inputText: string) {
	const textEnc = new TextEncoder();

	const firstHashBuf = await crypto.subtle.digest('MD5', textEnc.encode(inputText));
	const firstHashBytes = Array.from(new Uint8Array(firstHashBuf));
	const firstHashHex = firstHashBytes.map(byteData => byteData.toString(16).padStart(2, '0')).join('');

	const secondHashBuf = await crypto.subtle.digest('MD5', textEnc.encode(firstHashHex.slice(7, 27)));
	const secondHashBytes = Array.from(new Uint8Array(secondHashBuf));
	const secondHashHex = secondHashBytes.map(byteData => byteData.toString(16).padStart(2, '0')).join('');

	return secondHashHex.toLowerCase();
}

export function randomizePath(fullNodePath = "/") {
	const commonPathSegments = ["about", "account", "acg", "act", "activity", "ad", "ads", "ajax", "album", "albums", "anime", "api", "app", "apps", "archive", "archives", "article", "articles", "ask", "auth", "avatar", "bbs", "bd", "blog", "blogs", "book", "books", "bt", "buy", "cart", "category", "categories", "cb", "channel", "channels", "chat", "china", "city", "class", "classify", "clip", "clips", "club", "cn", "code", "collect", "collection", "comic", "comics", "community", "company", "config", "contact", "content", "course", "courses", "cp", "data", "detail", "details", "dh", "directory", "discount", "discuss", "dl", "dload", "doc", "docs", "document", "documents", "doujin", "download", "downloads", "drama", "edu", "en", "ep", "episode", "episodes", "event", "events", "f", "faq", "favorite", "favourites", "favs", "feedback", "file", "files", "film", "films", "forum", "forums", "friend", "friends", "game", "games", "gif", "go", "go.html", "go.php", "group", "groups", "help", "home", "hot", "htm", "html", "image", "images", "img", "index", "info", "intro", "item", "items", "ja", "jp", "jump", "jump.html", "jump.php", "jumping", "knowledge", "lang", "lesson", "lessons", "lib", "library", "link", "links", "list", "live", "lives", "m", "mag", "magnet", "mall", "manhua", "map", "member", "members", "message", "messages", "mobile", "movie", "movies", "music", "my", "new", "news", "note", "novel", "novels", "online", "order", "out", "out.html", "out.php", "outbound", "p", "page", "pages", "pay", "payment", "pdf", "photo", "photos", "pic", "pics", "picture", "pictures", "play", "player", "playlist", "post", "posts", "product", "products", "program", "programs", "project", "qa", "question", "rank", "ranking", "read", "readme", "redirect", "redirect.html", "redirect.php", "reg", "register", "res", "resource", "retrieve", "sale", "search", "season", "seasons", "section", "seller", "series", "service", "services", "setting", "settings", "share", "shop", "show", "shows", "site", "soft", "sort", "source", "special", "star", "stars", "static", "stock", "store", "stream", "streaming", "streams", "student", "study", "tag", "tags", "task", "teacher", "team", "tech", "temp", "test", "thread", "tool", "tools", "topic", "topics", "torrent", "trade", "travel", "tv", "txt", "type", "u", "upload", "uploads", "url", "urls", "user", "users", "v", "version", "videos", "view", "vip", "vod", "watch", "web", "wenku", "wiki", "work", "www", "zh", "zh-cn", "zh-tw", "zip"];
	const randomValue = Math.floor(Math.random() * 3 + 1);
	const randomizePath = commonPathSegments.sort(() => 0.5 - Math.random()).slice(0, randomValue).join('/');
	if (fullNodePath === "/") return `/${randomizePath}`;
	else return `/${randomizePath + fullNodePath.replace('/?', '?')}`;
}

export function replaceWildcardChars(rawContent: any) {
	if (typeof rawContent !== 'string' || !rawContent.includes('*')) return rawContent;
	const charset = 'abcdefghijklmnopqrstuvwxyz0123456789';
	return rawContent.replace(/\*/g, () => {
		let s = '';
		for (let i = 0; i < Math.floor(Math.random() * 14) + 3; i++) s += charset[Math.floor(Math.random() * charset.length)];
		return s;
	});
}

const dohCache: Record<string, any> = {};

const DOH_CACHE_MAX_ENTRIES = 256;

const DOH_RECORD_TYPE_MAP: Record<string, number> = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, SRV: 33, HTTPS: 65 };

export async function queryDoh(domainName: string, dnsRecordType: string, dohEndpoint = "https://cloudflare-dns.com/dns-query") {
	const normalizedDomain = String(domainName || '').trim().toLowerCase().replace(/\.$/, '');
	const normalizedRecordType = String(dnsRecordType || '').trim().toUpperCase();
	const cacheKey = `${normalizedDomain}:${normalizedRecordType}`;
	const qtype = DOH_RECORD_TYPE_MAP[normalizedRecordType] || 1;
	const currentTimestampMs = Date.now();
	const cachedEntry = dohCache[cacheKey];
	if (cachedEntry && currentTimestampMs < cachedEntry.expiresAt) {
		log(`[DoH查询] 命中缓存 ${domainName} ${dnsRecordType} via ${dohEndpoint}`);
		return cachedEntry.data.map((data: any) => ({ type: qtype, data }));
	}
	const startTimeMs = performance.now();
	log(`[DoH查询] 开始查询 ${domainName} ${dnsRecordType} via ${dohEndpoint}`);
	try {
		// 记录类型字符串转数值
		// 编码域名为 DNS wire format labels
		const encodedDomain = (name: any) => {
			const parts = name.endsWith('.') ? name.slice(0, -1).split('.') : name.split('.');
			const bufs = [];
			for (const label of parts) {
				const enc = new TextEncoder().encode(label);
				bufs.push(new Uint8Array([enc.length]), enc);
			}
			bufs.push(new Uint8Array([0]));
			const total = bufs.reduce((s, b) => s + b.length, 0);
			const result = new Uint8Array(total);
			let off = 0;
			for (const b of bufs) { result.set(b, off); off += b.length }
			return result;
		};

		// 构建 DNS 查询报文
		const qname = encodedDomain(normalizedDomain);
		const query = new Uint8Array(12 + qname.length + 4);
		const qview = new DataView(query.buffer);
		qview.setUint16(0, crypto.getRandomValues(new Uint16Array(1))[0]); // ID (random per RFC 1035)
		qview.setUint16(2, 0x0100);  // Flags: RD=1 (递归查询)
		qview.setUint16(4, 1);       // QDCOUNT
		query.set(qname, 12);
		qview.setUint16(12 + qname.length, qtype);
		qview.setUint16(12 + qname.length + 2, 1); // QCLASS = IN

		// 通过 POST 发送 dns-message 请求
		log(`[DoH查询] 发送查询报文 ${domainName} via ${dohEndpoint} (type=${qtype}, ${query.length}字节)`);
		const response = await fetch(dohEndpoint, {
			method: 'POST',
			headers: {
				'Content-Type': 'application/dns-message',
				'Accept': 'application/dns-message',
			},
			body: query,
		});
		if (!response.ok) {
			console.warn(`[DoH查询] 请求失败 ${domainName} ${dnsRecordType} via ${dohEndpoint} 响应代码:${response.status}`);
			return [];
		}

		// 解析 DNS 响应报文
		const buf = new Uint8Array(await response.arrayBuffer());
		const dv = new DataView(buf.buffer);
		const qdcount = dv.getUint16(4);
		const ancount = dv.getUint16(6);
		log(`[DoH查询] 收到响应 ${domainName} ${dnsRecordType} via ${dohEndpoint} (${buf.length}字节, ${ancount}条应答)`);

		// 解析域名（处理指针压缩）
		const decodeDnsName = (pos: any) => {
			const labels = [];
			let p = pos, jumped = false, endPos = -1, safe = 128;
			while (p < buf.length && safe-- > 0) {
				const len = buf[p];
				if (len === 0) { if (!jumped) endPos = p + 1; break }
				if ((len & 0xC0) === 0xC0) {
					if (!jumped) endPos = p + 2;
					p = ((len & 0x3F) << 8) | buf[p + 1];
					jumped = true;
					continue;
				}
				labels.push(new TextDecoder().decode(buf.slice(p + 1, p + 1 + len)));
				p += len + 1;
			}
			if (endPos === -1) endPos = p + 1;
			return [labels.join('.'), endPos];
		};

		// 跳过 Question Section
		let offset = 12;
		for (let i = 0; i < qdcount; i++) {
			const [, end] = decodeDnsName(offset);
			offset = Number(end) + 4; // +4 跳过 QTYPE + QCLASS
		}

		// 解析 Answer Section
		const answers = [];
		for (let i = 0; i < ancount && offset < buf.length; i++) {
			const [name, nameEnd] = decodeDnsName(offset);
			offset = Number(nameEnd);
			const type = dv.getUint16(offset); offset += 2;
			offset += 2; // CLASS
			const ttl = dv.getUint32(offset); offset += 4;
			const rdlen = dv.getUint16(offset); offset += 2;
			const rdata = buf.slice(offset, offset + rdlen);
			offset += rdlen;

			let data;
			if (type === 1 && rdlen === 4) {
				// A 记录
				data = `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`;
			} else if (type === 28 && rdlen === 16) {
				// AAAA 记录
				const segs = [];
				for (let j = 0; j < 16; j += 2) segs.push(((rdata[j] << 8) | rdata[j + 1]).toString(16));
				data = segs.join(':');
			} else if (type === 16) {
				// TXT 记录 (长度前缀字符串)
				let tOff = 0;
				const parts = [];
				while (tOff < rdlen) {
					const tLen = rdata[tOff++];
					parts.push(new TextDecoder().decode(rdata.slice(tOff, tOff + tLen)));
					tOff += tLen;
				}
				data = parts.join('');
			} else if (type === 5) {
				// CNAME 记录
				const [cname] = decodeDnsName(offset - rdlen);
				data = cname;
			} else {
				data = Array.from(rdata).map(b => b.toString(16).padStart(2, '0')).join('');
			}
			answers.push({ name, type, TTL: ttl, data, rdata });
		}
		const elapsedMs = (performance.now() - startTimeMs).toFixed(2);
		log(`[DoH查询] 查询完成 ${domainName} ${dnsRecordType} via ${dohEndpoint} ${elapsedMs}ms 共${answers.length}条结果${answers.length > 0 ? '\n' + answers.map((a, i) => `  ${i + 1}. ${a.name} type=${a.type} TTL=${a.TTL} data=${a.data}`).join('\n') : ''}`);
		// DoH 缓存至少保留 5 分钟，响应 TTL 更长时尊重响应 TTL；空响应使用 5 分钟负缓存
		const matchedRecords = answers.filter(answer => answer.type === qtype);
		const minTtlSeconds = matchedRecords.length > 0 ? Math.min(...matchedRecords.map(a => a.TTL)) : 0;
		const cacheTtlSec = Math.max(minTtlSeconds, 5 * 60);
		const cacheExpiresAt = Date.now() + cacheTtlSec * 1000;
		const cachedData = matchedRecords.map(answer => answer.data);
		if (cachedData.length > 0 || answers.length === 0) {
			if (Object.keys(dohCache).length >= DOH_CACHE_MAX_ENTRIES) {
				const evictTimestampMs = Date.now();
				for (const [cacheEntryKey, cacheEntry] of Object.entries(dohCache)) {
					if (evictTimestampMs >= cacheEntry.expiresAt) delete dohCache[cacheEntryKey];
				}
				if (Object.keys(dohCache).length >= DOH_CACHE_MAX_ENTRIES) {
					delete dohCache[Object.keys(dohCache)[0]];
				}
			}
			dohCache[cacheKey] = { data: cachedData, expiresAt: cacheExpiresAt };
			log(`[DoH查询] 写入缓存 ${domainName} ${dnsRecordType} TTL=${cacheTtlSec}s${cachedData.length === 0 ? '（空结果）' : ''}`);
		}
		return answers;
	} catch (error) {
		const elapsedMs = (performance.now() - startTimeMs).toFixed(2);
		console.error(`[DoH查询] 查询失败 ${domainName} ${dnsRecordType} via ${dohEndpoint} ${elapsedMs}ms:`, error);
		return [];
	}
}

export async function normalizeToArray(rawContent: any) {
	var replacedText = rawContent.replace(/[	"'\r\n]+/g, ',').replace(/,+/g, ',');
	if (replacedText.charAt(0) == ',') replacedText = replacedText.slice(1);
	if (replacedText.charAt(replacedText.length - 1) == ',') replacedText = replacedText.slice(0, replacedText.length - 1);
	const addressList = replacedText.split(',');
	return addressList;
}

export async function getCloudflareUsage(Email: any, GlobalAPIKey: any, AccountID: any, APIToken: any) {
	const API = "https://api.cloudflare.com/client/v4";
	const sum = (a: any) => a?.reduce((t: any, i: any) => t + (i?.sum?.requests || 0), 0) || 0;
	const cfg = { "Content-Type": "application/json" };

	try {
		if (!AccountID && (!Email || !GlobalAPIKey)) return { success: false, pages: 0, workers: 0, total: 0, max: 100000 };

		if (!AccountID) {
			const r = await fetch(`${API}/accounts`, {
				method: "GET",
				headers: { ...cfg, "X-AUTH-EMAIL": Email, "X-AUTH-KEY": GlobalAPIKey }
			});
			if (!r.ok) throw new Error(`账户获取失败: ${r.status}`);
			const d: any = await r.json();
			if (!d?.result?.length) throw new Error("未找到账户");
			const idx = d.result.findIndex((a: any) => a.name?.toLowerCase().startsWith(Email.toLowerCase()));
			AccountID = d.result[idx >= 0 ? idx : 0]?.id;
		}

		const now = new Date();
		now.setUTCHours(0, 0, 0, 0);
		const hdr = APIToken ? { ...cfg, "Authorization": `Bearer ${APIToken}` } : { ...cfg, "X-AUTH-EMAIL": Email, "X-AUTH-KEY": GlobalAPIKey };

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
				variables: { AccountID, filter: { datetime_geq: now.toISOString(), datetime_leq: new Date().toISOString() } }
			})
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
		console.error('获取使用量错误:', error.message);
		return { success: false, pages: 0, workers: 0, total: 0, max: 100000 };
	}
}

export function sha224(s: string) {
	const K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
	const r = (n: any, b: any) => ((n >>> b) | (n << (32 - b))) >>> 0;
	const utf8Bytes = new TextEncoder().encode(s);
	let bin = "";
	for (let i = 0; i < utf8Bytes.length; i++) bin += String.fromCharCode(utf8Bytes[i]);
	s = bin;
	const l = s.length * 8; s += String.fromCharCode(0x80);
	while ((s.length * 8) % 512 !== 448) s += String.fromCharCode(0);
	const h = [0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4];
	const hi = Math.floor(l / 0x100000000), lo = l & 0xFFFFFFFF;
	s += String.fromCharCode((hi >>> 24) & 0xFF, (hi >>> 16) & 0xFF, (hi >>> 8) & 0xFF, hi & 0xFF, (lo >>> 24) & 0xFF, (lo >>> 16) & 0xFF, (lo >>> 8) & 0xFF, lo & 0xFF);
	const w = []; for (let i = 0; i < s.length; i += 4)w.push((s.charCodeAt(i) << 24) | (s.charCodeAt(i + 1) << 16) | (s.charCodeAt(i + 2) << 8) | s.charCodeAt(i + 3));
	for (let i = 0; i < w.length; i += 16) {
		const x = new Array(64).fill(0);
		for (let j = 0; j < 16; j++)x[j] = w[i + j];
		for (let j = 16; j < 64; j++) {
			const s0 = r(x[j - 15], 7) ^ r(x[j - 15], 18) ^ (x[j - 15] >>> 3);
			const s1 = r(x[j - 2], 17) ^ r(x[j - 2], 19) ^ (x[j - 2] >>> 10);
			x[j] = (x[j - 16] + s0 + x[j - 7] + s1) >>> 0;
		}
		let [a, b, c, d, e, f, g, h0] = h;
		for (let j = 0; j < 64; j++) {
			const S1 = r(e, 6) ^ r(e, 11) ^ r(e, 25), ch = (e & f) ^ (~e & g), t1 = (h0 + S1 + ch + K[j] + x[j]) >>> 0;
			const S0 = r(a, 2) ^ r(a, 13) ^ r(a, 22), maj = (a & b) ^ (a & c) ^ (b & c), t2 = (S0 + maj) >>> 0;
			h0 = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
		}
		for (let j = 0; j < 8; j++)h[j] = (h[j] + (j === 0 ? a : j === 1 ? b : j === 2 ? c : j === 3 ? d : j === 4 ? e : j === 5 ? f : j === 6 ? g : h0)) >>> 0;
	}
	let hex = '';
	for (let i = 0; i < 7; i++) {
		for (let j = 24; j >= 0; j -= 8)hex += ((h[i] >>> j) & 0xFF).toString(16).padStart(2, '0');
	}
	return hex;
}

export async function resolveAddressPort(proxyIP: any, targetDomain = 'dash.cloudflare.com', UUID = '00000000-0000-4000-8000-000000000000') {
	proxyIP = proxyIP.toLowerCase();
	function parseHostPortString(str: any) {
		let addrStr = str, portValue = 443;
		if (str.includes(']:')) {
			const parts = str.split(']:');
			addrStr = parts[0] + ']';
			portValue = parseInt(parts[1], 10) || portValue;
		} else if ((str.match(/:/g) || []).length === 1 && !str.startsWith('[')) {
			const colonIndex = str.lastIndexOf(':');
			addrStr = str.slice(0, colonIndex);
			portValue = parseInt(str.slice(colonIndex + 1), 10) || portValue;
		}
		return [addrStr, portValue];
	}

	function parseTxtProxyRecords(txtData: any) {
		return txtData.flatMap((data: any) => {
			if (data.startsWith('"') && data.endsWith('"')) data = data.slice(1, -1);
			return data.replace(/\\010/g, ',').replace(/\n/g, ',').split(',').map((s: string) => s.trim()).filter(Boolean);
		}).map((prefix: any) => parseHostPortString(prefix));
	}

	const proxyIpList = await normalizeToArray(proxyIP);
	let allProxyIps = [];
	const ipv4Regex = /^(25[0-5]|2[0-4]\d|[01]?\d\d?)\.(25[0-5]|2[0-4]\d|[01]?\d\d?)\.(25[0-5]|2[0-4]\d|[01]?\d\d?)\.(25[0-5]|2[0-4]\d|[01]?\d\d?)$/;
	const ipv6Regex = /^\[?(?:[a-fA-F0-9]{0,4}:){1,7}[a-fA-F0-9]{0,4}\]?$/;

	// 遍历数组中的每个IP元素进行处理
	for (const singleProxyIP of proxyIpList) {
		let [addrStr, portValue] = parseHostPortString(singleProxyIP);

		if (singleProxyIP.includes('.tp')) {
			const tpMatch = singleProxyIP.match(/\.tp(\d+)/);
			if (tpMatch) portValue = parseInt(tpMatch[1], 10);
		}

		// 判断是否是域名（非IP地址）
		if (ipv4Regex.test(addrStr) || ipv6Regex.test(addrStr)) {
			log(`[反代解析] ${addrStr} 为IP地址，直接使用`);
			allProxyIps.push([addrStr, portValue]);
			continue;
		}

		const [txtRecords, aRecords] = await Promise.all([
			queryDoh(addrStr, 'TXT'),
			queryDoh(addrStr, 'A')
		]);

		const txtData = txtRecords.filter((r: any) => r.type === 16).map((r: any) => (r.data));
		const txtAddresses = parseTxtProxyRecords(txtData);
		if (txtAddresses.length > 0) {
			log(`[反代解析] ${addrStr} 使用TXT记录，共${txtAddresses.length}个结果`);
			allProxyIps.push(...txtAddresses);
			continue;
		}

		const ipv4List = aRecords.filter((r: any) => r.type === 1).map((r: any) => r.data);
		if (ipv4List.length > 0) {
			log(`[反代解析] ${addrStr} 未获取到TXT记录，使用A记录，共${ipv4List.length}个结果`);
			allProxyIps.push(...ipv4List.map((ip: any) => [ip, portValue]));
			continue;
		}

		const aaaaRecords = await queryDoh(addrStr, 'AAAA');
		const ipv6List = aaaaRecords.filter((r: any) => r.type === 28).map((r: any) => `[${r.data}]`);
		if (ipv6List.length > 0) {
			log(`[反代解析] ${addrStr} 未获取到TXT和A记录，使用AAAA记录，共${ipv6List.length}个结果`);
			allProxyIps.push(...ipv6List.map((ip: any) => [ip, portValue]));
		} else {
			log(`[反代解析] ${addrStr} 未获取到TXT、A和AAAA记录，保留原域名`);
			allProxyIps.push([addrStr, portValue]);
		}
	}
	const sortedItems = allProxyIps.sort((a, b) => a[0].localeCompare(b[0]));
	const targetRootDomain = targetDomain.includes('.') ? targetDomain.split('.').slice(-2).join('.') : targetDomain;
	let randomSeed = [...(targetRootDomain + UUID)].reduce((a, c) => a + c.charCodeAt(0), 0);
	log(`[反代解析] 随机种子: ${randomSeed}\n目标站点: ${targetRootDomain}`)
	const shuffledList = [...sortedItems].sort(() => (randomSeed = (randomSeed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff - 0.5);
	const parseResult = shuffledList.slice(0, 8);
	log(`[反代解析] 解析完成 总数: ${parseResult.length}个\n${parseResult.map(([ip, port], index) => `${index + 1}. ${ip}:${port}`).join('\n')}`);
	return parseResult;
}
