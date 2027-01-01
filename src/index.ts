import type { ConfigJson, Env, RequestRuntimeConfig } from "./types.ts";
import { handleGrpcRequest } from "./protocols/grpc.ts";
import { handleWebSocketRequest } from "./protocols/ws.ts";
import { handleXhttpRequest, getDevicePaddingHeaders } from "./protocols/xhttp.ts";
import {
	DEFAULT_PROXY_CONCURRENT_DIAL,
	DEFAULT_TCP_CONCURRENT_DIAL,
	EDT_VERSION_CODE,
	ADMIN_STATIC_ORIGIN,
	runtimeState,
	SIGNATURE_TOKENS,
} from "./state.ts";
import { handleTgProxyRequest } from "./tg-proxy/index.ts";
import {
	httpConnect,
	httpsConnect,
	socks5Connect,
	createRequestTcpConnector,
	resolveProxyContext,
	parseSocks5Account,
	getDefaultProxyPort,
} from "./upstream/connector.ts";
import { sstpConnect } from "./upstream/sstp.ts";
import { TlsClient, isIPHostname } from "./upstream/tls-client.ts";
import { turnConnect } from "./upstream/turn.ts";
import {
	base64SecretEncode,
	concatByteArrays,
	doubleMd5,
	findHttpHeaderEnd,
	getCloudflareUsage,
	getErrorMessage,
	isTruthyEnv,
	log,
	normalizeToArray,
	randomizePath,
	replaceWildcardChars,
	resolveSocks5Whitelist,
	shuffleArray,
	TEXT_DECODER,
	TEXT_ENCODER,
	timingSafeEqualString,
} from "./utils/common.ts";
import {
	buildEchLinkParam,
	buildTlsFragmentParam,
	getTransportConfig,
	getTransportPathParam,
	loadConfigJson,
	recordRequestLog,
} from "./utils/config.ts";
import { renderNginxPage } from "./utils/pages.ts";
import {
	patchClashSubscription,
	patchSingboxSubscription,
	patchSurgeSubscription,
	generateRandomIps,
	fetchSubGeneratorData,
	detectCarrier,
	fetchOptimizedIpApis,
} from "./utils/subscription.ts";

const DEFAULT_SECRET_KEY = "勿动此默认密钥，有需求请自行通过添加变量KEY进行修改";
const UUID_V4_REGEX = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$/;
const OPTIMIZED_NODE_ADDR_REGEX =
	/^(\[[\da-fA-F:]+\]|[\d.]+|[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*)(?::(\d+))?(?:#(.+))?$/;
const SUPPORTED_PROXY_SCHEMES: readonly string[] = ["socks5", "http", "https", "turn", "sstp"];
const TLS_PORTS: readonly number[] = [443, 2053, 2083, 2087, 2096, 8443];
const NON_TLS_PORTS: readonly number[] = [80, 2052, 2082, 2086, 2095, 8080];
const JSON_UTF8_HEADERS = { "Content-Type": "application/json;charset=utf-8" };

function jsonResponse(payload: unknown, status = 200, pretty = false): Response {
	return new Response(pretty ? JSON.stringify(payload, null, 2) : JSON.stringify(payload), {
		status,
		headers: JSON_UTF8_HEADERS,
	});
}

function normalizeRequestUrl(rawUrl: string): URL {
	let reqUrlText = rawUrl.replace(/%5[Cc]/g, "").replace(/\\/g, "");
	const reqUrlHashIdx = reqUrlText.indexOf("#");
	const reqUrlMainPart = reqUrlHashIdx === -1 ? reqUrlText : reqUrlText.slice(0, reqUrlHashIdx);
	if (!reqUrlMainPart.includes("?") && /%3f/i.test(reqUrlMainPart)) {
		const reqUrlHashPart = reqUrlHashIdx === -1 ? "" : reqUrlText.slice(reqUrlHashIdx);
		reqUrlText = reqUrlMainPart.replace(/%3f/i, "?") + reqUrlHashPart;
	}
	return new URL(reqUrlText);
}

function getCookieValue(request: Request, cookieName: string): string | undefined {
	const cookies = request.headers.get("Cookie");
	if (!cookies) return undefined;
	const prefix = `${cookieName}=`;
	for (const part of cookies.split(";")) {
		const trimmed = part.trim();
		if (trimmed.startsWith(prefix)) {
			return trimmed.slice(prefix.length);
		}
	}
	return undefined;
}

function extractClientIp(request: Request): string {
	return (
		request.headers.get("CF-Connecting-IP") ||
		request.headers.get("True-Client-IP") ||
		request.headers.get("X-Real-IP") ||
		request.headers.get("X-Forwarded-For") ||
		request.headers.get("Fly-Client-IP") ||
		request.headers.get("X-Appengine-Remote-Addr") ||
		request.headers.get("X-Cluster-Client-IP") ||
		"未知IP"
	);
}

function buildRequestRuntimeConfig(request: Request, env: Env): RequestRuntimeConfig {
	const debugLogging = isTruthyEnv(env.DEBUG);
	const preloadRaceDial = isTruthyEnv(env.PRELOAD_RACE_DIAL);
	const proxyConcurrentDialCount = Math.max(1, Number(env.PROXY_CONCURRENT_DIAL) || DEFAULT_PROXY_CONCURRENT_DIAL);
	let tcpConcurrentDialCount = Math.max(1, Number(env.TCP_CONCURRENT_DIAL) || DEFAULT_TCP_CONCURRENT_DIAL);
	if (!env.TCP_CONCURRENT_DIAL && tcpConcurrentDialCount !== 1 && detectCarrier(request) === "cmcc") {
		tcpConcurrentDialCount = 1;
	}
	const { list: socks5Whitelist, patterns: socks5WhitelistPatterns } = resolveSocks5Whitelist(env.GO2SOCKS5);

	// 同步写入默认回退状态（每次从默认常量重算，杜绝粘滞污染）
	runtimeState.debugLogging = debugLogging;
	runtimeState.preloadRaceDial = preloadRaceDial;
	runtimeState.proxyConcurrentDialCount = proxyConcurrentDialCount;
	runtimeState.tcpConcurrentDialCount = tcpConcurrentDialCount;
	runtimeState.socks5Whitelist = socks5Whitelist;

	return {
		debugLogging,
		preloadRaceDial,
		tcpConcurrentDialCount,
		proxyConcurrentDialCount,
		socks5Whitelist,
		socks5WhitelistPatterns,
	};
}

function safeDecodeURIComponent(value: string): string {
	try {
		return decodeURIComponent(value);
	} catch {
		return value;
	}
}

async function fetchNoCacheStaticPage(path: string, status = 404): Promise<Response> {
	const r = await fetch(ADMIN_STATIC_ORIGIN + path);
	const headers = new Headers(r.headers);
	headers.set("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
	headers.set("Pragma", "no-cache");
	headers.set("Expires", "0");
	return new Response(r.body, { status, statusText: r.statusText, headers });
}

async function dialProxyForProbe(
	proxyScheme: string,
	probeHost: string,
	probePort: number,
	tcpConnect: ReturnType<typeof createRequestTcpConnector>,
	parsed: ReturnType<typeof parseSocks5Account>,
) {
	switch (proxyScheme) {
		case "socks5":
			return socks5Connect(probeHost, probePort, new Uint8Array(0), tcpConnect, parsed);
		case "turn":
			return turnConnect(parsed, probeHost, probePort, tcpConnect);
		case "sstp":
			return sstpConnect(parsed, probeHost, probePort, tcpConnect);
		case "https":
			return isIPHostname(parsed.hostname)
				? httpsConnect(probeHost, probePort, new Uint8Array(0), tcpConnect, parsed)
				: httpConnect(probeHost, probePort, new Uint8Array(0), true, tcpConnect, parsed);
		default:
			return httpConnect(probeHost, probePort, new Uint8Array(0), false, tcpConnect, parsed);
	}
}

async function readProxyTraceResponse(tlsSocket: TlsClient): Promise<{ ip: string; loc: string }> {
	let responseBuffer = new Uint8Array(0);
	let headerEndIndex = -1;
	let contentLength: number | null = null;
	let chunked = false;
	const maxResponseBytes = 64 * 1024;

	while (responseBuffer.length < maxResponseBytes) {
		const value = await tlsSocket.read();
		if (!value) break;
		if (value.byteLength === 0) continue;

		responseBuffer = concatByteArrays(responseBuffer, value);
		if (headerEndIndex === -1) {
			headerEndIndex = findHttpHeaderEnd(responseBuffer);
			if (headerEndIndex !== -1) {
				const headers = TEXT_DECODER.decode(responseBuffer.subarray(0, headerEndIndex));
				const statusLine = headers.split("\r\n")[0] || "";
				const statusMatch = statusLine.match(/HTTP\/\d\.\d\s+(\d+)/);
				const statusCode = statusMatch ? parseInt(statusMatch[1], 10) : NaN;
				if (!Number.isFinite(statusCode) || statusCode < 200 || statusCode >= 300) {
					throw new Error(`代理检测请求失败: ${statusLine || "无效响应"}`);
				}
				const lengthMatch = headers.match(/\r\nContent-Length:\s*(\d+)/i);
				if (lengthMatch) contentLength = parseInt(lengthMatch[1], 10);
				chunked = /\r\nTransfer-Encoding:\s*chunked/i.test(headers);
			}
		}

		if (headerEndIndex === -1) continue;
		if (contentLength !== null && responseBuffer.length >= headerEndIndex + contentLength) break;
		if (chunked && TEXT_DECODER.decode(responseBuffer.subarray(headerEndIndex)).includes("\r\n0\r\n\r\n")) break;
	}

	if (headerEndIndex === -1) throw new Error("代理检测响应头过长或无效");
	const responseText = TEXT_DECODER.decode(responseBuffer);
	const ip = responseText.match(/(?:^|\n)ip=(.*)/)?.[1];
	const loc = responseText.match(/(?:^|\n)loc=(.*)/)?.[1];
	if (!ip || !loc) throw new Error("代理检测响应无效");
	return { ip, loc };
}

async function handleAdminCheckRequest(request: Request, url: URL): Promise<Response> {
	const proxyScheme = SUPPORTED_PROXY_SCHEMES.find((proxyKind) => url.searchParams.has(proxyKind)) || null;
	if (!proxyScheme) return jsonResponse({ error: "缺少代理参数" }, 400);

	const proxyConfigParams = url.searchParams.get(proxyScheme);
	const startTime = Date.now();
	let checkParsed: ReturnType<typeof parseSocks5Account>;
	try {
		checkParsed = parseSocks5Account(proxyConfigParams, getDefaultProxyPort(proxyScheme));
	} catch (err) {
		return jsonResponse(
			{ success: false, error: getErrorMessage(err), proxy: `${proxyScheme}://${proxyConfigParams}`, responseTime: Date.now() - startTime },
			200,
			true,
		);
	}

	const { username, password, hostname, port } = checkParsed;
	const fullProxyQuery = username && password ? `${username}:${password}@${hostname}:${port}` : `${hostname}:${port}`;
	const probeHost = "cloudflare.com";
	const probePort = 443;
	let tcpSocket: any = null;
	let tlsSocket: TlsClient | null = null;

	try {
		const tcpConnect = createRequestTcpConnector(request);
		tcpSocket = await dialProxyForProbe(proxyScheme, probeHost, probePort, tcpConnect, checkParsed);
		if (!tcpSocket) throw new Error("无法连接到代理服务器");

		tlsSocket = new TlsClient(tcpSocket, { serverName: probeHost, insecure: true });
		await tlsSocket.handshake();
		await tlsSocket.write(
			TEXT_ENCODER.encode(`GET /cdn-cgi/trace HTTP/1.1\r\nHost: ${probeHost}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n`),
		);

		const { ip, loc } = await readProxyTraceResponse(tlsSocket);
		return jsonResponse(
			{ success: true, proxy: `${proxyScheme}://${fullProxyQuery}`, ip, loc, responseTime: Date.now() - startTime },
			200,
			true,
		);
	} catch (error) {
		return jsonResponse(
			{ success: false, error: getErrorMessage(error), proxy: `${proxyScheme}://${fullProxyQuery}`, responseTime: Date.now() - startTime },
			200,
			true,
		);
	} finally {
		try {
			tlsSocket ? tlsSocket.close() : await tcpSocket?.close?.();
		} catch {}
	}
}

interface AdminHandlerParams {
	request: Request;
	env: Env;
	ctx: ExecutionContext;
	url: URL;
	requestPath: string;
	caseSensitivePath: string;
	host: string;
	userID: string;
	UA: string;
	clientIp: string;
	deviceHeaderName: string;
	expectedAuthCookie: string;
	runtimeConfig: RequestRuntimeConfig;
}

async function handleAdminRequest(params: AdminHandlerParams): Promise<Response> {
	const {
		request,
		env,
		ctx,
		url,
		requestPath,
		caseSensitivePath,
		host,
		userID,
		UA,
		clientIp,
		deviceHeaderName,
		expectedAuthCookie,
		runtimeConfig,
	} = params;

	const authCookie = getCookieValue(request, "auth");
	if (!authCookie || !timingSafeEqualString(authCookie, expectedAuthCookie)) {
		return new Response("重定向中...", { status: 302, headers: { Location: "/login" } });
	}

	if (requestPath === "admin/log.json") {
		const rawLogContent = (await env.KV!.get("log.json")) || "[]";
		return new Response(rawLogContent, { status: 200, headers: JSON_UTF8_HEADERS });
	}

	if (caseSensitivePath === "admin/getCloudflareUsage") {
		try {
			const usageJson = await getCloudflareUsage(
				url.searchParams.get("Email"),
				url.searchParams.get("GlobalAPIKey"),
				url.searchParams.get("AccountID"),
				url.searchParams.get("APIToken"),
			);
			return new Response(JSON.stringify(usageJson, null, 2), { status: 200, headers: { "Content-Type": "application/json" } });
		} catch (err) {
			const msg = getErrorMessage(err);
			return jsonResponse({ msg: "查询请求量失败，失败原因：" + msg, error: msg }, 500, true);
		}
	}

	if (caseSensitivePath === "admin/getADDAPI") {
		const candidateOptimizedUrl = url.searchParams.get("url");
		if (candidateOptimizedUrl) {
			try {
				new URL(candidateOptimizedUrl);
				const optimizedApiBody = await fetchOptimizedIpApis([candidateOptimizedUrl], url.searchParams.get("port") || "443", deviceHeaderName);
				let optimizedApiIps = optimizedApiBody[0].length > 0 ? optimizedApiBody[0] : optimizedApiBody[1];
				optimizedApiIps = optimizedApiIps.map((item: string) =>
					item.replace(/#(.+)$/, (_: string, remark: string) => "#" + safeDecodeURIComponent(remark)),
				);
				return jsonResponse({ success: true, data: optimizedApiIps }, 200, true);
			} catch (err) {
				const msg = getErrorMessage(err);
				return jsonResponse({ msg: "验证优选API失败，失败原因：" + msg, error: msg }, 500, true);
			}
		}
		return jsonResponse({ success: false, data: [] }, 403, true);
	}

	if (requestPath === "admin/check") {
		return handleAdminCheckRequest(request, url);
	}

	if (requestPath === "admin/init") {
		try {
			const resetConfigJson = await loadConfigJson(env, host, userID, UA, true, runtimeConfig.socks5Whitelist);
			ctx.waitUntil(recordRequestLog(env, request, clientIp, "Init_Config", resetConfigJson));
			resetConfigJson.init = "配置已重置为默认值";
			return jsonResponse(resetConfigJson, 200, true);
		} catch (err) {
			const msg = getErrorMessage(err);
			return jsonResponse({ msg: "配置重置失败，失败原因：" + msg, error: msg }, 500, true);
		}
	}

	const configJson = await loadConfigJson(env, host, userID, UA, false, runtimeConfig.socks5Whitelist);

	if (request.method === "POST") {
		if (requestPath === "admin/config.json") {
			try {
				const newConfig: ConfigJson = await request.json();
				if (!newConfig?.UUID || !newConfig?.HOST) return jsonResponse({ error: "配置不完整" }, 400);
				await env.KV!.put("config.json", JSON.stringify(newConfig, null, 2));
				ctx.waitUntil(recordRequestLog(env, request, clientIp, "Save_Config", { ...configJson, ...newConfig }));
				return jsonResponse({ success: true, message: "配置已保存" }, 200);
			} catch (error) {
				console.error("保存配置失败:", error);
				return jsonResponse({ error: "保存配置失败: " + getErrorMessage(error) }, 500);
			}
		}

		if (requestPath === "admin/cf.json") {
			try {
				const newConfig: Record<string, any> = await request.json();
				const cfJson: Record<string, any> = { Email: null, GlobalAPIKey: null, AccountID: null, APIToken: null, UsageAPI: null };
				if (!newConfig.init || newConfig.init !== true) {
					if (newConfig.Email && newConfig.GlobalAPIKey) {
						cfJson.Email = newConfig.Email;
						cfJson.GlobalAPIKey = newConfig.GlobalAPIKey;
					} else if (newConfig.AccountID && newConfig.APIToken) {
						cfJson.AccountID = newConfig.AccountID;
						cfJson.APIToken = newConfig.APIToken;
					} else if (newConfig.UsageAPI) {
						cfJson.UsageAPI = newConfig.UsageAPI;
					} else {
						return jsonResponse({ error: "配置不完整" }, 400);
					}
				}
				await env.KV!.put("cf.json", JSON.stringify(cfJson, null, 2));
				ctx.waitUntil(recordRequestLog(env, request, clientIp, "Save_Config", configJson));
				return jsonResponse({ success: true, message: "配置已保存" }, 200);
			} catch (error) {
				console.error("保存配置失败:", error);
				return jsonResponse({ error: "保存配置失败: " + getErrorMessage(error) }, 500);
			}
		}

		if (requestPath === "admin/tg.json") {
			try {
				const newConfig: Record<string, any> = await request.json();
				if (newConfig.init && newConfig.init === true) {
					await env.KV!.put("tg.json", JSON.stringify({ BotToken: null, ChatID: null }, null, 2));
				} else {
					if (!newConfig.BotToken || !newConfig.ChatID) return jsonResponse({ error: "配置不完整" }, 400);
					await env.KV!.put("tg.json", JSON.stringify(newConfig, null, 2));
				}
				ctx.waitUntil(recordRequestLog(env, request, clientIp, "Save_Config", configJson));
				return jsonResponse({ success: true, message: "配置已保存" }, 200);
			} catch (error) {
				console.error("保存配置失败:", error);
				return jsonResponse({ error: "保存配置失败: " + getErrorMessage(error) }, 500);
			}
		}

		if (caseSensitivePath === "admin/ADD.txt") {
			try {
				const customIPs = await request.text();
				await env.KV!.put("ADD.txt", customIPs);
				ctx.waitUntil(recordRequestLog(env, request, clientIp, "Save_Custom_IPs", configJson));
				return jsonResponse({ success: true, message: "自定义IP已保存" }, 200);
			} catch (error) {
				console.error("保存自定义IP失败:", error);
				return jsonResponse({ error: "保存自定义IP失败: " + getErrorMessage(error) }, 500);
			}
		}

		return jsonResponse({ error: "不支持的POST请求路径" }, 404);
	}

	if (requestPath === "admin/config.json") {
		return new Response(JSON.stringify(configJson, null, 2), { status: 200, headers: { "Content-Type": "application/json" } });
	}

	if (caseSensitivePath === "admin/ADD.txt") {
		let localOptimizedIps: any = (await env.KV!.get("ADD.txt")) || "null";
		if (localOptimizedIps === "null") {
			localOptimizedIps = (
				await generateRandomIps(request, configJson.优选订阅生成.本地IP库.随机数量, configJson.优选订阅生成.本地IP库.指定端口)
			)[1];
		}
		return new Response(String(localOptimizedIps), {
			status: 200,
			headers: { "Content-Type": "text/plain;charset=utf-8", asn: String(request.cf?.asn || "0") },
		});
	}

	if (requestPath === "admin/cf.json") {
		return jsonResponse(request.cf, 200, true);
	}

	ctx.waitUntil(recordRequestLog(env, request, clientIp, "Admin_Login", configJson));
	return fetch(ADMIN_STATIC_ORIGIN + "/admin" + url.search);
}

interface SubHandlerParams {
	request: Request;
	env: Env;
	ctx: ExecutionContext;
	url: URL;
	host: string;
	userID: string;
	UA: string;
	clientIp: string;
	deviceHeaderName: string;
	runtimeConfig: RequestRuntimeConfig;
}

function resolveSubscriptionFormat(url: URL, ua: string, isSubConverterClient: boolean): string {
	if (isSubConverterClient) return "mixed";
	const explicitTarget = url.searchParams.get("target");
	if (url.searchParams.has("target") && explicitTarget !== null) return explicitTarget;
	if (url.searchParams.has("clash") || ua.includes("clash") || ua.includes("meta") || ua.includes("mihomo")) return "clash";
	if (url.searchParams.has("sb") || url.searchParams.has("singbox") || ua.includes("singbox") || ua.includes("sing-box")) return "singbox";
	if (url.searchParams.has("surge") || ua.includes("surge")) return "surge&ver=4";
	if (url.searchParams.has("quanx") || ua.includes("quantumult")) return "quanx";
	if (url.searchParams.has("loon") || ua.includes("loon")) return "loon";
	return "mixed";
}

async function collectLocalOptimizedNodes(
	request: Request,
	env: Env,
	configJson: ConfigJson,
	deviceHeaderName: string,
): Promise<{ fullOptimizedIp: string[]; extraNodeLinks: string; proxyIpPool: string[] }> {
	const localLib = configJson.优选订阅生成.本地IP库;
	let fullOptimizedList: string[];
	if (localLib.随机IP) {
		fullOptimizedList = (await generateRandomIps(request, localLib.随机数量, localLib.指定端口))[0] as string[];
	} else {
		const customAddTxt = await env.KV!.get("ADD.txt");
		fullOptimizedList = customAddTxt
			? normalizeToArray(customAddTxt)
			: ((await generateRandomIps(request, localLib.随机数量, localLib.指定端口))[0] as string[]);
	}

	const optimizedApiUrls: string[] = [];
	const optimizedIps: string[] = [];
	const extraNodes: string[] = [];

	for (const entryItem of fullOptimizedList) {
		if (entryItem.toLowerCase().startsWith("sub://")) {
			optimizedApiUrls.push(entryItem);
			continue;
		}
		const remarkIndex = entryItem.indexOf("#");
		const addressPart = remarkIndex > -1 ? entryItem.slice(0, remarkIndex) : entryItem;
		const remarkPart = remarkIndex > -1 ? entryItem.slice(remarkIndex) : "";
		const subMatch = entryItem.match(/sub\s*=\s*([^\s&#]+)/i);
		if (subMatch && subMatch[1].trim().includes(".")) {
			const useOptimizedAsProxyIp = entryItem.toLowerCase().includes("proxyip=true");
			const suffix = remarkIndex > -1 ? "#" + entryItem.slice(remarkIndex + 1) : "";
			optimizedApiUrls.push("sub://" + subMatch[1].trim() + (useOptimizedAsProxyIp ? "?proxyip=true" : "") + suffix);
		} else if (addressPart.toLowerCase().startsWith("https://")) {
			optimizedApiUrls.push(entryItem);
		} else if (addressPart.toLowerCase().includes("://")) {
			if (remarkIndex > -1) {
				extraNodes.push(addressPart + "#" + encodeURIComponent(safeDecodeURIComponent(entryItem.slice(remarkIndex + 1))));
			} else {
				extraNodes.push(entryItem);
			}
		} else if (addressPart.includes("*")) {
			optimizedIps.push(replaceWildcardChars(addressPart) + remarkPart);
		} else {
			optimizedIps.push(entryItem);
		}
	}

	const optimizedApiBody = await fetchOptimizedIpApis(optimizedApiUrls, "443", deviceHeaderName);
	const mergedExtraNodes = [...new Set(extraNodes.concat(optimizedApiBody[1] as string[]))];
	return {
		fullOptimizedIp: [...new Set(optimizedIps.concat(optimizedApiBody[0] as string[]))],
		extraNodeLinks: mergedExtraNodes.length > 0 ? mergedExtraNodes.join("\n") + "\n" : "",
		proxyIpPool: (optimizedApiBody[3] as string[]) || [],
	};
}

interface NodeLinkRenderContext {
	configJson: ConfigJson;
	userID: string;
	nodeProtocolType: string;
	actAsSubGenerator: boolean;
	isSubConverterClient: boolean;
	isLoonOrSurge: boolean;
	proxyIpPool: string[];
	transportConfig: ReturnType<typeof getTransportConfig>;
	echLinkParam: string;
	tlsFragmentParam: string;
}

function formatOptimizedNodeLink(rawAddress: string, ctx: NodeLinkRenderContext): string | null {
	const match = rawAddress.match(OPTIMIZED_NODE_ADDR_REGEX);
	if (!match) {
		console.warn(`[订阅内容] 不规范的IP格式已忽略: ${rawAddress}`);
		return null;
	}

	const { configJson, userID, nodeProtocolType, actAsSubGenerator, isSubConverterClient, isLoonOrSurge, proxyIpPool } = ctx;
	const nodeHost = match[1];
	let nodePort = match[2] || "443";
	let nodeRemark = match[3] || nodeHost;
	let fullNodePath: string = configJson.完整节点路径;

	const chainProxyMatch = nodeRemark.match(/\$(socks5|http|https|turn|sstp):\/\/([^#\s]+)/i);
	if (chainProxyMatch) {
		try {
			const proxyScheme = chainProxyMatch[1].toLowerCase();
			const chainProxyData = { type: proxyScheme, ...parseSocks5Account(chainProxyMatch[2], getDefaultProxyPort(proxyScheme)) };
			fullNodePath = `/video/${base64SecretEncode(JSON.stringify(chainProxyData), userID)}${configJson.启用0RTT ? "?ed=2560" : ""}`;
			nodeRemark = nodeRemark.replace(chainProxyMatch[0], "").trim() || nodeHost;
		} catch (error) {
			console.warn(`[订阅内容] 链式代理解析失败，已忽略该指令: ${chainProxyMatch[0]} (${getErrorMessage(error)})`);
		}
	} else if (proxyIpPool.length > 0) {
		const matchedProxyIp = proxyIpPool.find((p) => p.includes(nodeHost));
		if (matchedProxyIp) {
			fullNodePath = `${configJson.PATH}/proxyip=${matchedProxyIp}`.replace(/\/\//g, "/") + (configJson.启用0RTT ? "?ed=2560" : "");
		}
	}

	if (isLoonOrSurge) fullNodePath = fullNodePath.replace(/,/g, "%2C");

	if (nodeProtocolType === "ss" && !actAsSubGenerator) {
		if (!configJson.SS.TLS) {
			const mappedPort = NON_TLS_PORTS[TLS_PORTS.indexOf(Number(nodePort))];
			if (mappedPort !== undefined) nodePort = String(mappedPort);
		}
		const ssPathWithEnc = fullNodePath.includes("?")
			? fullNodePath.replace("?", `?enc=${configJson.SS.加密方式}&`)
			: `${fullNodePath}?enc=${configJson.SS.加密方式}`;
		let escapedSsPath = ssPathWithEnc.replace(/([=,])/g, "\\$1");
		if (!isSubConverterClient) escapedSsPath += ";mux=0";
		const resolvedSsPath = configJson.随机路径 ? randomizePath(escapedSsPath) : escapedSsPath;
		const pluginOpts = `${"ray" + "-plugin"};mode=websocket;host=example.com;path=${resolvedSsPath}${configJson.SS.TLS ? ";tls" : ""}`;
		return `${nodeProtocolType}://${btoa(`${configJson.SS.加密方式}:00000000-0000-4000-8000-000000000000`)}@${nodeHost}:${nodePort}?${"plu" + "gin="}${"v" + "2"}${encodeURIComponent(pluginOpts)}${ctx.echLinkParam}${ctx.tlsFragmentParam}#${encodeURIComponent(nodeRemark)}`;
	}

	const { type: transportType, pathFieldName, hostFieldName } = ctx.transportConfig;
	const transportPathValue = getTransportPathParam(configJson, fullNodePath, actAsSubGenerator);
	return `${nodeProtocolType}://00000000-0000-4000-8000-000000000000@${nodeHost}:${nodePort}?security=tls&type=${transportType}${ctx.echLinkParam}&${hostFieldName}=example.com&fp=${configJson.Fingerprint}&sni=example.com&${pathFieldName}=${encodeURIComponent(transportPathValue)}${ctx.tlsFragmentParam}&encryption=none&alpn=${encodeURIComponent(configJson.ALPN)}#${encodeURIComponent(nodeRemark)}`;
}

function applyClientHostAndUuidReplacements(content: string, configJson: ConfigJson): string {
	const shuffledHosts = shuffleArray<string>(configJson.HOSTS);
	let replacedHostCount = 0;
	let currentRandomHost = "";
	return content
		.replace(/00000000-0000-4000-8000-000000000000/g, configJson.UUID)
		.replace(/MDAwMDAwMDAtMDAwMC00MDAwLTgwMDAtMDAwMDAwMDAwMDAw/g, btoa(configJson.UUID))
		.replace(/example\.com/g, () => {
			if (replacedHostCount % 2 === 0) {
				const originalHost = shuffledHosts[Math.floor(replacedHostCount / 2) % shuffledHosts.length];
				currentRandomHost = replaceWildcardChars(originalHost);
			}
			replacedHostCount++;
			return currentRandomHost;
		});
}

async function handleSubscriptionRequest(params: SubHandlerParams): Promise<Response | null> {
	const { request, env, ctx, url, host, userID, UA, clientIp, deviceHeaderName, runtimeConfig } = params;
	const subToken = await doubleMd5(host + userID);
	const ua = UA.toLowerCase();
	const actAsSubGenerator =
		isTruthyEnv(env.BEST_SUB) &&
		url.searchParams.get("host") === "example.com" &&
		url.searchParams.get("uuid") === "00000000-0000-4000-8000-000000000000" &&
		ua.includes("tunnel (https://github.com/" + SIGNATURE_TOKENS[1] + "/edge");

	const requestToken = url.searchParams.get("token");
	const isClientSubRequest = timingSafeEqualString(requestToken, subToken);
	const currentDayNumber = Math.floor(Date.now() / 86400000);
	const subConverterTokenSeed = base64SecretEncode(subToken, userID);
	const [todaySubConverterToken, yesterdaySubConverterToken] = await Promise.all([
		doubleMd5(subConverterTokenSeed + currentDayNumber),
		doubleMd5(subConverterTokenSeed + (currentDayNumber - 1)),
	]);
	const isSubConverterTokenRequest =
		timingSafeEqualString(requestToken, todaySubConverterToken) ||
		timingSafeEqualString(requestToken, yesterdaySubConverterToken);

	if (!isClientSubRequest && !isSubConverterTokenRequest && !actAsSubGenerator) {
		return null;
	}

	const configJson = await loadConfigJson(env, host, userID, UA, false, runtimeConfig.socks5Whitelist);
	ctx.waitUntil(recordRequestLog(env, request, clientIp, actAsSubGenerator ? "Get_Best_SUB" : "Get_SUB", configJson, !actAsSubGenerator));

	const responseHeaders: Record<string, string> = {
		"content-type": "text/plain; charset=utf-8",
		"Profile-Update-Interval": String(configJson.优选订阅生成.SUBUpdateTime),
		"Profile-web-page-url": url.protocol + "//" + url.host + "/admin",
		"Cache-Control": "no-store",
	};

	if (configJson.CF?.Usage?.success) {
		const pagesSum = configJson.CF.Usage.pages;
		const workersSum = configJson.CF.Usage.workers;
		const total = Number.isFinite(configJson.CF.Usage.max) ? (configJson.CF.Usage.max / 1000) * 1024 : 1024 * 100;
		responseHeaders["Subscription-Userinfo"] = `upload=${pagesSum}; download=${workersSum}; total=${total}; expire=4102329600`;
	}

	const isSubConverterClient =
		url.searchParams.has("b64") ||
		url.searchParams.has("base64") ||
		Boolean(request.headers.get("subconverter-request")) ||
		Boolean(request.headers.get("subconverter-version")) ||
		ua.includes("subconverter") ||
		ua.includes("cf-workers-sub") ||
		actAsSubGenerator;

	const subFormat = resolveSubscriptionFormat(url, ua, isSubConverterClient);
	if (!ua.includes("mozilla")) {
		responseHeaders["Content-Disposition"] = `attachment; filename*=utf-8''${encodeURIComponent(configJson.优选订阅生成.SUBNAME)}`;
	}

	const nodeProtocolType =
		(url.searchParams.has("surge") || ua.includes("surge")) && configJson.协议类型 !== "ss" ? "tro" + "jan" : configJson.协议类型;

	let subContent = "";
	if (subFormat === "mixed") {
		let fullOptimizedIp: string[];
		let extraNodeLinks: string;
		let proxyIpPool: string[];

		if (!url.searchParams.has("sub") && configJson.优选订阅生成.local) {
			({ fullOptimizedIp, extraNodeLinks, proxyIpPool } = await collectLocalOptimizedNodes(request, env, configJson, deviceHeaderName));
		} else {
			const subGenHost = url.searchParams.get("sub") || configJson.优选订阅生成.SUB;
			const [subGenIpList, subGenExtraNodes] = await fetchSubGeneratorData(subGenHost, deviceHeaderName);
			fullOptimizedIp = subGenIpList as string[];
			extraNodeLinks = subGenExtraNodes as string;
			proxyIpPool = [];
		}

		const renderCtx: NodeLinkRenderContext = {
			configJson,
			userID,
			nodeProtocolType,
			actAsSubGenerator,
			isSubConverterClient,
			isLoonOrSurge: ua.includes("loon") || ua.includes("surge"),
			proxyIpPool,
			transportConfig: getTransportConfig(configJson),
			echLinkParam: buildEchLinkParam(configJson.ECH, configJson.ECHConfig),
			tlsFragmentParam: buildTlsFragmentParam(configJson.TLS分片),
		};

		const formattedLinks = fullOptimizedIp
			.map((rawAddress) => formatOptimizedNodeLink(rawAddress, renderCtx))
			.filter((item): item is string => item !== null)
			.join("\n");
		subContent = extraNodeLinks + formattedLinks;
	} else {
		const subParam = url.searchParams.get("sub");
		const subSuffix = subParam ? `&sub=${subParam}` : "";
		const upstreamSubUrl = `${url.protocol}//${url.host}/sub?target=mixed&token=${todaySubConverterToken}&cnIspCode=${detectCarrier(request)}${subSuffix}`;
		const subCfg = configJson.订阅转换配置;
		const subConverterUrl = `${subCfg.SUBAPI}/sub?target=${subFormat}&url=${encodeURIComponent(upstreamSubUrl)}&config=${encodeURIComponent(subCfg.SUBCONFIG)}&emoji=${subCfg.SUBEMOJI}&list=${subCfg.SUBLIST}&scv=${configJson.跳过证书验证}&xudp=${subCfg.XUDP}&udp=${subCfg.UDP}&tls13=${subCfg.TLS13}&append_type=${subCfg.APPEND_TYPE}&sort=${subCfg.SORT}&expand=${subCfg.EXPAND}`;

		try {
			const response = await fetch(subConverterUrl, {
				headers: {
					"User-Agent":
						"Subconverter for " +
						subFormat +
						" edge" +
						"tunnel (https://github.com/" +
						SIGNATURE_TOKENS[1] +
						"/edge" +
						"tunnel) Uid/0x" +
						deviceHeaderName +
						" Version/" +
						EDT_VERSION_CODE,
				},
			});
			if (!response.ok) return new Response("订阅转换后端异常：" + response.statusText, { status: response.status });
			subContent = await response.text();
			if (url.searchParams.has("surge") || ua.includes("surge")) {
				subContent = patchSurgeSubscription(subContent, `${url.protocol}//${url.host}/sub?token=${subToken}&surge`, configJson);
			}
		} catch (error) {
			return new Response("订阅转换后端异常：" + getErrorMessage(error), { status: 403 });
		}
	}

	if (!ua.includes("subconverter") && isClientSubRequest) {
		subContent = applyClientHostAndUuidReplacements(subContent, configJson);
	}

	if (subFormat === "mixed" && (!ua.includes("mozilla") || url.searchParams.has("b64") || url.searchParams.has("base64"))) {
		subContent = btoa(subContent);
	}

	if (subFormat === "singbox") {
		subContent = await patchSingboxSubscription(subContent, configJson);
		responseHeaders["content-type"] = "application/json; charset=utf-8";
	} else if (subFormat === "clash") {
		subContent = patchClashSubscription(subContent, configJson);
		responseHeaders["content-type"] = "application/x-yaml; charset=utf-8";
	}

	return new Response(subContent, { status: 200, headers: responseHeaders });
}

async function handleCamouflageProxy(request: Request, env: Env, url: URL, UA: string): Promise<Response> {
	let camouflageUrl = env.URL || "nginx";
	let camouflageBasePath = "";

	if (camouflageUrl && camouflageUrl !== "nginx") {
		camouflageUrl = camouflageUrl.trim().replace(/\/$/, "");
		if (/^\d+$/.test(camouflageUrl)) {
			camouflageBasePath = "/cdn-cgi/error/" + camouflageUrl;
			camouflageUrl = "https://challenges.cloudflare.com";
		} else {
			if (!/^https?:\/\//i.test(camouflageUrl)) camouflageUrl = "https://" + camouflageUrl;
			if (camouflageUrl.toLowerCase().startsWith("http://")) camouflageUrl = "https://" + camouflageUrl.substring(7);
			try {
				const u = new URL(camouflageUrl);
				camouflageUrl = u.protocol + "//" + u.host;
			} catch {
				camouflageUrl = "nginx";
			}
		}
	}

	if (camouflageUrl !== "nginx") {
		try {
			const proxyTargetUrl = new URL(camouflageUrl);
			const nextHeaders = new Headers(request.headers);
			nextHeaders.set("Host", proxyTargetUrl.host);
			nextHeaders.set("Referer", proxyTargetUrl.origin);
			nextHeaders.set("Origin", proxyTargetUrl.origin);
			if (!nextHeaders.has("User-Agent") && UA && UA !== "null") nextHeaders.set("User-Agent", UA);
			const proxyPath = camouflageBasePath && url.pathname === "/" ? camouflageBasePath : url.pathname;
			const proxyResponse = await fetch(proxyTargetUrl.origin + proxyPath + url.search, {
				method: request.method,
				headers: nextHeaders,
				body: request.body,
				cf: request.cf,
			});
			const reqContentType = proxyResponse.headers.get("content-type") || "";
			if (/text|javascript|json|xml/.test(reqContentType)) {
				const responseText = (await proxyResponse.text()).replaceAll(proxyTargetUrl.host, url.host);
				const responseHeadersMap = new Headers(proxyResponse.headers);
				responseHeadersMap.set("Cache-Control", "no-store");
				responseHeadersMap.delete("content-encoding");
				responseHeadersMap.delete("content-length");
				responseHeadersMap.delete("transfer-encoding");
				return new Response(responseText, { status: proxyResponse.status, headers: responseHeadersMap });
			}
			return proxyResponse;
		} catch {}
	}

	return new Response(await renderNginxPage(), { status: 200, headers: { "Content-Type": "text/html; charset=UTF-8" } });
}

export default {
	async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		const url = normalizeRequestUrl(request.url);
		const UA = request.headers.get("User-Agent") || "null";
		const upgradeHeader = (request.headers.get("Upgrade") || "").toLowerCase();
		const contentType = (request.headers.get("content-type") || "").toLowerCase();
		const adminPassword = env.ADMIN || env.admin || env.PASSWORD || env.password || env.pswd || env.TOKEN || env.KEY || env.UUID || env.uuid;
		const secretKey = env.KEY || DEFAULT_SECRET_KEY;
		const userIDMD5 = await doubleMd5(adminPassword + secretKey);
		const envUUID = env.UUID || env.uuid;
		const userID =
			envUUID && UUID_V4_REGEX.test(envUUID)
				? envUUID.toLowerCase()
				: [userIDMD5.slice(0, 8), userIDMD5.slice(8, 12), "4" + userIDMD5.slice(13, 16), "8" + userIDMD5.slice(17, 20), userIDMD5.slice(20)].join("-");

		const hosts = env.HOST
			? normalizeToArray(env.HOST).map((h) => h.toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0])
			: [url.hostname];
		const host = hosts[0] || url.hostname;
		const requestPath = url.pathname.slice(1).toLowerCase();
		const runtimeConfig = buildRequestRuntimeConfig(request, env);

		let defaultProxyIp = `${request.cf?.colo || "HKG"}.${SIGNATURE_TOKENS[0]}.${SIGNATURE_TOKENS[1]}SsSs.nEt`.toLowerCase();
		let defaultProxyFallback = true;
		if (env.PROXYIP) {
			const proxyIPs = normalizeToArray(env.PROXYIP);
			if (proxyIPs.length > 0) {
				defaultProxyIp = proxyIPs[Math.floor(Math.random() * proxyIPs.length)];
				defaultProxyFallback = false;
			}
		}

		const clientIp = extractClientIp(request);
		const [deviceHeaderName, deviceHeaderKey] = getDevicePaddingHeaders(userID);

		if (
			requestPath === "api/v1/session" ||
			requestPath === "api/v1/ws" ||
			(url.pathname === "/" && url.searchParams.has("bridge") && (request.method === "GET" || request.method === "HEAD"))
		) {
			const SECRET = "dd" + userID.replace(/-/g, "");
			const BOOT = await doubleMd5(userID + url.hostname + secretKey);
			return handleTgProxyRequest(request, SECRET, BOOT);
		}

		if (requestPath === "version") {
			const reqUuid = (url.searchParams.get("uuid") || "").toLowerCase();
			if (UUID_V4_REGEX.test(reqUuid)) {
				const targetUuid = String(userID).toLowerCase();
				let reqPrefixSum = 0;
				let targetPrefixSum = 0;
				for (let i = 0; i < 8; i++) {
					const requestCode = reqUuid.charCodeAt(i);
					reqPrefixSum += requestCode <= 57 ? requestCode - 48 : requestCode - 87;
					const targetCode = targetUuid.charCodeAt(i);
					targetPrefixSum += targetCode <= 57 ? targetCode - 48 : targetCode - 87;
				}
				if (reqPrefixSum === targetPrefixSum && reqUuid.slice(-12) === targetUuid.slice(-12)) {
					return jsonResponse({ Version: EDT_VERSION_CODE }, 200);
				}
			}
			return handleCamouflageProxy(request, env, url, UA);
		}

		if (adminPassword && upgradeHeader === "websocket") {
			const proxyCtx = await resolveProxyContext(url, userID, defaultProxyIp, defaultProxyFallback);
			proxyCtx.runtime = runtimeConfig;
			log(`[WebSocket] 命中请求: ${url.pathname}${url.search}`);
			return handleWebSocketRequest(request, userID, url, proxyCtx);
		}

		if (adminPassword && !requestPath.startsWith("admin/") && requestPath !== "login" && request.method === "POST") {
			const proxyCtx = await resolveProxyContext(url, userID, defaultProxyIp, defaultProxyFallback);
			proxyCtx.runtime = runtimeConfig;
			const matchedXhttpFeature = Boolean(request.headers.get(deviceHeaderName)) || Boolean(url.searchParams.get(deviceHeaderKey));
			if (!matchedXhttpFeature && contentType.startsWith("application/grpc")) {
				log(`[gRPC] 命中请求: ${url.pathname}${url.search}`);
				return handleGrpcRequest(request, userID, proxyCtx);
			}
			log(`[埃克斯HTTP] 命中请求: ${url.pathname}${url.search}`);
			return handleXhttpRequest(request, userID, proxyCtx);
		}

		if (url.protocol === "http:") {
			return Response.redirect(url.href.replace(`http://${url.hostname}`, `https://${url.hostname}`), 301);
		}
		if (!adminPassword) {
			return fetchNoCacheStaticPage("/noADMIN", 404);
		}

		const hasKv = Boolean(env.KV && typeof env.KV.get === "function");
		if (!hasKv) {
			return !envUUID ? fetchNoCacheStaticPage("/noKV", 404) : handleCamouflageProxy(request, env, url, UA);
		}

		const caseSensitivePath = url.pathname.slice(1);
		if (caseSensitivePath === secretKey && secretKey !== DEFAULT_SECRET_KEY) {
			const params = new URLSearchParams(url.search);
			params.set("token", await doubleMd5(host + userID));
			return new Response("重定向中...", { status: 302, headers: { Location: `/sub?${params.toString()}` } });
		}

		if (requestPath === "login") {
			const expectedAuthCookie = await doubleMd5(UA + secretKey + adminPassword);
			const authCookie = getCookieValue(request, "auth");
			if (authCookie && timingSafeEqualString(authCookie, expectedAuthCookie)) {
				return new Response("重定向中...", { status: 302, headers: { Location: "/admin" } });
			}
			if (request.method === "POST") {
				const params = new URLSearchParams(await request.text());
				const submittedPassword = params.get("password");
				const expectedPassword = typeof adminPassword === "string" ? adminPassword.replace(/[\r\n]/g, "") : String(adminPassword);
				if (timingSafeEqualString(submittedPassword, expectedPassword)) {
					const httpResponse = jsonResponse({ success: true }, 200);
					httpResponse.headers.set("Set-Cookie", `auth=${expectedAuthCookie}; Path=/; Max-Age=86400; HttpOnly; Secure; SameSite=Lax`);
					return httpResponse;
				}
			}
			return fetch(ADMIN_STATIC_ORIGIN + "/login");
		}

		if (requestPath === "admin" || requestPath.startsWith("admin/")) {
			const expectedAuthCookie = await doubleMd5(UA + secretKey + adminPassword);
			return handleAdminRequest({
				request,
				env,
				ctx,
				url,
				requestPath,
				caseSensitivePath,
				host,
				userID,
				UA,
				clientIp,
				deviceHeaderName,
				expectedAuthCookie,
				runtimeConfig,
			});
		}

		if (requestPath === "logout" || UUID_V4_REGEX.test(requestPath)) {
			const httpResponse = new Response("重定向中...", { status: 302, headers: { Location: "/login" } });
			httpResponse.headers.set("Set-Cookie", "auth=; Path=/; Max-Age=0; HttpOnly");
			return httpResponse;
		}

		if (requestPath === "sub") {
			const subResponse = await handleSubscriptionRequest({
				request,
				env,
				ctx,
				url,
				host,
				userID,
				UA,
				clientIp,
				deviceHeaderName,
				runtimeConfig,
			});
			if (subResponse) return subResponse;
		} else if (requestPath === "locations") {
			const authCookie = getCookieValue(request, "auth");
			const expectedAuthCookie = await doubleMd5(UA + secretKey + adminPassword);
			if (authCookie && timingSafeEqualString(authCookie, expectedAuthCookie)) {
				return fetch(new Request("https://speed.cloudflare.com/locations", { headers: { Referer: "https://speed.cloudflare.com/" } }));
			}
		} else if (requestPath === "robots.txt") {
			return new Response("User-agent: *\nDisallow: /", { status: 200, headers: { "Content-Type": "text/plain; charset=UTF-8" } });
		}

		return handleCamouflageProxy(request, env, url, UA);
	},
};
