import type { ConfigJson } from "../types.ts";
import { getDevicePaddingHeaders } from "../protocols/xhttp.ts";
import { runtimeState, SIGNATURE_TOKENS } from "../state.ts";
import {
	doubleMd5,
	getCloudflareUsage,
	getErrorMessage,
	isTruthyEnv,
	maskSensitiveValue,
	normalizeToArray,
	randomizePath,
} from "./common.ts";

const PATH_PLACEHOLDER_TOKEN = "{{IP:PORT}}";
const DEFAULT_ALI_DOH = "https://dns.alidns.com/dns-query";
const DEFAULT_ECH_SNI = "cloudflare-ech.com";
const LOG_KV_SIZE_LIMIT_BYTES = 4 * 1024 * 1024;
const LOG_DEDUP_WINDOW_MS = 30 * 60 * 1000;

function createDefaultPathTemplates() {
	const proxyIpKey = SIGNATURE_TOKENS[0];
	return {
		[proxyIpKey]: "proxyip=" + PATH_PLACEHOLDER_TOKEN,
		SOCKS5: {
			全局: "socks5://" + PATH_PLACEHOLDER_TOKEN,
			标准: "socks5=" + PATH_PLACEHOLDER_TOKEN,
		},
		HTTP: {
			全局: "http://" + PATH_PLACEHOLDER_TOKEN,
			标准: "http=" + PATH_PLACEHOLDER_TOKEN,
		},
		HTTPS: {
			全局: "https://" + PATH_PLACEHOLDER_TOKEN,
			标准: "https=" + PATH_PLACEHOLDER_TOKEN,
		},
		TURN: {
			全局: "turn://" + PATH_PLACEHOLDER_TOKEN,
			标准: "turn=" + PATH_PLACEHOLDER_TOKEN,
		},
		SSTP: {
			全局: "sstp://" + PATH_PLACEHOLDER_TOKEN,
			标准: "sstp=" + PATH_PLACEHOLDER_TOKEN,
		},
	};
}

function serializeLogsWithinLimit(logEntries: any[], maxBytes: number): string {
	let serialized = JSON.stringify(logEntries, null, 2);
	if (serialized.length <= maxBytes || logEntries.length === 0) return serialized;

	// 当日志超限时按估算条数批量裁剪，避免逐条 shift 触发 O(N^2) 序列化导致 Worker CPU 超时
	while (serialized.length > maxBytes && logEntries.length > 0) {
		const avgEntrySize = Math.max(1, Math.floor(serialized.length / logEntries.length));
		const excessBytes = serialized.length - maxBytes;
		const dropCount = Math.max(1, Math.min(logEntries.length, Math.ceil(excessBytes / avgEntrySize)));
		logEntries.splice(0, dropCount);
		serialized = JSON.stringify(logEntries, null, 2);
	}
	return serialized;
}

export function buildTlsFragmentParam(tlsFragment: unknown): string {
	if (tlsFragment === "Shadowrocket") return `&fragment=${encodeURIComponent("1,40-60,30-50,tlshello")}`;
	if (tlsFragment === "Happ") return `&fragment=${encodeURIComponent("3,1,tlshello")}`;
	return "";
}

export function buildEchLinkParam(echEnabled: unknown, echConfig?: { SNI?: string; DNS?: string }): string {
	if (!echEnabled || !echConfig) return "";
	const sniPrefix = echConfig.SNI ? `${echConfig.SNI}+` : "";
	return `&ech=${encodeURIComponent(sniPrefix + (echConfig.DNS || ""))}`;
}

export function getTransportConfig(cfg: ConfigJson = {}) {
	const isGrpcTransport = cfg.传输协议 === "grpc";
	const [deviceHeaderName, deviceHeaderKey] = getDevicePaddingHeaders(cfg.UUID);
	const xhttpExtraConfig: Record<string, any> = {
		xPaddingObfsMode: true,
		xPaddingMethod: "tokenish",
		xPaddingPlacement: "queryInHeader",
		xPaddingHeader: deviceHeaderName,
		xPaddingKey: deviceHeaderKey,
	};
	if (cfg.连接复用?.启用 === true) xhttpExtraConfig.xmux = cfg.连接复用.xmux;

	let transportType = "ws";
	if (isGrpcTransport) {
		transportType = cfg.gRPC模式 === "multi" ? "grpc&mode=multi" : "grpc&mode=gun";
	} else if (cfg.传输协议 === "xhttp") {
		transportType = `xhttp&mode=stream-one&extra=${encodeURIComponent(JSON.stringify(xhttpExtraConfig))}`;
	}

	return {
		type: transportType,
		pathFieldName: isGrpcTransport ? "serviceName" : "path",
		hostFieldName: isGrpcTransport ? "authority" : "host",
	};
}

function buildNodeLink(
	configJson: ConfigJson,
	host: string,
	userID: string,
	transportConfig: ReturnType<typeof getTransportConfig>,
	transportPathValue: string,
	echLinkParam: string,
	tlsFragmentParam: string,
): string {
	const subNameEncoded = encodeURIComponent(configJson.优选订阅生成.SUBNAME);
	if (configJson.协议类型 === "ss") {
		const rawPath = configJson.完整节点路径;
		const ssPath = rawPath.includes("?")
			? rawPath.replace("?", `?enc=${configJson.SS.加密方式}&`)
			: `${rawPath}?enc=${configJson.SS.加密方式}`;
		const tlsFlag = configJson.SS.TLS ? ";tls" : "";
		const pluginOpts = `${"ray" + "-plugin"};mode=websocket;host=${host};path=${ssPath}${tlsFlag};mux=0`;
		const port = configJson.SS.TLS ? "443" : "80";
		return `${configJson.协议类型}://${btoa(`${configJson.SS.加密方式}:${userID}`)}@${host}:${port}?${"plu" + "gin="}${"v" + "2"}${encodeURIComponent(pluginOpts)}${echLinkParam}#${subNameEncoded}`;
	}

	const { type: transportType, pathFieldName, hostFieldName } = transportConfig;
	return `${configJson.协议类型}://${userID}@${host}:443?security=tls&type=${transportType}${echLinkParam}&${hostFieldName}=${host}&fp=${configJson.Fingerprint}&sni=${host}&${pathFieldName}=${encodeURIComponent(transportPathValue)}${tlsFragmentParam}&encryption=none#${subNameEncoded}`;
}

async function hydrateTgConfig(env: any, configJson: ConfigJson): Promise<void> {
	const initialTgJson: Record<string, any> = { BotToken: null, ChatID: null };
	configJson.TG = { 启用: Boolean(configJson.TG?.启用), ...initialTgJson };
	try {
		const tgTxt = await env.KV.get("tg.json");
		if (!tgTxt) {
			await env.KV.put("tg.json", JSON.stringify(initialTgJson, null, 2));
			return;
		}
		const tgJson = JSON.parse(tgTxt);
		configJson.TG.ChatID = tgJson.ChatID || null;
		configJson.TG.BotToken = tgJson.BotToken ? maskSensitiveValue(tgJson.BotToken) : null;
	} catch (error) {
		console.error(`读取tg.json出错: ${getErrorMessage(error)}`);
	}
}

async function hydrateCfConfig(env: any, configJson: ConfigJson): Promise<void> {
	const initialCfJson: Record<string, any> = { Email: null, GlobalAPIKey: null, AccountID: null, APIToken: null, UsageAPI: null };
	configJson.CF = { ...initialCfJson, Usage: { success: false, pages: 0, workers: 0, total: 0, max: 100000 } };
	try {
		const cfTxt = await env.KV.get("cf.json");
		if (!cfTxt) {
			await env.KV.put("cf.json", JSON.stringify(initialCfJson, null, 2));
			return;
		}
		const cfJson = JSON.parse(cfTxt);
		if (cfJson.UsageAPI) {
			try {
				const response = await fetch(cfJson.UsageAPI);
				configJson.CF.Usage = await response.json();
			} catch (err) {
				console.error(`请求 CF_JSON.UsageAPI 失败: ${getErrorMessage(err)}`);
			}
			return;
		}
		configJson.CF.Email = cfJson.Email || null;
		configJson.CF.GlobalAPIKey = cfJson.GlobalAPIKey ? maskSensitiveValue(cfJson.GlobalAPIKey) : null;
		configJson.CF.AccountID = cfJson.AccountID ? maskSensitiveValue(cfJson.AccountID) : null;
		configJson.CF.APIToken = cfJson.APIToken ? maskSensitiveValue(cfJson.APIToken) : null;
		configJson.CF.UsageAPI = null;
		configJson.CF.Usage = await getCloudflareUsage(cfJson.Email, cfJson.GlobalAPIKey, cfJson.AccountID, cfJson.APIToken);
	} catch (error) {
		console.error(`读取cf.json出错: ${getErrorMessage(error)}`);
	}
}

export function getTransportPathParam(cfg: ConfigJson = {}, nodePath = "/", actAsSubGenerator = false) {
	const resolvedPathValue = actAsSubGenerator ? "/" : cfg.随机路径 ? randomizePath(nodePath) : nodePath;
	if (cfg.传输协议 !== "grpc") return resolvedPathValue;
	return resolvedPathValue.split("?")[0] || "/";
}

async function sendTelegramLogNotification(env: any, logEntry: Record<string, any>, configJson: ConfigJson): Promise<void> {
	try {
		const tgTxt = await env.KV.get("tg.json");
		const tgJson = tgTxt ? JSON.parse(tgTxt) : null;
		if (!tgJson?.BotToken || !tgJson?.ChatID) return;

		const requestTimeStr = new Date(logEntry.TIME).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai" });
		const reqUrl = new URL(logEntry.URL);
		const usageInfo = configJson.CF?.Usage?.success
			? `📊 <b>请求用量：</b>${configJson.CF.Usage.total}/${configJson.CF.Usage.max} <b>${((configJson.CF.Usage.total / configJson.CF.Usage.max) * 100).toFixed(2)}%</b>\n`
			: "";
		const msg =
			`<b>#${configJson.优选订阅生成.SUBNAME} 日志通知</b>\n\n` +
			`📌 <b>类型：</b>#${logEntry.TYPE}\n` +
			`🌐 <b>IP：</b><code>${logEntry.IP}</code>\n` +
			`📍 <b>位置：</b>${logEntry.CC}\n` +
			`🏢 <b>ASN：</b>${logEntry.ASN}\n` +
			`🔗 <b>域名：</b><code>${reqUrl.host}</code>\n` +
			`🔍 <b>路径：</b><code>${reqUrl.pathname + reqUrl.search}</code>\n` +
			`🤖 <b>UA：</b><code>${logEntry.UA}</code>\n` +
			`📅 <b>时间：</b>${requestTimeStr}\n` +
			usageInfo;

		await fetch(
			`https://api.telegram.org/bot${tgJson.BotToken}/sendMessage?chat_id=${tgJson.ChatID}&parse_mode=HTML&text=${encodeURIComponent(msg)}`,
			{
				method: "GET",
				headers: {
					Accept: "text/html,application/xhtml+xml,application/xml;",
					"Accept-Encoding": "gzip, deflate, br",
					"User-Agent": logEntry.UA || "Unknown",
				},
			},
		);
	} catch (error) {
		console.error(`读取tg.json出错: ${getErrorMessage(error)}`);
	}
}

function mergeLogEntry(existingLogs: string | null, logEntry: Record<string, any>): any[] | null {
	if (!existingLogs) return [logEntry];
	try {
		const parsed = JSON.parse(existingLogs);
		if (!Array.isArray(parsed)) return [logEntry];
		if (logEntry.TYPE !== "Get_SUB") {
			const dedupThreshold = logEntry.TIME - LOG_DEDUP_WINDOW_MS;
			const isDuplicate = parsed.some(
				(item) =>
					item.TYPE !== "Get_SUB" &&
					item.IP === logEntry.IP &&
					item.URL === logEntry.URL &&
					item.UA === logEntry.UA &&
					item.TIME >= dedupThreshold,
			);
			if (isDuplicate) return null;
		}
		parsed.push(logEntry);
		return parsed;
	} catch {
		return [logEntry];
	}
}

export async function recordRequestLog(
	env: any,
	request: any,
	clientIp: string,
	requestActionType = "Get_SUB",
	configJson: ConfigJson,
	shouldWriteKvLog = true,
) {
	try {
		const userAgent = request.headers.get("User-Agent") || "Unknown";
		const logEntry = {
			TYPE: requestActionType,
			IP: clientIp,
			ASN: `AS${request.cf?.asn || "0"} ${request.cf?.asOrganization || "Unknown"}`,
			CC: `${request.cf?.country || "N/A"} ${request.cf?.city || "N/A"}`,
			URL: request.url,
			UA: userAgent,
			TIME: Date.now(),
		};

		if (configJson?.TG?.启用) {
			await sendTelegramLogNotification(env, logEntry, configJson);
		}

		const writeKvLog = isTruthyEnv(env.OFF_LOG) ? false : shouldWriteKvLog;
		if (!writeKvLog) return;

		const existingLogs = await env.KV.get("log.json");
		const nextEntries = mergeLogEntry(existingLogs, logEntry);
		if (!nextEntries) return;

		const payload = serializeLogsWithinLimit(nextEntries, LOG_KV_SIZE_LIMIT_BYTES);
		await env.KV.put("log.json", payload);
	} catch (error) {
		console.error(`日志记录失败: ${getErrorMessage(error)}`);
	}
}

export async function loadConfigJson(
	env: any,
	hostname: string,
	userID: string,
	UA = "Mozilla/5.0",
	resetConfig = false,
	socks5Whitelist: readonly string[] = runtimeState.socks5Whitelist,
): Promise<ConfigJson> {
	const proxyIpKey = SIGNATURE_TOKENS[0];
	const defaultXmux = {
		maxConnections: 4,
		maxConcurrency: 0,
		cMaxReuseTimes: 0,
		hMaxRequestTimes: 0,
		hMaxReusableSecs: 3600,
		hKeepAlivePeriod: 0,
	};
	const host = hostname;
	const initStartTime = performance.now();
	const subToken = await doubleMd5(hostname + userID);

	const defaultConfigJson: ConfigJson = {
		TIME: new Date().toISOString(),
		HOST: host,
		HOSTS: [hostname],
		UUID: userID,
		PATH: "/",
		ALPN: "",
		协议类型: "v" + "le" + "ss",
		传输协议: "ws",
		gRPC模式: "gun",
		gRPCUserAgent: UA,
		跳过证书验证: false,
		启用0RTT: false,
		TLS分片: null,
		随机路径: false,
		ECH: false,
		ECHConfig: {
			DNS: DEFAULT_ALI_DOH,
			SNI: DEFAULT_ECH_SNI,
		},
		连接复用: {
			启用: false,
			xmux: defaultXmux,
		},
		SS: {
			加密方式: "aes-128-gcm",
			TLS: true,
		},
		Fingerprint: "chrome",
		优选订阅生成: {
			local: true,
			本地IP库: {
				随机IP: true,
				随机数量: 16,
				指定端口: -1,
			},
			SUB: null,
			SUBNAME: "edge" + "tunnel",
			SUBUpdateTime: 3,
			TOKEN: subToken,
		},
		订阅转换配置: {
			SUBAPI: `https://SUBAPI.${SIGNATURE_TOKENS[1]}ssss.net`,
			SUBCONFIG: `https://raw.githubusercontent.com/${SIGNATURE_TOKENS[1]}/ACL4SSR/refs/heads/main/Clash/config/ACL4SSR_Online_Mini_MultiMode_CF.ini`,
			SUBEMOJI: false,
			SUBLIST: false,
			UDP: false,
			XUDP: false,
			TLS13: false,
			APPEND_TYPE: false,
			SORT: false,
			EXPAND: true,
		},
		反代: {
			[proxyIpKey]: "auto",
			SOCKS5: {
				启用: null,
				全局: false,
				账号: "",
				白名单: [...socks5Whitelist],
			},
			路径模板: createDefaultPathTemplates(),
		},
		TG: {
			启用: false,
			BotToken: null,
			ChatID: null,
		},
		CF: {
			Email: null,
			GlobalAPIKey: null,
			AccountID: null,
			APIToken: null,
			UsageAPI: null,
			Usage: {
				success: false,
				pages: 0,
				workers: 0,
				total: 0,
				max: 100000,
			},
		},
	};

	let configJson: ConfigJson;
	try {
		const rawConfigText = await env.KV.get("config.json");
		if (!rawConfigText || resetConfig === true) {
			await env.KV.put("config.json", JSON.stringify(defaultConfigJson, null, 2));
			configJson = defaultConfigJson;
		} else {
			configJson = JSON.parse(rawConfigText);
		}
	} catch (error) {
		console.error(`读取configJson出错: ${getErrorMessage(error)}`);
		configJson = defaultConfigJson;
	}

	if (!configJson.连接复用) configJson.连接复用 = { 启用: false, xmux: defaultXmux };
	if (!configJson.订阅转换配置) configJson.订阅转换配置 = { ...defaultConfigJson.订阅转换配置 };
	if (!configJson.订阅转换配置.SUBLIST) configJson.订阅转换配置.SUBLIST = false;
	if (!configJson.订阅转换配置.UDP) configJson.订阅转换配置.UDP = false;
	if (!configJson.订阅转换配置.XUDP) configJson.订阅转换配置.XUDP = false;
	if (!configJson.订阅转换配置.TLS13) configJson.订阅转换配置.TLS13 = false;
	if (!configJson.订阅转换配置.APPEND_TYPE) configJson.订阅转换配置.APPEND_TYPE = false;
	if (!configJson.订阅转换配置.SORT) configJson.订阅转换配置.SORT = false;
	if (typeof configJson.订阅转换配置.EXPAND !== "boolean") configJson.订阅转换配置.EXPAND = true;
	if (!configJson.gRPCUserAgent) configJson.gRPCUserAgent = UA;

	configJson.HOST = host;
	if (!configJson.HOSTS) configJson.HOSTS = [hostname];
	if (env.HOST) {
		configJson.HOSTS = normalizeToArray(env.HOST).map(
			(h) => h.toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0],
		);
	}
	configJson.UUID = userID;
	if (!configJson.随机路径) configJson.随机路径 = false;
	if (!configJson.启用0RTT) configJson.启用0RTT = false;

	if (env.PATH) configJson.PATH = env.PATH.startsWith("/") ? env.PATH : "/" + env.PATH;
	else if (!configJson.PATH) configJson.PATH = "/";
	if (!configJson.ALPN) configJson.ALPN = "";

	if (!configJson.gRPC模式) configJson.gRPC模式 = "gun";
	if (!configJson.SS) configJson.SS = { 加密方式: "aes-128-gcm", TLS: false };

	const defaultTemplates = createDefaultPathTemplates();
	if (!configJson.反代) configJson.反代 = defaultConfigJson.反代;
	if (!configJson.反代.路径模板?.[proxyIpKey]) {
		configJson.反代.路径模板 = defaultTemplates;
	} else {
		if (!configJson.反代.路径模板.HTTPS) configJson.反代.路径模板.HTTPS = defaultTemplates.HTTPS;
		if (!configJson.反代.路径模板.TURN) configJson.反代.路径模板.TURN = defaultTemplates.TURN;
		if (!configJson.反代.路径模板.SSTP) configJson.反代.路径模板.SSTP = defaultTemplates.SSTP;
	}

	const proxySettings = configJson.反代.路径模板[configJson.反代.SOCKS5.启用?.toUpperCase()];
	let pathProxyParam = "";
	if (proxySettings && configJson.反代.SOCKS5.账号) {
		pathProxyParam = (configJson.反代.SOCKS5.全局 ? proxySettings.全局 : proxySettings.标准).replace(
			PATH_PLACEHOLDER_TOKEN,
			configJson.反代.SOCKS5.账号,
		);
	} else if (configJson.反代[proxyIpKey] !== "auto") {
		pathProxyParam = configJson.反代.路径模板[proxyIpKey].replace(PATH_PLACEHOLDER_TOKEN, configJson.反代[proxyIpKey]);
	}

	let proxyQueryParam = "";
	if (pathProxyParam.includes("?")) {
		const [proxyPathPart, proxyQueryString] = pathProxyParam.split("?");
		pathProxyParam = proxyPathPart;
		proxyQueryParam = proxyQueryString;
	}

	configJson.PATH = configJson.PATH.replace(pathProxyParam, "").replace("//", "/");
	const normalizedPath =
		configJson.PATH === "/" ? "" : configJson.PATH.replace(/\/+(?=\?|$)/, "").replace(/\/+$/, "");
	const [pathSegment, ...queryItems] = normalizedPath.split("?");
	const queryPart = queryItems.length ? "?" + queryItems.join("?") : "";
	const finalQueryString = proxyQueryParam
		? queryPart
			? queryPart + "&" + proxyQueryParam
			: "?" + proxyQueryParam
		: queryPart;
	configJson.完整节点路径 =
		(pathSegment || "/") +
		(pathSegment && pathProxyParam ? "/" : "") +
		pathProxyParam +
		finalQueryString +
		(configJson.启用0RTT ? (finalQueryString ? "&" : "?") + "ed=2560" : "");

	if (!configJson.TLS分片 && configJson.TLS分片 !== null) configJson.TLS分片 = null;
	if (!configJson.Fingerprint) configJson.Fingerprint = "chrome";
	if (!configJson.ECH) configJson.ECH = false;
	if (!configJson.ECHConfig) configJson.ECHConfig = { DNS: DEFAULT_ALI_DOH, SNI: DEFAULT_ECH_SNI };

	const tlsFragmentParam = buildTlsFragmentParam(configJson.TLS分片);
	const echLinkParam = buildEchLinkParam(configJson.ECH, configJson.ECHConfig);
	const transportConfig = getTransportConfig(configJson);
	const transportPathValue = getTransportPathParam(configJson, configJson.完整节点路径);
	configJson.LINK = buildNodeLink(configJson, host, userID, transportConfig, transportPathValue, echLinkParam, tlsFragmentParam);
	configJson.优选订阅生成.TOKEN = subToken;

	// 并发读取 tg.json 与 cf.json，减少串行 KV 往返耗时
	await Promise.all([hydrateTgConfig(env, configJson), hydrateCfConfig(env, configJson)]);

	configJson.加载时间 = (performance.now() - initStartTime).toFixed(2) + "ms";
	return configJson;
}
