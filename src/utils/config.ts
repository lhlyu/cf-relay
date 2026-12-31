import { getDevicePaddingHeaders } from "../protocols/xhttp.ts";
import { runtimeState, SIGNATURE_TOKENS } from "../state.ts";
import { doubleMd5, getCloudflareUsage, maskSensitiveValue, normalizeToArray, randomizePath } from "./common.ts";

export function getTransportConfig(cfg: any = {}) {
	const isGrpcTransport = cfg.传输协议 === 'grpc';
	const [deviceHeaderName, deviceHeaderKey] = getDevicePaddingHeaders(cfg.UUID);
	const xhttpExtraConfig: any = {
		"xPaddingObfsMode": true,
		"xPaddingMethod": "tokenish",
		"xPaddingPlacement": "queryInHeader",
		"xPaddingHeader": deviceHeaderName,
		"xPaddingKey": deviceHeaderKey
	};
	if (cfg.连接复用.启用 === true) xhttpExtraConfig.xmux = cfg.连接复用.xmux;
	return {
		type: isGrpcTransport ? (cfg.gRPC模式 === 'multi' ? 'grpc&mode=multi' : 'grpc&mode=gun') : (cfg.传输协议 === 'xhttp' ? `xhttp&mode=stream-one&extra=${encodeURIComponent(JSON.stringify(xhttpExtraConfig))}` : 'ws'),
		pathFieldName: isGrpcTransport ? 'serviceName' : 'path',
		hostFieldName: isGrpcTransport ? 'authority' : 'host'
	};
}

export function getTransportPathParam(cfg: any = {}, nodePath = '/', actAsSubGenerator = false) {
	const resolvedPathValue = actAsSubGenerator ? '/' : (cfg.随机路径 ? randomizePath(nodePath) : nodePath);
	if (cfg.传输协议 !== 'grpc') return resolvedPathValue;
	return resolvedPathValue.split('?')[0] || '/';
}

export async function recordRequestLog(env: any, request: any, clientIp: any, requestActionType = "Get_SUB", configJson: any, shouldWriteKvLog = true) {
	try {
		const currentTimeStr = new Date();
		const logEntry = { TYPE: requestActionType, IP: clientIp, ASN: `AS${request.cf?.asn || '0'} ${request.cf?.asOrganization || 'Unknown'}`, CC: `${request.cf?.country || 'N/A'} ${request.cf?.city || 'N/A'}`, URL: request.url, UA: request.headers.get('User-Agent') || 'Unknown', TIME: currentTimeStr.getTime() };
		if (configJson.TG.启用) {
			try {
				const TG_TXT = await env.KV.get('tg.json');
				const TG_JSON = JSON.parse(TG_TXT);
				if (TG_JSON?.BotToken && TG_JSON?.ChatID) {
					const requestTimeStr = new Date(logEntry.TIME).toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai' });
					const reqUrl = new URL(logEntry.URL);
					const msg = `<b>#${configJson.优选订阅生成.SUBNAME} 日志通知</b>\n\n` +
						`📌 <b>类型：</b>#${logEntry.TYPE}\n` +
						`🌐 <b>IP：</b><code>${logEntry.IP}</code>\n` +
						`📍 <b>位置：</b>${logEntry.CC}\n` +
						`🏢 <b>ASN：</b>${logEntry.ASN}\n` +
						`🔗 <b>域名：</b><code>${reqUrl.host}</code>\n` +
						`🔍 <b>路径：</b><code>${reqUrl.pathname + reqUrl.search}</code>\n` +
						`🤖 <b>UA：</b><code>${logEntry.UA}</code>\n` +
						`📅 <b>时间：</b>${requestTimeStr}\n` +
						`${configJson.CF.Usage.success ? `📊 <b>请求用量：</b>${configJson.CF.Usage.total}/${configJson.CF.Usage.max} <b>${((configJson.CF.Usage.total / configJson.CF.Usage.max) * 100).toFixed(2)}%</b>\n` : ''}`;
					await fetch(`https://api.telegram.org/bot${TG_JSON.BotToken}/sendMessage?chat_id=${TG_JSON.ChatID}&parse_mode=HTML&text=${encodeURIComponent(msg)}`, {
						method: 'GET',
						headers: {
							'Accept': 'text/html,application/xhtml+xml,application/xml;',
							'Accept-Encoding': 'gzip, deflate, br',
							'User-Agent': logEntry.UA || 'Unknown',
						}
					});
				}
			} catch (error) { console.error(`读取tg.json出错: ${error.message}`) }
		}
		shouldWriteKvLog = ['1', 'true'].includes(env.OFF_LOG) ? false : shouldWriteKvLog;
		if (!shouldWriteKvLog) return;
		let logEntries = [];
		const existingLogs = await env.KV.get('log.json'), kvSizeLimit = 4;//MB
		if (existingLogs) {
			try {
				logEntries = JSON.parse(existingLogs);
				if (!Array.isArray(logEntries)) { logEntries = [logEntry] }
				else if (requestActionType !== "Get_SUB") {
					const thirtyMinutesAgoMs = currentTimeStr.getTime() - 30 * 60 * 1000;
					if (logEntries.some(log => log.TYPE !== "Get_SUB" && log.IP === clientIp && log.URL === request.url && log.UA === (request.headers.get('User-Agent') || 'Unknown') && log.TIME >= thirtyMinutesAgoMs)) return;
					logEntries.push(logEntry);
					while (JSON.stringify(logEntries, null, 2).length > kvSizeLimit * 1024 * 1024 && logEntries.length > 0) logEntries.shift();
				} else {
					logEntries.push(logEntry);
					while (JSON.stringify(logEntries, null, 2).length > kvSizeLimit * 1024 * 1024 && logEntries.length > 0) logEntries.shift();
				}
			} catch (e) { logEntries = [logEntry] }
		} else { logEntries = [logEntry] }
		await env.KV.put('log.json', JSON.stringify(logEntries, null, 2));
	} catch (error) { console.error(`日志记录失败: ${error.message}`) }
}

export async function loadConfigJson(env: any, hostname: any, userID: any, UA = "Mozilla/5.0", resetConfig = false) {
	const _p = SIGNATURE_TOKENS[0];
	const defaultXmux = {
		maxConnections: 4,
		maxConcurrency: 0,
		cMaxReuseTimes: 0,
		hMaxRequestTimes: 0,
		hMaxReusableSecs: 3600,
		hKeepAlivePeriod: 0
	}
	const host = hostname, Ali_DoH = "https://dns.alidns.com/dns-query", ECH_SNI = "cloudflare-ech.com", placeholderToken = '{{IP:PORT}}', initStartTime = performance.now(), defaultConfigJson: Record<string, any> = {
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
			DNS: Ali_DoH,
			SNI: ECH_SNI,
		},
		连接复用: {
			启用: false,
			xmux: defaultXmux
		},
		SS: {
			加密方式: "aes-128-gcm",
			TLS: true,
		},
		Fingerprint: "chrome",
		优选订阅生成: {
			local: true, // true: 基于本地的优选地址  false: 优选订阅生成器
			本地IP库: {
				随机IP: true, // 当 随机IP 为true时生效，启用随机IP的数量，否则使用KV内的ADD.txt
				随机数量: 16,
				指定端口: -1,
			},
			SUB: null,
			SUBNAME: "edge" + "tunnel",
			SUBUpdateTime: 3, // 订阅更新时间（小时）
			TOKEN: await doubleMd5(hostname + userID),
		},
		订阅转换配置: {
			SUBAPI: `https://SUBAPI.${SIGNATURE_TOKENS[1]}ssss.net`,
			SUBCONFIG: `https://raw.githubusercontent.com/${SIGNATURE_TOKENS[1]}/ACL4SSR/refs/heads/main/Clash/config/ACL4SSR_Online_Mini_MultiMode_CF.ini`,
			SUBEMOJI: false,
			SUBLIST: false, //仅输出节点信息
			UDP: false, // 启用 UDP
			XUDP: false, // 启用 XUDP
			TLS13: false, // 启用 TLS 1.3
			APPEND_TYPE: false, // 插入节点类型
			SORT: false, // 基础节点排序
			EXPAND: true, // 展开规则全文
		},
		反代: {
			[_p]: "auto",
			SOCKS5: {
				启用: null,
				全局: false,
				账号: '',
				白名单: runtimeState.socks5Whitelist,
			},
			路径模板: {
				[_p]: "proxyip=" + placeholderToken,
				SOCKS5: {
					全局: "socks5://" + placeholderToken,
					标准: "socks5=" + placeholderToken
				},
				HTTP: {
					全局: "http://" + placeholderToken,
					标准: "http=" + placeholderToken
				},
				HTTPS: {
					全局: "https://" + placeholderToken,
					标准: "https=" + placeholderToken
				},
				TURN: {
					全局: "turn://" + placeholderToken,
					标准: "turn=" + placeholderToken
				},
				SSTP: {
					全局: "sstp://" + placeholderToken,
					标准: "sstp=" + placeholderToken
				},
			},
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
		}
	};

	try {
		let configJSON = await env.KV.get('config.json');
		if (!configJSON || resetConfig == true) {
			await env.KV.put('config.json', JSON.stringify(defaultConfigJson, null, 2));
			runtimeState.configJson = defaultConfigJson;
		} else {
			runtimeState.configJson = JSON.parse(configJSON);
		}
	} catch (error) {
		console.error(`读取configJson出错: ${error.message}`);
		runtimeState.configJson = defaultConfigJson;
	}

	if (!runtimeState.configJson.连接复用) runtimeState.configJson.连接复用 = { 启用: false, xmux: defaultXmux };
	if (!runtimeState.configJson.订阅转换配置.SUBLIST) runtimeState.configJson.订阅转换配置.SUBLIST = false;
	if (!runtimeState.configJson.订阅转换配置.UDP) runtimeState.configJson.订阅转换配置.UDP = false;
	if (!runtimeState.configJson.订阅转换配置.XUDP) runtimeState.configJson.订阅转换配置.XUDP = false;
	if (!runtimeState.configJson.订阅转换配置.TLS13) runtimeState.configJson.订阅转换配置.TLS13 = false;
	if (!runtimeState.configJson.订阅转换配置.APPEND_TYPE) runtimeState.configJson.订阅转换配置.APPEND_TYPE = false;
	if (!runtimeState.configJson.订阅转换配置.SORT) runtimeState.configJson.订阅转换配置.SORT = false;
	if (typeof runtimeState.configJson.订阅转换配置.EXPAND !== 'boolean') runtimeState.configJson.订阅转换配置.EXPAND = true;
	if (!runtimeState.configJson.gRPCUserAgent) runtimeState.configJson.gRPCUserAgent = UA;
	runtimeState.configJson.HOST = host;
	if (!runtimeState.configJson.HOSTS) runtimeState.configJson.HOSTS = [hostname];
	if (env.HOST) runtimeState.configJson.HOSTS = (await normalizeToArray(env.HOST)).map((h: any) => h.toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0]);
	runtimeState.configJson.UUID = userID;
	if (!runtimeState.configJson.随机路径) runtimeState.configJson.随机路径 = false;
	if (!runtimeState.configJson.启用0RTT) runtimeState.configJson.启用0RTT = false;

	if (env.PATH) runtimeState.configJson.PATH = env.PATH.startsWith('/') ? env.PATH : '/' + env.PATH;
	else if (!runtimeState.configJson.PATH) runtimeState.configJson.PATH = '/';
	if (!runtimeState.configJson.ALPN) runtimeState.configJson.ALPN = "";

	if (!runtimeState.configJson.gRPC模式) runtimeState.configJson.gRPC模式 = 'gun';
	if (!runtimeState.configJson.SS) runtimeState.configJson.SS = { 加密方式: "aes-128-gcm", TLS: false };

	if (!runtimeState.configJson.反代.路径模板?.[_p]) {
		runtimeState.configJson.反代.路径模板 = {
			[_p]: "proxyip=" + placeholderToken,
			SOCKS5: {
				全局: "socks5://" + placeholderToken,
				标准: "socks5=" + placeholderToken
			},
			HTTP: {
				全局: "http://" + placeholderToken,
				标准: "http=" + placeholderToken
			},
			HTTPS: {
				全局: "https://" + placeholderToken,
				标准: "https=" + placeholderToken
			},
			TURN: {
				全局: "turn://" + placeholderToken,
				标准: "turn=" + placeholderToken
			},
			SSTP: {
				全局: "sstp://" + placeholderToken,
				标准: "sstp=" + placeholderToken
			},
		};
	}
	if (!runtimeState.configJson.反代.路径模板.HTTPS) runtimeState.configJson.反代.路径模板.HTTPS = { 全局: "https://" + placeholderToken, 标准: "https=" + placeholderToken };
	if (!runtimeState.configJson.反代.路径模板.TURN) runtimeState.configJson.反代.路径模板.TURN = { 全局: "turn://" + placeholderToken, 标准: "turn=" + placeholderToken };
	if (!runtimeState.configJson.反代.路径模板.SSTP) runtimeState.configJson.反代.路径模板.SSTP = { 全局: "sstp://" + placeholderToken, 标准: "sstp=" + placeholderToken };

	const proxySettings = runtimeState.configJson.反代.路径模板[runtimeState.configJson.反代.SOCKS5.启用?.toUpperCase()];

	let pathProxyParam = '';
	if (proxySettings && runtimeState.configJson.反代.SOCKS5.账号) pathProxyParam = (runtimeState.configJson.反代.SOCKS5.全局 ? proxySettings.全局 : proxySettings.标准).replace(placeholderToken, runtimeState.configJson.反代.SOCKS5.账号);
	else if (runtimeState.configJson.反代[_p] !== 'auto') pathProxyParam = runtimeState.configJson.反代.路径模板[_p].replace(placeholderToken, runtimeState.configJson.反代[_p]);

	let proxyQueryParam = '';
	if (pathProxyParam.includes('?')) {
		const [proxyPathPart, proxyQueryString] = pathProxyParam.split('?');
		pathProxyParam = proxyPathPart;
		proxyQueryParam = proxyQueryString;
	}

	runtimeState.configJson.PATH = runtimeState.configJson.PATH.replace(pathProxyParam, '').replace('//', '/');
	const normalizedPath = runtimeState.configJson.PATH === '/' ? '' : runtimeState.configJson.PATH.replace(/\/+(?=\?|$)/, '').replace(/\/+$/, '');
	const [pathSegment, ...queryItems] = normalizedPath.split('?');
	const queryPart = queryItems.length ? '?' + queryItems.join('?') : '';
	const finalQueryString = proxyQueryParam ? (queryPart ? queryPart + '&' + proxyQueryParam : '?' + proxyQueryParam) : queryPart;
	runtimeState.configJson.完整节点路径 = (pathSegment || '/') + (pathSegment && pathProxyParam ? '/' : '') + pathProxyParam + finalQueryString + (runtimeState.configJson.启用0RTT ? (finalQueryString ? '&' : '?') + 'ed=2560' : '');

	if (!runtimeState.configJson.TLS分片 && runtimeState.configJson.TLS分片 !== null) runtimeState.configJson.TLS分片 = null;
	const tlsFragmentParam = runtimeState.configJson.TLS分片 == 'Shadowrocket' ? `&fragment=${encodeURIComponent('1,40-60,30-50,tlshello')}` : runtimeState.configJson.TLS分片 == 'Happ' ? `&fragment=${encodeURIComponent('3,1,tlshello')}` : '';
	if (!runtimeState.configJson.Fingerprint) runtimeState.configJson.Fingerprint = "chrome";
	if (!runtimeState.configJson.ECH) runtimeState.configJson.ECH = false;
	if (!runtimeState.configJson.ECHConfig) runtimeState.configJson.ECHConfig = { DNS: Ali_DoH, SNI: ECH_SNI };
	const echLinkParam = runtimeState.configJson.ECH ? `&ech=${encodeURIComponent((runtimeState.configJson.ECHConfig.SNI ? runtimeState.configJson.ECHConfig.SNI + '+' : '') + runtimeState.configJson.ECHConfig.DNS)}` : '';
	const { type: transportType, pathFieldName, hostFieldName } = getTransportConfig(runtimeState.configJson);
	const transportPathValue = getTransportPathParam(runtimeState.configJson, runtimeState.configJson.完整节点路径);
	runtimeState.configJson.LINK = runtimeState.configJson.协议类型 === 'ss'
		? `${runtimeState.configJson.协议类型}://${btoa(runtimeState.configJson.SS.加密方式 + ':' + userID)}@${host}:${runtimeState.configJson.SS.TLS ? '443' : '80'}?${'plu' + 'gin='}${'v' + '2'}${encodeURIComponent(`${'ray' + '-plugin'};mode=websocket;host=${host};path=${((runtimeState.configJson.完整节点路径.includes('?') ? runtimeState.configJson.完整节点路径.replace('?', '?enc=' + runtimeState.configJson.SS.加密方式 + '&') : (runtimeState.configJson.完整节点路径 + '?enc=' + runtimeState.configJson.SS.加密方式)) + (runtimeState.configJson.SS.TLS ? ';tls' : ''))};mux=0`) + echLinkParam}#${encodeURIComponent(runtimeState.configJson.优选订阅生成.SUBNAME)}`
		: `${runtimeState.configJson.协议类型}://${userID}@${host}:443?security=tls&type=${transportType + echLinkParam}&${hostFieldName}=${host}&fp=${runtimeState.configJson.Fingerprint}&sni=${host}&${pathFieldName}=${encodeURIComponent(transportPathValue) + tlsFragmentParam}&encryption=none#${encodeURIComponent(runtimeState.configJson.优选订阅生成.SUBNAME)}`;
	runtimeState.configJson.优选订阅生成.TOKEN = await doubleMd5(hostname + userID);

	const initialTgJson: Record<string, any> = { BotToken: null, ChatID: null };
	runtimeState.configJson.TG = { 启用: runtimeState.configJson.TG.启用 ? runtimeState.configJson.TG.启用 : false, ...initialTgJson };
	try {
		const TG_TXT = await env.KV.get('tg.json');
		if (!TG_TXT) {
			await env.KV.put('tg.json', JSON.stringify(initialTgJson, null, 2));
		} else {
			const TG_JSON = JSON.parse(TG_TXT);
			runtimeState.configJson.TG.ChatID = TG_JSON.ChatID ? TG_JSON.ChatID : null;
			runtimeState.configJson.TG.BotToken = TG_JSON.BotToken ? maskSensitiveValue(TG_JSON.BotToken) : null;
		}
	} catch (error) {
		console.error(`读取tg.json出错: ${error.message}`);
	}

	const initialCfJson: Record<string, any> = { Email: null, GlobalAPIKey: null, AccountID: null, APIToken: null, UsageAPI: null };
	runtimeState.configJson.CF = { ...initialCfJson, Usage: { success: false, pages: 0, workers: 0, total: 0, max: 100000 } };
	try {
		const CF_TXT = await env.KV.get('cf.json');
		if (!CF_TXT) {
			await env.KV.put('cf.json', JSON.stringify(initialCfJson, null, 2));
		} else {
			const CF_JSON = JSON.parse(CF_TXT);
			if (CF_JSON.UsageAPI) {
				try {
					const response = await fetch(CF_JSON.UsageAPI);
					const Usage = await response.json();
					runtimeState.configJson.CF.Usage = Usage;
				} catch (err) {
					console.error(`请求 CF_JSON.UsageAPI 失败: ${err.message}`);
				}
			} else {
				runtimeState.configJson.CF.Email = CF_JSON.Email ? CF_JSON.Email : null;
				runtimeState.configJson.CF.GlobalAPIKey = CF_JSON.GlobalAPIKey ? maskSensitiveValue(CF_JSON.GlobalAPIKey) : null;
				runtimeState.configJson.CF.AccountID = CF_JSON.AccountID ? maskSensitiveValue(CF_JSON.AccountID) : null;
				runtimeState.configJson.CF.APIToken = CF_JSON.APIToken ? maskSensitiveValue(CF_JSON.APIToken) : null;
				runtimeState.configJson.CF.UsageAPI = null;
				const Usage = await getCloudflareUsage(CF_JSON.Email, CF_JSON.GlobalAPIKey, CF_JSON.AccountID, CF_JSON.APIToken);
				runtimeState.configJson.CF.Usage = Usage;
			}
		}
	} catch (error) {
		console.error(`读取cf.json出错: ${error.message}`);
	}

	runtimeState.configJson.加载时间 = (performance.now() - initStartTime).toFixed(2) + 'ms';
	return runtimeState.configJson;
}
