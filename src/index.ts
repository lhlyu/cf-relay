import type { Env } from "./types.ts";
import { handleGrpcRequest } from "./protocols/grpc.ts";
import { concatByteArrays } from "./protocols/parsers.ts";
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
import { httpConnect, httpsConnect, socks5Connect, createRequestTcpConnector, resolveProxyContext, parseSocks5Account, getDefaultProxyPort } from "./upstream/connector.ts";
import { sstpConnect } from "./upstream/sstp.ts";
import { TlsClient, isIPHostname } from "./upstream/tls-client.ts";
import { turnConnect } from "./upstream/turn.ts";
import { doubleMd5, base64SecretEncode, getCloudflareUsage, log, normalizeToArray, replaceWildcardChars, randomizePath } from "./utils/common.ts";
import { getTransportConfig, getTransportPathParam, recordRequestLog, loadConfigJson } from "./utils/config.ts";
import { renderNginxPage } from "./utils/pages.ts";
import { patchClashSubscription, patchSingboxSubscription, patchSurgeSubscription, generateRandomIps, fetchSubGeneratorData, detectCarrier, fetchOptimizedIpApis } from "./utils/subscription.ts";

export default {
	async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		let reqUrlText = request.url.replace(/%5[Cc]/g, '').replace(/\\/g, '');
		const reqUrlHashIdx = reqUrlText.indexOf('#');
		const reqUrlMainPart = reqUrlHashIdx === -1 ? reqUrlText : reqUrlText.slice(0, reqUrlHashIdx);
		if (!reqUrlMainPart.includes('?') && /%3f/i.test(reqUrlMainPart)) {
			const reqUrlHashPart = reqUrlHashIdx === -1 ? '' : reqUrlText.slice(reqUrlHashIdx);
			reqUrlText = reqUrlMainPart.replace(/%3f/i, '?') + reqUrlHashPart;
		}
		const url = new URL(reqUrlText);
		const UA = request.headers.get('User-Agent') || 'null';
		const upgradeHeader = (request.headers.get('Upgrade') || '').toLowerCase(), contentType = (request.headers.get('content-type') || '').toLowerCase();
		const adminPassword = env.ADMIN || env.admin || env.PASSWORD || env.password || env.pswd || env.TOKEN || env.KEY || env.UUID || env.uuid;
		const secretKey = env.KEY || '勿动此默认密钥，有需求请自行通过添加变量KEY进行修改';
		const userIDMD5 = await doubleMd5(adminPassword + secretKey);
		const uuidRegex = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$/;
		const envUUID = env.UUID || env.uuid;
		const userID = (envUUID && uuidRegex.test(envUUID)) ? envUUID.toLowerCase() : [userIDMD5.slice(0, 8), userIDMD5.slice(8, 12), '4' + userIDMD5.slice(13, 16), '8' + userIDMD5.slice(17, 20), userIDMD5.slice(20)].join('-');
		const hosts = env.HOST ? (await normalizeToArray(env.HOST)).map((h: any) => h.toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0]) : [url.hostname];
		const host = hosts[0];
		const requestPath = url.pathname.slice(1).toLowerCase();
		runtimeState.debugLogging = ['1', 'true'].includes(String(env.DEBUG ?? ''));
		runtimeState.preloadRaceDial = ['1', 'true'].includes(String(env.PRELOAD_RACE_DIAL ?? ''));
		runtimeState.proxyConcurrentDialCount = Math.max(1, Number(env.PROXY_CONCURRENT_DIAL) || DEFAULT_PROXY_CONCURRENT_DIAL);
		runtimeState.tcpConcurrentDialCount = Math.max(1, Number(env.TCP_CONCURRENT_DIAL) || DEFAULT_TCP_CONCURRENT_DIAL);
		if (!env.TCP_CONCURRENT_DIAL && runtimeState.tcpConcurrentDialCount !== 1 && detectCarrier(request) === 'cmcc') runtimeState.tcpConcurrentDialCount = 1;
		let defaultProxyIp = (`${request.cf?.colo || 'HKG'}.${SIGNATURE_TOKENS[0]}.${SIGNATURE_TOKENS[1]}SsSs.nEt`).toLowerCase(), defaultProxyFallback = true;
		if (env.PROXYIP) {
			const proxyIPs = await normalizeToArray(env.PROXYIP);
			defaultProxyIp = proxyIPs[Math.floor(Math.random() * proxyIPs.length)];
			defaultProxyFallback = false;
		};
		const clientIp = request.headers.get('CF-Connecting-IP') || request.headers.get('True-Client-IP') || request.headers.get('X-Real-IP') || request.headers.get('X-Forwarded-For') || request.headers.get('Fly-Client-IP') || request.headers.get('X-Appengine-Remote-Addr') || request.headers.get('X-Cluster-Client-IP') || '未知IP';
		const [deviceHeaderName, deviceHeaderKey] = getDevicePaddingHeaders(userID);
		if (runtimeState.cachedSocks5Whitelist === null) {
			if (env.GO2SOCKS5) runtimeState.socks5Whitelist = [...new Set(runtimeState.socks5Whitelist.concat(await normalizeToArray(env.GO2SOCKS5)))];
			runtimeState.cachedSocks5Whitelist = runtimeState.socks5Whitelist;
		} else runtimeState.socks5Whitelist = runtimeState.cachedSocks5Whitelist;

		if (requestPath === 'api/v1/session' || requestPath === 'api/v1/ws' ||
			(url.pathname === '/' && url.searchParams.has('bridge') && (request.method === 'GET' || request.method === 'HEAD'))) {
			const SECRET = 'dd' + userID.replace(/-/g, ''), BOOT = await doubleMd5(userID + url.hostname + secretKey);
			return handleTgProxyRequest(request, SECRET, BOOT);
		} else if (requestPath === 'version') {// 版本信息接口
			const reqUuid = (url.searchParams.get('uuid') || '').toLowerCase();
			if (uuidRegex.test(reqUuid)) {
				const targetUuid = String(userID).toLowerCase();
				let reqPrefixSum = 0, targetPrefixSum = 0;
				for (let i = 0; i < 8; i++) {
					const requestCode = reqUuid.charCodeAt(i);
					reqPrefixSum += requestCode <= 57 ? requestCode - 48 : requestCode - 87;
					const targetCode = targetUuid.charCodeAt(i);
					targetPrefixSum += targetCode <= 57 ? targetCode - 48 : targetCode - 87;
				}
				if (reqPrefixSum === targetPrefixSum && reqUuid.slice(-12) === targetUuid.slice(-12)) return new Response(JSON.stringify({ Version: EDT_VERSION_CODE }), { status: 200, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
			}
		} else if (adminPassword && upgradeHeader === 'websocket') {// WebSocket代理
			const proxyCtx = await resolveProxyContext(url, userID, defaultProxyIp, defaultProxyFallback);
			log(`[WebSocket] 命中请求: ${url.pathname}${url.search}`);
			return await handleWebSocketRequest(request, userID, url, proxyCtx);
		} else if (adminPassword && !requestPath.startsWith('admin/') && requestPath !== 'login' && request.method === 'POST') {// gRPC/埃克斯HTTP代理
			const proxyCtx = await resolveProxyContext(url, userID, defaultProxyIp, defaultProxyFallback);
			const matchedXhttpFeature = !!request.headers.get(deviceHeaderName) || !!url.searchParams.get(deviceHeaderKey);
			if (!matchedXhttpFeature && contentType.startsWith('application/grpc')) {
				log(`[gRPC] 命中请求: ${url.pathname}${url.search}`);
				return await handleGrpcRequest(request, userID, proxyCtx);
			}
			log(`[埃克斯HTTP] 命中请求: ${url.pathname}${url.search}`);
			return await handleXhttpRequest(request, userID, proxyCtx);
		} else {
			if (url.protocol === 'http:') return Response.redirect(url.href.replace(`http://${url.hostname}`, `https://${url.hostname}`), 301);
			if (!adminPassword) return fetch(ADMIN_STATIC_ORIGIN + '/noADMIN').then(r => { const headers = new Headers(r.headers); headers.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate'); headers.set('Pragma', 'no-cache'); headers.set('Expires', '0'); return new Response(r.body, { status: 404, statusText: r.statusText, headers }) });
			if (env.KV && typeof env.KV.get === 'function') {
				const caseSensitivePath = url.pathname.slice(1);
				if (caseSensitivePath === secretKey && secretKey !== '勿动此默认密钥，有需求请自行通过添加变量KEY进行修改') {//快速订阅
					const params = new URLSearchParams(url.search);
					params.set('token', await doubleMd5(host + userID));
					return new Response('重定向中...', { status: 302, headers: { 'Location': `/sub?${params.toString()}` } });
				} else if (requestPath === 'login') {//处理登录页面和登录请求
					const cookies = request.headers.get('Cookie') || '';
					const authCookie = cookies.split(';').find(c => c.trim().startsWith('auth='))?.split('=')[1];
					if (authCookie == await doubleMd5(UA + secretKey + adminPassword)) return new Response('重定向中...', { status: 302, headers: { 'Location': '/admin' } });
					if (request.method === 'POST') {
						const formData = await request.text();
						const params = new URLSearchParams(formData);
						const submittedPassword = params.get('password');
						if (submittedPassword === (typeof adminPassword === 'string' ? adminPassword.replace(/[\r\n]/g, '') : adminPassword)) {
							// 密码正确，设置cookie并返回成功标记
							const httpResponse = new Response(JSON.stringify({ success: true }), { status: 200, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
							httpResponse.headers.set('Set-Cookie', `auth=${await doubleMd5(UA + secretKey + adminPassword)}; Path=/; Max-Age=86400; HttpOnly; Secure; SameSite=Lax`);
							return httpResponse;
						}
					}
					return fetch(ADMIN_STATIC_ORIGIN + '/login');
				} else if (requestPath === 'admin' || requestPath.startsWith('admin/')) {//验证cookie后响应管理页面
					const cookies = request.headers.get('Cookie') || '';
					const authCookie = cookies.split(';').find(c => c.trim().startsWith('auth='))?.split('=')[1];
					// 没有cookie或cookie错误，跳转到/login页面
					if (!authCookie || authCookie !== await doubleMd5(UA + secretKey + adminPassword)) return new Response('重定向中...', { status: 302, headers: { 'Location': '/login' } });
					if (requestPath === 'admin/log.json') {// 读取日志内容
						const rawLogContent = await env.KV.get('log.json') || '[]';
						return new Response(rawLogContent, { status: 200, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
					} else if (caseSensitivePath === 'admin/getCloudflareUsage') {// 查询请求量
						try {
							const Usage_JSON = await getCloudflareUsage(url.searchParams.get('Email'), url.searchParams.get('GlobalAPIKey'), url.searchParams.get('AccountID'), url.searchParams.get('APIToken'));
							return new Response(JSON.stringify(Usage_JSON, null, 2), { status: 200, headers: { 'Content-Type': 'application/json' } });
						} catch (err) {
							const errorResponse = { msg: '查询请求量失败，失败原因：' + err.message, error: err.message };
							return new Response(JSON.stringify(errorResponse, null, 2), { status: 500, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
						}
					} else if (caseSensitivePath === 'admin/getADDAPI') {// 验证优选API
						if (url.searchParams.get('url')) {
							const candidateOptimizedUrl = url.searchParams.get('url');
							try {
								new URL(candidateOptimizedUrl);
								const optimizedApiBody = await fetchOptimizedIpApis([candidateOptimizedUrl], url.searchParams.get('port') || '443', deviceHeaderName);
								let optimizedApiIps = optimizedApiBody[0].length > 0 ? optimizedApiBody[0] : optimizedApiBody[1];
								optimizedApiIps = optimizedApiIps.map((item: any) => item.replace(/#(.+)$/, (_: any, remark: any) => '#' + decodeURIComponent(remark)));
								return new Response(JSON.stringify({ success: true, data: optimizedApiIps }, null, 2), { status: 200, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
							} catch (err) {
								const errorResponse = { msg: '验证优选API失败，失败原因：' + err.message, error: err.message };
								return new Response(JSON.stringify(errorResponse, null, 2), { status: 500, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
							}
						}
						return new Response(JSON.stringify({ success: false, data: [] }, null, 2), { status: 403, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
					} else if (requestPath === 'admin/check') {// 代理检查
						const proxyScheme = ['socks5', 'http', 'https', 'turn', 'sstp'].find(proxyKind => url.searchParams.has(proxyKind)) || null;
						if (!proxyScheme) return new Response(JSON.stringify({ error: '缺少代理参数' }), { status: 400, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
						const proxyConfigParams = url.searchParams.get(proxyScheme);
						const startTime = Date.now();
						let probeProxyResponse: any;
						try {
							const checkParsed = parseSocks5Account(proxyConfigParams, getDefaultProxyPort(proxyScheme));
							const { username, password, hostname, port } = checkParsed;
							const fullProxyQuery = username && password ? `${username}:${password}@${hostname}:${port}` : `${hostname}:${port}`;
							try {
								const probeHost = 'cloudflare.com', probePort = 443, encoder = new TextEncoder(), decoder = new TextDecoder();
								const tcpConnect = createRequestTcpConnector(request);
								let tcpSocket = null, tlsSocket = null;
								try {
									tcpSocket = proxyScheme === 'socks5'
										? await socks5Connect(probeHost, probePort, new Uint8Array(0), tcpConnect, checkParsed)
										: proxyScheme === 'turn'
											? await turnConnect(checkParsed, probeHost, probePort, tcpConnect)
											: proxyScheme === 'sstp'
												? await sstpConnect(checkParsed, probeHost, probePort, tcpConnect)
												: (proxyScheme === 'https' && isIPHostname(hostname)
													? await httpsConnect(probeHost, probePort, new Uint8Array(0), tcpConnect, checkParsed)
													: await httpConnect(probeHost, probePort, new Uint8Array(0), proxyScheme === 'https', tcpConnect, checkParsed));
									if (!tcpSocket) throw new Error('无法连接到代理服务器');
									tlsSocket = new TlsClient(tcpSocket, { serverName: probeHost, insecure: true });
									await tlsSocket.handshake();
									await tlsSocket.write(encoder.encode(`GET /cdn-cgi/trace HTTP/1.1\r\nHost: ${probeHost}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n`));
									let responseBuffer = new Uint8Array(0), headerEndIndex = -1, contentLength = null, chunked = false;
									const maxResponseBytes = 64 * 1024;
									while (responseBuffer.length < maxResponseBytes) {
										const value = await tlsSocket.read();
										if (!value) break;
										if (value.byteLength === 0) continue;
										responseBuffer = concatByteArrays(responseBuffer, value);
										if (headerEndIndex === -1) {
											const crlfcrlf = responseBuffer.findIndex((_, i) => i < responseBuffer.length - 3 && responseBuffer[i] === 0x0d && responseBuffer[i + 1] === 0x0a && responseBuffer[i + 2] === 0x0d && responseBuffer[i + 3] === 0x0a);
											if (crlfcrlf !== -1) {
												headerEndIndex = crlfcrlf + 4;
												const headers = decoder.decode(responseBuffer.slice(0, headerEndIndex));
												const statusLine = headers.split('\r\n')[0] || '';
												const statusMatch = statusLine.match(/HTTP\/\d\.\d\s+(\d+)/);
												const statusCode = statusMatch ? parseInt(statusMatch[1], 10) : NaN;
												if (!Number.isFinite(statusCode) || statusCode < 200 || statusCode >= 300) throw new Error(`代理检测请求失败: ${statusLine || '无效响应'}`);
												const lengthMatch = headers.match(/\r\nContent-Length:\s*(\d+)/i);
												if (lengthMatch) contentLength = parseInt(lengthMatch[1], 10);
												chunked = /\r\nTransfer-Encoding:\s*chunked/i.test(headers);
											}
										}
										if (headerEndIndex !== -1 && contentLength !== null && responseBuffer.length >= headerEndIndex + contentLength) break;
										if (headerEndIndex !== -1 && chunked && decoder.decode(responseBuffer).includes('\r\n0\r\n\r\n')) break;
									}
									if (headerEndIndex === -1) throw new Error('代理检测响应头过长或无效');
									const response = decoder.decode(responseBuffer);
									const ip = response.match(/(?:^|\n)ip=(.*)/)?.[1];
									const loc = response.match(/(?:^|\n)loc=(.*)/)?.[1];
									if (!ip || !loc) throw new Error('代理检测响应无效');
									probeProxyResponse = { success: true, proxy: proxyScheme + "://" + fullProxyQuery, ip, loc, responseTime: Date.now() - startTime };
								} finally {
									try { tlsSocket ? tlsSocket.close() : await tcpSocket?.close?.() } catch (e) { }
								}
							} catch (error) {
								probeProxyResponse = { success: false, error: error.message, proxy: proxyScheme + "://" + fullProxyQuery, responseTime: Date.now() - startTime };
							}
						} catch (err) {
							probeProxyResponse = { success: false, error: err.message, proxy: proxyScheme + "://" + proxyConfigParams, responseTime: Date.now() - startTime };
						}
						return new Response(JSON.stringify(probeProxyResponse, null, 2), { status: 200, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
					}

					runtimeState.configJson = await loadConfigJson(env, host, userID, UA);

					if (requestPath === 'admin/init') {// 重置配置为默认值
						try {
							runtimeState.configJson = await loadConfigJson(env, host, userID, UA, true);
							ctx.waitUntil(recordRequestLog(env, request, clientIp, 'Init_Config', runtimeState.configJson));
							runtimeState.configJson.init = '配置已重置为默认值';
							return new Response(JSON.stringify(runtimeState.configJson, null, 2), { status: 200, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
						} catch (err) {
							const errorResponse = { msg: '配置重置失败，失败原因：' + err.message, error: err.message };
							return new Response(JSON.stringify(errorResponse, null, 2), { status: 500, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
						}
					} else if (request.method === 'POST') {// 处理 KV 操作（POST 请求）
						if (requestPath === 'admin/config.json') { // 保存config.json配置
							try {
								const newConfig: any = await request.json();
								// 验证配置完整性
								if (!newConfig.UUID || !newConfig.HOST) return new Response(JSON.stringify({ error: '配置不完整' }), { status: 400, headers: { 'Content-Type': 'application/json;charset=utf-8' } });

								// 保存到 KV
								await env.KV.put('config.json', JSON.stringify(newConfig, null, 2));
								ctx.waitUntil(recordRequestLog(env, request, clientIp, 'Save_Config', runtimeState.configJson));
								return new Response(JSON.stringify({ success: true, message: '配置已保存' }), { status: 200, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
							} catch (error) {
								console.error('保存配置失败:', error);
								return new Response(JSON.stringify({ error: '保存配置失败: ' + error.message }), { status: 500, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
							}
						} else if (requestPath === 'admin/cf.json') { // 保存cf.json配置
							try {
								const newConfig: any = await request.json();
								const CF_JSON: Record<string, any> = { Email: null, GlobalAPIKey: null, AccountID: null, APIToken: null, UsageAPI: null };
								if (!newConfig.init || newConfig.init !== true) {
									if (newConfig.Email && newConfig.GlobalAPIKey) {
										CF_JSON.Email = newConfig.Email;
										CF_JSON.GlobalAPIKey = newConfig.GlobalAPIKey;
									} else if (newConfig.AccountID && newConfig.APIToken) {
										CF_JSON.AccountID = newConfig.AccountID;
										CF_JSON.APIToken = newConfig.APIToken;
									} else if (newConfig.UsageAPI) {
										CF_JSON.UsageAPI = newConfig.UsageAPI;
									} else {
										return new Response(JSON.stringify({ error: '配置不完整' }), { status: 400, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
									}
								}

								// 保存到 KV
								await env.KV.put('cf.json', JSON.stringify(CF_JSON, null, 2));
								ctx.waitUntil(recordRequestLog(env, request, clientIp, 'Save_Config', runtimeState.configJson));
								return new Response(JSON.stringify({ success: true, message: '配置已保存' }), { status: 200, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
							} catch (error) {
								console.error('保存配置失败:', error);
								return new Response(JSON.stringify({ error: '保存配置失败: ' + error.message }), { status: 500, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
							}
						} else if (requestPath === 'admin/tg.json') { // 保存tg.json配置
							try {
								const newConfig: any = await request.json();
								if (newConfig.init && newConfig.init === true) {
									const TG_JSON: Record<string, any> = { BotToken: null, ChatID: null };
									await env.KV.put('tg.json', JSON.stringify(TG_JSON, null, 2));
								} else {
									if (!newConfig.BotToken || !newConfig.ChatID) return new Response(JSON.stringify({ error: '配置不完整' }), { status: 400, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
									await env.KV.put('tg.json', JSON.stringify(newConfig, null, 2));
								}
								ctx.waitUntil(recordRequestLog(env, request, clientIp, 'Save_Config', runtimeState.configJson));
								return new Response(JSON.stringify({ success: true, message: '配置已保存' }), { status: 200, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
							} catch (error) {
								console.error('保存配置失败:', error);
								return new Response(JSON.stringify({ error: '保存配置失败: ' + error.message }), { status: 500, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
							}
						} else if (caseSensitivePath === 'admin/ADD.txt') { // 保存自定义优选IP
							try {
								const customIPs = await request.text();
								await env.KV.put('ADD.txt', customIPs);// 保存到 KV
								ctx.waitUntil(recordRequestLog(env, request, clientIp, 'Save_Custom_IPs', runtimeState.configJson));
								return new Response(JSON.stringify({ success: true, message: '自定义IP已保存' }), { status: 200, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
							} catch (error) {
								console.error('保存自定义IP失败:', error);
								return new Response(JSON.stringify({ error: '保存自定义IP失败: ' + error.message }), { status: 500, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
							}
						} else return new Response(JSON.stringify({ error: '不支持的POST请求路径' }), { status: 404, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
					} else if (requestPath === 'admin/config.json') {// 处理 admin/config.json 请求，返回JSON
						return new Response(JSON.stringify(runtimeState.configJson, null, 2), { status: 200, headers: { 'Content-Type': 'application/json' } });
					} else if (caseSensitivePath === 'admin/ADD.txt') {// 处理 admin/ADD.txt 请求，返回本地优选IP
						let localOptimizedIps: any = await env.KV.get('ADD.txt') || 'null';
						if (localOptimizedIps == 'null') localOptimizedIps = (await generateRandomIps(request, runtimeState.configJson.优选订阅生成.本地IP库.随机数量, runtimeState.configJson.优选订阅生成.本地IP库.指定端口))[1];
						return new Response(String(localOptimizedIps), { status: 200, headers: { 'Content-Type': 'text/plain;charset=utf-8', 'asn': String(request.cf?.asn || '0') } });
					} else if (requestPath === 'admin/cf.json') {// CF配置文件
						return new Response(JSON.stringify(request.cf, null, 2), { status: 200, headers: { 'Content-Type': 'application/json;charset=utf-8' } });
					}

					ctx.waitUntil(recordRequestLog(env, request, clientIp, 'Admin_Login', runtimeState.configJson));
					return fetch(ADMIN_STATIC_ORIGIN + '/admin' + url.search);
				} else if (requestPath === 'logout' || uuidRegex.test(requestPath)) {//清除cookie并跳转到登录页面
					const httpResponse = new Response('重定向中...', { status: 302, headers: { 'Location': '/login' } });
					httpResponse.headers.set('Set-Cookie', 'auth=; Path=/; Max-Age=0; HttpOnly');
					return httpResponse;
				} else if (requestPath === 'sub') {//处理订阅请求
					const subToken = await doubleMd5(host + userID), actAsSubGenerator = ['1', 'true'].includes(env.BEST_SUB) && url.searchParams.get('host') === 'example.com' && url.searchParams.get('uuid') === '00000000-0000-4000-8000-000000000000' && UA.toLowerCase().includes('tunnel (https://github.com/' + SIGNATURE_TOKENS[1] + '/edge');
					const requestToken = url.searchParams.get('token');
					const isClientSubRequest = requestToken === subToken;
					const currentDayNumber = Math.floor(Date.now() / 86400000);
					const subConverterTokenSeed = base64SecretEncode(subToken, userID);
					const [todaySubConverterToken, yesterdaySubConverterToken] = await Promise.all([
						doubleMd5(subConverterTokenSeed + currentDayNumber),
						doubleMd5(subConverterTokenSeed + (currentDayNumber - 1)),
					]);
					const isSubConverterRequest = requestToken === todaySubConverterToken || requestToken === yesterdaySubConverterToken;
					if (isClientSubRequest || isSubConverterRequest || actAsSubGenerator) {
						runtimeState.configJson = await loadConfigJson(env, host, userID, UA);
						if (actAsSubGenerator) ctx.waitUntil(recordRequestLog(env, request, clientIp, 'Get_Best_SUB', runtimeState.configJson, false));
						else ctx.waitUntil(recordRequestLog(env, request, clientIp, 'Get_SUB', runtimeState.configJson));
						const ua = UA.toLowerCase();
						const responseHeaders: Record<string, string> = {
							"content-type": "text/plain; charset=utf-8",
							"Profile-Update-Interval": runtimeState.configJson.优选订阅生成.SUBUpdateTime,
							"Profile-web-page-url": url.protocol + '//' + url.host + '/admin',
							"Cache-Control": "no-store",
						};
						if (runtimeState.configJson.CF.Usage.success) {
							const pagesSum = runtimeState.configJson.CF.Usage.pages;
							const workersSum = runtimeState.configJson.CF.Usage.workers;
							const total = Number.isFinite(runtimeState.configJson.CF.Usage.max) ? (runtimeState.configJson.CF.Usage.max / 1000) * 1024 : 1024 * 100;
							responseHeaders["Subscription-Userinfo"] = `upload=${pagesSum}; download=${workersSum}; total=${total}; expire=4102329600`; // 2099-12-31 到期时间
						}
						const isSubConverterRequest = url.searchParams.has('b64') || url.searchParams.has('base64') || request.headers.get('subconverter-request') || request.headers.get('subconverter-version') || ua.includes('subconverter') || ua.includes(('CF-Workers-SUB').toLowerCase()) || actAsSubGenerator;
						const subFormat = isSubConverterRequest
							? 'mixed'
							: url.searchParams.has('target')
								? url.searchParams.get('target')
								: url.searchParams.has('clash') || ua.includes('clash') || ua.includes('meta') || ua.includes('mihomo')
									? 'clash'
									: url.searchParams.has('sb') || url.searchParams.has('singbox') || ua.includes('singbox') || ua.includes('sing-box')
										? 'singbox'
										: url.searchParams.has('surge') || ua.includes('surge')
											? 'surge&ver=4'
											: url.searchParams.has('quanx') || ua.includes('quantumult')
												? 'quanx'
												: url.searchParams.has('loon') || ua.includes('loon')
													? 'loon'
													: 'mixed';

						if (!ua.includes('mozilla')) responseHeaders["Content-Disposition"] = `attachment; filename*=utf-8''${encodeURIComponent(runtimeState.configJson.优选订阅生成.SUBNAME)}`;
						const nodeProtocolType = ((url.searchParams.has('surge') || ua.includes('surge')) && runtimeState.configJson.协议类型 !== 'ss') ? 'tro' + 'jan' : runtimeState.configJson.协议类型;
						let subContent = '';
						if (subFormat === 'mixed') {
							const tlsFragmentParam = runtimeState.configJson.TLS分片 == 'Shadowrocket' ? `&fragment=${encodeURIComponent('1,40-60,30-50,tlshello')}` : runtimeState.configJson.TLS分片 == 'Happ' ? `&fragment=${encodeURIComponent('3,1,tlshello')}` : '';
							let fullOptimizedIp: any = [], extraNodeLinks = '', proxyIpPool = [];

							if (!url.searchParams.has('sub') && runtimeState.configJson.优选订阅生成.local) { // 本地生成订阅
								const fullOptimizedList = runtimeState.configJson.优选订阅生成.本地IP库.随机IP ? (
									await generateRandomIps(request, runtimeState.configJson.优选订阅生成.本地IP库.随机数量, runtimeState.configJson.优选订阅生成.本地IP库.指定端口)
								)[0] : await env.KV.get('ADD.txt') ? await normalizeToArray(await env.KV.get('ADD.txt')) : (
									await generateRandomIps(request, runtimeState.configJson.优选订阅生成.本地IP库.随机数量, runtimeState.configJson.优选订阅生成.本地IP库.指定端口)
								)[0];
								const optimizedApiUrls = [], optimizedIps = [], extraNodes = [];
								for (const entryItem of fullOptimizedList) {
									if (entryItem.toLowerCase().startsWith('sub://')) {
										optimizedApiUrls.push(entryItem);
									} else {
										const remarkIndex = entryItem.indexOf('#');
										const addressPart = remarkIndex > -1 ? entryItem.slice(0, remarkIndex) : entryItem;
										const remarkPart = remarkIndex > -1 ? entryItem.slice(remarkIndex) : '';
										const subMatch = entryItem.match(/sub\s*=\s*([^\s&#]+)/i);
										if (subMatch && subMatch[1].trim().includes('.')) {
											const useOptimizedAsProxyIp = entryItem.toLowerCase().includes('proxyip=true');
											if (useOptimizedAsProxyIp) optimizedApiUrls.push('sub://' + subMatch[1].trim() + "?proxyip=true" + (entryItem.includes('#') ? ('#' + entryItem.split('#')[1]) : ''));
											else optimizedApiUrls.push('sub://' + subMatch[1].trim() + (entryItem.includes('#') ? ('#' + entryItem.split('#')[1]) : ''));
										} else if (addressPart.toLowerCase().startsWith('https://')) {
											optimizedApiUrls.push(entryItem);
										} else if (addressPart.toLowerCase().includes('://')) {
											if (entryItem.includes('#')) {
												const addrRemarkParts = entryItem.split('#');
												extraNodes.push(addrRemarkParts[0] + '#' + encodeURIComponent(decodeURIComponent(addrRemarkParts[1])));
											} else extraNodes.push(entryItem);
										} else {
											if (addressPart.includes('*')) {
												optimizedIps.push(replaceWildcardChars(addressPart) + remarkPart);
											} else optimizedIps.push(entryItem);
										}
									}
								}
								const optimizedApiBody = await fetchOptimizedIpApis(optimizedApiUrls, '443', deviceHeaderName);
								const mergedExtraNodes = [...new Set(extraNodes.concat(optimizedApiBody[1]))];
								extraNodeLinks = mergedExtraNodes.length > 0 ? mergedExtraNodes.join('\n') + '\n' : '';
								const optimizedApiIps = optimizedApiBody[0];
								proxyIpPool = optimizedApiBody[3] || [];
								fullOptimizedIp = [...new Set(optimizedIps.concat(optimizedApiIps))];
							} else { // 优选订阅生成器
								let subGenHost = url.searchParams.get('sub') || runtimeState.configJson.优选订阅生成.SUB;
								const [subGenIpList, subGenExtraNodes] = await fetchSubGeneratorData(subGenHost, deviceHeaderName);
								fullOptimizedIp = fullOptimizedIp.concat(subGenIpList);
								extraNodeLinks += subGenExtraNodes;
							}
							const echLinkParam = runtimeState.configJson.ECH ? `&ech=${encodeURIComponent((runtimeState.configJson.ECHConfig.SNI ? runtimeState.configJson.ECHConfig.SNI + '+' : '') + runtimeState.configJson.ECHConfig.DNS)}` : '';
							const isLoonOrSurge = ua.includes('loon') || ua.includes('surge');
							const { type: transportType, pathFieldName, hostFieldName } = getTransportConfig(runtimeState.configJson);
							subContent = extraNodeLinks + fullOptimizedIp.map((rawAddress: any) => {
								// 统一正则: 匹配 域名/IPv4/IPv6地址 + 可选端口 + 可选备注
								// 示例:
								//   - 域名: hj.xmm1993.top:2096#备注 或 example.com
								//   - IPv4: 166.0.188.128:443#Los Angeles 或 166.0.188.128
								//   - IPv6: [2606:4700::]:443#CMCC 或 [2606:4700::]
								const regex = /^(\[[\da-fA-F:]+\]|[\d.]+|[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*)(?::(\d+))?(?:#(.+))?$/;
								const match = rawAddress.match(regex);

								let nodeHost, nodePort = "443", nodeRemark;

								if (match) {
									nodeHost = match[1];  // IP地址或域名(可能带方括号)
									nodePort = match[2] ? match[2] : '443';  // 端口默认443，SS noTLS在生成链接时再映射
									nodeRemark = match[3] || nodeHost;  // 备注,默认为地址本身
								} else {
									// 不规范的格式，跳过处理返回null
									console.warn(`[订阅内容] 不规范的IP格式已忽略: ${rawAddress}`);
									return null;
								}

								let fullNodePath = runtimeState.configJson.完整节点路径;

								const chainProxyMatch = nodeRemark.match(/\$(socks5|http|https|turn|sstp):\/\/([^#\s]+)/i);
								if (chainProxyMatch) {
									try {
										const proxyScheme = chainProxyMatch[1].toLowerCase(), proxyConfigParams = chainProxyMatch[2];
										const chainProxyData = { type: proxyScheme, ...parseSocks5Account(proxyConfigParams, getDefaultProxyPort(proxyScheme)) };
										fullNodePath = `/video/${base64SecretEncode(JSON.stringify(chainProxyData), userID) + (runtimeState.configJson.启用0RTT ? '?ed=2560' : '')}`;
										nodeRemark = nodeRemark.replace(chainProxyMatch[0], '').trim() || nodeHost;
									} catch (error) {
										console.warn(`[订阅内容] 链式代理解析失败，已忽略该指令: ${chainProxyMatch[0]} (${error && error.message ? error.message : error})`);
									}
								} else if (proxyIpPool.length > 0) {
									const matchedProxyIp = proxyIpPool.find((p: any) => p.includes(nodeHost));
									if (matchedProxyIp) fullNodePath = (`${runtimeState.configJson.PATH}/proxyip=${matchedProxyIp}`).replace(/\/\//g, '/') + (runtimeState.configJson.启用0RTT ? '?ed=2560' : '');
								}
								if (isLoonOrSurge) fullNodePath = fullNodePath.replace(/,/g, '%2C');

								if (nodeProtocolType === 'ss' && !actAsSubGenerator) {
									if (!runtimeState.configJson.SS.TLS) {
										const tlsPorts = [443, 2053, 2083, 2087, 2096, 8443];
										const nonTlsPorts = [80, 2052, 2082, 2086, 2095, 8080];
										nodePort = String(nonTlsPorts[tlsPorts.indexOf(Number(nodePort))] ?? nodePort);
									}
									fullNodePath = (fullNodePath.includes('?') ? fullNodePath.replace('?', '?enc=' + runtimeState.configJson.SS.加密方式 + '&') : (fullNodePath + '?enc=' + runtimeState.configJson.SS.加密方式)).replace(/([=,])/g, '\\$1');
									if (!isSubConverterRequest) fullNodePath = fullNodePath + ';mux=0';
									return `${nodeProtocolType}://${btoa(runtimeState.configJson.SS.加密方式 + ':00000000-0000-4000-8000-000000000000')}@${nodeHost}:${nodePort}?${'plu' + 'gin='}${'v' + '2'}${encodeURIComponent('ray' + '-plugin' + ';mode=websocket;host=example.com;path=' + (runtimeState.configJson.随机路径 ? randomizePath(fullNodePath) : fullNodePath) + (runtimeState.configJson.SS.TLS ? ';tls' : '')) + echLinkParam + tlsFragmentParam}#${encodeURIComponent(nodeRemark)}`;
								} else {
									const transportPathValue = getTransportPathParam(runtimeState.configJson, fullNodePath, actAsSubGenerator);
									return `${nodeProtocolType}://00000000-0000-4000-8000-000000000000@${nodeHost}:${nodePort}?security=tls&type=${transportType + echLinkParam}&${hostFieldName}=example.com&fp=${runtimeState.configJson.Fingerprint}&sni=example.com&${pathFieldName}=${encodeURIComponent(transportPathValue) + tlsFragmentParam}&encryption=none&alpn=${encodeURIComponent(runtimeState.configJson.ALPN)}#${encodeURIComponent(nodeRemark)}`;
								}
							}).filter((item: any) => item !== null).join('\n');
						} else { // 订阅转换
							const subConverterUrl = `${runtimeState.configJson.订阅转换配置.SUBAPI}/sub?target=${subFormat}&url=${encodeURIComponent(url.protocol + '//' + url.host + '/sub?target=mixed&token=' + todaySubConverterToken + '&cnIspCode=' + detectCarrier(request) + (url.searchParams.has('sub') && url.searchParams.get('sub') != '' ? `&sub=${url.searchParams.get('sub')}` : ''))}&config=${encodeURIComponent(runtimeState.configJson.订阅转换配置.SUBCONFIG)}&emoji=${runtimeState.configJson.订阅转换配置.SUBEMOJI}&list=${runtimeState.configJson.订阅转换配置.SUBLIST}&scv=${runtimeState.configJson.跳过证书验证}&xudp=${runtimeState.configJson.订阅转换配置.XUDP}&udp=${runtimeState.configJson.订阅转换配置.UDP}&tls13=${runtimeState.configJson.订阅转换配置.TLS13}&append_type=${runtimeState.configJson.订阅转换配置.APPEND_TYPE}&sort=${runtimeState.configJson.订阅转换配置.SORT}&expand=${runtimeState.configJson.订阅转换配置.EXPAND}`;
							try {
								const response = await fetch(subConverterUrl, { headers: { 'User-Agent': 'Subconverter for ' + subFormat + ' edge' + 'tunnel (https://github.com/' + SIGNATURE_TOKENS[1] + '/edge' + 'tunnel) Uid/0x' + deviceHeaderName + ' Version/' + EDT_VERSION_CODE } });
								if (response.ok) {
									subContent = await response.text();
									if (url.searchParams.has('surge') || ua.includes('surge')) subContent = patchSurgeSubscription(subContent, url.protocol + '//' + url.host + '/sub?token=' + subToken + '&surge', runtimeState.configJson);
								} else return new Response('订阅转换后端异常：' + response.statusText, { status: response.status });
							} catch (error) {
								return new Response('订阅转换后端异常：' + error.message, { status: 403 });
							}
						}

						if (!ua.includes('subconverter') && isClientSubRequest) {
							const shuffledHosts = [...runtimeState.configJson.HOSTS].sort(() => Math.random() - 0.5);
							let replacedHostCount = 0, currentRandomHost: any = null;
							subContent = subContent
								.replace(/00000000-0000-4000-8000-000000000000/g, runtimeState.configJson.UUID)
								.replace(/MDAwMDAwMDAtMDAwMC00MDAwLTgwMDAtMDAwMDAwMDAwMDAw/g, btoa(runtimeState.configJson.UUID))
								.replace(/example\.com/g, () => {
									if (replacedHostCount % 2 === 0) {
										const originalHost = shuffledHosts[Math.floor(replacedHostCount / 2) % shuffledHosts.length];
										currentRandomHost = replaceWildcardChars(originalHost);
									}
									replacedHostCount++;
									return currentRandomHost;
								});
						}

						if (subFormat === 'mixed' && (!ua.includes('mozilla') || url.searchParams.has('b64') || url.searchParams.has('base64'))) subContent = btoa(subContent);

						if (subFormat === 'singbox') {
							subContent = await patchSingboxSubscription(subContent, runtimeState.configJson);
							responseHeaders["content-type"] = 'application/json; charset=utf-8';
						} else if (subFormat === 'clash') {
							subContent = patchClashSubscription(subContent, runtimeState.configJson);
							responseHeaders["content-type"] = 'application/x-yaml; charset=utf-8';
						}
						return new Response(subContent, { status: 200, headers: responseHeaders });
					}
				} else if (requestPath === 'locations') {//反代locations列表
					const cookies = request.headers.get('Cookie') || '';
					const authCookie = cookies.split(';').find(c => c.trim().startsWith('auth='))?.split('=')[1];
					if (authCookie && authCookie == await doubleMd5(UA + secretKey + adminPassword)) return fetch(new Request('https://speed.cloudflare.com/locations', { headers: { 'Referer': 'https://speed.cloudflare.com/' } }));
				} else if (requestPath === 'robots.txt') return new Response('User-agent: *\nDisallow: /', { status: 200, headers: { 'Content-Type': 'text/plain; charset=UTF-8' } });
			} else if (!envUUID) return fetch(ADMIN_STATIC_ORIGIN + '/noKV').then(r => { const headers = new Headers(r.headers); headers.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate'); headers.set('Pragma', 'no-cache'); headers.set('Expires', '0'); return new Response(r.body, { status: 404, statusText: r.statusText, headers }) });
		}

		let camouflageUrl = env.URL || 'nginx', camouflageBasePath = '';
		if (camouflageUrl && camouflageUrl !== 'nginx') {
			camouflageUrl = camouflageUrl.trim().replace(/\/$/, '');
			if (/^\d+$/.test(camouflageUrl)) {
				camouflageBasePath = '/cdn-cgi/error/' + camouflageUrl;
				camouflageUrl = 'https://challenges.cloudflare.com';
			} else {
				if (!camouflageUrl.match(/^https?:\/\//i)) camouflageUrl = 'https://' + camouflageUrl;
				if (camouflageUrl.toLowerCase().startsWith('http://')) camouflageUrl = 'https://' + camouflageUrl.substring(7);
				try { const u = new URL(camouflageUrl); camouflageUrl = u.protocol + '//' + u.host } catch (e) { camouflageUrl = 'nginx' }
			}
		}

		try {
			const proxyTargetUrl = new URL(camouflageUrl), nextHeaders = new Headers(request.headers);
			nextHeaders.set('Host', proxyTargetUrl.host);
			nextHeaders.set('Referer', proxyTargetUrl.origin);
			nextHeaders.set('Origin', proxyTargetUrl.origin);
			if (!nextHeaders.has('User-Agent') && UA && UA !== 'null') nextHeaders.set('User-Agent', UA);
			const proxyPath = camouflageBasePath && url.pathname === '/' ? camouflageBasePath : url.pathname;
			const proxyResponse = await fetch(proxyTargetUrl.origin + proxyPath + url.search, { method: request.method, headers: nextHeaders, body: request.body, cf: request.cf });
			const reqContentType = proxyResponse.headers.get('content-type') || '';
			// 只处理文本类型的响应
			if (/text|javascript|json|xml/.test(reqContentType)) {
				const responseText = (await proxyResponse.text()).replaceAll(proxyTargetUrl.host, url.host);
				const responseHeadersMap = new Headers(proxyResponse.headers);
				responseHeadersMap.set('Cache-Control', 'no-store');
				responseHeadersMap.delete('content-encoding');
				responseHeadersMap.delete('content-length');
				responseHeadersMap.delete('transfer-encoding');
				return new Response(responseText, { status: proxyResponse.status, headers: responseHeadersMap });
			}
			return proxyResponse;
		} catch (error) { }
		return new Response(await renderNginxPage(), { status: 200, headers: { 'Content-Type': 'text/html; charset=UTF-8' } });
	}
};
