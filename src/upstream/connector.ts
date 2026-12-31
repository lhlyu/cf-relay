import { concatByteArrays, toUint8Array, parseTrojanFallbackAddress } from "../protocols/parsers.ts";
import { getByteLength } from "../protocols/xhttp.ts";
import { TlsClient, isIPHostname, stripIPv6Brackets } from "./tls-client.ts";
import { base64SecretDecode, log } from "../utils/common.ts";

export async function socks5Connect(targetHost: string, targetPort: number, initialData: any, tcpConnect: any, parsedSocks5: any) {
	const { username, password, hostname, port } = parsedSocks5 || {};
	const socket = tcpConnect({ hostname, port }), writer = socket.writable.getWriter(), reader = socket.readable.getReader();
	try {
		const authMethods = username && password ? new Uint8Array([0x05, 0x02, 0x00, 0x02]) : new Uint8Array([0x05, 0x01, 0x00]);
		await writer.write(authMethods);
		let response = await reader.read();
		if (response.done || response.value.byteLength < 2) throw new Error('S5 method selection failed');

		const selectedMethod = new Uint8Array(response.value)[1];
		if (selectedMethod === 0x02) {
			if (!username || !password) throw new Error('S5 requires authentication');
			const userBytes = new TextEncoder().encode(username), passBytes = new TextEncoder().encode(password);
			const authPacket = new Uint8Array([0x01, userBytes.length, ...userBytes, passBytes.length, ...passBytes]);
			await writer.write(authPacket);
			response = await reader.read();
			if (response.done || new Uint8Array(response.value)[1] !== 0x00) throw new Error('S5 authentication failed');
		} else if (selectedMethod !== 0x00) throw new Error(`S5 unsupported auth method: ${selectedMethod}`);

		const hostBytes = new TextEncoder().encode(targetHost);
		const connectPacket = new Uint8Array([0x05, 0x01, 0x00, 0x03, hostBytes.length, ...hostBytes, targetPort >> 8, targetPort & 0xff]);
		await writer.write(connectPacket);
		response = await reader.read();
		if (response.done || new Uint8Array(response.value)[1] !== 0x00) throw new Error('S5 connection failed');

		if (getByteLength(initialData) > 0) await writer.write(initialData);
		writer.releaseLock(); reader.releaseLock();
		return socket;
	} catch (error) {
		try { writer.releaseLock() } catch (e) { }
		try { reader.releaseLock() } catch (e) { }
		try { socket.close() } catch (e) { }
		throw error;
	}
}

export async function httpConnect(targetHost: string, targetPort: number, initialData: any, useHttpsProxy = false, tcpConnect: any, parsedSocks5: any) {
	const { username, password, hostname, port } = parsedSocks5 || {};
	const socket = useHttpsProxy
		? tcpConnect({ hostname, port }, { secureTransport: 'on', allowHalfOpen: false })
		: tcpConnect({ hostname, port });
	const writer = socket.writable.getWriter(), reader = socket.readable.getReader();
	const encoder = new TextEncoder();
	const decoder = new TextDecoder();
	try {
		if (useHttpsProxy) await socket.opened;

		const auth = username && password ? `Proxy-Authorization: Basic ${btoa(`${username}:${password}`)}\r\n` : '';
		const request = `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\n${auth}User-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n`;
		await writer.write(encoder.encode(request));
		writer.releaseLock();

		let responseBuffer = new Uint8Array(0), headerEndIndex = -1, bytesRead = 0;
		while (headerEndIndex === -1 && bytesRead < 8192) {
			const { done, value } = await reader.read();
			if (done || !value) throw new Error(`${useHttpsProxy ? 'HTTPS' : 'HTTP'} 代理在返回 CONNECT 响应前关闭连接`);
			responseBuffer = new Uint8Array([...responseBuffer, ...value]);
			bytesRead = responseBuffer.length;
			const crlfcrlf = responseBuffer.findIndex((_, i) => i < responseBuffer.length - 3 && responseBuffer[i] === 0x0d && responseBuffer[i + 1] === 0x0a && responseBuffer[i + 2] === 0x0d && responseBuffer[i + 3] === 0x0a);
			if (crlfcrlf !== -1) headerEndIndex = crlfcrlf + 4;
		}

		if (headerEndIndex === -1) throw new Error('代理 CONNECT 响应头过长或无效');
		const statusMatch = decoder.decode(responseBuffer.slice(0, headerEndIndex)).split('\r\n')[0].match(/HTTP\/\d\.\d\s+(\d+)/);
		const statusCode = statusMatch ? parseInt(statusMatch[1], 10) : NaN;
		if (!Number.isFinite(statusCode) || statusCode < 200 || statusCode >= 300) throw new Error(`Connection failed: HTTP ${statusCode}`);

		reader.releaseLock();

		if (getByteLength(initialData) > 0) {
			const remoteWriter = socket.writable.getWriter();
			await remoteWriter.write(initialData);
			remoteWriter.releaseLock();
		}

		// CONNECT 响应头后可能夹带隧道数据，先回灌到可读流，避免首包被吞。
		if (bytesRead > headerEndIndex) {
			const { readable, writable } = new TransformStream();
			const transformWriter = writable.getWriter();
			await transformWriter.write(responseBuffer.subarray(headerEndIndex, bytesRead));
			transformWriter.releaseLock();
			socket.readable.pipeTo(writable).catch(() => { });
			return { readable, writable: socket.writable, closed: socket.closed, close: () => socket.close() };
		}

		return socket;
	} catch (error) {
		try { writer.releaseLock() } catch (e) { }
		try { reader.releaseLock() } catch (e) { }
		try { socket.close() } catch (e) { }
		throw error;
	}
}

export async function httpsConnect(targetHost: string, targetPort: number, initialData: any, tcpConnect: any, parsedSocks5: any) {
	const { username, password, hostname, port } = parsedSocks5 || {};
	const encoder = new TextEncoder();
	const decoder = new TextDecoder();
	let tlsSocket: any = null;
	const tlsServerName = isIPHostname(hostname) ? '' : stripIPv6Brackets(hostname);
	const openHttpsProxyTls = async (allowChacha = false) => {
		const proxySocket = tcpConnect({ hostname, port });
		try {
			await proxySocket.opened;
			const socket = new TlsClient(proxySocket, { serverName: tlsServerName, insecure: true, allowChacha });
			await socket.handshake();
			log(`[HTTPS代理] TLS版本: ${socket.isTls13 ? '1.3' : '1.2'} | Cipher: 0x${socket.cipherSuite.toString(16)}${socket.cipherConfig?.chacha ? ' (ChaCha20)' : ' (AES-GCM)'}`);
			return socket;
		} catch (error) {
			try { proxySocket.close() } catch (e) { }
			throw error;
		}
	};
	try {
		try {
			tlsSocket = await openHttpsProxyTls(false);
		} catch (error) {
			if (!/cipher|handshake|TLS Alert|ServerHello|Finished|Unsupported|Missing TLS/i.test(error?.message || `${error || ''}`)) throw error;
			log(`[HTTPS代理] AES-GCM TLS 握手失败，回退 ChaCha20 兼容模式: ${error?.message || error}`);
			tlsSocket = await openHttpsProxyTls(true);
		}

		const auth = username && password ? `Proxy-Authorization: Basic ${btoa(`${username}:${password}`)}\r\n` : '';
		const request = `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\n${auth}User-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n`;
		await tlsSocket.write(encoder.encode(request));

		let responseBuffer = new Uint8Array(0), headerEndIndex = -1, bytesRead = 0;
		while (headerEndIndex === -1 && bytesRead < 8192) {
			const value = await tlsSocket.read();
			if (!value) throw new Error('HTTPS 代理在返回 CONNECT 响应前关闭连接');
			responseBuffer = concatByteArrays(responseBuffer, value);
			bytesRead = responseBuffer.length;
			const crlfcrlf = responseBuffer.findIndex((_, i) => i < responseBuffer.length - 3 && responseBuffer[i] === 0x0d && responseBuffer[i + 1] === 0x0a && responseBuffer[i + 2] === 0x0d && responseBuffer[i + 3] === 0x0a);
			if (crlfcrlf !== -1) headerEndIndex = crlfcrlf + 4;
		}

		if (headerEndIndex === -1) throw new Error('HTTPS 代理 CONNECT 响应头过长或无效');
		const statusMatch = decoder.decode(responseBuffer.slice(0, headerEndIndex)).split('\r\n')[0].match(/HTTP\/\d\.\d\s+(\d+)/);
		const statusCode = statusMatch ? parseInt(statusMatch[1], 10) : NaN;
		if (!Number.isFinite(statusCode) || statusCode < 200 || statusCode >= 300) throw new Error(`Connection failed: HTTP ${statusCode}`);

		if (getByteLength(initialData) > 0) await tlsSocket.write(toUint8Array(initialData));
		const bufferedData = bytesRead > headerEndIndex ? responseBuffer.subarray(headerEndIndex, bytesRead) : null;
		let closedSettled = false, resolveClosed: any, rejectClosed: any;
		const settleClosed = (settle: any, value?: any) => {
			if (!closedSettled) {
				closedSettled = true;
				settle(value);
			}
		};
		const closed = new Promise((resolve, reject) => {
			resolveClosed = resolve;
			rejectClosed = reject;
		});
		const close = () => {
			try { tlsSocket.close() } catch (e) { }
			settleClosed(resolveClosed);
		};
		const readable = new ReadableStream({
			async start(controller) {
				try {
					if (getByteLength(bufferedData) > 0) controller.enqueue(bufferedData);
					while (true) {
						const data = await tlsSocket.read();
						if (!data) break;
						if (data.byteLength > 0) controller.enqueue(data);
					}
					try { controller.close() } catch (e) { }
					settleClosed(resolveClosed);
				} catch (error) {
					try { controller.error(error) } catch (e) { }
					settleClosed(rejectClosed, error);
				}
			},
			cancel() {
				close();
			}
		});
		const writable = new WritableStream({
			async write(chunk) {
				await tlsSocket.write(toUint8Array(chunk));
			},
			close,
			abort(error) {
				close();
				if (error) settleClosed(rejectClosed, error);
			}
		});
		return { readable, writable, closed, close };
	} catch (error) {
		try { tlsSocket?.close() } catch (e) { }
		throw error;
	}
}

export function createRequestTcpConnector(request: any): (options: any, init?: any) => any {
	const reqObj = /** @type {any} */ (request);
	const fetcher = reqObj?.fetcher;
	if (!fetcher || typeof fetcher.connect !== 'function') throw new Error('request.fetcher.connect unavailable');
	return (options, init) => init === undefined ? fetcher.connect(options) : fetcher.connect(options, init);
}

export async function resolveProxyContext(url: URL, uuid: any, defaultProxyIp = '', defaultProxyFallback = true) {
	const { searchParams } = url;
	const pathname = decodeURIComponent(url.pathname);
	const pathLower = pathname.toLowerCase();
	let proxyIpValue = defaultProxyIp, socks5ProxyMode: any = null, enableGlobalSocks5 = false, socks5AccountRaw = '', parsedSocks5Address: any = {}, enableProxyFallback = defaultProxyFallback;
	const proxyCtx: any = { trojanFallbackAddress: null, proxyIp: proxyIpValue, proxyType: null, proxyAccount: '', proxyGlobal: false, proxyParams: {}, proxyFallback: enableProxyFallback };
	const saveProxySnapshot = () => {
		proxyCtx.proxyIp = proxyIpValue;
		proxyCtx.proxyType = socks5ProxyMode;
		proxyCtx.proxyAccount = socks5AccountRaw;
		proxyCtx.proxyGlobal = enableGlobalSocks5;
		proxyCtx.proxyParams = { ...parsedSocks5Address };
		proxyCtx.proxyFallback = enableProxyFallback;
	};

	const chainProxyPathMatch = pathname.match(/\/video\/(.+)$/i);
	if (chainProxyPathMatch) {
		try {
			const chainProxyPlaintext = base64SecretDecode(chainProxyPathMatch[1].replace(/\/+$/, ''), uuid);
			const { type, ...chainProxyAddr } = JSON.parse(chainProxyPlaintext);
			if (!type || !PROXY_DEFAULT_PORTS[String(type).toLowerCase()]) throw new Error('链式代理类型无效');
			if (!chainProxyAddr.hostname || !chainProxyAddr.port) throw new Error('链式代理地址缺少 hostname 或 port');
			socks5AccountRaw = '';
			proxyIpValue = '链式代理';
			enableProxyFallback = false;
			enableGlobalSocks5 = true;
			socks5ProxyMode = String(type).toLowerCase();
			parsedSocks5Address = {
				username: chainProxyAddr.username,
				password: chainProxyAddr.password,
				hostname: chainProxyAddr.hostname,
				port: Number(chainProxyAddr.port)
			};
			if (isNaN(parsedSocks5Address.port)) throw new Error('链式代理端口无效');
			saveProxySnapshot();
			return proxyCtx;
		} catch (err) {
			console.error('解析链式代理参数失败:', err.message);
		}
	}

	socks5AccountRaw = searchParams.get('socks5') || searchParams.get('http') || searchParams.get('https') || searchParams.get('turn') || searchParams.get('sstp') || null;
	enableGlobalSocks5 = searchParams.has('globalproxy');
	if (searchParams.get('socks5')) socks5ProxyMode = 'socks5';
	else if (searchParams.get('http')) socks5ProxyMode = 'http';
	else if (searchParams.get('https')) socks5ProxyMode = 'https';
	else if (searchParams.get('turn')) socks5ProxyMode = 'turn';
	else if (searchParams.get('sstp')) socks5ProxyMode = 'sstp';

	const parseProxyUrl = (paramValue: any, forceGlobal = true) => {
		const matched = /^(socks5|http|https|turn|sstp):\/\/(.+)$/i.exec(paramValue || '');
		if (!matched) return false;
		socks5ProxyMode = matched[1].toLowerCase();
		socks5AccountRaw = matched[2].split('/')[0];
		if (forceGlobal) enableGlobalSocks5 = true;
		return true;
	};

	const setProxyIp = (paramValue: any) => {
		proxyIpValue = paramValue;
		socks5ProxyMode = null;
		enableProxyFallback = false;
	};

	const extractPathParam = (paramValue: any) => {
		if (!paramValue.includes('://')) {
			const slashIndex = paramValue.indexOf('/');
			return slashIndex > 0 ? paramValue.slice(0, slashIndex) : paramValue;
		}
		const schemeParts = paramValue.split('://');
		if (schemeParts.length !== 2) return paramValue;
		const slashIndex = schemeParts[1].indexOf('/');
		return slashIndex > 0 ? `${schemeParts[0]}://${schemeParts[1].slice(0, slashIndex)}` : paramValue;
	};

	const trojanPathMatch = new RegExp('\\/' + 'tr' + 'ojan' + '=([^?#\\s]+)', 'i').exec(pathname);
	if (trojanPathMatch) {
		try {
			proxyCtx.trojanFallbackAddress = parseTrojanFallbackAddress(trojanPathMatch[1].replace(/\/+$/, ''));
		} catch (err) {
			console.error('解析木马反代地址失败:', err.message);
			proxyCtx.trojanFallbackAddress = null;
		}
	}

	const queryProxyIp = searchParams.get('proxyip');
	if (queryProxyIp !== null) {
		if (!parseProxyUrl(queryProxyIp)) {
			setProxyIp(queryProxyIp);
			saveProxySnapshot();
			return proxyCtx;
		}
	} else {
		let matched = /\/(socks5?|http|https|turn|sstp):\/?\/?([^/?#\s]+)/i.exec(pathname);
		if (matched) {
			const proxyKind = matched[1].toLowerCase();
			socks5ProxyMode = proxyKind === 'sock' || proxyKind === 'socks' ? 'socks5' : proxyKind;
			socks5AccountRaw = matched[2].split('/')[0];
			enableGlobalSocks5 = true;
		} else if ((matched = /\/(g?s5|socks5|g?http|g?https|g?turn|g?sstp)=([^/?#\s]+)/i.exec(pathname))) {
			const proxyKind = matched[1].toLowerCase();
			socks5AccountRaw = matched[2].split('/')[0];
			socks5ProxyMode = proxyKind.includes('sstp') ? 'sstp' : (proxyKind.includes('turn') ? 'turn' : (proxyKind.includes('https') ? 'https' : (proxyKind.includes('http') ? 'http' : 'socks5')));
			if (proxyKind.startsWith('g')) enableGlobalSocks5 = true;
		} else if ((matched = /\/(proxyip[.=]|pyip=|ip=)([^?#\s]+)/.exec(pathLower))) {
			const pathProxyValue = extractPathParam(matched[2]);
			if (!parseProxyUrl(pathProxyValue)) {
				setProxyIp(pathProxyValue);
				saveProxySnapshot();
				return proxyCtx;
			}
		}
	}

	if (!socks5AccountRaw) {
		socks5ProxyMode = null;
		saveProxySnapshot();
		return proxyCtx;
	}

	try {
		parsedSocks5Address = parseSocks5Account(socks5AccountRaw, getDefaultProxyPort(socks5ProxyMode));
		if (searchParams.get('socks5')) socks5ProxyMode = 'socks5';
		else if (searchParams.get('http')) socks5ProxyMode = 'http';
		else if (searchParams.get('https')) socks5ProxyMode = 'https';
		else if (searchParams.get('turn')) socks5ProxyMode = 'turn';
		else if (searchParams.get('sstp')) socks5ProxyMode = 'sstp';
		else socks5ProxyMode = socks5ProxyMode || 'socks5';
	} catch (err) {
		console.error('解析SOCKS5地址失败:', err.message);
		socks5ProxyMode = null;
	}
	saveProxySnapshot();
	return proxyCtx;
}

const PROXY_DEFAULT_PORTS: Record<string, number> = { socks5: 1080, http: 80, https: 443, turn: 3478, sstp: 443 };

export function getDefaultProxyPort(proxyKind: any) {
	return PROXY_DEFAULT_PORTS[String(proxyKind || '').toLowerCase()] || 80;
}

const SOCKS5_BASE64_REGEX = /^(?:[A-Z0-9+/]{4})*(?:[A-Z0-9+/]{2}==|[A-Z0-9+/]{3}=)?$/i, IPV6_BRACKETS_REGEX = /^\[.*\]$/;

export function parseSocks5Account(address: any, defaultPort = 80) {
	address = String(address || '').trim().replace(/^(socks5|http|https|turn|sstp):\/\//i, '').split('#')[0].trim();
	const firstAt = address.lastIndexOf("@");
	if (firstAt !== -1) {
		let auth = address.slice(0, firstAt).replaceAll("%3D", "=");
		if (!auth.includes(":") && SOCKS5_BASE64_REGEX.test(auth)) auth = atob(auth);
		address = `${auth}@${address.slice(firstAt + 1)}`;
	}

	const atIndex = address.lastIndexOf("@");
	const hostPart = (atIndex === -1 ? address : address.slice(atIndex + 1)).split('/')[0];
	const authPart = atIndex === -1 ? "" : address.slice(0, atIndex);
	const [username, password] = authPart ? authPart.split(":") : [];
	if (authPart && !password) throw new Error('无效的 SOCKS 地址格式：认证部分必须是 "username:password" 的形式');

	let hostname = hostPart, port = defaultPort;
	if (hostPart.includes("]:")) {
		const [ipv6Host, ipv6Port = ""] = hostPart.split("]:");
		hostname = ipv6Host + "]";
		port = Number(ipv6Port.replace(/[^\d]/g, ""));
	} else if (!hostPart.startsWith("[")) {
		const parts = hostPart.split(":");
		if (parts.length === 2) {
			hostname = parts[0];
			port = Number(parts[1].replace(/[^\d]/g, ""));
		}
	}

	if (isNaN(port)) throw new Error('无效的 SOCKS 地址格式：端口号必须是数字');
	if (hostname.includes(":") && !IPV6_BRACKETS_REGEX.test(hostname)) throw new Error('无效的 SOCKS 地址格式：IPv6 地址必须用方括号括起来，如 [2001:db8::1]');
	return { username, password, hostname, port };
}
