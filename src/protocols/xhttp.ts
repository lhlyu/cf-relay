import { matchesUuidBytes, forwardTrojanUdpData, VLESS_TEXT_DECODER } from "./parsers.ts";
import { closeSocketQuietly, forwardTcpData, forwardUdpData, isSpeedTestSite, createUplinkGrainStream, buildLocal204Response } from "./stream.ts";
import { log, sha224 } from "../utils/common.ts";

export function getDevicePaddingHeaders(yourUUID: any) {
	return [yourUUID.slice(1, 7), '_' + yourUUID.slice(25, 31)];
}

function verifyXhttpPadding(request: any, deviceHeaderName: any, deviceHeaderKey: any) {
	let paddingHeaderValue = '';
	const headerValue = request.headers.get(deviceHeaderName);
	if (headerValue) {
		paddingHeaderValue = headerValue;
		try {
			const parsedUrl = new URL(headerValue, 'https://x.invalid');
			const queryValue = parsedUrl.searchParams.get(deviceHeaderKey);
			if (queryValue) paddingHeaderValue = queryValue;
		} catch (e) { }
	} else {
		const reqUrl = new URL(request.url);
		paddingHeaderValue = reqUrl.searchParams.get(deviceHeaderKey) || '';
	}
	if (!paddingHeaderValue) return true;
	const byteData = new TextEncoder().encode(paddingHeaderValue);
	let totalBits = 0;
	for (let i = 0; i < byteData.length; i++) {
		totalBits += [
			13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
			28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
			6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
			5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
			13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
			7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
			15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
			6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
			20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
			24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
			22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
			21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
			26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
			19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
			20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
			26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
			30
		][byteData[i]];
	}
	const padLen = Math.ceil(totalBits / 8);
	return padLen >= 98 && padLen <= 1002;
}

const BASE62_CHARSET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

function generateXhttpPadding(padLen: any) {
	const charsetLength = BASE62_CHARSET.length;
	let outputResult = '';
	for (let i = 0; i < padLen; i++) {
		outputResult += BASE62_CHARSET[Math.floor(Math.random() * charsetLength)];
	}
	return outputResult;
}

export async function handleXhttpRequest(request: any, yourUUID: any, proxyCtx: any = {}) {
	if (!request.body) return new Response('Bad Request', { status: 400 });
	const [deviceHeaderName, deviceHeaderKey] = getDevicePaddingHeaders(yourUUID);
	if (!verifyXhttpPadding(request, deviceHeaderName, deviceHeaderKey)) return new Response('Bad Request', { status: 400 });
	const reader = request.body.getReader();
	const firstPacket = await readXhttpFirstPacket(reader, yourUUID);
	if (!firstPacket) {
		try { reader.releaseLock() } catch (e) { }
		return new Response('Invalid request', { status: 400 });
	}
	if (isSpeedTestSite(firstPacket.hostname) && proxyCtx.proxyType === null) {
		try { reader.releaseLock() } catch (e) { }
		return new Response(buildLocal204Response(firstPacket.respHeader), {
			status: 200,
			headers: {
				'Content-Type': 'application/octet-stream',
				'X-Accel-Buffering': 'no',
				'Cache-Control': 'no-store'
			}
		});
	}
	if (firstPacket.isUDP && firstPacket.protocol !== 'trojan' && firstPacket.port !== 53) {
		try { reader.releaseLock() } catch (e) { }
		return new Response('UDP is not supported', { status: 400 });
	}

	const responseHeaders = new Headers({
		'Content-Type': 'application/octet-stream',
		'X-Accel-Buffering': 'no',
		'Cache-Control': 'no-store'
	});

	try {
		const responseUrl = new URL('https://x.invalid/');
		responseUrl.searchParams.set(deviceHeaderKey, generateXhttpPadding(100 + Math.floor(Math.random() * 901)));
		responseHeaders.set(deviceHeaderName, responseUrl.toString());
	} catch (e) { }

	if (firstPacket.isUDP) return handleXhttpUdpRequest(firstPacket, reader, request, proxyCtx, responseHeaders);

	try { reader.releaseLock() } catch (e) { }

	const remoteConnWrapper: any = { socket: null, connectingPromise: null, retryConnect: null, downlinkDrain: Promise.resolve() };
	const abortController = new AbortController();
	let isCleanedUp = false;
	const cleanup = (reason?: any) => {
		if (isCleanedUp) return;
		isCleanedUp = true;
		try { abortController.abort(reason) } catch (e) { }
		invalidateTcpGeneration(remoteConnWrapper);
	};

	const dummyWebSocket = { readyState: WebSocket.OPEN };

	let socket;
	try {
		socket = await forwardTcpData(firstPacket.hostname, firstPacket.port, firstPacket.rawData, dummyWebSocket, firstPacket.respHeader, remoteConnWrapper, yourUUID, request, proxyCtx, firstPacket.protocol === 'trojan', firstPacket.rawPacket, true);
	} catch (err) {
		log(`[埃克斯HTTP-Pipe] 连接失败: ${err?.message || err}`);
		cleanup(err);
		return new Response('bad gateway', { status: 502 });
	}
	if (!socket) {
		cleanup(new Error('socket is null'));
		return new Response('bad gateway', { status: 502 });
	}

	const uplinkPromise = (async () => {
		const uplinkCoalescer = createUplinkGrainStream();
		const pumpPromise = uplinkCoalescer.readable.pipeTo(socket.writable, { signal: abortController.signal });
		void pumpPromise.catch(cleanup);
		const uplinkReader = request.body.getReader();
		const cancelUplinkReader = () => {
			try { uplinkReader.cancel(abortController.signal.reason).catch(() => { }); } catch (e) { }
		};
		abortController.signal.addEventListener('abort', cancelUplinkReader, { once: true });
		try {
			try {
				while (true) {
					const { done, value } = await uplinkReader.read();
					if (done) break;
					if (value?.byteLength) await uplinkCoalescer.write(value);
				}
			} finally {
				abortController.signal.removeEventListener('abort', cancelUplinkReader);
				try { uplinkReader.releaseLock() } catch (e) { }
			}
		} finally {
			try { await uplinkCoalescer.finish() } catch (e) { }
		}
		await pumpPromise;
	})();

	const responseStream = typeof IdentityTransformStream !== 'undefined'
		? new IdentityTransformStream()
		: new TransformStream();
	const downlinkPromise = (async () => {
		const writer = responseStream.writable.getWriter();
		try {
			if (getByteLength(firstPacket.respHeader) > 0) await writer.write(firstPacket.respHeader);
		} catch (error) {
			try { await writer.abort(error) } catch (e) { }
			throw error;
		} finally {
			try { writer.releaseLock() } catch (e) { }
		}
		await socket.readable.pipeTo(responseStream.writable, { signal: abortController.signal });
	})();

	void uplinkPromise.catch(cleanup);
	void downlinkPromise.then(() => cleanup(), cleanup);
	void Promise.allSettled([uplinkPromise, downlinkPromise]);

	return new Response(responseStream.readable, { status: 200, headers: responseHeaders });
}

function handleXhttpUdpRequest(firstPacket: any, reader: any, request: any, proxyCtx: any, responseHeaders: any) {
	const trojanUdpCtx: any = { buffer: new Uint8Array(0), fallbackAddress: proxyCtx.trojanFallbackAddress };
	return new Response(new ReadableStream({
		async start(controller) {
			let isClosed = false;
			let udpRespHeader = firstPacket.respHeader;
			const xhttpBridge = {
				readyState: WebSocket.OPEN,
				send(data: any) {
					if (isClosed) return;
					try {
						const chunk = data instanceof Uint8Array
							? data
							: data instanceof ArrayBuffer
								? new Uint8Array(data)
								: ArrayBuffer.isView(data)
									? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
									: new Uint8Array(data);
						controller.enqueue(chunk);
					} catch (e) {
						isClosed = true;
						this.readyState = WebSocket.CLOSED;
					}
				},
				close() {
					if (isClosed) return;
					isClosed = true;
					this.readyState = WebSocket.CLOSED;
					try { controller.close() } catch (e) { }
				}
			};
			let forwardFailed = false;
			try {
				if (firstPacket.protocol === 'trojan') {
					trojanUdpCtx.targetHost = firstPacket.hostname;
					trojanUdpCtx.targetPort = firstPacket.port;
					if (trojanUdpCtx.fallbackAddress) await forwardTrojanUdpData(firstPacket.rawPacket, xhttpBridge, trojanUdpCtx, request);
				}
				if (!(firstPacket.protocol === 'trojan' && trojanUdpCtx.fallbackAddress) && firstPacket.rawData?.byteLength) {
					if (firstPacket.protocol === 'trojan') await forwardTrojanUdpData(firstPacket.rawData, xhttpBridge, trojanUdpCtx, request);
					else await forwardUdpData(firstPacket.rawData, xhttpBridge, udpRespHeader, request);
					udpRespHeader = null;
				}
				while (true) {
					const { done, value } = await reader.read();
					if (done) break;
					if (!value || value.byteLength === 0) continue;
					if (firstPacket.protocol === 'trojan') await forwardTrojanUdpData(value, xhttpBridge, trojanUdpCtx, request);
					else await forwardUdpData(value, xhttpBridge, udpRespHeader, request);
					udpRespHeader = null;
				}
			} catch (err) {
				forwardFailed = true;
				log(`[埃克斯HTTP转发] 处理失败: ${err?.message || err}`);
				closeSocketQuietly(xhttpBridge);
			} finally {
				const pumpTrojanFallbackUdp = !forwardFailed && firstPacket.protocol === 'trojan' && trojanUdpCtx.fallbackAddress && trojanUdpCtx.fallbackSocket;
				if (!pumpTrojanFallbackUdp) {
					try { trojanUdpCtx.fallbackSocket?.close() } catch (e) { }
					closeSocketQuietly(xhttpBridge);
				}
				try { reader.releaseLock() } catch (e) { }
			}
		},
		cancel() {
			try { trojanUdpCtx.fallbackSocket?.close() } catch (e) { }
			try { reader.releaseLock() } catch (e) { }
		}
	}), { status: 200, headers: responseHeaders });
}

export function getByteLength(data: any) {
	if (!data) return 0;
	if (typeof data.byteLength === 'number') return data.byteLength;
	if (typeof data.length === 'number') return data.length;
	return 0;
}

export function invalidateTcpGeneration(remoteConnWrapper: any) {
	if (!remoteConnWrapper) return;
	remoteConnWrapper.generation = (Number.isInteger(remoteConnWrapper.generation) ? remoteConnWrapper.generation : 0) + 1;
	const socket = remoteConnWrapper.socket;
	remoteConnWrapper.socket = null;
	remoteConnWrapper.downlinkController = null;
	remoteConnWrapper.downlinkDrain = Promise.resolve();
	try { socket?.close?.() } catch (e) { }
}

export function beginTcpGeneration(remoteConnWrapper: any) {
	if (!Number.isInteger(remoteConnWrapper.generation)) remoteConnWrapper.generation = 0;
	const generation = ++remoteConnWrapper.generation;
	const previousSocket = remoteConnWrapper.socket;
	remoteConnWrapper.socket = null;
	const previousDownlink = remoteConnWrapper.downlinkController;
	remoteConnWrapper.downlinkController = null;
	const previousDrain = remoteConnWrapper.downlinkDrain || Promise.resolve();
	let currentDrain;
	try { currentDrain = previousDownlink?.stopAndFlush?.() || Promise.resolve() }
	catch (error) { currentDrain = Promise.reject(error) }
	const downlinkDrain = Promise.all([previousDrain, currentDrain]);
	// Installation awaits this promise; attach a handler immediately in case draining fails before dialing completes.
	downlinkDrain.catch(() => { });
	remoteConnWrapper.downlinkDrain = downlinkDrain;
	try { previousSocket?.close?.() } catch (e) { }
	return { generation, downlinkDrain };
}

async function readXhttpFirstPacket(reader: any, token: any) {
	const decoder = VLESS_TEXT_DECODER;

	const tryParseVlessFirst = (data: any) => {
		const length = data.byteLength;
		if (length < 18) return { status: 'need_more' };
		if (!matchesUuidBytes(data, 1, token)) return { status: 'invalid' };

		const optLen = data[17];
		const cmdIndex = 18 + optLen;
		if (length < cmdIndex + 1) return { status: 'need_more' };

		const cmd = data[cmdIndex];
		if (cmd !== 1 && cmd !== 2) return { status: 'invalid' };

		const portIndex = cmdIndex + 1;
		if (length < portIndex + 3) return { status: 'need_more' };

		const port = (data[portIndex] << 8) | data[portIndex + 1];
		const addressType = data[portIndex + 2];
		const addressIndex = portIndex + 3;
		let headerLen = -1;
		let hostname = '';

		if (addressType === 1) {
			if (length < addressIndex + 4) return { status: 'need_more' };
			hostname = `${data[addressIndex]}.${data[addressIndex + 1]}.${data[addressIndex + 2]}.${data[addressIndex + 3]}`;
			headerLen = addressIndex + 4;
		} else if (addressType === 2) {
			if (length < addressIndex + 1) return { status: 'need_more' };
			const domainLen = data[addressIndex];
			if (length < addressIndex + 1 + domainLen) return { status: 'need_more' };
			hostname = decoder.decode(data.subarray(addressIndex + 1, addressIndex + 1 + domainLen));
			headerLen = addressIndex + 1 + domainLen;
		} else if (addressType === 3) {
			if (length < addressIndex + 16) return { status: 'need_more' };
			const ipv6 = [];
			for (let i = 0; i < 8; i++) {
				const base = addressIndex + i * 2;
				ipv6.push(((data[base] << 8) | data[base + 1]).toString(16));
			}
			hostname = ipv6.join(':');
			headerLen = addressIndex + 16;
		} else return { status: 'invalid' };

		if (!hostname) return { status: 'invalid' };

		return {
			status: 'ok',
			result: {
				protocol: 'vl' + 'ess',
				hostname,
				port,
				isUDP: cmd === 2,
				rawData: data.subarray(headerLen),
				respHeader: new Uint8Array([data[0], 0]),
				rawPacket: null as Uint8Array | null,
			}
		};
	};

	const tryParseTrojanFirst = (data: any) => {
		const passwordHashHex = sha224(token);
		const passwordHashBytes = new TextEncoder().encode(passwordHashHex);
		const length = data.byteLength;
		if (length < 58) return { status: 'need_more' };
		if (data[56] !== 0x0d || data[57] !== 0x0a) return { status: 'invalid' };
		for (let i = 0; i < 56; i++) {
			if (data[i] !== passwordHashBytes[i]) return { status: 'invalid' };
		}

		const socksStart = 58;
		if (length < socksStart + 2) return { status: 'need_more' };
		const cmd = data[socksStart];
		if (cmd !== 1 && cmd !== 3) return { status: 'invalid' };
		const isUDP = cmd === 3;

		const atype = data[socksStart + 1];
		let cursor = socksStart + 2;
		let hostname = '';

		if (atype === 1) {
			if (length < cursor + 4) return { status: 'need_more' };
			hostname = `${data[cursor]}.${data[cursor + 1]}.${data[cursor + 2]}.${data[cursor + 3]}`;
			cursor += 4;
		} else if (atype === 3) {
			if (length < cursor + 1) return { status: 'need_more' };
			const domainLen = data[cursor];
			if (length < cursor + 1 + domainLen) return { status: 'need_more' };
			hostname = decoder.decode(data.subarray(cursor + 1, cursor + 1 + domainLen));
			cursor += 1 + domainLen;
		} else if (atype === 4) {
			if (length < cursor + 16) return { status: 'need_more' };
			const ipv6 = [];
			for (let i = 0; i < 8; i++) {
				const base = cursor + i * 2;
				ipv6.push(((data[base] << 8) | data[base + 1]).toString(16));
			}
			hostname = ipv6.join(':');
			cursor += 16;
		} else return { status: 'invalid' };

		if (!hostname) return { status: 'invalid' };
		if (length < cursor + 4) return { status: 'need_more' };

		const port = (data[cursor] << 8) | data[cursor + 1];
		if (data[cursor + 2] !== 0x0d || data[cursor + 3] !== 0x0a) return { status: 'invalid' };
		const dataOffset = cursor + 4;

		return {
			status: 'ok',
			result: {
				protocol: 'trojan',
				hostname,
				port,
				isUDP,
				rawData: data.subarray(dataOffset),
				rawPacket: data,
				respHeader: null as Uint8Array | null,
			}
		};
	};

	let buffer = new Uint8Array(1024);
	let offset = 0;

	while (true) {
		const { value, done } = await reader.read();
		if (done) {
			if (offset === 0) return null;
			break;
		}

		const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
		if (offset + chunk.byteLength > buffer.byteLength) {
			const newBuffer = new Uint8Array(Math.max(buffer.byteLength * 2, offset + chunk.byteLength));
			newBuffer.set(buffer.subarray(0, offset));
			buffer = newBuffer;
		}

		buffer.set(chunk, offset);
		offset += chunk.byteLength;

		const currentPayload = buffer.subarray(0, offset);
		const trojanResult = tryParseTrojanFirst(currentPayload);
		if (trojanResult.status === 'ok') return { ...trojanResult.result, reader };

		const vlessResult = tryParseVlessFirst(currentPayload);
		if (vlessResult.status === 'ok') return { ...vlessResult.result, reader };

		if (trojanResult.status === 'invalid' && vlessResult.status === 'invalid') return null;
	}

	const finalData = buffer.subarray(0, offset);
	const finalTrojanResult = tryParseTrojanFirst(finalData);
	if (finalTrojanResult.status === 'ok') return { ...finalTrojanResult.result, reader };
	const finalVlessResult = tryParseVlessFirst(finalData);
	if (finalVlessResult.status === 'ok') return { ...finalVlessResult.result, reader };
	return null;
}
