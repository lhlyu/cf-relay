import { matchesUuidBytes, forwardTrojanUdpData, parseSocksAddress, parseVlessAddress } from "./parsers.ts";
import {
	closeSocketQuietly,
	forwardTcpData,
	forwardUdpData,
	isSpeedTestSite,
	createUplinkGrainStream,
	buildLocal204Response,
} from "./stream.ts";
import { getByteLength, getErrorMessage, log, sha224Bytes, TEXT_ENCODER, toUint8Array } from "../utils/common.ts";

export { getByteLength };

const HPACK_HUFFMAN_BIT_LENGTHS = new Uint8Array([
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
	30,
]);

const BASE62_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const XHTTP_FIRST_PACKET_MAX_BYTES = 64 * 1024;

export function getDevicePaddingHeaders(yourUUID: string): [string, string] {
	return [yourUUID.slice(1, 7), "_" + yourUUID.slice(25, 31)];
}

function verifyXhttpPadding(request: Request, deviceHeaderName: string, deviceHeaderKey: string): boolean {
	let paddingHeaderValue = "";
	const headerValue = request.headers.get(deviceHeaderName);
	if (headerValue) {
		paddingHeaderValue = headerValue;
		try {
			const parsedUrl = new URL(headerValue, "https://x.invalid");
			const queryValue = parsedUrl.searchParams.get(deviceHeaderKey);
			if (queryValue) paddingHeaderValue = queryValue;
		} catch {}
	} else {
		const reqUrl = new URL(request.url);
		paddingHeaderValue = reqUrl.searchParams.get(deviceHeaderKey) || "";
	}
	if (!paddingHeaderValue) return true;

	const byteData = TEXT_ENCODER.encode(paddingHeaderValue);
	let totalBits = 0;
	for (let i = 0; i < byteData.length; i++) {
		totalBits += HPACK_HUFFMAN_BIT_LENGTHS[byteData[i]];
	}
	const padLen = Math.ceil(totalBits / 8);
	return padLen >= 98 && padLen <= 1002;
}

function generateXhttpPadding(padLen: number): string {
	const charsetLength = BASE62_CHARSET.length;
	let outputResult = "";
	for (let i = 0; i < padLen; i++) {
		outputResult += BASE62_CHARSET[Math.floor(Math.random() * charsetLength)];
	}
	return outputResult;
}

export function invalidateTcpGeneration(remoteConnWrapper: any): void {
	if (!remoteConnWrapper) return;
	remoteConnWrapper.generation = (Number.isInteger(remoteConnWrapper.generation) ? remoteConnWrapper.generation : 0) + 1;
	const socket = remoteConnWrapper.socket;
	remoteConnWrapper.socket = null;
	remoteConnWrapper.downlinkController = null;
	remoteConnWrapper.downlinkDrain = Promise.resolve();
	try {
		socket?.close?.();
	} catch {}
}

export function beginTcpGeneration(remoteConnWrapper: any): { generation: number; downlinkDrain: Promise<unknown> } {
	if (!Number.isInteger(remoteConnWrapper.generation)) remoteConnWrapper.generation = 0;
	const generation = ++remoteConnWrapper.generation;
	const previousSocket = remoteConnWrapper.socket;
	remoteConnWrapper.socket = null;
	const previousDownlink = remoteConnWrapper.downlinkController;
	remoteConnWrapper.downlinkController = null;
	const previousDrain = remoteConnWrapper.downlinkDrain || Promise.resolve();

	let currentDrain: Promise<unknown>;
	try {
		currentDrain = previousDownlink?.stopAndFlush?.() || Promise.resolve();
	} catch (error) {
		currentDrain = Promise.reject(error);
	}

	const downlinkDrain = Promise.all([previousDrain, currentDrain]);
	// 预先挂接 catch，防止新拨号尚未完成时旧连接 drain 失败触发未处理的 rejection
	downlinkDrain.catch(() => {});
	remoteConnWrapper.downlinkDrain = downlinkDrain;
	try {
		previousSocket?.close?.();
	} catch {}
	return { generation, downlinkDrain };
}

interface XhttpFirstPacket {
	protocol: string;
	hostname: string;
	port: number;
	isUDP: boolean;
	rawData: Uint8Array;
	rawPacket: Uint8Array | null;
	respHeader: Uint8Array | null;
	reader: ReadableStreamDefaultReader<Uint8Array>;
}

function tryParseVlessFirstPacket(data: Uint8Array, token: string) {
	const length = data.byteLength;
	if (length < 18) return { status: "need_more" as const };
	if (!matchesUuidBytes(data, 1, token)) return { status: "invalid" as const };

	const optLen = data[17];
	const cmdIndex = 18 + optLen;
	if (length < cmdIndex + 1) return { status: "need_more" as const };

	const cmd = data[cmdIndex];
	if (cmd !== 1 && cmd !== 2) return { status: "invalid" as const };

	const portIndex = cmdIndex + 1;
	if (length < portIndex + 3) return { status: "need_more" as const };

	const port = (data[portIndex] << 8) | data[portIndex + 1];
	const addrResult = parseVlessAddress(data, portIndex + 2);
	if (addrResult.status !== "ok" || !addrResult.hostname || addrResult.nextOffset === undefined) {
		return { status: addrResult.status };
	}

	return {
		status: "ok" as const,
		result: {
			protocol: "vl" + "ess",
			hostname: addrResult.hostname,
			port,
			isUDP: cmd === 2,
			rawData: data.subarray(addrResult.nextOffset),
			respHeader: new Uint8Array([data[0], 0]),
			rawPacket: null as Uint8Array | null,
		},
	};
}

function tryParseTrojanFirstPacket(data: Uint8Array, expectedTrojanHashBytes: Uint8Array) {
	const length = data.byteLength;
	if (length < 58) return { status: "need_more" as const };
	if (data[56] !== 0x0d || data[57] !== 0x0a) return { status: "invalid" as const };
	for (let i = 0; i < 56; i++) {
		if (data[i] !== expectedTrojanHashBytes[i]) return { status: "invalid" as const };
	}

	const socksStart = 58;
	if (length < socksStart + 2) return { status: "need_more" as const };
	const cmd = data[socksStart];
	if (cmd !== 1 && cmd !== 3) return { status: "invalid" as const };

	const addrResult = parseSocksAddress(data, socksStart + 1, 4);
	if (addrResult.status !== "ok" || !addrResult.hostname || addrResult.nextOffset === undefined) {
		return { status: addrResult.status };
	}

	const cursor = addrResult.nextOffset;
	const port = (data[cursor] << 8) | data[cursor + 1];
	if (data[cursor + 2] !== 0x0d || data[cursor + 3] !== 0x0a) return { status: "invalid" as const };

	return {
		status: "ok" as const,
		result: {
			protocol: "trojan",
			hostname: addrResult.hostname,
			port,
			isUDP: cmd === 3,
			rawData: data.subarray(cursor + 4),
			rawPacket: data,
			respHeader: null as Uint8Array | null,
		},
	};
}

async function readXhttpFirstPacket(
	reader: ReadableStreamDefaultReader<Uint8Array>,
	token: string,
): Promise<XhttpFirstPacket | null> {
	const expectedTrojanHashBytes = sha224Bytes(token);
	let buffer = new Uint8Array(1024);
	let offset = 0;

	while (true) {
		const { value, done } = await reader.read();
		if (done) {
			if (offset === 0) return null;
			break;
		}

		const chunk = toUint8Array(value);
		if (offset + chunk.byteLength > XHTTP_FIRST_PACKET_MAX_BYTES) return null;
		if (offset + chunk.byteLength > buffer.byteLength) {
			const nextSize = Math.min(XHTTP_FIRST_PACKET_MAX_BYTES, Math.max(buffer.byteLength * 2, offset + chunk.byteLength));
			const newBuffer = new Uint8Array(nextSize);
			newBuffer.set(buffer.subarray(0, offset));
			buffer = newBuffer;
		}

		buffer.set(chunk, offset);
		offset += chunk.byteLength;

		const currentPayload = buffer.subarray(0, offset);
		const trojanResult = tryParseTrojanFirstPacket(currentPayload, expectedTrojanHashBytes);
		if (trojanResult.status === "ok") return { ...trojanResult.result, reader };

		const vlessResult = tryParseVlessFirstPacket(currentPayload, token);
		if (vlessResult.status === "ok") return { ...vlessResult.result, reader };

		if (trojanResult.status === "invalid" && vlessResult.status === "invalid") return null;
	}

	const finalData = buffer.subarray(0, offset);
	const finalTrojan = tryParseTrojanFirstPacket(finalData, expectedTrojanHashBytes);
	if (finalTrojan.status === "ok") return { ...finalTrojan.result, reader };

	const finalVless = tryParseVlessFirstPacket(finalData, token);
	if (finalVless.status === "ok") return { ...finalVless.result, reader };

	return null;
}

function createXhttpUdpBridge(controller: ReadableStreamDefaultController<Uint8Array>) {
	let isClosed = false;
	return {
		readyState: WebSocket.OPEN,
		send(data: any) {
			if (isClosed) return;
			try {
				controller.enqueue(toUint8Array(data));
			} catch {
				isClosed = true;
				this.readyState = WebSocket.CLOSED;
			}
		},
		close() {
			if (isClosed) return;
			isClosed = true;
			this.readyState = WebSocket.CLOSED;
			try {
				controller.close();
			} catch {}
		},
	};
}

function handleXhttpUdpRequest(
	firstPacket: XhttpFirstPacket,
	reader: ReadableStreamDefaultReader<Uint8Array>,
	request: Request,
	proxyCtx: any,
	responseHeaders: Headers,
): Response {
	const trojanUdpCtx: any = { buffer: new Uint8Array(0), fallbackAddress: proxyCtx.trojanFallbackAddress };
	const isTrojan = firstPacket.protocol === "trojan";

	return new Response(
		new ReadableStream({
			async start(controller) {
				const xhttpBridge = createXhttpUdpBridge(controller);
				let udpRespHeader = firstPacket.respHeader;
				let forwardFailed = false;

				try {
					if (isTrojan) {
						trojanUdpCtx.targetHost = firstPacket.hostname;
						trojanUdpCtx.targetPort = firstPacket.port;
						if (trojanUdpCtx.fallbackAddress) {
							await forwardTrojanUdpData(firstPacket.rawPacket, xhttpBridge, trojanUdpCtx, request);
						}
					}

					const shouldForwardInitialRaw = !(isTrojan && trojanUdpCtx.fallbackAddress) && firstPacket.rawData.byteLength > 0;
					if (shouldForwardInitialRaw) {
						if (isTrojan) await forwardTrojanUdpData(firstPacket.rawData, xhttpBridge, trojanUdpCtx, request);
						else await forwardUdpData(firstPacket.rawData, xhttpBridge, udpRespHeader, request);
						udpRespHeader = null;
					}

					while (true) {
						const { done, value } = await reader.read();
						if (done) break;
						if (!value || value.byteLength === 0) continue;
						if (isTrojan) await forwardTrojanUdpData(value, xhttpBridge, trojanUdpCtx, request);
						else await forwardUdpData(value, xhttpBridge, udpRespHeader, request);
						udpRespHeader = null;
					}
				} catch (err) {
					forwardFailed = true;
					log(`[埃克斯HTTP转发] 处理失败: ${getErrorMessage(err)}`);
					closeSocketQuietly(xhttpBridge);
				} finally {
					const keepTrojanFallbackUdp = !forwardFailed && isTrojan && trojanUdpCtx.fallbackAddress && trojanUdpCtx.fallbackSocket;
					if (!keepTrojanFallbackUdp) {
						try {
							trojanUdpCtx.fallbackSocket?.close();
						} catch {}
						closeSocketQuietly(xhttpBridge);
					}
					try {
						reader.releaseLock();
					} catch {}
				}
			},
			cancel() {
				try {
					trojanUdpCtx.fallbackSocket?.close();
				} catch {}
				try {
					reader.releaseLock();
				} catch {}
			},
		}),
		{ status: 200, headers: responseHeaders },
	);
}

export async function handleXhttpRequest(request: Request, yourUUID: string, proxyCtx: any = {}): Promise<Response> {
	if (!request.body) return new Response("Bad Request", { status: 400 });

	const [deviceHeaderName, deviceHeaderKey] = getDevicePaddingHeaders(yourUUID);
	if (!verifyXhttpPadding(request, deviceHeaderName, deviceHeaderKey)) {
		return new Response("Bad Request", { status: 400 });
	}

	const reader = request.body.getReader();
	const firstPacket = await readXhttpFirstPacket(reader, yourUUID);
	if (!firstPacket) {
		try {
			reader.releaseLock();
		} catch {}
		return new Response("Invalid request", { status: 400 });
	}

	if (isSpeedTestSite(firstPacket.hostname) && proxyCtx.proxyType === null) {
		try {
			reader.releaseLock();
		} catch {}
		return new Response(buildLocal204Response(firstPacket.respHeader), {
			status: 200,
			headers: {
				"Content-Type": "application/octet-stream",
				"X-Accel-Buffering": "no",
				"Cache-Control": "no-store",
			},
		});
	}

	if (firstPacket.isUDP && firstPacket.protocol !== "trojan" && firstPacket.port !== 53) {
		try {
			reader.releaseLock();
		} catch {}
		return new Response("UDP is not supported", { status: 400 });
	}

	const responseHeaders = new Headers({
		"Content-Type": "application/octet-stream",
		"X-Accel-Buffering": "no",
		"Cache-Control": "no-store",
	});

	try {
		const responseUrl = new URL("https://x.invalid/");
		responseUrl.searchParams.set(deviceHeaderKey, generateXhttpPadding(100 + Math.floor(Math.random() * 901)));
		responseHeaders.set(deviceHeaderName, responseUrl.toString());
	} catch {}

	if (firstPacket.isUDP) {
		return handleXhttpUdpRequest(firstPacket, reader, request, proxyCtx, responseHeaders);
	}

	try {
		reader.releaseLock();
	} catch {}

	const remoteConnWrapper: any = { socket: null, connectingPromise: null, retryConnect: null, downlinkDrain: Promise.resolve() };
	const abortController = new AbortController();
	let isCleanedUp = false;
	const cleanup = (reason?: any) => {
		if (isCleanedUp) return;
		isCleanedUp = true;
		try {
			abortController.abort(reason);
		} catch {}
		invalidateTcpGeneration(remoteConnWrapper);
	};

	const dummyWebSocket = { readyState: WebSocket.OPEN };
	let socket: any;
	try {
		socket = await forwardTcpData(
			firstPacket.hostname,
			firstPacket.port,
			firstPacket.rawData,
			dummyWebSocket,
			firstPacket.respHeader,
			remoteConnWrapper,
			yourUUID,
			request,
			proxyCtx,
			firstPacket.protocol === "trojan",
			firstPacket.rawPacket,
			true,
		);
	} catch (err) {
		log(`[埃克斯HTTP-Pipe] 连接失败: ${getErrorMessage(err)}`);
		cleanup(err);
		return new Response("bad gateway", { status: 502 });
	}

	if (!socket) {
		cleanup(new Error("socket is null"));
		return new Response("bad gateway", { status: 502 });
	}

	const requestBody = request.body;
	const uplinkPromise = (async () => {
		const uplinkCoalescer = createUplinkGrainStream();
		const pumpPromise = uplinkCoalescer.readable.pipeTo(socket.writable, { signal: abortController.signal });
		void pumpPromise.catch(cleanup);

		const uplinkReader = requestBody.getReader();
		const cancelUplinkReader = () => {
			try {
				uplinkReader.cancel(abortController.signal.reason).catch(() => {});
			} catch {}
		};
		abortController.signal.addEventListener("abort", cancelUplinkReader, { once: true });

		try {
			while (true) {
				const { done, value } = await uplinkReader.read();
				if (done) break;
				if (value?.byteLength) await uplinkCoalescer.write(value);
			}
		} finally {
			abortController.signal.removeEventListener("abort", cancelUplinkReader);
			try {
				uplinkReader.releaseLock();
			} catch {}
			try {
				await uplinkCoalescer.finish();
			} catch {}
		}
		await pumpPromise;
	})();

	const responseStream =
		typeof IdentityTransformStream !== "undefined" ? new IdentityTransformStream() : new TransformStream();
	const downlinkPromise = (async () => {
		const writer = responseStream.writable.getWriter();
		try {
			if (getByteLength(firstPacket.respHeader) > 0) await writer.write(firstPacket.respHeader);
		} catch (error) {
			try {
				await writer.abort(error);
			} catch {}
			throw error;
		} finally {
			try {
				writer.releaseLock();
			} catch {}
		}
		await socket.readable.pipeTo(responseStream.writable, { signal: abortController.signal });
	})();

	void uplinkPromise.catch(cleanup);
	void downlinkPromise.then(() => cleanup(), cleanup);
	void Promise.allSettled([uplinkPromise, downlinkPromise]);

	return new Response(responseStream.readable, { status: 200, headers: responseHeaders });
}
