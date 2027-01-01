import { parseTrojanRequest, parseVlessRequest, forwardTrojanUdpData } from "./parsers.ts";
import { forwardTcpData, forwardUdpData, isSpeedTestSite, createUplinkWriteQueue, buildLocal204Response } from "./stream.ts";
import { invalidateTcpGeneration } from "./xhttp.ts";
import { DOWNLINK_GRAIN_PACKET_BYTES } from "../state.ts";
import { concatByteArrays, getByteLength, getErrorMessage, log, toUint8Array } from "../utils/common.ts";

const GRPC_FLUSH_INTERVAL_MS = 1;

function encodeGrpcFrame(data: any): Uint8Array {
	const chunk = toUint8Array(data);
	const varintBytesList: number[] = [];
	let remaining = chunk.byteLength >>> 0;
	while (remaining > 127) {
		varintBytesList.push((remaining & 0x7f) | 0x80);
		remaining >>>= 7;
	}
	varintBytesList.push(remaining);

	const protobufLen = 1 + varintBytesList.length + chunk.byteLength;
	const frame = new Uint8Array(5 + protobufLen);
	frame[0] = 0;
	frame[1] = (protobufLen >>> 24) & 0xff;
	frame[2] = (protobufLen >>> 16) & 0xff;
	frame[3] = (protobufLen >>> 8) & 0xff;
	frame[4] = protobufLen & 0xff;
	frame[5] = 0x0a;
	frame.set(varintBytesList, 6);
	frame.set(chunk, 6 + varintBytesList.length);
	return frame;
}

function unwrapGrpcProtobufPayload(grpcPayload: Uint8Array): Uint8Array {
	if (grpcPayload.byteLength < 2 || grpcPayload[0] !== 0x0a) return grpcPayload;
	let shift = 0;
	let offset = 1;
	while (offset < grpcPayload.length) {
		const current = grpcPayload[offset++];
		if ((current & 0x80) === 0) return grpcPayload.subarray(offset);
		shift += 7;
		if (shift > 35) break;
	}
	return grpcPayload;
}

function createGrpcDownlinkBridge(controller: ReadableStreamDefaultController<Uint8Array>) {
	let isClosed = false;
	let sendQueue: Uint8Array[] = [];
	let queuedByteCount = 0;
	let flushTimer: ReturnType<typeof setTimeout> | null = null;
	let flushMicrotaskQueued = false;

	const flush = (force = false) => {
		flushMicrotaskQueued = false;
		if (flushTimer !== null) {
			clearTimeout(flushTimer);
			flushTimer = null;
		}
		if ((!force && isClosed) || queuedByteCount === 0) return;

		const out = new Uint8Array(queuedByteCount);
		let offset = 0;
		for (const item of sendQueue) {
			out.set(item, offset);
			offset += item.byteLength;
		}
		sendQueue = [];
		queuedByteCount = 0;

		try {
			controller.enqueue(out);
		} catch {
			isClosed = true;
			bridge.readyState = WebSocket.CLOSED;
		}
	};

	const scheduleFlush = () => {
		if (queuedByteCount >= DOWNLINK_GRAIN_PACKET_BYTES) {
			flush();
			return;
		}
		if (flushMicrotaskQueued || flushTimer !== null) return;
		flushMicrotaskQueued = true;
		queueMicrotask(() => {
			flushMicrotaskQueued = false;
			if (isClosed || queuedByteCount === 0 || flushTimer !== null) return;
			flushTimer = setTimeout(flush, GRPC_FLUSH_INTERVAL_MS);
		});
	};

	const bridge = {
		readyState: WebSocket.OPEN as number,
		send(data: any) {
			if (isClosed) return;
			const frame = encodeGrpcFrame(data);
			sendQueue.push(frame);
			queuedByteCount += frame.byteLength;
			scheduleFlush();
		},
		close() {
			if (this.readyState === WebSocket.CLOSED) return;
			flush(true);
			isClosed = true;
			this.readyState = WebSocket.CLOSED;
			try {
				controller.close();
			} catch {}
		},
		flush,
		get closed() {
			return isClosed;
		},
		forceMarkClosed() {
			flush(true);
			isClosed = true;
			this.readyState = WebSocket.CLOSED;
			if (flushTimer !== null) {
				clearTimeout(flushTimer);
				flushTimer = null;
			}
			try {
				controller.close();
			} catch {}
		},
	};

	return bridge;
}

interface GrpcSessionState {
	request: Request;
	yourUUID: string;
	proxyCtx: any;
	reader: ReadableStreamDefaultReader<Uint8Array>;
	remoteConnWrapper: any;
	trojanUdpCtx: any;
	grpcBridge: ReturnType<typeof createGrpcDownlinkBridge>;
	uplinkWriteQueue: ReturnType<typeof createUplinkWriteQueue>;
	isDnsQuery: boolean;
	isTrojanProtocol: boolean | null;
}

async function handleGrpcFirstPayload(state: GrpcSessionState, payload: Uint8Array): Promise<boolean> {
	const { request, yourUUID, proxyCtx, remoteConnWrapper, trojanUdpCtx, grpcBridge } = state;
	const firstPacketBytes = toUint8Array(payload);
	if (state.isTrojanProtocol === null) {
		state.isTrojanProtocol = firstPacketBytes.byteLength >= 58 && firstPacketBytes[56] === 0x0d && firstPacketBytes[57] === 0x0a;
	}

	if (state.isTrojanProtocol) {
		const parseResult = parseTrojanRequest(firstPacketBytes, yourUUID);
		if (parseResult?.hasError) throw new Error(parseResult.message || "Invalid trojan request");
		const { port, hostname, rawClientData, isUDP } = parseResult;
		log(`[gRPC] 木马首包: ${hostname}:${port} | UDP: ${isUDP ? "是" : "否"}`);
		if (isSpeedTestSite(hostname) && proxyCtx.proxyType === null) {
			grpcBridge.send(buildLocal204Response());
			return true;
		}
		if (isUDP) {
			state.isDnsQuery = true;
			trojanUdpCtx.targetHost = hostname;
			trojanUdpCtx.targetPort = port;
			if (trojanUdpCtx.fallbackAddress) {
				await forwardTrojanUdpData(firstPacketBytes, grpcBridge, trojanUdpCtx, request);
			} else if (getByteLength(rawClientData) > 0) {
				await forwardTrojanUdpData(rawClientData, grpcBridge, trojanUdpCtx, request);
			}
			return false;
		}
		await forwardTcpData(hostname, port, rawClientData, grpcBridge, null, remoteConnWrapper, yourUUID, request, proxyCtx, true, firstPacketBytes);
		return false;
	}

	state.isTrojanProtocol = false;
	const parseResult = parseVlessRequest(firstPacketBytes, yourUUID);
	if (parseResult?.hasError) throw new Error(parseResult.message || "Invalid 魏烈思 request");
	const { port, hostname, version, isUDP, rawClientData } = parseResult;
	log(`[gRPC] 魏烈思首包: ${hostname}:${port} | UDP: ${isUDP ? "是" : "否"}`);
	const respHeader = new Uint8Array([version, 0]);
	if (isSpeedTestSite(hostname) && proxyCtx.proxyType === null) {
		grpcBridge.send(buildLocal204Response(respHeader));
		return true;
	}
	if (isUDP) {
		if (port !== 53) throw new Error("UDP is not supported");
		state.isDnsQuery = true;
	}
	grpcBridge.send(respHeader);
	if (state.isDnsQuery) {
		await forwardUdpData(rawClientData, grpcBridge, null, request);
	} else {
		await forwardTcpData(hostname, port, rawClientData, grpcBridge, null, remoteConnWrapper, yourUUID, request, proxyCtx);
	}
	return false;
}

async function pumpGrpcInboundStream(state: GrpcSessionState): Promise<void> {
	const { reader, remoteConnWrapper, trojanUdpCtx, grpcBridge, uplinkWriteQueue, request } = state;
	let pending: Uint8Array<ArrayBuffer> = new Uint8Array(0);

	while (true) {
		const { done, value } = await reader.read();
		if (done) break;
		if (!value || value.byteLength === 0) continue;

		const currentChunk = toUint8Array(value);
		pending = pending.byteLength ? concatByteArrays(pending, currentChunk) : currentChunk;

		while (pending.byteLength >= 5) {
			const grpcLen = ((pending[1] << 24) >>> 0) | (pending[2] << 16) | (pending[3] << 8) | pending[4];
			const frameSize = 5 + grpcLen;
			if (pending.byteLength < frameSize) break;

			const grpcPayload = pending.subarray(5, frameSize);
			pending = pending.slice(frameSize);
			if (!grpcPayload.byteLength) continue;

			const payload = unwrapGrpcProtobufPayload(grpcPayload);
			if (!payload.byteLength) continue;

			if (state.isDnsQuery) {
				if (state.isTrojanProtocol) await forwardTrojanUdpData(payload, grpcBridge, trojanUdpCtx, request);
				else await forwardUdpData(payload, grpcBridge, null, request);
				continue;
			}

			if (remoteConnWrapper.socket || remoteConnWrapper.connectingPromise) {
				if (!(await uplinkWriteQueue.writeAndWait(payload, true))) {
					throw new Error("Remote socket is not ready");
				}
				continue;
			}

			const shouldFinish = await handleGrpcFirstPayload(state, payload);
			if (shouldFinish) return;
		}
		grpcBridge.flush();
	}
	await uplinkWriteQueue.waitIdle();
}

export async function handleGrpcRequest(request: Request, yourUUID: string, proxyCtx: any = {}) {
	if (!request.body) return new Response("Bad Request", { status: 400 });

	const reader = request.body.getReader();
	const remoteConnWrapper: any = { socket: null, connectingPromise: null, retryConnect: null, downlinkDrain: Promise.resolve() };
	const trojanUdpCtx: any = { buffer: new Uint8Array(0), fallbackAddress: proxyCtx.trojanFallbackAddress };
	const invalidateRemoteConn = () => invalidateTcpGeneration(remoteConnWrapper);

	let currentWriteSocket: any = null;
	let remoteWriter: WritableStreamDefaultWriter<Uint8Array> | null = null;
	let grpcUplinkQueue: ReturnType<typeof createUplinkWriteQueue> | null = null;

	const releaseRemoteWriter = () => {
		if (remoteWriter) {
			try {
				remoteWriter.releaseLock();
			} catch {}
			remoteWriter = null;
		}
		currentWriteSocket = null;
	};

	const grpcHeaders = new Headers({
		"Content-Type": "application/grpc",
		"grpc-status": "0",
		"X-Accel-Buffering": "no",
		"Cache-Control": "no-store",
	});

	const stream = new ReadableStream<Uint8Array>({
		async start(controller) {
			const grpcBridge = createGrpcDownlinkBridge(controller);

			const closeConnection = () => {
				if (grpcBridge.closed) return;
				grpcUplinkQueue?.clear();
				invalidateRemoteConn();
				grpcBridge.forceMarkClosed();
				releaseRemoteWriter();
				try {
					reader.releaseLock();
				} catch {}
				try {
					trojanUdpCtx.fallbackSocket?.close();
				} catch {}
			};

			const uplinkWriteQueue = createUplinkWriteQueue({
				getWriter: () => {
					const socket = remoteConnWrapper.socket;
					if (!socket) return null;
					if (socket !== currentWriteSocket) {
						releaseRemoteWriter();
						currentWriteSocket = socket;
						remoteWriter = socket.writable.getWriter();
					}
					return remoteWriter;
				},
				getConnectTask: () => remoteConnWrapper.connectingPromise,
				releaseWriter: releaseRemoteWriter,
				retryConnect: async () => {
					if (typeof remoteConnWrapper.retryConnect !== "function") throw new Error("retry unavailable");
					await remoteConnWrapper.retryConnect();
				},
				closeConnection,
				name: "gRPC上行",
			});
			grpcUplinkQueue = uplinkWriteQueue;

			const state: GrpcSessionState = {
				request,
				yourUUID,
				proxyCtx,
				reader,
				remoteConnWrapper,
				trojanUdpCtx,
				grpcBridge,
				uplinkWriteQueue,
				isDnsQuery: false,
				isTrojanProtocol: null,
			};

			let forwardFailed = false;
			try {
				await pumpGrpcInboundStream(state);
			} catch (err) {
				forwardFailed = true;
				log(`[gRPC转发] 处理失败: ${getErrorMessage(err)}`);
			} finally {
				const keepTrojanFallbackUdp =
					!forwardFailed && state.isDnsQuery && state.isTrojanProtocol && trojanUdpCtx.fallbackAddress && trojanUdpCtx.fallbackSocket;
				if (keepTrojanFallbackUdp) {
					uplinkWriteQueue.clear();
					invalidateRemoteConn();
					releaseRemoteWriter();
					try {
						reader.releaseLock();
					} catch {}
				} else {
					closeConnection();
				}
			}
		},
		cancel() {
			grpcUplinkQueue?.clear();
			invalidateRemoteConn();
			try {
				trojanUdpCtx.fallbackSocket?.close();
			} catch {}
			try {
				reader.releaseLock();
			} catch {}
		},
	});

	return new Response(stream, { status: 200, headers: grpcHeaders });
}
