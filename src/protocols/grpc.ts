import { toUint8Array, parseTrojanRequest, parseVlessRequest, forwardTrojanUdpData } from "./parsers.ts";
import { forwardTcpData, forwardUdpData, isSpeedTestSite, createUplinkWriteQueue, buildLocal204Response } from "./stream.ts";
import { invalidateTcpGeneration, getByteLength } from "./xhttp.ts";
import { DOWNLINK_GRAIN_PACKET_BYTES } from "../state.ts";
import { log } from "../utils/common.ts";

export async function handleGrpcRequest(request: any, yourUUID: any, proxyCtx: any = {}) {
	if (!request.body) return new Response('Bad Request', { status: 400 });
	const reader = request.body.getReader();
	const remoteConnWrapper: any = { socket: null, connectingPromise: null, retryConnect: null, downlinkDrain: Promise.resolve() };
	const invalidateRemoteConn = () => invalidateTcpGeneration(remoteConnWrapper);
	let isDnsQuery = false;
	const trojanUdpCtx: any = { buffer: new Uint8Array(0), fallbackAddress: proxyCtx.trojanFallbackAddress };
	let isTrojanProtocol: any = null;
	let currentWriteSocket: any = null;
	let remoteWriter: any = null;
	let grpcUplinkQueue: any = null;
	//log('[gRPC] 开始处理双向流');
	const grpcHeaders = new Headers({
		'Content-Type': 'application/grpc',
		'grpc-status': '0',
		'X-Accel-Buffering': 'no',
		'Cache-Control': 'no-store'
	});

	const downlinkBufferLimit = DOWNLINK_GRAIN_PACKET_BYTES;
	const downlinkFlushIntervalMs = 1;

	return new Response(new ReadableStream({
		async start(controller) {
			let isClosed = false;
			let sendQueue: any = [];
			let queuedByteCount = 0;
			let flushTimer: any = null;
			let flushMicrotaskQueued = false;
			const grpcBridge: any = {
				readyState: WebSocket.OPEN,
				send(data: any) {
					if (isClosed) return;
					const chunk = data instanceof Uint8Array ? data : new Uint8Array(data);
					const varintBytesList = [];
					let remaining = chunk.byteLength >>> 0;
					while (remaining > 127) {
						varintBytesList.push((remaining & 0x7f) | 0x80);
						remaining >>>= 7;
					}
					varintBytesList.push(remaining);
					const lenBytes = new Uint8Array(varintBytesList);
					const protobufLen = 1 + lenBytes.length + chunk.byteLength;
					const frame = new Uint8Array(5 + protobufLen);
					frame[0] = 0;
					frame[1] = (protobufLen >>> 24) & 0xff;
					frame[2] = (protobufLen >>> 16) & 0xff;
					frame[3] = (protobufLen >>> 8) & 0xff;
					frame[4] = protobufLen & 0xff;
					frame[5] = 0x0a;
					frame.set(lenBytes, 6);
					frame.set(chunk, 6 + lenBytes.length);
					sendQueue.push(frame);
					queuedByteCount += frame.byteLength;
					scheduleQueueFlush();
				},
				close() {
					if (this.readyState === WebSocket.CLOSED) return;
					flushSendQueue(true);
					isClosed = true;
					this.readyState = WebSocket.CLOSED;
					try { controller.close() } catch (e) { }
				}
			};

			const flushSendQueue = (force = false) => {
				flushMicrotaskQueued = false;
				if (flushTimer) {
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
				} catch (e) {
					isClosed = true;
					grpcBridge.readyState = WebSocket.CLOSED;
				}
			};

			const scheduleQueueFlush = () => {
				if (queuedByteCount >= downlinkBufferLimit) {
					flushSendQueue();
					return;
				}
				if (flushMicrotaskQueued || flushTimer) return;
				flushMicrotaskQueued = true;
				queueMicrotask(() => {
					flushMicrotaskQueued = false;
					if (isClosed || queuedByteCount === 0 || flushTimer) return;
					flushTimer = setTimeout(flushSendQueue, downlinkFlushIntervalMs);
				});
			};

			const closeConnectionFn = () => {
				if (isClosed) return;
				grpcUplinkQueue?.clear();
				invalidateRemoteConn();
				flushSendQueue(true);
				isClosed = true;
				grpcBridge.readyState = WebSocket.CLOSED;
				if (flushTimer) clearTimeout(flushTimer);
				if (remoteWriter) {
					try { remoteWriter.releaseLock() } catch (e) { }
					remoteWriter = null;
				}
				currentWriteSocket = null;
				try { reader.releaseLock() } catch (e) { }
				try { trojanUdpCtx.fallbackSocket?.close() } catch (e) { }
				try { controller.close() } catch (e) { }
			};

			const releaseRemoteWriter = () => {
				if (remoteWriter) {
					try { remoteWriter.releaseLock() } catch (e) { }
					remoteWriter = null;
				}
				currentWriteSocket = null;
			};

			const uplinkWriteQueue = grpcUplinkQueue = createUplinkWriteQueue({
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
					if (typeof remoteConnWrapper.retryConnect !== 'function') throw new Error('retry unavailable');
					await remoteConnWrapper.retryConnect();
				},
				closeConnection: closeConnectionFn,
				name: 'gRPC上行'
			});

			const writeToRemote = async (payload: any, allowRetry = true) => {
				return uplinkWriteQueue.writeAndWait(payload, allowRetry);
			};

			let forwardFailed = false;
			try {
				let pending = new Uint8Array(0);
				while (true) {
					const { done, value } = await reader.read();
					if (done) break;
					if (!value || value.byteLength === 0) continue;
					const currentChunk = value instanceof Uint8Array ? value : new Uint8Array(value);
					const merged = new Uint8Array(pending.length + currentChunk.length);
					merged.set(pending, 0);
					merged.set(currentChunk, pending.length);
					pending = merged;
					while (pending.byteLength >= 5) {
						const grpcLen = ((pending[1] << 24) >>> 0) | (pending[2] << 16) | (pending[3] << 8) | pending[4];
						const frameSize = 5 + grpcLen;
						if (pending.byteLength < frameSize) break;
						const grpcPayload = pending.subarray(5, frameSize);
						pending = pending.slice(frameSize);
						if (!grpcPayload.byteLength) continue;
						let payload = grpcPayload;
						if (payload.byteLength >= 2 && payload[0] === 0x0a) {
							let shift = 0;
							let offset = 1;
							let isVarintValid = false;
							while (offset < payload.length) {
								const current = payload[offset++];
								if ((current & 0x80) === 0) {
									isVarintValid = true;
									break;
								}
								shift += 7;
								if (shift > 35) break;
							}
							if (isVarintValid) payload = payload.subarray(offset);
						}
						if (!payload.byteLength) continue;
						if (isDnsQuery) {
							if (isTrojanProtocol) await forwardTrojanUdpData(payload, grpcBridge, trojanUdpCtx, request);
							else await forwardUdpData(payload, grpcBridge, null, request);
							continue;
						}
						if (remoteConnWrapper.socket || remoteConnWrapper.connectingPromise) {
							if (!(await writeToRemote(payload))) throw new Error('Remote socket is not ready');
						} else {
							const firstPacketBytes = toUint8Array(payload);
							if (isTrojanProtocol === null) isTrojanProtocol = firstPacketBytes.byteLength >= 58 && firstPacketBytes[56] === 0x0d && firstPacketBytes[57] === 0x0a;
							if (isTrojanProtocol) {
								const parseResult = parseTrojanRequest(firstPacketBytes, yourUUID);
								if (parseResult?.hasError) throw new Error(parseResult.message || 'Invalid trojan request');
								const { port, hostname, rawClientData, isUDP } = parseResult;
								log(`[gRPC] 木马首包: ${hostname}:${port} | UDP: ${isUDP ? '是' : '否'}`);
								if (isSpeedTestSite(hostname) && proxyCtx.proxyType === null) {
									grpcBridge.send(buildLocal204Response());
									return;
								}
								if (isUDP) {
									isDnsQuery = true;
									trojanUdpCtx.targetHost = hostname;
									trojanUdpCtx.targetPort = port;
									if (trojanUdpCtx.fallbackAddress) await forwardTrojanUdpData(firstPacketBytes, grpcBridge, trojanUdpCtx, request);
									else if (getByteLength(rawClientData) > 0) await forwardTrojanUdpData(rawClientData, grpcBridge, trojanUdpCtx, request);
								} else {
									await forwardTcpData(hostname, port, rawClientData, grpcBridge, null, remoteConnWrapper, yourUUID, request, proxyCtx, true, firstPacketBytes);
								}
							} else {
								isTrojanProtocol = false;
								const parseResult = parseVlessRequest(firstPacketBytes, yourUUID);
								if (parseResult?.hasError) throw new Error(parseResult.message || 'Invalid 魏烈思 request');
								const { port, hostname, version, isUDP, rawClientData } = parseResult;
								log(`[gRPC] 魏烈思首包: ${hostname}:${port} | UDP: ${isUDP ? '是' : '否'}`);
								const respHeader = new Uint8Array([version, 0]);
								if (isSpeedTestSite(hostname) && proxyCtx.proxyType === null) {
									grpcBridge.send(buildLocal204Response(respHeader));
									return;
								}
								if (isUDP) {
									if (port !== 53) throw new Error('UDP is not supported');
									isDnsQuery = true;
								}
								grpcBridge.send(respHeader);
								const rawData = rawClientData;
								if (isDnsQuery) {
									if (isTrojanProtocol) await forwardTrojanUdpData(rawData, grpcBridge, trojanUdpCtx, request);
									else await forwardUdpData(rawData, grpcBridge, null, request);
								}
								else await forwardTcpData(hostname, port, rawData, grpcBridge, null, remoteConnWrapper, yourUUID, request, proxyCtx);
							}
						}
					}
					flushSendQueue();
				}
				await uplinkWriteQueue.waitIdle();
			} catch (err) {
				forwardFailed = true;
				log(`[gRPC转发] 处理失败: ${err?.message || err}`);
			} finally {
				const pumpTrojanFallbackUdp = !forwardFailed && isDnsQuery && isTrojanProtocol && trojanUdpCtx.fallbackAddress && trojanUdpCtx.fallbackSocket;
				if (pumpTrojanFallbackUdp) {
					uplinkWriteQueue.clear();
					invalidateRemoteConn();
					releaseRemoteWriter();
					try { reader.releaseLock() } catch (e) { }
				} else {
					closeConnectionFn();
				}
			}
		},
		cancel() {
			grpcUplinkQueue?.clear();
			invalidateRemoteConn();
			try { trojanUdpCtx.fallbackSocket?.close() } catch (e) { }
			try { reader.releaseLock() } catch (e) { }
		}
	}), { status: 200, headers: grpcHeaders });
}
