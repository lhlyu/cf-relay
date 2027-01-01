import { extractTrojanFallbackHandshake, connectTrojanFallback } from "./parsers.ts";
import { beginTcpGeneration } from "./xhttp.ts";
import { runtimeState, UPLINK_COALESCE_TARGET_BYTES, UPLINK_QUEUE_MAX_BYTES, UPLINK_QUEUE_MAX_ITEMS, DOWNLINK_GRAIN_LOW_WATERMARK, DOWNLINK_GRAIN_PACKET_BYTES, DOWNLINK_GRAIN_TAIL_THRESHOLD, DOWNLINK_GRAIN_MAX_WAIT_ROUNDS, SIGNATURE_TOKENS } from "../state.ts";
import { httpConnect, httpsConnect, socks5Connect, createRequestTcpConnector } from "../upstream/connector.ts";
import { sstpConnect } from "../upstream/sstp.ts";
import { isIPHostname } from "../upstream/tls-client.ts";
import { isIPv4, turnConnect } from "../upstream/turn.ts";
import { compileWildcardPatterns, getByteLength, log, queryDoh, resolveAddressPort, TEXT_ENCODER, toUint8Array, withTimeout } from "../utils/common.ts";

const SPEED_TEST_DOMAINS: readonly string[] = ["speed.cloudflare.com", "cp.cloudflare.com"];
const LOCAL_204_CLOSE_BYTES = TEXT_ENCODER.encode(
	"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
);
const LOCAL_204_KEEP_ALIVE_BYTES = TEXT_ENCODER.encode(
	"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
);

export async function forwardTcpData(host: any, portNum: number, rawData: any, ws: any, respHeader: any, remoteConnWrapper: any, yourUUID: any, request: any = null, proxyCtx: any = {}, allowTrojanFallback = false, trojanFallbackFirstPacket: any = null, connectOnly = false) {
	const ctxProxyIp = proxyCtx.proxyIp || '';
	const ctxProxyType = proxyCtx.proxyType !== undefined ? proxyCtx.proxyType : null;
	const ctxProxyGlobal = proxyCtx.proxyGlobal !== undefined ? proxyCtx.proxyGlobal : false;
	const ctxProxyParams = proxyCtx.proxyParams || {};
	const ctxProxyFallback = proxyCtx.proxyFallback !== undefined ? proxyCtx.proxyFallback : true;
	const reqPreloadRaceDial = proxyCtx.runtime ? proxyCtx.runtime.preloadRaceDial : runtimeState.preloadRaceDial;
	const reqTcpConcurrentDialCount = proxyCtx.runtime ? proxyCtx.runtime.tcpConcurrentDialCount : runtimeState.tcpConcurrentDialCount;
	const reqProxyConcurrentDialCount = proxyCtx.runtime ? proxyCtx.runtime.proxyConcurrentDialCount : runtimeState.proxyConcurrentDialCount;
	const reqSocks5WhitelistPatterns: RegExp[] =
		proxyCtx.runtime?.socks5WhitelistPatterns ||
		runtimeState.cachedSocks5WhitelistPatterns ||
		compileWildcardPatterns(runtimeState.socks5Whitelist);
	let proxyIpIndex = 0;
	log(`[TCP转发] 目标: ${host}:${portNum} | 反代IP: ${ctxProxyIp} | 反代兜底: ${ctxProxyFallback ? '是' : '否'} | 反代类型: ${ctxProxyType || 'proxyip'} | 全局: ${ctxProxyGlobal ? '是' : '否'}`);
	const connectTimeoutMs = 1000;
	let sentFirstPacketViaProxy = false;
	const tcpConnect = createRequestTcpConnector(request);
	const useTrojanFallback = allowTrojanFallback && (proxyCtx.trojanFallbackAddress || null);
	const trojanFallbackTarget = useTrojanFallback ? proxyCtx.trojanFallbackAddress : null;
	const trojanFallbackHandshake = useTrojanFallback ? extractTrojanFallbackHandshake(trojanFallbackFirstPacket, rawData) : null;
	let pendingRespHeader = respHeader;
	const consumeResponseHeader = () => {
		const header = pendingRespHeader;
		pendingRespHeader = null;
		return header;
	};
	if (!Number.isInteger(remoteConnWrapper.generation)) remoteConnWrapper.generation = 0;

	const installActiveSocket = async (socket: any, generation: any, downlinkDrain: any, retryFunc: any = null) => {
		try { await downlinkDrain } catch (e) {
			if (remoteConnWrapper.downlinkDrain === downlinkDrain) remoteConnWrapper.downlinkDrain = Promise.resolve();
			try { socket?.close?.() } catch (_) { }
			if (remoteConnWrapper.generation === generation) closeSocketQuietly(ws);
			throw e;
		}
		if (remoteConnWrapper.downlinkDrain === downlinkDrain) remoteConnWrapper.downlinkDrain = Promise.resolve();
		const isConnStillValid = () => remoteConnWrapper.generation === generation && remoteConnWrapper.socket === socket;
		if (remoteConnWrapper.generation !== generation || ws.readyState !== WebSocket.OPEN) {
			try { socket?.close?.() } catch (e) { }
			if (remoteConnWrapper.generation === generation) remoteConnWrapper.socket = null;
			throw new Error('connection superseded or client closed');
		}
		remoteConnWrapper.socket = socket;
		if (connectOnly) return socket;
		connectStreams(socket, ws, consumeResponseHeader, retryFunc, isConnStillValid, remoteConnWrapper).catch(err => {
			if (!isConnStillValid()) return;
			log(`[TCP下行] 处理失败: ${err?.message || err}`);
			try { socket?.close?.() } catch (e) { }
			closeSocketQuietly(ws);
		});
		return true;
	};

	async function waitForSocketOpen(remoteSock: any, timeoutMs = connectTimeoutMs) {
		await withTimeout(remoteSock.opened, timeoutMs, '连接超时');
	}

	async function openTcpConnection(address: any, port: any) {
		const remoteSock = tcpConnect({ hostname: address, port });
		try {
			await waitForSocketOpen(remoteSock);
			return remoteSock;
		} catch (err) {
			try { remoteSock?.close?.() } catch (e) { }
			throw err;
		}
	}

	async function writeFirstPacket(remoteSock: any, data: any) {
		if (getByteLength(data) <= 0) return;
		const writer = remoteSock.writable.getWriter();
		try { await writer.write(toUint8Array(data)) }
		finally { try { writer.releaseLock() } catch (e) { } }
	}

	async function openCandidateSocketsConcurrently(candidateList: any) {
		if (candidateList.length === 1) {
			const candidate = candidateList[0];
			return { socket: await openTcpConnection(candidate.hostname, candidate.port), candidate: candidate };
		}
		const attempts = candidateList.map((candidate: any) => openTcpConnection(candidate.hostname, candidate.port).then(socket => ({ socket, candidate: candidate })));
		let winner: any = null;
		try {
			winner = await Promise.any(attempts);
			return winner;
		} finally {
			if (winner) {
				for (const attempt of attempts) {
					attempt.then(({ socket }: any) => {
						if (socket !== winner.socket) {
							try { socket?.close?.() } catch (e) { }
						}
					}).catch(() => { });
				}
			}
		}
	}

	async function buildPreloadRaceCandidates(address: any, port: any) {
		if (!reqPreloadRaceDial || isIPHostname(address)) return null;
		log(`[TCP直连] 预加载竞速拨号开启，开始并发查询 ${address} 的 A/AAAA 记录`);
		const [aRecords, aaaaRecords] = await Promise.all([
			queryDoh(address, 'A'),
			queryDoh(address, 'AAAA')
		]);
		const ipv4List = [...new Set(aRecords.flatMap((r: any) => {
			const data = r.data;
			return r.type === 1 && typeof data === 'string' && isIPv4(data) ? [data] : [];
		}))];
		const ipv6List = [...new Set(aaaaRecords.flatMap((r: any) => {
			const data = r.data;
			return r.type === 28 && typeof data === 'string' && isIPHostname(data) ? [data] : [];
		}))];
		const dialLimit = Math.max(1, reqTcpConcurrentDialCount | 0);
		const ipList = ipv4List.length >= dialLimit
			? ipv4List.slice(0, dialLimit)
			: ipv4List.concat(ipv6List.slice(0, dialLimit - ipv4List.length));
		const recordTypeCode = ipv4List.length > 0
			? (ipList.length > ipv4List.length ? 'A+AAAA' : 'A')
			: 'AAAA';
		if (ipList.length === 0) {
			log(`[TCP直连] ${address} 的 A/AAAA 未获得可用解析结果，预加载竞速不可用，回退到原始 hostname 直连。`);
			return null;
		}
		const selectedIpList = ipList;
		log(`[TCP直连] ${address} A记录:${ipv4List.length} AAAA记录:${ipv6List.length}，使用${recordTypeCode}记录，竞速拨号 ${selectedIpList.length}/${dialLimit}: ${selectedIpList.join(', ')}`);
		return selectedIpList.map((hostname, attempt) => ({ hostname, port, attempt, resolvedFrom: address }));
	}

	async function connectDirect(address: any, port: any, data: any = null, enablePreload = false) {
		const preloadCandidateList = enablePreload ? await buildPreloadRaceCandidates(address, port) : null;
		const candidateList = preloadCandidateList || Array.from({ length: reqTcpConcurrentDialCount }, (_, attempt) => ({ hostname: address, port, attempt }));
		log(preloadCandidateList
			? `[TCP直连] 并发尝试 ${candidateList.length} 路: ${candidateList.map(candidate => `${candidate.hostname}:${candidate.port}`).join(', ')}`
			: `[TCP直连] 并发尝试 ${candidateList.length} 路: ${address}:${port}`);
		let socket = null;
		try {
			const connectOutcome = await openCandidateSocketsConcurrently(candidateList);
			socket = connectOutcome.socket;
			if (preloadCandidateList) {
				const winner = connectOutcome.candidate;
				log(`[TCP直连] 预加载竞速结果: ${winner.hostname}:${winner.port} 胜出，源域名: ${winner.resolvedFrom || address}`);
			}
			await writeFirstPacket(socket, data);
			return socket;
		} catch (err) {
			try { socket?.close?.() } catch (e) { }
			if (preloadCandidateList) log(`[TCP直连] 预加载竞速失败: ${err.message || err}`);
			throw err;
		}
	}

	async function connectProxyIP(address: any, port: any, data: any = null, allProxyIps: any = null, enableFallbackOnFail = true) {
		if (allProxyIps && allProxyIps.length > 0) {
			const effectiveConcurrency = Math.max(1, Math.floor(Number(reqProxyConcurrentDialCount) || 1));
			for (let i = 0; i < allProxyIps.length; i += effectiveConcurrency) {
				const candidateList = [];
				for (let j = 0; j < effectiveConcurrency && i + j < allProxyIps.length; j++) {
					const idx = (proxyIpIndex + i + j) % allProxyIps.length;
					const [proxyAddress, proxyPort] = allProxyIps[idx];
					candidateList.push({ hostname: proxyAddress, port: proxyPort, index: idx });
				}
				let socket = null, candidate = null;
				try {
					log(`[反代连接] 并发尝试 ${candidateList.length} 路: ${candidateList.map(candidate => `${candidate.hostname}:${candidate.port}`).join(', ')}`);
					const connectOutcome = await openCandidateSocketsConcurrently(candidateList);
					socket = connectOutcome.socket;
					candidate = connectOutcome.candidate;
					await writeFirstPacket(socket, data);
					log(`[反代连接] 成功连接到: ${candidate.hostname}:${candidate.port} (索引: ${candidate.index})`);
					proxyIpIndex = candidate.index;
					return socket;
				} catch (err) {
					try { socket?.close?.() } catch (e) { }
					log(`[反代连接] 本批连接失败: ${err.message || err}`);
				}
			}
		}

		if (enableFallbackOnFail) return connectDirect(address, port, data, false);
		else {
			throw new Error('[反代连接] 所有反代连接失败，且未启用反代兜底，连接终止。');
		}
	}

	async function dialUpstreamProxySocket(currentFirstPacket: any) {
		if (useTrojanFallback) {
			log(`[木马反代] 代理到: ${host}:${portNum}`);
			return connectTrojanFallback(currentFirstPacket, tcpConnect, trojanFallbackTarget);
		}
		switch (ctxProxyType) {
			case "socks5":
				log(`[SOCKS5代理] 代理到: ${host}:${portNum}`);
				return socks5Connect(host, portNum, currentFirstPacket, tcpConnect, ctxProxyParams);
			case "http":
				log(`[HTTP代理] 代理到: ${host}:${portNum}`);
				return httpConnect(host, portNum, currentFirstPacket, false, tcpConnect, ctxProxyParams);
			case "https":
				log(`[HTTPS代理] 代理到: ${host}:${portNum}`);
				return isIPHostname(ctxProxyParams.hostname)
					? httpsConnect(host, portNum, currentFirstPacket, tcpConnect, ctxProxyParams)
					: httpConnect(host, portNum, currentFirstPacket, true, tcpConnect, ctxProxyParams);
			case "turn": {
				log(`[TURN代理] 代理到: ${host}:${portNum}`);
				const socket = await turnConnect(ctxProxyParams, host, portNum, tcpConnect);
				await writeFirstPacket(socket, currentFirstPacket);
				return socket;
			}
			case "sstp": {
				log(`[SSTP代理] 代理到: ${host}:${portNum}`);
				const socket = await sstpConnect(ctxProxyParams, host, portNum, tcpConnect);
				await writeFirstPacket(socket, currentFirstPacket);
				return socket;
			}
			default: {
				log(`[反代连接] 代理到: ${host}:${portNum}`);
				const allProxyIps = await resolveAddressPort(ctxProxyIp, host, yourUUID);
				return connectProxyIP(`${SIGNATURE_TOKENS[0]}.tp1.${SIGNATURE_TOKENS[2]}.xyz`, 1, currentFirstPacket, allProxyIps, ctxProxyFallback);
			}
		}
	}

	async function connectViaProxy(allowFirstPacket = true) {
		if (remoteConnWrapper.connectingPromise) {
			await remoteConnWrapper.connectingPromise;
			return;
		}
		const { generation: currentGeneration, downlinkDrain } = beginTcpGeneration(remoteConnWrapper);

		let shouldSendFirstPacket = false;
		let currentFirstPacket = null;
		if (useTrojanFallback) {
			if (allowFirstPacket && !sentFirstPacketViaProxy && getByteLength(trojanFallbackFirstPacket) > 0) {
				currentFirstPacket = trojanFallbackFirstPacket;
				shouldSendFirstPacket = getByteLength(rawData) > 0;
			} else {
				currentFirstPacket = trojanFallbackHandshake;
			}
		} else {
			shouldSendFirstPacket = allowFirstPacket && !sentFirstPacketViaProxy && getByteLength(rawData) > 0;
			currentFirstPacket = shouldSendFirstPacket ? rawData : null;
		}

		const currentConnectTask = (async () => {
			let newSocket: any = null;
			try {
				newSocket = await dialUpstreamProxySocket(currentFirstPacket);
				await installActiveSocket(newSocket, currentGeneration, downlinkDrain);
				if (shouldSendFirstPacket) sentFirstPacketViaProxy = true;
			} catch (err) {
				try { newSocket?.close?.(); } catch {}
				if (remoteConnWrapper.generation === currentGeneration) {
					remoteConnWrapper.socket = null;
					closeSocketQuietly(ws);
					throw err;
				}
			}
		})();

		remoteConnWrapper.connectingPromise = currentConnectTask;
		try {
			await currentConnectTask;
		} finally {
			if (remoteConnWrapper.connectingPromise === currentConnectTask) {
				remoteConnWrapper.connectingPromise = null;
			}
		}
	}
	remoteConnWrapper.retryConnect = async () => connectViaProxy(!sentFirstPacketViaProxy);

	if (ctxProxyType && (ctxProxyGlobal || reqSocks5WhitelistPatterns.some(pattern => pattern.test(host)))) {
		log(`[TCP转发] 启用 SOCKS5/HTTP/HTTPS/TURN/SSTP 全局代理`);
		try {
			await connectViaProxy();
			if (connectOnly) return remoteConnWrapper.socket;
		} catch (err) {
			log(`[TCP转发] SOCKS5/HTTP/HTTPS/TURN/SSTP 代理连接失败: ${err.message}`);
			throw err;
		}
	} else {
		let directGeneration = remoteConnWrapper.generation;
		try {
			log(`[TCP转发] 尝试直连到: ${host}:${portNum}`);
			const generationSocket = beginTcpGeneration(remoteConnWrapper);
			directGeneration = generationSocket.generation;
			const initialSocket = await connectDirect(host, portNum, rawData, true);
			await installActiveSocket(initialSocket, directGeneration, generationSocket.downlinkDrain, async () => {
				if (remoteConnWrapper.generation !== directGeneration || remoteConnWrapper.socket !== initialSocket) return;
				await connectViaProxy();
			});
			if (connectOnly) return initialSocket;
		} catch (err) {
			log(`[TCP转发] 直连 ${host}:${portNum} 失败: ${err.message}`);
			if (remoteConnWrapper.generation !== directGeneration) throw err;
			if (err instanceof Error && err.name === '预加载解析为空') {
				closeSocketQuietly(ws);
				throw err;
			}
			if (ws.readyState !== WebSocket.OPEN) throw err;
			await connectViaProxy();
			if (connectOnly) return remoteConnWrapper.socket;
		}
	}
}

export async function forwardUdpData(udpChunk: any, webSocket: any, respHeader: any, request: any, responseWrapper: any = null) {
	const reqBytes = toUint8Array(udpChunk);
	const reqByteLength = reqBytes.byteLength;
	log(`[UDP转发] 收到 DNS 请求: ${reqByteLength}B -> 8.8.4.4:53`);
	let tcpSocket: any = null;
	let writer: any = null;
	try {
		const tcpConnect = createRequestTcpConnector(request);
		tcpSocket = tcpConnect({ hostname: '8.8.4.4', port: 53 });
		let vlessHeader = respHeader;
		writer = tcpSocket.writable.getWriter();
		await writer.write(reqBytes);
		log(`[UDP转发] DNS 请求已写入上游: ${reqByteLength}B`);
		writer.releaseLock();
		writer = null;
		await tcpSocket.readable.pipeTo(new WritableStream({
			async write(chunk) {
				const rawResponse = toUint8Array(chunk);
				log(`[UDP转发] 收到 DNS 响应: ${rawResponse.byteLength}B`);
				const wrappedPayload = responseWrapper ? await responseWrapper(rawResponse) : rawResponse;
				const sendSegments = Array.isArray(wrappedPayload) ? wrappedPayload : [wrappedPayload];
				if (!sendSegments.length) return;
				if (webSocket.readyState !== WebSocket.OPEN) return;
				for (const fragment of sendSegments) {
					const forwardedResp = toUint8Array(fragment);
					if (!forwardedResp.byteLength) continue;
					if (vlessHeader) {
						const response = new Uint8Array(vlessHeader.length + forwardedResp.byteLength);
						response.set(vlessHeader, 0);
						response.set(forwardedResp, vlessHeader.length);
						await sendWebSocketAndWait(webSocket, response.buffer);
						vlessHeader = null;
					} else {
						await sendWebSocketAndWait(webSocket, forwardedResp);
					}
				}
			},
		}));
	} catch (error) {
		log(`[UDP转发] DNS 转发失败: ${error?.message || error}`);
	} finally {
		if (writer) {
			try { writer.releaseLock() } catch { }
		}
		try { tcpSocket?.close?.() } catch { }
	}
}

export function closeSocketQuietly(socket: any) {
	try {
		if (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CLOSING) {
			socket.close();
		}
	} catch (error) { }
}

export async function sendWebSocketAndWait(webSocket: any, payload: any) {
	const sendResult = webSocket.send(payload);
	if (sendResult && typeof sendResult.then === 'function') await sendResult;
}

function createGrainAccumulator(capacity: any, copyDrainedResult = false) {
	let itemQueue: any = [];
	let headerBytes = 0;
	let totalByteCount = 0;
	let coalesceBuffer = null;

	const isEmptyProp = () => headerBytes >= itemQueue.length;
	const shouldCompress = () => {
		if (headerBytes > 32 && headerBytes * 2 >= itemQueue.length) {
			itemQueue = itemQueue.slice(headerBytes);
			headerBytes = 0;
		}
	};
	const takeChunk = () => {
		if (isEmptyProp()) return null;
		const item = itemQueue[headerBytes];
		itemQueue[headerBytes++] = undefined;
		totalByteCount -= item.chunk.byteLength;
		shouldCompress();
		return item;
	};

	return {
		get byteLength() { return totalByteCount },
		get itemCount() { return itemQueue.length - headerBytes },
		get isEmpty() { return isEmptyProp() },
		clear(processItem: any = null) {
			if (processItem) {
				for (let i = headerBytes; i < itemQueue.length; i++) {
					if (itemQueue[i]) processItem(itemQueue[i]);
				}
			}
			itemQueue = [];
			headerBytes = 0;
			totalByteCount = 0;
		},
		append(item: any) {
			if (!item?.chunk?.byteLength) return false;
			itemQueue.push(item);
			totalByteCount += item.chunk.byteLength;
			return true;
		},
		drain() {
			const first = takeChunk();
			if (!first) return null;
			const items = [first];
			if (isEmptyProp() || first.chunk.byteLength >= capacity) return { chunk: first.chunk, items };

			let totalBytes = first.chunk.byteLength;
			let end = headerBytes;
			while (end < itemQueue.length) {
				const nextBytes = totalBytes + itemQueue[end].chunk.byteLength;
				if (nextBytes > capacity) break;
				totalBytes = nextBytes;
				end++;
			}
			if (end === headerBytes) return { chunk: first.chunk, items };

			const output = (coalesceBuffer ||= new Uint8Array(capacity));
			output.set(first.chunk, 0);
			let offset = first.chunk.byteLength;
			while (headerBytes < end) {
				const next = itemQueue[headerBytes];
				itemQueue[headerBytes++] = undefined;
				totalByteCount -= next.chunk.byteLength;
				items.push(next);
				output.set(next.chunk, offset);
				offset += next.chunk.byteLength;
			}
			shouldCompress();
			const bundled = output.subarray(0, totalBytes);
			return { chunk: copyDrainedResult ? bundled.slice() : bundled, items };
		}
	};
}

export function createUplinkGrainStream(targetBytes = UPLINK_COALESCE_TARGET_BYTES) {
	const identity = typeof IdentityTransformStream !== 'undefined'
		? new IdentityTransformStream()
		: new TransformStream();
	const writer = identity.writable.getWriter();
	const buf = new Uint8Array(targetBytes);
	let bufLen = 0;
	let timerHandle: any = null;
	let inFlightWrite: any = null;
	let flushChain = Promise.resolve();

	const clearFlushTimer = () => {
		if (timerHandle) {
			clearTimeout(timerHandle);
			timerHandle = null;
		}
	};

	const serialWriteChain = async (chunk: any) => {
		if (inFlightWrite) await inFlightWrite;
		inFlightWrite = writer.write(chunk);
		try { await inFlightWrite } finally { inFlightWrite = null; }
	};

	const flushCoalescer = async () => {
		if (bufLen) {
			const chunk = buf.slice(0, bufLen);
			bufLen = 0;
			await serialWriteChain(chunk);
		}
	};

	const queuedFlush = () => {
		flushChain = flushChain.then(() => flushCoalescer()).catch(() => { });
	};

	const startFlushTimer = () => {
		if (timerHandle) return;
		timerHandle = setTimeout(() => {
			timerHandle = null;
			queuedFlush();
		}, 1);
	};

	return {
		readable: identity.readable,
		write: async (chunk: any) => {
			const data = toUint8Array(chunk);
			if (!data.byteLength) return;
			if (data.byteLength >= targetBytes) {
				clearFlushTimer();
				if (bufLen) await flushCoalescer();
				await serialWriteChain(data);
				return;
			}
			if (bufLen + data.byteLength >= targetBytes) {
				const output = new Uint8Array(bufLen + data.byteLength);
				output.set(buf.subarray(0, bufLen), 0);
				output.set(data, bufLen);
				bufLen = 0;
				clearFlushTimer();
				await serialWriteChain(output);
			} else {
				buf.set(data, bufLen);
				bufLen += data.byteLength;
				startFlushTimer();
			}
		},
		finish: async () => {
			clearFlushTimer();
			try {
				await flushChain;
				await flushCoalescer();
				await writer.close();
			} finally {
				try { writer.releaseLock() } catch (e) { }
			}
		}
	};
}

export function createUplinkWriteQueue({ getWriter: getWriterFn, getConnectTask: getConnectTaskFn = null, releaseWriter: releaseWriterFn, retryConnect: retryConnectFn, closeConnection: closeConnectionFn, name: queueName = '上行队列' }: any) {
	const grain = createGrainAccumulator(UPLINK_COALESCE_TARGET_BYTES);
	let draining = false;
	let closed = false;
	let idleResolvers: any = [];
	let activeCompletions: any = null;

	const settleCompletions = (completions: any, err: any = null) => {
		if (!completions) return;
		for (const completion of completions) {
			if (err) completion.reject(err);
			else completion.resolve();
		}
	};

	const resolveIdle = () => {
		if (grain.byteLength || draining || !idleResolvers.length) return;
		const resolvers = idleResolvers;
		idleResolvers = [];
		for (const resolve of resolvers) resolve();
	};

	const clear = (err: any = null) => {
		const closeErr = err || (closed ? new Error(`${queueName}: queue closed`) : null);
		if (closeErr) {
			grain.clear((item: any) => settleCompletions(item.completions, closeErr));
			settleCompletions(activeCompletions, closeErr);
			activeCompletions = null;
		} else grain.clear();
		resolveIdle();
	};

	const bundle = () => {
		const packed = grain.drain();
		if (!packed) return null;
		let allowRetry = true;
		let completions = null;
		for (const item of packed.items) {
			allowRetry = allowRetry && item.allowRetry;
			if (item.completions) completions = completions ? completions.concat(item.completions) : item.completions;
		}
		return { chunk: packed.chunk, allowRetry, completions };
	};

	const waitForAvailableWriter = async () => {
		let writer = getWriterFn();
		if (writer) return writer;
		const connectionTask = getConnectTaskFn?.();
		if (connectionTask) await connectionTask;
		return getWriterFn();
	};

	const drain = async () => {
		if (draining || closed) return;
		draining = true;
		try {
			while (true) {
				if (closed) break;
				const item = bundle();
				if (!item) break;
				const completions = item.completions || null;
				activeCompletions = completions;
				try {
					let writer = await waitForAvailableWriter();
					if (closed) break;
					if (!writer) throw new Error(`${queueName}: remote writer unavailable`);
					try {
						await writer.write(item.chunk);
					} catch (err) {
						releaseWriterFn?.();
						if (closed) break;
						if (!item.allowRetry || typeof retryConnectFn !== 'function') throw err;
						await retryConnectFn();
						if (closed) break;
						writer = getWriterFn();
						if (!writer) throw err;
						await writer.write(item.chunk);
					}
					settleCompletions(completions);
				} catch (err) {
					settleCompletions(completions, err);
					throw err;
				} finally {
					if (activeCompletions === completions) activeCompletions = null;
				}
			}
		} catch (err) {
			closed = true;
			clear(err);
			log(`[${queueName}] 写入失败: ${err?.message || err}`);
			try { closeConnectionFn?.(err) } catch (_) { }
		} finally {
			draining = false;
			if (!closed && !grain.isEmpty) drain();
			else resolveIdle();
		}
	};

	const enqueue = (data: any, allowRetry = true, waitForFlush = false) => {
		if (closed) return false;
		// 首包解析阶段既没有 writer 也没有连接任务；返回 false 交给上层继续协议解析。
		// 已建立会话的重拨阶段则先收纳，drain 会等待新 writer，避免数据被误当成首包。
		if (!getWriterFn() && !getConnectTaskFn?.()) return false;
		const chunk = toUint8Array(data);
		if (!chunk.byteLength) return true;
		const nextBytes = grain.byteLength + chunk.byteLength;
		const nextItems = grain.itemCount + 1;
		if (nextBytes > UPLINK_QUEUE_MAX_BYTES || nextItems > UPLINK_QUEUE_MAX_ITEMS) {
			closed = true;
			const err = Object.assign(new Error(`${queueName}: upload queue overflow (${nextBytes}B/${nextItems})`), { isQueueOverflow: true });
			clear(err);
			log(`[${queueName}] 队列超限，关闭连接`);
			try { closeConnectionFn?.(err) } catch (_) { }
			throw err;
		}
		let completionPromise = null;
		let completions: any = null;
		if (waitForFlush) {
			completions = [];
			completionPromise = new Promise((resolve, reject) => completions.push({ resolve, reject }));
		}
		grain.append({ chunk, allowRetry, completions });
		if (!draining) drain();
		return waitForFlush ? completionPromise.then(() => true) : true;
	};

	return {
		write(data: any, allowRetry = true) {
			return enqueue(data, allowRetry, false);
		},
		writeAndWait(data: any, allowRetry = true) {
			return enqueue(data, allowRetry, true);
		},
		async waitIdle() {
			if (!grain.byteLength && !draining) return;
			await new Promise(resolve => idleResolvers.push(resolve));
		},
		clear() {
			closed = true;
			clear();
		}
	};
}

function createDownlinkGrainSender(webSocket: any, headerData: any = null, isActive: any = null) {
	const packetCap = DOWNLINK_GRAIN_PACKET_BYTES;
	const tailBytes = DOWNLINK_GRAIN_TAIL_THRESHOLD;
	const grain = createGrainAccumulator(packetCap, true);
	let header = typeof headerData === 'function' ? null : headerData;
	const getRespHeader = typeof headerData === 'function' ? headerData : () => {
		const value = header;
		header = null;
		return value;
	};
	let flushTimer: any = null;
	let generation = 0;
	let scheduledGeneration = 0;
	let waitRounds = 0;
	let flushPromise: any = null;
	let directSendPromise: any = null;
	let forceDrain = false;
	let stopStarted = false;
	let activeSendCount = 0;
	let activeDirectSendCount = 0;
	let activeSendError: any = null;
	let activeSendWaiters: any = [];
	const waitForActiveSends = () => {
		if (!activeSendCount && !activeDirectSendCount) return Promise.resolve();
		return new Promise(resolve => activeSendWaiters.push(resolve));
	};
	const markSendComplete = () => {
		if (activeSendCount || activeDirectSendCount || !activeSendWaiters.length) return;
		const resolvers = activeSendWaiters;
		activeSendWaiters = [];
		for (const resolve of resolvers) resolve();
	};
	const checkActiveSendError = () => {
		if (!activeSendError) return;
		const err = activeSendError;
		grain.clear();
		throw err;
	};
	const isSenderActive = () => forceDrain || !isActive || isActive();
	const closeActiveConnections = () => {
		if (isSenderActive()) closeSocketQuietly(webSocket);
	};

	const sendRawChunk = async (chunk: any) => {
		if (!isSenderActive()) return;
		if (webSocket.readyState !== WebSocket.OPEN) throw new Error('ws.readyState is not open');
		chunk = extraRespHeaders(chunk);
		await sendWebSocketAndWait(webSocket, chunk);
	};

	const enqueueRawChunkSend = async (chunk: any) => {
		while (directSendPromise) await directSendPromise;
		const sendTask = sendRawChunk(chunk);
		directSendPromise = sendTask;
		try { await sendTask }
		finally {
			if (directSendPromise === sendTask) directSendPromise = null;
		}
	};

	const extraRespHeaders = (chunk: any) => {
		const responseHeader = getRespHeader();
		if (!responseHeader) return chunk;
		const merged = new Uint8Array(responseHeader.length + chunk.byteLength);
		merged.set(responseHeader, 0);
		merged.set(chunk, responseHeader.length);
		return merged;
	};

	const flush = async () => {
		while (flushPromise) await flushPromise;
		if (flushTimer) clearTimeout(flushTimer);
		flushTimer = null;
		waitRounds = 0;
		if (!isSenderActive()) {
			grain.clear();
			return;
		}
		const sendTask = (async () => {
			while (true) {
				if (!isSenderActive()) {
					grain.clear();
					break;
				}
				const packed = grain.drain();
				if (!packed) break;
				await enqueueRawChunkSend(packed.chunk);
			}
		})();
		flushPromise = sendTask.catch(err => {
			activeSendError ||= err;
			throw err;
		}).finally(() => { flushPromise = null });
		return flushPromise;
	};

	const scheduleFlush = () => {
		if (!isSenderActive()) {
			grain.clear();
			return;
		}
		if (grain.isEmpty || flushTimer) return;
		if (grain.byteLength >= packetCap || packetCap - grain.byteLength < tailBytes) {
			flush().catch(closeActiveConnections);
			return;
		}
		flushTimer = setTimeout(() => {
			flushTimer = null;
			if (!isSenderActive()) {
				grain.clear();
				return;
			}
			if (grain.isEmpty) return;
			if (grain.byteLength >= packetCap || packetCap - grain.byteLength < tailBytes) {
				flush().catch(closeActiveConnections);
				return;
			}
			if (waitRounds < DOWNLINK_GRAIN_MAX_WAIT_ROUNDS && (generation !== scheduledGeneration || grain.byteLength < DOWNLINK_GRAIN_LOW_WATERMARK)) {
				waitRounds++;
				scheduledGeneration = generation;
				scheduleFlush();
				return;
			}
			flush().catch(closeActiveConnections);
		}, 1);
	};

	return {
		async sendDirect(data: any) {
			if (stopStarted || !isSenderActive()) return;
			activeDirectSendCount++;
			try {
				const chunk = toUint8Array(data);
				if (!chunk.byteLength) return;
				await enqueueRawChunkSend(chunk);
			} catch (err) {
				activeSendError ||= err;
				throw err;
			} finally {
				activeDirectSendCount--;
				markSendComplete();
			}
		},
		async send(data: any) {
			if (stopStarted || !isSenderActive()) return;
			activeSendCount++;
			try {
				const chunk = toUint8Array(data);
				if (!chunk.byteLength) return;
				let offset = 0;
				const totalBytes = chunk.byteLength;
				while (offset < totalBytes) {
					const remainingBytes = totalBytes - offset;
					if (grain.isEmpty && remainingBytes >= packetCap) {
						const sendBytes = Math.min(packetCap, remainingBytes);
						const view = offset || sendBytes !== totalBytes ? chunk.subarray(offset, offset + sendBytes) : chunk;
						await enqueueRawChunkSend(view);
						offset += sendBytes;
						continue;
					}
					const copyBytes = Math.min(packetCap - grain.byteLength, totalBytes - offset);
					if (!copyBytes) {
						await flush();
						continue;
					}
					grain.append({ chunk: offset || copyBytes !== totalBytes ? chunk.subarray(offset, offset + copyBytes) : chunk });
					offset += copyBytes;
					generation++;
					if (grain.byteLength >= packetCap || packetCap - grain.byteLength < tailBytes) await flush();
					else scheduleFlush();
				}
			} catch (err) {
				activeSendError ||= err;
				throw err;
			} finally {
				activeSendCount--;
				markSendComplete();
			}
		},
		flush,
		async stopAndFlush() {
			if (stopStarted) {
				await waitForActiveSends();
				while (directSendPromise) await directSendPromise;
				checkActiveSendError();
				await flush();
				return;
			}
			stopStarted = true;
			forceDrain = true;
			if (flushTimer) clearTimeout(flushTimer);
			flushTimer = null;
			await waitForActiveSends();
			while (directSendPromise) await directSendPromise;
			checkActiveSendError();
			await flush();
		}
	};
}

export async function connectStreams(remoteSocket: any, webSocket: any, headerData: any, retryFunc: any, isCurrentSocket: any = null, remoteConnWrapper: any = null) {
	let header = headerData, hasData = false, reader, useBYOB = false, readError = null;
	const byobMaxReadBytes = 64 * 1024;
	const isCurrentConnValid = () => !isCurrentSocket || isCurrentSocket();
	const downlinkSender = createDownlinkGrainSender(webSocket, header, isCurrentConnValid);
	header = null;
	const downlinkController = { stopAndFlush: () => downlinkSender.stopAndFlush() };
	if (remoteConnWrapper) remoteConnWrapper.downlinkController = downlinkController;
	try { remoteSocket.closed?.catch?.(() => { }) } catch (e) { }

	try { reader = remoteSocket.readable.getReader({ mode: 'byob' }); useBYOB = true }
	catch (e) { reader = remoteSocket.readable.getReader() }

	try {
		if (!useBYOB) {
			while (true) {
				const { done, value } = await reader.read();
				if (!isCurrentConnValid()) break;
				if (done) break;
				if (!value || value.byteLength === 0) continue;
				hasData = true;
				if (value.byteLength >= DOWNLINK_GRAIN_PACKET_BYTES) {
					await downlinkSender.flush();
					await downlinkSender.sendDirect(value);
				} else {
					await downlinkSender.send(value);
				}
			}
		} else {
			let readBuffer = new ArrayBuffer(byobMaxReadBytes);
			while (true) {
				const { done, value } = await reader.read(new Uint8Array(readBuffer, 0, byobMaxReadBytes));
				if (!isCurrentConnValid()) break;
				if (done) break;
				if (!value || value.byteLength === 0) continue;
				hasData = true;
				if (value.byteLength >= DOWNLINK_GRAIN_PACKET_BYTES) {
					await downlinkSender.flush();
					await downlinkSender.sendDirect(value);
					readBuffer = new ArrayBuffer(byobMaxReadBytes);
				} else {
					await downlinkSender.send(value.slice());
					readBuffer = value.buffer.byteLength >= byobMaxReadBytes ? value.buffer : new ArrayBuffer(byobMaxReadBytes);
				}
			}
		}
		if (isCurrentConnValid()) await downlinkSender.flush();
	} catch (err) { readError = err }
	finally {
		if (isCurrentConnValid() && webSocket.readyState === WebSocket.OPEN) {
			try { await downlinkSender.stopAndFlush() } catch (err) { readError ||= err }
		}
		if (remoteConnWrapper?.downlinkController === downlinkController) remoteConnWrapper.downlinkController = null;
		try { await reader.cancel() } catch (e) { }
		try { reader.releaseLock() } catch (e) { }
		try { remoteSocket.close() } catch (e) { }
	}
	if (!hasData && retryFunc && webSocket.readyState === WebSocket.OPEN && isCurrentConnValid()) {
		try {
			await retryFunc();
			return;
		} catch (err) {
			readError ||= err;
		}
	}
	if (!isCurrentConnValid()) return;
	if (readError) log(`[TCP下行] 读取失败: ${readError?.message || readError}`);
	closeSocketQuietly(webSocket);
}

export function isSpeedTestSite(hostname: any) {
	const normalized = String(hostname || '').toLowerCase();
	return SPEED_TEST_DOMAINS.some(domain => normalized === domain || normalized.endsWith('.' + domain));
}

export function buildLocal204Response(respHeader: any = null) {
	if (getByteLength(respHeader) === 0) return LOCAL_204_CLOSE_BYTES;
	const protocolRespHeader = toUint8Array(respHeader);
	const response = new Uint8Array(protocolRespHeader.byteLength + LOCAL_204_CLOSE_BYTES.byteLength);
	response.set(protocolRespHeader, 0);
	response.set(LOCAL_204_CLOSE_BYTES, protocolRespHeader.byteLength);
	log(`[TCP转发] 构造本地204响应: ${response.byteLength}B`);
	return response;
}

export function buildWsLocal204Response(respHeader: any = null) {
	if (getByteLength(respHeader) === 0) return LOCAL_204_KEEP_ALIVE_BYTES;
	const protocolRespHeader = toUint8Array(respHeader);
	const response = new Uint8Array(protocolRespHeader.byteLength + LOCAL_204_KEEP_ALIVE_BYTES.byteLength);
	response.set(protocolRespHeader, 0);
	response.set(LOCAL_204_KEEP_ALIVE_BYTES, protocolRespHeader.byteLength);
	return response;
}
