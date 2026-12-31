import { encryptSsAead, SS_AEAD_TAG_LENGTH, decryptSsAead, SS_NONCE_LENGTH, SS_CIPHER_CONFIGS, SS_TEXT_DECODER, deriveSsMasterKey, deriveSsSessionKey, matchesUuidBytes, concatByteArrays, toUint8Array, parseTrojanRequest, parseVlessRequest, forwardTrojanUdpData, VLESS_TEXT_DECODER } from "./parsers.ts";
import { sendWebSocketAndWait, closeSocketQuietly, forwardTcpData, forwardUdpData, isSpeedTestSite, createUplinkWriteQueue, buildWsLocal204Response } from "./stream.ts";
import { invalidateTcpGeneration, getByteLength } from "./xhttp.ts";
import { WS_EARLY_DATA_MAX_HEADER_LENGTH, WS_EARLY_DATA_MAX_BYTES, UPLINK_QUEUE_MAX_BYTES, UPLINK_QUEUE_MAX_ITEMS } from "../state.ts";
import { log, sha224 } from "../utils/common.ts";

function isValidWsEarlyData(bytes: any, token: any) {
	if (!bytes?.byteLength) return false;
	if (bytes.byteLength >= 18 && matchesUuidBytes(bytes, 1, token)) return true;
	if (bytes.byteLength < 58 || bytes[56] !== 0x0d || bytes[57] !== 0x0a) return false;

	const trojanPassword = sha224(token);
	for (let i = 0; i < 56; i++) {
		if (bytes[i] !== trojanPassword.charCodeAt(i)) return false;
	}
	return true;
}

function decodeWsEarlyData(header: any, token: any) {
	if (!header) return null;
	if (header.length > WS_EARLY_DATA_MAX_HEADER_LENGTH) throw new Error('early data is too large');

	let bytes;
	const Uint8ArrayBase64 = /** @type {any} */ (Uint8Array);
	if (typeof Uint8ArrayBase64.fromBase64 === 'function') {
		try {
			bytes = Uint8ArrayBase64.fromBase64(header, { alphabet: 'base64url' });
		} catch (_) { }
	}
	if (!bytes) {
		let normalized = header.replace(/-/g, '+').replace(/_/g, '/');
		const paddingValue = normalized.length % 4;
		if (paddingValue) normalized += '='.repeat(4 - paddingValue);
		let binaryString;
		try {
			binaryString = atob(normalized);
		} catch (_) {
			return null;
		}
		bytes = new Uint8Array(binaryString.length);
		for (let i = 0; i < binaryString.length; i++) bytes[i] = binaryString.charCodeAt(i);
	}

	if (bytes.byteLength > WS_EARLY_DATA_MAX_BYTES) throw new Error('early data is too large');
	return isValidWsEarlyData(bytes, token) ? bytes : null;
}

export async function handleWebSocketRequest(request: any, yourUUID: any, url: URL, proxyCtx: any = {}) {
	const wsPair = new WebSocketPair();
	const [clientSock, serverSock] = Object.values(wsPair);
	try { (/** @type {any} */ (serverSock)).accept({ allowHalfOpen: true }) }
	catch (_) { serverSock.accept() }
	serverSock.binaryType = 'arraybuffer';
	let remoteConnWrapper: any = { socket: null, connectingPromise: null, retryConnect: null, downlinkDrain: Promise.resolve() };
	const invalidateRemoteConn = () => invalidateTcpGeneration(remoteConnWrapper);
	let isDnsQuery = false;
	let isTrojanProtocol: any = null;
	const trojanUdpCtx: any = { buffer: new Uint8Array(0), fallbackAddress: proxyCtx.trojanFallbackAddress };
	const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';
	const disableEarlyDataForSs = !!url.searchParams.get('enc');
	let wsExplicitChain = Promise.resolve();
	let wsExplicitStopped = false, wsExplicitFailed = false, wsExplicitFinalizeQueued = false;
	let wsExplicitQueueBytes = 0, wsExplicitQueueItems = 0;
	let detectedProtocol: any = null, currentWriteSocket: any = null, remoteWriter: any = null;
	let ssContext: any = null, ssInitTask: any = null;
	let wsLocalSpeedMode = false, wsLocalSpeedReplySocket: any = null;
	let wsLocalSpeedReqBuffer = new Uint8Array(0);
	let wsLocalSpeedFirstHeader: any = null;
	const wsLocalSpeedMaxReqBytes = 64 * 1024;

	const sendWsLocalSpeedResponse = async () => {
		if (!wsLocalSpeedReplySocket) return;
		const respHeader = wsLocalSpeedFirstHeader;
		wsLocalSpeedFirstHeader = null;
		await sendWebSocketAndWait(wsLocalSpeedReplySocket, buildWsLocal204Response(respHeader));
	};

	const findHttpHeaderEnd = (data: any) => {
		for (let i = 0; i <= data.byteLength - 4; i++) {
			if (data[i] === 0x0d && data[i + 1] === 0x0a && data[i + 2] === 0x0d && data[i + 3] === 0x0a) return i + 4;
		}
		return -1;
	};

	const handleWsLocalSpeedData = async (data: any) => {
		const chunk = toUint8Array(data);
		if (!chunk.byteLength) return;
		if (wsLocalSpeedReqBuffer.byteLength + chunk.byteLength > wsLocalSpeedMaxReqBytes) throw new Error('WS local speed-test request is too large');
		wsLocalSpeedReqBuffer = concatByteArrays(wsLocalSpeedReqBuffer, chunk);

		while (wsLocalSpeedReqBuffer.byteLength) {
			const headerEnd = findHttpHeaderEnd(wsLocalSpeedReqBuffer);
			if (headerEnd === -1) return;
			const headerText = VLESS_TEXT_DECODER.decode(wsLocalSpeedReqBuffer.subarray(0, headerEnd));
			const contentLengthMatch = headerText.match(/(?:^|\r\n)content-length\s*:\s*(\d+)/i);
			const contentLength = contentLengthMatch ? Number(contentLengthMatch[1]) : 0;
			const requestLength = headerEnd + contentLength;
			if (!Number.isSafeInteger(contentLength) || requestLength > wsLocalSpeedMaxReqBytes) throw new Error('WS local speed-test request body is too large');
			if (wsLocalSpeedReqBuffer.byteLength < requestLength) return;
			wsLocalSpeedReqBuffer = wsLocalSpeedReqBuffer.slice(requestLength);
			await sendWsLocalSpeedResponse();
		}
	};

	const enableWsLocalSpeedMode = async (speedReplySocket: any, respHeader: any = null, initialRequestData: any = null) => {
		wsLocalSpeedMode = true;
		wsLocalSpeedReplySocket = speedReplySocket;
		wsLocalSpeedReqBuffer = new Uint8Array(0);
		wsLocalSpeedFirstHeader = respHeader;
		if (getByteLength(initialRequestData) > 0) await handleWsLocalSpeedData(initialRequestData);
	};

	const releaseRemoteWriter = () => {
		if (remoteWriter) {
			try { remoteWriter.releaseLock() } catch (e) { }
			remoteWriter = null;
		}
		currentWriteSocket = null;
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
			if (typeof remoteConnWrapper.retryConnect !== 'function') throw new Error('retry unavailable');
			await remoteConnWrapper.retryConnect();
		},
		closeConnection: (err: any) => handleWsExplicitError(err),
		name: 'WS上行'
	});

	const writeToRemote = async (chunk: any, allowRetry = true) => {
		return uplinkWriteQueue.write(chunk, allowRetry);
	};

	const getSsContext = async () => {
		if (ssContext) return ssContext;
		if (!ssInitTask) {
			ssInitTask = (async () => {
				const reqCipherMethod = (url.searchParams.get('enc') || '').toLowerCase();
				const preferredCipherConfig = SS_CIPHER_CONFIGS[reqCipherMethod] || SS_CIPHER_CONFIGS['aes-128-gcm'];
				const inboundCipherCandidates = [preferredCipherConfig, ...Object.values(SS_CIPHER_CONFIGS).filter(c => c.method !== preferredCipherConfig.method)];
				const inboundMasterKeyTasks = new Map();
				const getInboundMasterKeyTask = (config: any) => {
					if (!inboundMasterKeyTasks.has(config.method)) inboundMasterKeyTasks.set(config.method, deriveSsMasterKey(yourUUID, config.keyLen));
					return inboundMasterKeyTasks.get(config.method);
				};
				const inboundState: any = {
					buffer: new Uint8Array(0),
					hasSalt: false,
					waitPayloadLength: null,
					decryptKey: null,
					nonceCounter: new Uint8Array(SS_NONCE_LENGTH),
					cipherConfig: null,
				};
				const initInboundDecryptState = async () => {
					const lengthCipherTotalLength = 2 + SS_AEAD_TAG_LENGTH;
					const maxSaltLength = Math.max(...inboundCipherCandidates.map(c => c.saltLen));
					const maxAlignScanBytes = 16;
					const maxScanOffset = Math.min(maxAlignScanBytes, Math.max(0, inboundState.buffer.byteLength - (lengthCipherTotalLength + Math.min(...inboundCipherCandidates.map(c => c.saltLen)))));
					for (let offset = 0; offset <= maxScanOffset; offset++) {
						for (const cipherSpec of inboundCipherCandidates) {
							const initMinLength = offset + cipherSpec.saltLen + lengthCipherTotalLength;
							if (inboundState.buffer.byteLength < initMinLength) continue;
							const salt = inboundState.buffer.subarray(offset, offset + cipherSpec.saltLen);
							const lengthCipher = inboundState.buffer.subarray(offset + cipherSpec.saltLen, initMinLength);
							const masterKey = await getInboundMasterKeyTask(cipherSpec);
							const decryptKey = await deriveSsSessionKey(cipherSpec, masterKey, salt, ['decrypt']);
							const nonceCounter = new Uint8Array(SS_NONCE_LENGTH);
							try {
								const lengthPlain = await decryptSsAead(decryptKey, nonceCounter, lengthCipher);
								if (lengthPlain.byteLength !== 2) continue;
								const payloadLength = (lengthPlain[0] << 8) | lengthPlain[1];
								if (payloadLength < 0 || payloadLength > cipherSpec.maxChunk) continue;
								if (offset > 0) log(`[SS入站] 检测到前导噪声 ${offset}B，已自动对齐`);
								if (cipherSpec.method !== preferredCipherConfig.method) log(`[SS入站] URL enc=${reqCipherMethod || preferredCipherConfig.method} 与实际 ${cipherSpec.method} 不一致，已自动切换`);
								inboundState.buffer = inboundState.buffer.subarray(initMinLength);
								inboundState.decryptKey = decryptKey;
								inboundState.nonceCounter = nonceCounter;
								inboundState.waitPayloadLength = payloadLength;
								inboundState.cipherConfig = cipherSpec;
								inboundState.hasSalt = true;
								return true;
							} catch (_) { }
						}
					}
					const initFailThreshold = maxSaltLength + lengthCipherTotalLength + maxAlignScanBytes;
					if (inboundState.buffer.byteLength >= initFailThreshold) {
						throw new Error(`SS handshake decrypt failed (enc=${reqCipherMethod || 'auto'}, candidates=${inboundCipherCandidates.map(c => c.method).join('/')})`);
					}
					return false;
				};
				const inboundDecryptor = {
					async feed(dataChunk: any) {
						const chunk = toUint8Array(dataChunk);
						if (chunk.byteLength > 0) inboundState.buffer = concatByteArrays(inboundState.buffer, chunk);
						if (!inboundState.hasSalt) {
							const initSucceeded = await initInboundDecryptState();
							if (!initSucceeded) return [];
						}
						const plaintextChunks = [];
						while (true) {
							if (inboundState.waitPayloadLength === null) {
								const lengthCipherTotalLength = 2 + SS_AEAD_TAG_LENGTH;
								if (inboundState.buffer.byteLength < lengthCipherTotalLength) break;
								const lengthCipher = inboundState.buffer.subarray(0, lengthCipherTotalLength);
								inboundState.buffer = inboundState.buffer.subarray(lengthCipherTotalLength);
								const lengthPlain = await decryptSsAead(inboundState.decryptKey, inboundState.nonceCounter, lengthCipher);
								if (lengthPlain.byteLength !== 2) throw new Error('SS length decrypt failed');
								const payloadLength = (lengthPlain[0] << 8) | lengthPlain[1];
								if (payloadLength < 0 || payloadLength > inboundState.cipherConfig.maxChunk) throw new Error(`SS payload length invalid: ${payloadLength}`);
								inboundState.waitPayloadLength = payloadLength;
							}
							const payloadCipherTotalLength = inboundState.waitPayloadLength + SS_AEAD_TAG_LENGTH;
							if (inboundState.buffer.byteLength < payloadCipherTotalLength) break;
							const payloadCipher = inboundState.buffer.subarray(0, payloadCipherTotalLength);
							inboundState.buffer = inboundState.buffer.subarray(payloadCipherTotalLength);
							const payloadPlain = await decryptSsAead(inboundState.decryptKey, inboundState.nonceCounter, payloadCipher);
							plaintextChunks.push(payloadPlain);
							inboundState.waitPayloadLength = null;
						}
						return plaintextChunks;
					},
				};
				let outboundEncryptor: any = null;
				const ssMaxBatchBytes = 32 * 1024;
				const getOutboundEncryptor = async () => {
					if (outboundEncryptor) return outboundEncryptor;
					if (!inboundState.cipherConfig) throw new Error('SS cipher is not negotiated');
					const outboundCipherConfig = inboundState.cipherConfig;
					const outboundMasterKey = await deriveSsMasterKey(yourUUID, outboundCipherConfig.keyLen);
					const outboundSalt = crypto.getRandomValues(new Uint8Array(outboundCipherConfig.saltLen));
					const outboundSessionKey = await deriveSsSessionKey(outboundCipherConfig, outboundMasterKey, outboundSalt, ['encrypt']);
					const outboundNonceCounter = new Uint8Array(SS_NONCE_LENGTH);
					let saltSent = false;
					outboundEncryptor = {
						async encryptAndSend(dataChunk: any, sendChunk: any) {
							const plaintextData = toUint8Array(dataChunk);
							if (!saltSent) {
								await sendChunk(outboundSalt);
								saltSent = true;
							}
							if (plaintextData.byteLength === 0) return;
							let offset = 0;
							while (offset < plaintextData.byteLength) {
								const end = Math.min(offset + outboundCipherConfig.maxChunk, plaintextData.byteLength);
								const payloadPlain = plaintextData.subarray(offset, end);
								const lengthPlain = new Uint8Array(2);
								lengthPlain[0] = (payloadPlain.byteLength >>> 8) & 0xff;
								lengthPlain[1] = payloadPlain.byteLength & 0xff;
								const lengthCipher = await encryptSsAead(outboundSessionKey, outboundNonceCounter, lengthPlain);
								const payloadCipher = await encryptSsAead(outboundSessionKey, outboundNonceCounter, payloadPlain);
								const frame = new Uint8Array(lengthCipher.byteLength + payloadCipher.byteLength);
								frame.set(lengthCipher, 0);
								frame.set(payloadCipher, lengthCipher.byteLength);
								await sendChunk(frame);
								offset = end;
							}
						},
					};
					return outboundEncryptor;
				};
				let ssSendQueue = Promise.resolve();
				const enqueueSsSend = (chunk: any) => {
					ssSendQueue = ssSendQueue.then(async () => {
						if (serverSock.readyState !== WebSocket.OPEN) return;
						const outboundEncryptorReady = await getOutboundEncryptor();
						await outboundEncryptorReady.encryptAndSend(chunk, async (encryptedChunk: any) => {
							if (encryptedChunk.byteLength > 0 && serverSock.readyState === WebSocket.OPEN) {
								await sendWebSocketAndWait(serverSock, encryptedChunk.buffer);
							}
						});
					}).catch((error) => {
						log(`[SS发送] 加密失败: ${error?.message || error}`);
						closeSocketQuietly(serverSock);
					});
					return ssSendQueue;
				};
				const speedReplySocket = {
					get readyState() {
						return serverSock.readyState;
					},
					send(data: any) {
						const chunk = toUint8Array(data);
						if (chunk.byteLength <= ssMaxBatchBytes) {
							return enqueueSsSend(chunk);
						}
						for (let i = 0; i < chunk.byteLength; i += ssMaxBatchBytes) {
							enqueueSsSend(chunk.subarray(i, Math.min(i + ssMaxBatchBytes, chunk.byteLength)));
						}
						return ssSendQueue;
					},
					close() {
						closeSocketQuietly(serverSock);
					}
				};
				ssContext = {
					inboundDecryptor,
					replySocket: speedReplySocket,
					firstPacketReady: false,
					targetHost: '',
					targetPort: 0,
				};
				return ssContext;
			})().finally(() => { ssInitTask = null });
		}
		return ssInitTask;
	};

	const handleSsChunk = async (chunk: any) => {
		const contextObj = await getSsContext();
		let plaintextChunks = null;
		try {
			plaintextChunks = await contextObj.inboundDecryptor.feed(chunk);
		} catch (err) {
			const msg = err?.message || `${err}`;
			if (msg.includes('Decryption failed') || msg.includes('SS handshake decrypt failed') || msg.includes('SS length decrypt failed')) {
				log(`[SS入站] 解密失败，连接关闭: ${msg}`);
				closeSocketQuietly(serverSock);
				return;
			}
			throw err;
		}
		for (const plaintextChunk of plaintextChunks) {
			if (wsLocalSpeedMode) {
				await handleWsLocalSpeedData(plaintextChunk);
				continue;
			}
			let isWritten = false;
			try {
				isWritten = await writeToRemote(plaintextChunk, false);
			} catch (err) {
				if ((/** @type {any} */ (err))?.isQueueOverflow) throw err;
				isWritten = false;
			}
			if (isWritten) continue;
			if (contextObj.firstPacketReady && contextObj.targetHost && contextObj.targetPort > 0) {
				await forwardTcpData(contextObj.targetHost, contextObj.targetPort, plaintextChunk, contextObj.replySocket, null, remoteConnWrapper, yourUUID, request, proxyCtx);
				continue;
			}
			const plaintextBytes = toUint8Array(plaintextChunk);
			if (plaintextBytes.byteLength < 3) throw new Error('invalid ss data');
			const addressType = plaintextBytes[0];
			let cursor = 1;
			let hostname = '';
			if (addressType === 1) {
				if (plaintextBytes.byteLength < cursor + 4 + 2) throw new Error('invalid ss ipv4 length');
				hostname = `${plaintextBytes[cursor]}.${plaintextBytes[cursor + 1]}.${plaintextBytes[cursor + 2]}.${plaintextBytes[cursor + 3]}`;
				cursor += 4;
			} else if (addressType === 3) {
				if (plaintextBytes.byteLength < cursor + 1) throw new Error('invalid ss domain length');
				const domainLength = plaintextBytes[cursor];
				cursor += 1;
				if (plaintextBytes.byteLength < cursor + domainLength + 2) throw new Error('invalid ss domain data');
				hostname = SS_TEXT_DECODER.decode(plaintextBytes.subarray(cursor, cursor + domainLength));
				cursor += domainLength;
			} else if (addressType === 4) {
				if (plaintextBytes.byteLength < cursor + 16 + 2) throw new Error('invalid ss ipv6 length');
				const ipv6 = [];
				const ipv6View = new DataView(plaintextBytes.buffer, plaintextBytes.byteOffset + cursor, 16);
				for (let i = 0; i < 8; i++) ipv6.push(ipv6View.getUint16(i * 2).toString(16));
				hostname = ipv6.join(':');
				cursor += 16;
			} else {
				throw new Error(`invalid ss addressType: ${addressType}`);
			}
			if (!hostname) throw new Error(`invalid ss address: ${addressType}`);
			const port = (plaintextBytes[cursor] << 8) | plaintextBytes[cursor + 1];
			cursor += 2;
			const rawClientData = plaintextBytes.subarray(cursor);
			if (isSpeedTestSite(hostname) && proxyCtx.proxyType === null) {
				await enableWsLocalSpeedMode(contextObj.replySocket, null, rawClientData);
				return;
			}
			contextObj.firstPacketReady = true;
			contextObj.targetHost = hostname;
			contextObj.targetPort = port;
			await forwardTcpData(hostname, port, rawClientData, contextObj.replySocket, null, remoteConnWrapper, yourUUID, request, proxyCtx);
		}
	};

	const handleWsInboundData = async (chunk: any) => {
		let currentChunkBytes = null;
		if (isDnsQuery) {
			if (isTrojanProtocol) return await forwardTrojanUdpData(chunk, serverSock, trojanUdpCtx, request);
			return await forwardUdpData(chunk, serverSock, null, request);
		}
		if (detectedProtocol === 'ss') {
			await handleSsChunk(chunk);
			return;
		}
		if (wsLocalSpeedMode) {
			await handleWsLocalSpeedData(chunk);
			return;
		}
		if (await writeToRemote(chunk)) return;

		if (detectedProtocol === null) {
			if (url.searchParams.get('enc')) detectedProtocol = 'ss';
			else {
				currentChunkBytes = currentChunkBytes || toUint8Array(chunk);
				const bytes = currentChunkBytes;
				detectedProtocol = bytes.byteLength >= 58 && bytes[56] === 0x0d && bytes[57] === 0x0a ? '木马' : '魏烈思';
			}
			isTrojanProtocol = detectedProtocol === '木马';
			log(`[WS转发] 协议类型: ${detectedProtocol} | 来自: ${url.host} | UA: ${request.headers.get('user-agent') || '未知'}`);
		}

		if (detectedProtocol === 'ss') {
			await handleSsChunk(chunk);
			return;
		}
		if (await writeToRemote(chunk)) return;
		if (detectedProtocol === '木马') {
			const parseResult = parseTrojanRequest(chunk, yourUUID);
			if (parseResult?.hasError) throw new Error(parseResult.message || 'Invalid trojan request');
			const { port, hostname, rawClientData, isUDP } = parseResult;
			if (isSpeedTestSite(hostname) && proxyCtx.proxyType === null) {
				await enableWsLocalSpeedMode(serverSock, null, rawClientData);
				return;
			}
			if (isUDP) {
				isDnsQuery = true;
				trojanUdpCtx.targetHost = hostname;
				trojanUdpCtx.targetPort = port;
				if (trojanUdpCtx.fallbackAddress) return forwardTrojanUdpData(currentChunkBytes || toUint8Array(chunk), serverSock, trojanUdpCtx, request);
				if (getByteLength(rawClientData) > 0) return forwardTrojanUdpData(rawClientData, serverSock, trojanUdpCtx, request);
				return;
			}
			await forwardTcpData(hostname, port, rawClientData, serverSock, null, remoteConnWrapper, yourUUID, request, proxyCtx, true, currentChunkBytes || toUint8Array(chunk));
		} else {
			isTrojanProtocol = false;
			currentChunkBytes = currentChunkBytes || toUint8Array(chunk);
			const bytes = currentChunkBytes;
			const parseResult = parseVlessRequest(bytes, yourUUID);
			if (parseResult?.hasError) throw new Error(parseResult.message || 'Invalid 魏烈思 request');
			const { port, hostname, version, isUDP, rawClientData } = parseResult;
			const respHeader = new Uint8Array([version, 0]);
			if (isSpeedTestSite(hostname) && proxyCtx.proxyType === null) {
				await enableWsLocalSpeedMode(serverSock, respHeader, rawClientData);
				return;
			}
			if (isUDP) {
				if (port === 53) isDnsQuery = true;
				else throw new Error('UDP is not supported');
			}
			const rawData = rawClientData;
			if (isDnsQuery) {
				if (isTrojanProtocol) return forwardTrojanUdpData(rawData, serverSock, trojanUdpCtx, request);
				return forwardUdpData(rawData, serverSock, respHeader, request);
			}
			await forwardTcpData(hostname, port, rawData, serverSock, respHeader, remoteConnWrapper, yourUUID, request, proxyCtx);
		}
	};

	const handleWsExplicitError = (err: any) => {
		if (wsExplicitFailed) return;
		wsExplicitFailed = true;
		wsExplicitStopped = true;
		wsExplicitQueueBytes = 0;
		wsExplicitQueueItems = 0;
		const msg = err?.message || `${err}`;
		if (msg.includes('Network connection lost') || msg.includes('ReadableStream is closed')) {
			log(`[WS转发] 连接结束: ${msg}`);
		} else {
			log(`[WS转发] 处理失败: ${msg}`);
		}
		uplinkWriteQueue.clear();
		releaseRemoteWriter();
		invalidateRemoteConn();
		try { trojanUdpCtx.fallbackSocket?.close() } catch (e) { }
		closeSocketQuietly(serverSock);
	};

	const appendWsExplicitTask = (task: any) => {
		wsExplicitChain = wsExplicitChain.then(task).catch(handleWsExplicitError);
		return wsExplicitChain;
	};

	const enqueueWsExplicitSend = (data: any) => {
		if (wsExplicitStopped || wsExplicitFailed) return;
		const chunkSize = Math.max(0, getByteLength(data));
		const nextBytes = wsExplicitQueueBytes + chunkSize;
		const nextItems = wsExplicitQueueItems + 1;
		if (nextBytes > UPLINK_QUEUE_MAX_BYTES || nextItems > UPLINK_QUEUE_MAX_ITEMS) {
			handleWsExplicitError(new Error(`[WS显式传输] 队列溢出: ${nextBytes}B/${nextItems}`));
			return;
		}
		wsExplicitQueueBytes = nextBytes;
		wsExplicitQueueItems = nextItems;
		appendWsExplicitTask(async () => {
			wsExplicitQueueBytes = Math.max(0, wsExplicitQueueBytes - chunkSize);
			wsExplicitQueueItems = Math.max(0, wsExplicitQueueItems - 1);
			if (wsExplicitFailed) return;
			await handleWsInboundData(data);
		});
	};

	const finalizeWsExplicitSend = () => {
		if (wsExplicitFinalizeQueued) return;
		wsExplicitFinalizeQueued = true;
		wsExplicitStopped = true;
		appendWsExplicitTask(async () => {
			if (wsExplicitFailed) return;
			await uplinkWriteQueue.waitIdle();
			releaseRemoteWriter();
			invalidateRemoteConn();
			try { trojanUdpCtx.fallbackSocket?.close() } catch (e) { }
		});
	};

	serverSock.addEventListener('message', (event) => {
		enqueueWsExplicitSend(event.data);
	});
	serverSock.addEventListener('close', () => {
		closeSocketQuietly(serverSock);
		finalizeWsExplicitSend();
	});
	serverSock.addEventListener('error', (err) => {
		handleWsExplicitError(err);
	});

	// SS 模式下禁用 sec-websocket-protocol early-data，避免把子协议值（如 "binary"）误当作 base64 数据注入首包导致 AEAD 解密失败。
	if (!disableEarlyDataForSs && earlyDataHeader) {
		try {
			const bytes = decodeWsEarlyData(earlyDataHeader, yourUUID);
			if (bytes?.byteLength) enqueueWsExplicitSend(bytes.buffer);
		} catch (error) {
			handleWsExplicitError(error);
		}
	}

	return new Response(null, { status: 101, webSocket: clientSock, headers: { 'Sec-WebSocket-Extensions': '' } });
}
