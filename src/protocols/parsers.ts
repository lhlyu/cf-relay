import { closeSocketQuietly, connectStreams, forwardUdpData } from "./stream.ts";
import { getByteLength } from "./xhttp.ts";
import { createRequestTcpConnector } from "../upstream/connector.ts";
import { stripIPv6Brackets } from "../upstream/tls-client.ts";
import { sha224 } from "../utils/common.ts";

const TROJAN_TEXT_DECODER = new TextDecoder();

export function parseTrojanFallbackAddress(address: any) {
	const raw = String(address || '').trim();
	if (!raw || raw.includes('/') || raw.includes('@') || raw.includes('://')) throw new Error('木马反代仅支持 host:port');
	let hostname = '', portText = '';
	if (raw.startsWith('[')) {
		const matched = raw.match(/^(\[[^\]]+\]):(\d+)$/);
		if (!matched) throw new Error('无效的 IPv6 木马反代地址');
		hostname = matched[1];
		portText = matched[2];
	} else {
		const parts = raw.split(':');
		if (parts.length !== 2) throw new Error('木马反代仅支持 host:port');
		hostname = parts[0];
		portText = parts[1];
	}
	const port = Number(portText);
	if (!hostname || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error('无效的木马反代端口');
	return { hostname, port };
}

export async function connectTrojanFallback(firstPacketData: any, tcpConnect: any, trojanFallbackTarget: any) {
	if (!trojanFallbackTarget) throw new Error('trojan fallback is not configured');
	const socket = tcpConnect({ hostname: stripIPv6Brackets(trojanFallbackTarget.hostname), port: trojanFallbackTarget.port });
	let writer = null;
	try {
		if (socket.opened) await socket.opened;
		if (getByteLength(firstPacketData) > 0) {
			writer = socket.writable.getWriter();
			await writer.write(toUint8Array(firstPacketData));
		}
		return socket;
	} catch (error) {
		try { socket?.close?.() } catch (e) { }
		throw error;
	} finally {
		try { writer?.releaseLock() } catch (e) { }
	}
}

export function extractTrojanFallbackHandshake(firstPacketData: any, rawData: any) {
	const firstPacket = toUint8Array(firstPacketData);
	const payload = toUint8Array(rawData);
	if (!payload.byteLength) return firstPacket;
	const handshakeLength = firstPacket.byteLength - payload.byteLength;
	if (handshakeLength <= 0) return firstPacket;
	for (let i = 0; i < payload.byteLength; i++) {
		if (firstPacket[handshakeLength + i] !== payload[i]) return firstPacket;
	}
	return firstPacket.subarray(0, handshakeLength);
}

async function forwardTrojanFallbackUdp(chunk: any, webSocket: any, contextObj: any, request: any) {
	const data = toUint8Array(chunk);
	if (!contextObj.fallbackSocket) {
		const tcpConnect = createRequestTcpConnector(request);
		const socket = await connectTrojanFallback(data, tcpConnect, contextObj.fallbackAddress);
		contextObj.fallbackSocket = socket;
		socket.closed.catch(() => { }).finally(() => closeSocketQuietly(webSocket));
		connectStreams(socket, webSocket, null, null);
		return;
	}
	if (!data.byteLength) return;
	const writer = contextObj.fallbackSocket.writable.getWriter();
	try { await writer.write(data) }
	finally { try { writer.releaseLock() } catch (e) { } }
}

export function parseTrojanRequest(buffer: any, passwordPlainText: any) {
	const data = toUint8Array(buffer);
	const sha224Password = sha224(passwordPlainText);
	if (data.byteLength < 58) return { hasError: true, message: "invalid data" };
	let crLfIndex = 56;
	if (data[crLfIndex] !== 0x0d || data[crLfIndex + 1] !== 0x0a) return { hasError: true, message: "invalid header format" };
	for (let i = 0; i < crLfIndex; i++) {
		if (data[i] !== sha224Password.charCodeAt(i)) return { hasError: true, message: "invalid password" };
	}

	const socks5Index = crLfIndex + 2;
	if (data.byteLength < socks5Index + 6) return { hasError: true, message: "invalid S5 request data" };

	const cmd = data[socks5Index];
	if (cmd !== 1 && cmd !== 3) return { hasError: true, message: "unsupported command, only TCP/UDP is allowed" };
	const isUDP = cmd === 3;

	const atype = data[socks5Index + 1];
	let addressLength = 0;
	let addressIndex = socks5Index + 2;
	let address = "";
	switch (atype) {
		case 1: // IPv4
			addressLength = 4;
			if (data.byteLength < addressIndex + addressLength + 4) return { hasError: true, message: "invalid S5 request data" };
			address = `${data[addressIndex]}.${data[addressIndex + 1]}.${data[addressIndex + 2]}.${data[addressIndex + 3]}`;
			break;
		case 3: // Domain
			if (data.byteLength < addressIndex + 1) return { hasError: true, message: "invalid S5 request data" };
			addressLength = data[addressIndex];
			addressIndex += 1;
			if (data.byteLength < addressIndex + addressLength + 4) return { hasError: true, message: "invalid S5 request data" };
			address = TROJAN_TEXT_DECODER.decode(data.subarray(addressIndex, addressIndex + addressLength));
			break;
		case 4: // IPv6
			addressLength = 16;
			if (data.byteLength < addressIndex + addressLength + 4) return { hasError: true, message: "invalid S5 request data" };
			const ipv6 = [];
			for (let i = 0; i < 8; i++) {
				const partIndex = addressIndex + i * 2;
				ipv6.push(((data[partIndex] << 8) | data[partIndex + 1]).toString(16));
			}
			address = ipv6.join(":");
			break;
		default:
			return { hasError: true, message: `invalid addressType is ${atype}` };
	}

	if (!address) {
		return { hasError: true, message: `address is empty, addressType is ${atype}` };
	}

	const portIndex = addressIndex + addressLength;
	if (data.byteLength < portIndex + 4) return { hasError: true, message: "invalid S5 request data" };
	const portRemote = (data[portIndex] << 8) | data[portIndex + 1];

	return {
		hasError: false,
		addressType: atype,
		port: portRemote,
		hostname: address,
		isUDP,
		rawClientData: data.subarray(portIndex + 4)
	};
}

const UUID_BYTES_CACHE = new Map();

export const VLESS_TEXT_DECODER = new TextDecoder();

function readHexNibble(code: any) {
	if (code >= 48 && code <= 57) return code - 48;
	code |= 32;
	if (code >= 97 && code <= 102) return code - 87;
	return -1;
}

function getUuidBytes(uuid: any) {
	const key = String(uuid || '');
	let cached = UUID_BYTES_CACHE.get(key);
	if (cached) return cached;

	const clean = key.replace(/-/g, '');
	if (clean.length !== 32) return null;

	const bytes = new Uint8Array(16);
	for (let i = 0; i < 16; i++) {
		const high = readHexNibble(clean.charCodeAt(i * 2));
		const low = readHexNibble(clean.charCodeAt(i * 2 + 1));
		if (high < 0 || low < 0) return null;
		bytes[i] = (high << 4) | low;
	}

	if (UUID_BYTES_CACHE.size >= 32) UUID_BYTES_CACHE.clear();
	UUID_BYTES_CACHE.set(key, bytes);
	return bytes;
}

export function matchesUuidBytes(data: any, offset: any, uuid: any) {
	const expected = getUuidBytes(uuid);
	if (!expected || data.byteLength < offset + 16) return false;
	for (let i = 0; i < 16; i++) {
		if (data[offset + i] !== expected[i]) return false;
	}
	return true;
}

export function parseVlessRequest(chunk: any, token: any) {
	const data = toUint8Array(chunk);
	const length = data.byteLength;
	if (length < 24) return { hasError: true, message: 'Invalid data' };
	const version = data[0];
	if (!matchesUuidBytes(data, 1, token)) return { hasError: true, message: 'Invalid uuid' };

	const optLen = data[17];
	const cmdIndex = 18 + optLen;
	if (length < cmdIndex + 4) return { hasError: true, message: 'Invalid data' };

	const cmd = data[cmdIndex];
	let isUDP = false;
	if (cmd === 1) { } else if (cmd === 2) { isUDP = true } else { return { hasError: true, message: 'Invalid command' } }

	const portIdx = cmdIndex + 1;
	const port = (data[portIdx] << 8) | data[portIdx + 1];
	let addrValIdx = portIdx + 3, addrLen = 0, hostname = '';
	const addressType = data[portIdx + 2];
	switch (addressType) {
		case 1:
			addrLen = 4;
			if (length < addrValIdx + addrLen) return { hasError: true, message: 'Invalid IPv4 address length' };
			hostname = `${data[addrValIdx]}.${data[addrValIdx + 1]}.${data[addrValIdx + 2]}.${data[addrValIdx + 3]}`;
			break;
		case 2:
			if (length < addrValIdx + 1) return { hasError: true, message: 'Invalid domain length' };
			addrLen = data[addrValIdx];
			addrValIdx += 1;
			if (length < addrValIdx + addrLen) return { hasError: true, message: 'Invalid domain data' };
			hostname = VLESS_TEXT_DECODER.decode(data.subarray(addrValIdx, addrValIdx + addrLen));
			break;
		case 3:
			addrLen = 16;
			if (length < addrValIdx + addrLen) return { hasError: true, message: 'Invalid IPv6 address length' };
			const ipv6 = [];
			for (let i = 0; i < 8; i++) {
				const base = addrValIdx + i * 2;
				ipv6.push(((data[base] << 8) | data[base + 1]).toString(16));
			}
			hostname = ipv6.join(':');
			break;
		default:
			return { hasError: true, message: `Invalid address type: ${addressType}` };
	}
	if (!hostname) return { hasError: true, message: `Invalid address: ${addressType}` };
	const rawIndex = addrValIdx + addrLen;
	return { hasError: false, addressType, port, hostname, isUDP, rawClientData: data.subarray(rawIndex), version };
}

export const SS_CIPHER_CONFIGS: Record<string, { method: string; keyLen: number; saltLen: number; maxChunk: number; aesLength: number }> = {
	'aes-128-gcm': { method: 'aes-128-gcm', keyLen: 16, saltLen: 16, maxChunk: 0x3fff, aesLength: 128 },
	'aes-256-gcm': { method: 'aes-256-gcm', keyLen: 32, saltLen: 32, maxChunk: 0x3fff, aesLength: 256 },
};

export const SS_AEAD_TAG_LENGTH = 16, SS_NONCE_LENGTH = 12;

const SS_SUBKEY_INFO = new TextEncoder().encode('ss-subkey');

export const SS_TEXT_ENCODER = new TextEncoder(), SS_TEXT_DECODER = new TextDecoder(), SS_MASTER_KEY_CACHE = new Map();

export function toUint8Array(data: any) {
	if (data instanceof Uint8Array) return data;
	if (data instanceof ArrayBuffer) return new Uint8Array(data);
	if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
	return new Uint8Array(data || 0);
}

export function concatByteArrays(...chunkList: any[]) {
	if (!chunkList || chunkList.length === 0) return new Uint8Array(0);
	const chunks = chunkList.map(toUint8Array);
	const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
	const result = new Uint8Array(total);
	let offset = 0;
	for (const c of chunks) { result.set(c, offset); offset += c.byteLength }
	return result;
}

export async function forwardTrojanUdpData(chunk: any, webSocket: any, contextObj: any, request: any) {
	const currentChunk = toUint8Array(chunk);
	if (contextObj?.fallbackAddress) return forwardTrojanFallbackUdp(currentChunk, webSocket, contextObj, request);
	const bufferedChunk = contextObj?.buffer instanceof Uint8Array ? contextObj.buffer : new Uint8Array(0);
	const input = bufferedChunk.byteLength ? concatByteArrays(bufferedChunk, currentChunk) : currentChunk;
	let cursor = 0;

	while (cursor < input.byteLength) {
		const packetStart = cursor;
		const atype = input[cursor];
		let addrCursor = cursor + 1;
		let addrLen = 0;
		if (atype === 1) addrLen = 4;
		else if (atype === 4) addrLen = 16;
		else if (atype === 3) {
			if (input.byteLength < addrCursor + 1) break;
			addrLen = 1 + input[addrCursor];
		} else throw new Error(`invalid trojan udp addressType: ${atype}`);

		const portCursor = addrCursor + addrLen;
		if (input.byteLength < portCursor + 6) break;

		const port = (input[portCursor] << 8) | input[portCursor + 1];
		const payloadLength = (input[portCursor + 2] << 8) | input[portCursor + 3];
		if (input[portCursor + 4] !== 0x0d || input[portCursor + 5] !== 0x0a) throw new Error('invalid trojan udp delimiter');

		const payloadStart = portCursor + 6;
		const payloadEnd = payloadStart + payloadLength;
		if (input.byteLength < payloadEnd) break;

		const addrPortHeader = input.slice(packetStart, portCursor + 2);
		const payload = input.slice(payloadStart, payloadEnd);
		cursor = payloadEnd;

		if (port !== 53) throw new Error('UDP is not supported');
		if (!payload.byteLength) continue;

		let tcpDnsQuery = payload;
		if (payload.byteLength < 2 || ((payload[0] << 8) | payload[1]) !== payload.byteLength - 2) {
			tcpDnsQuery = new Uint8Array(payload.byteLength + 2);
			tcpDnsQuery[0] = (payload.byteLength >>> 8) & 0xff;
			tcpDnsQuery[1] = payload.byteLength & 0xff;
			tcpDnsQuery.set(payload, 2);
		}

		const dnsRespContext = { buffer: new Uint8Array(0) };
		await forwardUdpData(tcpDnsQuery, webSocket, null, request, (dnsRespChunk: any) => {
			const currentRespChunk = toUint8Array(dnsRespChunk);
			const responseInput = dnsRespContext.buffer.byteLength ? concatByteArrays(dnsRespContext.buffer, currentRespChunk) : currentRespChunk;
			const responseFrames = [];
			let responseCursor = 0;
			while (responseCursor + 2 <= responseInput.byteLength) {
				const dnsLen = (responseInput[responseCursor] << 8) | responseInput[responseCursor + 1];
				const dnsStart = responseCursor + 2;
				const dnsEnd = dnsStart + dnsLen;
				if (dnsEnd > responseInput.byteLength) break;
				const dnsPayload = responseInput.slice(dnsStart, dnsEnd);
				const frame = new Uint8Array(addrPortHeader.byteLength + 4 + dnsPayload.byteLength);
				frame.set(addrPortHeader, 0);
				frame[addrPortHeader.byteLength] = (dnsPayload.byteLength >>> 8) & 0xff;
				frame[addrPortHeader.byteLength + 1] = dnsPayload.byteLength & 0xff;
				frame[addrPortHeader.byteLength + 2] = 0x0d;
				frame[addrPortHeader.byteLength + 3] = 0x0a;
				frame.set(dnsPayload, addrPortHeader.byteLength + 4);
				responseFrames.push(frame);
				responseCursor = dnsEnd;
			}
			dnsRespContext.buffer = responseInput.slice(responseCursor);
			return responseFrames.length ? responseFrames : new Uint8Array(0);
		});
	}

	if (contextObj) contextObj.buffer = input.slice(cursor);
}

function incrementSsNonce(counter: any) {
	for (let i = 0; i < counter.length; i++) { counter[i] = (counter[i] + 1) & 0xff; if (counter[i] !== 0) return }
}

export async function deriveSsMasterKey(passwordText: any, keyLen: any) {
	const cacheKey = `${keyLen}:${passwordText}`;
	if (SS_MASTER_KEY_CACHE.has(cacheKey)) return SS_MASTER_KEY_CACHE.get(cacheKey);
	const deriveTask = (async () => {
		const pwBytes = SS_TEXT_ENCODER.encode(passwordText || '');
		let prev = new Uint8Array(0), result = new Uint8Array(0);
		while (result.byteLength < keyLen) {
			const input = new Uint8Array(prev.byteLength + pwBytes.byteLength);
			input.set(prev, 0); input.set(pwBytes, prev.byteLength);
			prev = new Uint8Array(await crypto.subtle.digest('MD5', input));
			result = concatByteArrays(result, prev);
		}
		return result.slice(0, keyLen);
	})();
	SS_MASTER_KEY_CACHE.set(cacheKey, deriveTask);
	try { return await deriveTask }
	catch (error) { SS_MASTER_KEY_CACHE.delete(cacheKey); throw error }
}

export async function deriveSsSessionKey(config: any, masterKey: any, salt: any, usages: any) {
	const hmacOpts = { name: 'HMAC', hash: 'SHA-1' };
	const saltHmacKey = await crypto.subtle.importKey('raw', salt, hmacOpts, false, ['sign']);
	const prk = new Uint8Array(await crypto.subtle.sign('HMAC', saltHmacKey, masterKey));
	const prkHmacKey = await crypto.subtle.importKey('raw', prk, hmacOpts, false, ['sign']);
	const subKey = new Uint8Array(config.keyLen);
	let prev = new Uint8Array(0), written = 0, counter = 1;
	while (written < config.keyLen) {
		const input = concatByteArrays(prev, SS_SUBKEY_INFO, new Uint8Array([counter]));
		prev = new Uint8Array(await crypto.subtle.sign('HMAC', prkHmacKey, input));
		const copyLen = Math.min(prev.byteLength, config.keyLen - written);
		subKey.set(prev.subarray(0, copyLen), written);
		written += copyLen; counter += 1;
	}
	return crypto.subtle.importKey('raw', subKey, { name: 'AES-GCM', length: config.aesLength }, false, usages);
}

export async function encryptSsAead(cryptoKey: any, nonceCounter: any, plaintext: any) {
	const iv = nonceCounter.slice();
	const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, cryptoKey, plaintext);
	incrementSsNonce(nonceCounter);
	return new Uint8Array(ct);
}

export async function decryptSsAead(cryptoKey: any, nonceCounter: any, ciphertext: any) {
	const iv = nonceCounter.slice();
	const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: 128 }, cryptoKey, ciphertext);
	incrementSsNonce(nonceCounter);
	return new Uint8Array(pt);
}
