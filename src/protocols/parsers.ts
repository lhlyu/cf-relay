import { closeSocketQuietly, connectStreams, forwardUdpData } from "./stream.ts";
import { createRequestTcpConnector } from "../upstream/connector.ts";
import { stripIPv6Brackets } from "../upstream/tls-client.ts";
import {
	concatByteArrays,
	getByteLength,
	sha224Bytes,
	TEXT_DECODER,
	TEXT_ENCODER,
	toUint8Array,
} from "../utils/common.ts";

export { concatByteArrays, toUint8Array };

const TROJAN_TEXT_DECODER = TEXT_DECODER;
const UUID_BYTES_CACHE = new Map<string, Uint8Array>();
const SS_SUBKEY_INFO = TEXT_ENCODER.encode("ss-subkey");

export const VLESS_TEXT_DECODER = TEXT_DECODER;
export const SS_TEXT_ENCODER = TEXT_ENCODER;
export const SS_TEXT_DECODER = TEXT_DECODER;
export const SS_MASTER_KEY_CACHE = new Map<string, Promise<Uint8Array<ArrayBuffer>>>();
export const SS_AEAD_TAG_LENGTH = 16;
export const SS_NONCE_LENGTH = 12;

export const SS_CIPHER_CONFIGS: Record<
	string,
	{ method: string; keyLen: number; saltLen: number; maxChunk: number; aesLength: number }
> = {
	"aes-128-gcm": { method: "aes-128-gcm", keyLen: 16, saltLen: 16, maxChunk: 0x3fff, aesLength: 128 },
	"aes-256-gcm": { method: "aes-256-gcm", keyLen: 32, saltLen: 32, maxChunk: 0x3fff, aesLength: 256 },
};

export function formatIpv4(data: Uint8Array, offset: number): string {
	return `${data[offset]}.${data[offset + 1]}.${data[offset + 2]}.${data[offset + 3]}`;
}

export function formatIpv6(data: Uint8Array, offset: number): string {
	const parts: string[] = [];
	for (let i = 0; i < 8; i++) {
		const base = offset + i * 2;
		parts.push(((data[base] << 8) | data[base + 1]).toString(16));
	}
	return parts.join(":");
}

export function parseTrojanFallbackAddress(address: any): { hostname: string; port: number } {
	const raw = String(address || "").trim();
	if (!raw || raw.includes("/") || raw.includes("@") || raw.includes("://")) {
		throw new Error("木马反代仅支持 host:port");
	}

	let hostname = "";
	let portText = "";
	if (raw.startsWith("[")) {
		const matched = raw.match(/^(\[[^\]]+\]):(\d+)$/);
		if (!matched) throw new Error("无效的 IPv6 木马反代地址");
		hostname = matched[1];
		portText = matched[2];
	} else {
		const parts = raw.split(":");
		if (parts.length !== 2) throw new Error("木马反代仅支持 host:port");
		hostname = parts[0];
		portText = parts[1];
	}

	const port = Number(portText);
	if (!hostname || !Number.isInteger(port) || port < 1 || port > 65535) {
		throw new Error("无效的木马反代端口");
	}
	return { hostname, port };
}

export async function connectTrojanFallback(firstPacketData: any, tcpConnect: any, trojanFallbackTarget: any) {
	if (!trojanFallbackTarget) throw new Error("trojan fallback is not configured");
	const socket = tcpConnect({
		hostname: stripIPv6Brackets(trojanFallbackTarget.hostname),
		port: trojanFallbackTarget.port,
	});
	let writer: WritableStreamDefaultWriter<Uint8Array> | null = null;
	try {
		if (socket.opened) await socket.opened;
		if (getByteLength(firstPacketData) > 0) {
			writer = socket.writable.getWriter();
			await writer.write(toUint8Array(firstPacketData));
		}
		return socket;
	} catch (error) {
		try {
			socket?.close?.();
		} catch {}
		throw error;
	} finally {
		try {
			writer?.releaseLock();
		} catch {}
	}
}

export function extractTrojanFallbackHandshake(firstPacketData: any, rawData: any): Uint8Array<ArrayBuffer> {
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
		socket.closed.catch(() => {}).finally(() => closeSocketQuietly(webSocket));
		connectStreams(socket, webSocket, null, null);
		return;
	}
	if (!data.byteLength) return;
	const writer = contextObj.fallbackSocket.writable.getWriter();
	try {
		await writer.write(data);
	} finally {
		try {
			writer.releaseLock();
		} catch {}
	}
}

export interface SocksAddressParseResult {
	status: "ok" | "need_more" | "invalid";
	addressType?: number;
	hostname?: string;
	nextOffset?: number;
	message?: string;
}

/**
 * 解析 SOCKS5 / Trojan / SS 通用地址段（IPv4=1, Domain=3, IPv6=4）
 */
export function parseSocksAddress(data: Uint8Array, offset: number, trailingRequiredBytes = 0): SocksAddressParseResult {
	if (data.byteLength < offset + 1) {
		return { status: "need_more", message: "invalid address header" };
	}
	const addressType = data[offset];
	const bodyStart = offset + 1;

	if (addressType === 1) {
		if (data.byteLength < bodyStart + 4 + trailingRequiredBytes) {
			return { status: "need_more", message: "invalid IPv4 address length" };
		}
		return { status: "ok", addressType, hostname: formatIpv4(data, bodyStart), nextOffset: bodyStart + 4 };
	}

	if (addressType === 3) {
		if (data.byteLength < bodyStart + 1) {
			return { status: "need_more", message: "invalid domain length" };
		}
		const domainLength = data[bodyStart];
		const domainStart = bodyStart + 1;
		if (data.byteLength < domainStart + domainLength + trailingRequiredBytes) {
			return { status: "need_more", message: "invalid domain data" };
		}
		const hostname = TROJAN_TEXT_DECODER.decode(data.subarray(domainStart, domainStart + domainLength));
		if (!hostname) return { status: "invalid", message: "address is empty, addressType is 3" };
		return { status: "ok", addressType, hostname, nextOffset: domainStart + domainLength };
	}

	if (addressType === 4) {
		if (data.byteLength < bodyStart + 16 + trailingRequiredBytes) {
			return { status: "need_more", message: "invalid IPv6 address length" };
		}
		return { status: "ok", addressType, hostname: formatIpv6(data, bodyStart), nextOffset: bodyStart + 16 };
	}

	return { status: "invalid", message: `invalid addressType is ${addressType}` };
}

/**
 * 解析 VLESS 地址段（IPv4=1, Domain=2, IPv6=3）
 */
export function parseVlessAddress(data: Uint8Array, offset: number): SocksAddressParseResult {
	if (data.byteLength < offset + 1) {
		return { status: "need_more", message: "Invalid data" };
	}
	const addressType = data[offset];
	const bodyStart = offset + 1;

	if (addressType === 1) {
		if (data.byteLength < bodyStart + 4) {
			return { status: "need_more", message: "Invalid IPv4 address length" };
		}
		return { status: "ok", addressType, hostname: formatIpv4(data, bodyStart), nextOffset: bodyStart + 4 };
	}

	if (addressType === 2) {
		if (data.byteLength < bodyStart + 1) {
			return { status: "need_more", message: "Invalid domain length" };
		}
		const domainLength = data[bodyStart];
		const domainStart = bodyStart + 1;
		if (data.byteLength < domainStart + domainLength) {
			return { status: "need_more", message: "Invalid domain data" };
		}
		const hostname = VLESS_TEXT_DECODER.decode(data.subarray(domainStart, domainStart + domainLength));
		if (!hostname) return { status: "invalid", message: "Invalid address: 2" };
		return { status: "ok", addressType, hostname, nextOffset: domainStart + domainLength };
	}

	if (addressType === 3) {
		if (data.byteLength < bodyStart + 16) {
			return { status: "need_more", message: "Invalid IPv6 address length" };
		}
		return { status: "ok", addressType, hostname: formatIpv6(data, bodyStart), nextOffset: bodyStart + 16 };
	}

	return { status: "invalid", message: `Invalid address type: ${addressType}` };
}

export function parseTrojanRequest(buffer: any, passwordPlainText: any) {
	const data = toUint8Array(buffer);
	const sha224PasswordBytes = sha224Bytes(passwordPlainText);
	if (data.byteLength < 58) return { hasError: true, message: "invalid data" };

	const crLfIndex = 56;
	if (data[crLfIndex] !== 0x0d || data[crLfIndex + 1] !== 0x0a) {
		return { hasError: true, message: "invalid header format" };
	}
	for (let i = 0; i < crLfIndex; i++) {
		if (data[i] !== sha224PasswordBytes[i]) {
			return { hasError: true, message: "invalid password" };
		}
	}

	const socks5Index = crLfIndex + 2;
	if (data.byteLength < socks5Index + 6) {
		return { hasError: true, message: "invalid S5 request data" };
	}

	const cmd = data[socks5Index];
	if (cmd !== 1 && cmd !== 3) {
		return { hasError: true, message: "unsupported command, only TCP/UDP is allowed" };
	}

	const addrResult = parseSocksAddress(data, socks5Index + 1, 4);
	if (addrResult.status !== "ok" || !addrResult.hostname || addrResult.nextOffset === undefined) {
		return { hasError: true, message: addrResult.message || "invalid S5 request data" };
	}

	const portIndex = addrResult.nextOffset;
	const portRemote = (data[portIndex] << 8) | data[portIndex + 1];

	return {
		hasError: false,
		addressType: addrResult.addressType!,
		port: portRemote,
		hostname: addrResult.hostname,
		isUDP: cmd === 3,
		rawClientData: data.subarray(portIndex + 4),
	};
}

function readHexNibble(code: number): number {
	if (code >= 48 && code <= 57) return code - 48;
	const lower = code | 32;
	if (lower >= 97 && lower <= 102) return lower - 87;
	return -1;
}

function getUuidBytes(uuid: any): Uint8Array | null {
	const key = String(uuid || "");
	const cached = UUID_BYTES_CACHE.get(key);
	if (cached) return cached;

	const clean = key.replace(/-/g, "");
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

export function matchesUuidBytes(data: Uint8Array, offset: number, uuid: any): boolean {
	const expected = getUuidBytes(uuid);
	if (!expected || data.byteLength < offset + 16) return false;
	for (let i = 0; i < 16; i++) {
		if (data[offset + i] !== expected[i]) return false;
	}
	return true;
}

export function parseVlessRequest(chunk: any, token: any) {
	const data = toUint8Array(chunk);
	if (data.byteLength < 24) return { hasError: true, message: "Invalid data" };
	const version = data[0];
	if (!matchesUuidBytes(data, 1, token)) return { hasError: true, message: "Invalid uuid" };

	const optLen = data[17];
	const cmdIndex = 18 + optLen;
	if (data.byteLength < cmdIndex + 4) return { hasError: true, message: "Invalid data" };

	const cmd = data[cmdIndex];
	if (cmd !== 1 && cmd !== 2) return { hasError: true, message: "Invalid command" };

	const portIdx = cmdIndex + 1;
	const port = (data[portIdx] << 8) | data[portIdx + 1];
	const addrResult = parseVlessAddress(data, portIdx + 2);
	if (addrResult.status !== "ok" || !addrResult.hostname || addrResult.nextOffset === undefined) {
		return { hasError: true, message: addrResult.message || "Invalid data" };
	}

	return {
		hasError: false,
		addressType: addrResult.addressType!,
		port,
		hostname: addrResult.hostname,
		isUDP: cmd === 2,
		rawClientData: data.subarray(addrResult.nextOffset),
		version,
	};
}

export async function forwardTrojanUdpData(chunk: any, webSocket: any, contextObj: any, request: any) {
	const currentChunk = toUint8Array(chunk);
	if (contextObj?.fallbackAddress) return forwardTrojanFallbackUdp(currentChunk, webSocket, contextObj, request);

	const bufferedChunk = contextObj?.buffer instanceof Uint8Array ? contextObj.buffer : new Uint8Array(0);
	const input = bufferedChunk.byteLength ? concatByteArrays(bufferedChunk, currentChunk) : currentChunk;
	let cursor = 0;

	while (cursor < input.byteLength) {
		const packetStart = cursor;
		const addrResult = parseSocksAddress(input, cursor, 6);
		if (addrResult.status === "need_more") break;
		if (addrResult.status === "invalid" || addrResult.nextOffset === undefined) {
			throw new Error(`invalid trojan udp addressType: ${input[cursor]}`);
		}

		const portCursor = addrResult.nextOffset;
		const port = (input[portCursor] << 8) | input[portCursor + 1];
		const payloadLength = (input[portCursor + 2] << 8) | input[portCursor + 3];
		if (input[portCursor + 4] !== 0x0d || input[portCursor + 5] !== 0x0a) {
			throw new Error("invalid trojan udp delimiter");
		}

		const payloadStart = portCursor + 6;
		const payloadEnd = payloadStart + payloadLength;
		if (input.byteLength < payloadEnd) break;

		const addrPortHeader = input.slice(packetStart, portCursor + 2);
		const payload = input.slice(payloadStart, payloadEnd);
		cursor = payloadEnd;

		if (port !== 53) throw new Error("UDP is not supported");
		if (!payload.byteLength) continue;

		let tcpDnsQuery = payload;
		if (payload.byteLength < 2 || ((payload[0] << 8) | payload[1]) !== payload.byteLength - 2) {
			tcpDnsQuery = new Uint8Array(payload.byteLength + 2);
			tcpDnsQuery[0] = (payload.byteLength >>> 8) & 0xff;
			tcpDnsQuery[1] = payload.byteLength & 0xff;
			tcpDnsQuery.set(payload, 2);
		}

		const dnsRespContext = { buffer: new Uint8Array(0) as Uint8Array<ArrayBuffer> };
		await forwardUdpData(tcpDnsQuery, webSocket, null, request, (dnsRespChunk: any) => {
			const currentRespChunk = toUint8Array(dnsRespChunk);
			const responseInput = dnsRespContext.buffer.byteLength
				? concatByteArrays(dnsRespContext.buffer, currentRespChunk)
				: currentRespChunk;
			const responseFrames: Uint8Array[] = [];
			let responseCursor = 0;

			while (responseCursor + 2 <= responseInput.byteLength) {
				const dnsLen = (responseInput[responseCursor] << 8) | responseInput[responseCursor + 1];
				const dnsStart = responseCursor + 2;
				const dnsEnd = dnsStart + dnsLen;
				if (dnsEnd > responseInput.byteLength) break;

				const dnsPayload = responseInput.subarray(dnsStart, dnsEnd);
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

function incrementSsNonce(counter: Uint8Array): void {
	for (let i = 0; i < counter.length; i++) {
		counter[i] = (counter[i] + 1) & 0xff;
		if (counter[i] !== 0) return;
	}
}

export async function deriveSsMasterKey(passwordText: any, keyLen: number): Promise<Uint8Array<ArrayBuffer>> {
	const cacheKey = `${keyLen}:${passwordText}`;
	const cached = SS_MASTER_KEY_CACHE.get(cacheKey);
	if (cached) return cached;

	const deriveTask = (async () => {
		const pwBytes = SS_TEXT_ENCODER.encode(passwordText || "");
		let prev = new Uint8Array(0);
		let result = new Uint8Array(0);
		while (result.byteLength < keyLen) {
			const input = new Uint8Array(prev.byteLength + pwBytes.byteLength);
			input.set(prev, 0);
			input.set(pwBytes, prev.byteLength);
			prev = new Uint8Array(await crypto.subtle.digest("MD5", input));
			result = concatByteArrays(result, prev);
		}
		return result.slice(0, keyLen);
	})();

	if (SS_MASTER_KEY_CACHE.size >= 64) SS_MASTER_KEY_CACHE.clear();
	SS_MASTER_KEY_CACHE.set(cacheKey, deriveTask);
	try {
		return await deriveTask;
	} catch (error) {
		SS_MASTER_KEY_CACHE.delete(cacheKey);
		throw error;
	}
}

export async function deriveSsSessionKey(
	config: { keyLen: number; aesLength: number },
	masterKey: Uint8Array<ArrayBuffer>,
	salt: Uint8Array<ArrayBuffer>,
	usages: KeyUsage[],
): Promise<CryptoKey> {
	const hmacOpts = { name: "HMAC", hash: "SHA-1" };
	const saltHmacKey = await crypto.subtle.importKey("raw", salt, hmacOpts, false, ["sign"]);
	const prk = new Uint8Array(await crypto.subtle.sign("HMAC", saltHmacKey, masterKey));
	const prkHmacKey = await crypto.subtle.importKey("raw", prk, hmacOpts, false, ["sign"]);

	const subKey = new Uint8Array(config.keyLen);
	let prev = new Uint8Array(0);
	let written = 0;
	let counter = 1;
	while (written < config.keyLen) {
		const input = concatByteArrays(prev, SS_SUBKEY_INFO, new Uint8Array([counter]));
		prev = new Uint8Array(await crypto.subtle.sign("HMAC", prkHmacKey, input));
		const copyLen = Math.min(prev.byteLength, config.keyLen - written);
		subKey.set(prev.subarray(0, copyLen), written);
		written += copyLen;
		counter += 1;
	}
	return crypto.subtle.importKey("raw", subKey, { name: "AES-GCM", length: config.aesLength }, false, usages);
}

export async function encryptSsAead(cryptoKey: CryptoKey, nonceCounter: Uint8Array, plaintext: Uint8Array<ArrayBuffer>) {
	const iv = nonceCounter.slice();
	const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, tagLength: 128 }, cryptoKey, plaintext);
	incrementSsNonce(nonceCounter);
	return new Uint8Array(ct);
}

export async function decryptSsAead(cryptoKey: CryptoKey, nonceCounter: Uint8Array, ciphertext: Uint8Array<ArrayBuffer>) {
	const iv = nonceCounter.slice();
	const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv, tagLength: 128 }, cryptoKey, ciphertext);
	incrementSsNonce(nonceCounter);
	return new Uint8Array(pt);
}
