import { EDT_VERSION_CODE, AGGREGATE_SUB_UA, SIGNATURE_TOKENS } from "../state.ts";
import { getErrorMessage, normalizeToArray, randomizePath, TEXT_DECODER } from "./common.ts";

const ASN_CARRIER_MAP: Readonly<Record<string, string>> = {
	"4134": "ct",
	"4809": "ct",
	"4811": "ct",
	"4812": "ct",
	"4815": "ct",
	"4837": "cu",
	"4814": "cu",
	"9929": "cu",
	"17623": "cu",
	"17816": "cu",
	"9808": "cmcc",
	"24400": "cmcc",
	"56040": "cmcc",
	"56041": "cmcc",
	"56044": "cmcc",
};

const CARRIER_KEYWORD_PATTERNS: readonly { code: string; pattern: RegExp }[] = [
	{ code: "ct", pattern: /chinanet|chinatelecom|china telecom|cn2|shtel/ },
	{ code: "cmcc", pattern: /cmi|cmnet|chinamobile|china mobile|cmcc|mobile communications/ },
	{ code: "cu", pattern: /china169|china unicom|chinaunicom|cucc|cncgroup|cuii|netcom/ },
];

const CARRIER_NAME_MAP: Readonly<Record<string, string>> = {
	cmcc: "CF移动优选",
	cu: "CF联通优选",
	ct: "CF电信优选",
	cf: "CF官方优选",
};

const CF_TLS_PORTS: readonly number[] = [443, 2053, 2083, 2087, 2096, 8443];
const FALLBACK_CIDR_LIST: readonly string[] = ["104.16.0.0/13"];
const CIDR_CACHE_TTL_MS = 10 * 60 * 1000;
const cidrListCache = new Map<string, { list: string[]; expiresAt: number }>();

function safeDecodeURIComponent(value: string): string {
	try {
		return decodeURIComponent(value);
	} catch {
		return value;
	}
}

export function patchClashSubscription(rawClashSubContent: string, configJson: any = {}) {
	const uuid = configJson?.UUID || null;
	const echEnabled = Boolean(configJson?.ECH);
	const HOSTS = Array.isArray(configJson?.HOSTS) ? [...configJson.HOSTS] : [];
	const ECH_SNI = configJson?.ECHConfig?.SNI || null;
	const ECH_DNS = configJson?.ECHConfig?.DNS;
	const shouldPatchEch = Boolean(uuid && echEnabled);
	const gRPCUserAgent = (typeof configJson?.gRPCUserAgent === 'string' && configJson.gRPCUserAgent.trim()) ? configJson.gRPCUserAgent.trim() : null;
	const shouldPatchGrpc = configJson?.传输协议 === "grpc" && Boolean(gRPCUserAgent);
	const gRPCUserAgentYAML = gRPCUserAgent ? JSON.stringify(gRPCUserAgent) : null;
	let clash_yaml = rawClashSubContent.replace(/mode:\s*Rule\b/g, 'mode: rule');

	const baseDnsBlock = `dns:
  enable: true
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
    - 114.114.114.114
  use-hosts: true
  nameserver:
    - https://sm2.doh.pub/dns-query
    - https://dns.alidns.com/dns-query
  fallback:
    - 8.8.4.4
    - 208.67.220.220
  fallback-filter:
    geoip: true
    geoip-code: CN
    ipcidr:
      - 240.0.0.0/4
      - 127.0.0.1/32
      - 0.0.0.0/32
    domain:
      - '+.google.com'
      - '+.facebook.com'
      - '+.youtube.com'
`;

	const addInlineGrpcUserAgent = (text: any) => text.replace(/grpc-opts:\s*\{([\s\S]*?)\}/i, (all: any, inner: any) => {
		if (/grpc-user-agent\s*:/i.test(inner)) return all;
		let content = inner.trim();
		if (content.endsWith(',')) content = content.slice(0, -1).trim();
		const patchedContent = content ? `${content}, grpc-user-agent: ${gRPCUserAgentYAML}` : `grpc-user-agent: ${gRPCUserAgentYAML}`;
		return `grpc-opts: {${patchedContent}}`;
	});
	const matchedGrpcNetwork = (text: any) => /(?:^|[,{])\s*network:\s*(?:"grpc"|'grpc'|grpc)(?=\s*(?:[,}\n#]|$))/mi.test(text);
	const resolveProxyKind = (nodeText: any) => nodeText.match(/type:\s*(\w+)/)?.[1] || 'vl' + 'ess';
	const getCredentialValue = (nodeText: any, isFlowStyle: any) => {
		const credentialField = resolveProxyKind(nodeText) === 'trojan' ? 'password' : 'uuid';
		const pattern = new RegExp(`${credentialField}:\\s*${isFlowStyle ? '([^,}\\n]+)' : '([^\\n]+)'}`);
		return nodeText.match(pattern)?.[1]?.trim() || null;
	};
	const insertNameserverPolicy = (yaml: any, hostsEntries: any) => {
		if (/^\s{2}nameserver-policy:\s*(?:\n|$)/m.test(yaml)) {
			return yaml.replace(/^(\s{2}nameserver-policy:\s*\n)/m, `$1${hostsEntries}\n`);
		}
		const lines = yaml.split('\n');
		let dnsBlockEndIndex = -1;
		let inDnsBlock = false;
		for (let i = 0; i < lines.length; i++) {
			const line = lines[i];
			if (/^dns:\s*$/.test(line)) {
				inDnsBlock = true;
				continue;
			}
			if (inDnsBlock && /^[a-zA-Z]/.test(line)) {
				dnsBlockEndIndex = i;
				break;
			}
		}
		const nameserverPolicyBlock = `  nameserver-policy:\n${hostsEntries}`;
		if (dnsBlockEndIndex !== -1) lines.splice(dnsBlockEndIndex, 0, nameserverPolicyBlock);
		else lines.push(nameserverPolicyBlock);
		return lines.join('\n');
	};
	const addFlowGrpcUserAgent = (nodeText: any) => {
		if (!matchedGrpcNetwork(nodeText) || /grpc-user-agent\s*:/i.test(nodeText)) return nodeText;
		if (/grpc-opts:\s*\{/i.test(nodeText)) return addInlineGrpcUserAgent(nodeText);
		return nodeText.replace(/\}(\s*)$/, `, grpc-opts: {grpc-user-agent: ${gRPCUserAgentYAML}}}$1`);
	};
	const addBlockGrpcUserAgent = (nodeLines: any, topLevelIndent: any) => {
		const topIndent = ' '.repeat(topLevelIndent);
		let grpcOptsIndex = -1;
		for (let idx = 0; idx < nodeLines.length; idx++) {
			const line = nodeLines[idx];
			if (!line.trim()) continue;
			const indent = line.search(/\S/);
			if (indent !== topLevelIndent) continue;
			if (/^\s*grpc-opts:\s*(?:#.*)?$/.test(line) || /^\s*grpc-opts:\s*\{.*\}\s*(?:#.*)?$/.test(line)) {
				grpcOptsIndex = idx;
				break;
			}
		}
		if (grpcOptsIndex === -1) {
			let insertIndex = -1;
			for (let j = nodeLines.length - 1; j >= 0; j--) {
				if (nodeLines[j].trim()) {
					insertIndex = j;
					break;
				}
			}
			if (insertIndex >= 0) nodeLines.splice(insertIndex + 1, 0, `${topIndent}grpc-opts:`, `${topIndent}  grpc-user-agent: ${gRPCUserAgentYAML}`);
			return nodeLines;
		}
		const grpcLine = nodeLines[grpcOptsIndex];
		if (/^\s*grpc-opts:\s*\{.*\}\s*(?:#.*)?$/.test(grpcLine)) {
			if (!/grpc-user-agent\s*:/i.test(grpcLine)) nodeLines[grpcOptsIndex] = addInlineGrpcUserAgent(grpcLine);
			return nodeLines;
		}
		let blockEndIndex = nodeLines.length;
		let childIndent = topLevelIndent + 2;
		let hasGrpcUserAgent = false;
		for (let idx = grpcOptsIndex + 1; idx < nodeLines.length; idx++) {
			const line = nodeLines[idx];
			const trimmed = line.trim();
			if (!trimmed) continue;
			const indent = line.search(/\S/);
			if (indent <= topLevelIndent) {
				blockEndIndex = idx;
				break;
			}
			if (indent > topLevelIndent && childIndent === topLevelIndent + 2) childIndent = indent;
			if (/^grpc-user-agent\s*:/.test(trimmed)) {
				hasGrpcUserAgent = true;
				break;
			}
		}
		if (!hasGrpcUserAgent) nodeLines.splice(blockEndIndex, 0, `${' '.repeat(childIndent)}grpc-user-agent: ${gRPCUserAgentYAML}`);
		return nodeLines;
	};
	const addBlockEchOpts = (nodeLines: any, topLevelIndent: any) => {
		let insertIndex = -1;
		for (let j = nodeLines.length - 1; j >= 0; j--) {
			if (nodeLines[j].trim()) {
				insertIndex = j;
				break;
			}
		}
		if (insertIndex < 0) return nodeLines;
		const indent = ' '.repeat(topLevelIndent);
		const echOptsLines = [`${indent}ech-opts:`, `${indent}  enable: true`];
		if (ECH_SNI) echOptsLines.push(`${indent}  query-server-name: ${ECH_SNI}`);
		nodeLines.splice(insertIndex + 1, 0, ...echOptsLines);
		return nodeLines;
	};

	if (!/^dns:\s*(?:\n|$)/m.test(clash_yaml)) clash_yaml = baseDnsBlock + clash_yaml;
	if (ECH_SNI && !HOSTS.includes(ECH_SNI)) HOSTS.push(ECH_SNI);

	if (echEnabled && HOSTS.length > 0) {
		const hostsEntries = HOSTS.map(host => `    "${host}": ${ECH_DNS ? ECH_DNS : ''}`).join('\n');
		clash_yaml = insertNameserverPolicy(clash_yaml, hostsEntries);
	}

	if (!shouldPatchEch && !shouldPatchGrpc) return clash_yaml;

	const lines = clash_yaml.split('\n');
	const processedLines = [];
	let i = 0;

	while (i < lines.length) {
		const line = lines[i];
		const trimmedLine = line.trim();

		if (trimmedLine.startsWith('- {')) {
			let fullNode = line;
			let braceCount = (line.match(/\{/g) || []).length - (line.match(/\}/g) || []).length;
			while (braceCount > 0 && i + 1 < lines.length) {
				i++;
				fullNode += '\n' + lines[i];
				braceCount += (lines[i].match(/\{/g) || []).length - (lines[i].match(/\}/g) || []).length;
			}
			if (shouldPatchGrpc) fullNode = addFlowGrpcUserAgent(fullNode);
			if (shouldPatchEch && getCredentialValue(fullNode, true) === uuid.trim()) {
				fullNode = fullNode.replace(/\}(\s*)$/, `, ech-opts: {enable: true${ECH_SNI ? `, query-server-name: ${ECH_SNI}` : ''}}}$1`);
			}
			processedLines.push(fullNode);
			i++;
		} else if (trimmedLine.startsWith('- name:')) {
			let nodeLines = [line];
			let baseIndent = line.search(/\S/);
			let topLevelIndent = baseIndent + 2;
			i++;
			while (i < lines.length) {
				const nextLine = lines[i];
				const nextTrimmed = nextLine.trim();
				if (!nextTrimmed) {
					nodeLines.push(nextLine);
					i++;
					break;
				}
				const nextIndent = nextLine.search(/\S/);
				if (nextIndent <= baseIndent && nextTrimmed.startsWith('- ')) {
					break;
				}
				if (nextIndent < baseIndent && nextTrimmed) {
					break;
				}
				nodeLines.push(nextLine);
				i++;
			}
			let nodeText = nodeLines.join('\n');
			if (shouldPatchGrpc && matchedGrpcNetwork(nodeText)) {
				nodeLines = addBlockGrpcUserAgent(nodeLines, topLevelIndent);
				nodeText = nodeLines.join('\n');
			}
			if (shouldPatchEch && getCredentialValue(nodeText, false) === uuid.trim()) nodeLines = addBlockEchOpts(nodeLines, topLevelIndent);
			processedLines.push(...nodeLines);
		} else {
			processedLines.push(line);
			i++;
		}
	}

	return processedLines.join('\n');
}

const SINGBOX_DNS_ADDRESS_TYPE: Readonly<Record<string, string>> = {
	"tcp:": "tcp",
	"udp:": "udp",
	"tls:": "tls",
	"quic:": "quic",
	"https:": "https",
	"h3:": "h3",
};

const SINGBOX_RCODE_MAP: Readonly<Record<string, string>> = {
	success: "NOERROR",
	format_error: "FORMERR",
	server_failure: "SERVFAIL",
	name_error: "NXDOMAIN",
	not_implemented: "NOTIMP",
	refused: "REFUSED",
};

const SINGBOX_DNS_ROUTE_OPTION_FIELDS = new Set([
	"outbound",
	"server",
	"action",
	"strategy",
	"disable_cache",
	"rewrite_ttl",
	"client_subnet",
	"timeout",
]);

function parseSingboxDnsAddress(rawAddress: string): { parsedAddress: Record<string, any>; parsedRCode: string } {
	const lowerAddress = rawAddress.toLowerCase();
	if (lowerAddress === "fakeip") return { parsedAddress: { type: "fakeip" }, parsedRCode: "" };
	if (lowerAddress === "local") return { parsedAddress: { type: "local" }, parsedRCode: "" };
	if (lowerAddress.startsWith("rcode://")) {
		return { parsedAddress: { type: "rcode" }, parsedRCode: rawAddress.slice("rcode://".length).toLowerCase() };
	}
	if (lowerAddress.startsWith("dhcp://")) {
		const dhcpInterface = rawAddress.slice("dhcp://".length);
		const parsedAddress = dhcpInterface && dhcpInterface.toLowerCase() !== "auto"
			? { type: "dhcp", interface: dhcpInterface }
			: { type: "dhcp" };
		return { parsedAddress, parsedRCode: "" };
	}

	try {
		const addressURL = new URL(rawAddress);
		const type = SINGBOX_DNS_ADDRESS_TYPE[addressURL.protocol.toLowerCase()];
		if (type) {
			const rawHost = addressURL.hostname || "";
			const parsedServer = rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
			const parsedAddress: Record<string, any> = {
				type,
				server: parsedServer || addressURL.host || rawAddress,
			};
			if (addressURL.port) parsedAddress.server_port = Number(addressURL.port);
			if ((type === "https" || type === "h3") && addressURL.pathname && addressURL.pathname !== "/dns-query") {
				parsedAddress.path = addressURL.pathname;
			}
			return { parsedAddress, parsedRCode: "" };
		}
	} catch {}

	return { parsedAddress: { type: "udp", server: rawAddress }, parsedRCode: "" };
}

function migrateSingboxTunInbound(inbound: any, toArray: (v: any) => any[], ensureRouteObject: () => any): void {
	if (!inbound || typeof inbound !== "object" || inbound.type !== "tun") return;

	const migrations = [
		{ targetKey: "address", sourceKeys: ["inet4_address", "inet6_address"] },
		{ targetKey: "route_address", sourceKeys: ["inet4_route_address", "inet6_route_address"] },
		{ targetKey: "route_exclude_address", sourceKeys: ["inet4_route_exclude_address", "inet6_route_exclude_address"] },
	];
	for (const migration of migrations) {
		const values = toArray(inbound[migration.targetKey]);
		for (const sourceKey of migration.sourceKeys) values.push(...toArray(inbound[sourceKey]));
		if (values.length) inbound[migration.targetKey] = [...new Set(values)];
		for (const sourceKey of migration.sourceKeys) delete inbound[sourceKey];
	}

	if (inbound.tag) {
		const addedRules: any[] = [];
		if (inbound.domain_strategy) addedRules.push({ inbound: inbound.tag, action: "resolve", strategy: inbound.domain_strategy });
		if (inbound.sniff) {
			const sniffRule: Record<string, any> = { inbound: inbound.tag, action: "sniff" };
			if (inbound.sniff_timeout) sniffRule.timeout = inbound.sniff_timeout;
			addedRules.push(sniffRule);
		}
		if (addedRules.length) {
			const route = ensureRouteObject();
			route.rules = [...addedRules, ...toArray(route.rules)];
		}
	}

	delete inbound.sniff;
	delete inbound.sniff_timeout;
	delete inbound.domain_strategy;
}

function patchSingboxOutboundsTls(
	outbounds: any[] | undefined,
	uuid: string | null,
	fingerprint: string | null,
	echEnabled: boolean,
	echSni: string | null,
): void {
	if (!uuid || !Array.isArray(outbounds)) return;
	for (const outbound of outbounds) {
		const matched = (outbound?.uuid && outbound.uuid === uuid) || (outbound?.password && outbound.password === uuid);
		if (!matched) continue;
		if (!outbound.tls) outbound.tls = { enabled: true };
		if (fingerprint) outbound.tls.utls = { enabled: true, fingerprint };
		if (echEnabled) outbound.tls.ech = { enabled: true, query_server_name: echSni };
	}
}

export async function patchSingboxSubscription(rawSingboxSubContent: string, configJson: any = {}) {
	const uuid = configJson?.UUID || null;
	const fingerprint = configJson?.Fingerprint || "chrome";
	const echEnabled = Boolean(configJson?.ECH);
	const ECH_SNI = configJson?.ECHConfig?.SNI || "cloudflare-ech.com";
	const sb_json_text = rawSingboxSubContent.replace('1.1.1.1', '8.8.8.8').replace('1.0.0.1', '8.8.4.4');
	try {
		const config = JSON.parse(sb_json_text);
		const toArray = (value: any) => value === undefined || value === null ? [] : (Array.isArray(value) ? value : [value]);
		const ensureRouteObject = () => config.route = config.route && typeof config.route === 'object' ? config.route : {};
		const getDnsRuleServer = (rule: any) => rule && typeof rule === 'object' && !Array.isArray(rule) && typeof rule.server === 'string' ? rule.server : null;
		const addRuleSet = (type: any, code: any) => {
			if (!code || typeof code !== 'string') return null;
			const route = ensureRouteObject(), tag = `${type}-${code}`, ruleSet = Array.isArray(route.rule_set) ? route.rule_set : toArray(route.rule_set);
			if (!ruleSet.some((item: any) => item?.tag === tag)) {
				const legacyOptions = type === 'geoip' ? route.geoip : route.geosite;
				ruleSet.push({ tag, type: 'remote', format: 'binary', url: `https://raw.githubusercontent.com/SagerNet/sing-${type}/rule-set/${tag}.srs`, ...(legacyOptions?.download_detour ? { download_detour: legacyOptions.download_detour } : {}) });
				config.experimental = config.experimental && typeof config.experimental === 'object' ? config.experimental : {};
				config.experimental.cache_file = config.experimental.cache_file && typeof config.experimental.cache_file === 'object' ? config.experimental.cache_file : {};
				config.experimental.cache_file.enabled ??= true;
			}
			route.rule_set = ruleSet;
			return tag;
		};

		const migrateRuleSetField = (rule: any) => {
			if (!rule || typeof rule !== 'object' || Array.isArray(rule)) return rule;
			if (rule.type === 'logical' && Array.isArray(rule.rules)) {
				rule.rules = rule.rules.map(migrateRuleSetField);
				return rule;
			}
			const tags = [];
			for (const geoip of toArray(rule.geoip)) {
				if (typeof geoip !== 'string') continue;
				if (geoip.toLowerCase() === 'private') rule.ip_is_private = true;
				else tags.push(addRuleSet('geoip', geoip));
			}
			for (const sourceGeoip of toArray(rule.source_geoip)) {
				if (typeof sourceGeoip !== 'string') continue;
				tags.push(addRuleSet('geoip', sourceGeoip));
				rule.rule_set_ip_cidr_match_source = true;
			}
			for (const geosite of toArray(rule.geosite)) if (typeof geosite === 'string') tags.push(addRuleSet('geosite', geosite));
			if (tags.length) rule.rule_set = [...new Set([...toArray(rule.rule_set), ...tags].filter(Boolean))];
			delete rule.geoip;
			delete rule.source_geoip;
			delete rule.geosite;
			return rule;
		};

		const migrateDnsRule = (rule: any, rcodeServerMap: any) => {
			rule = migrateRuleSetField(rule);
			if (!rule || typeof rule !== 'object' || Array.isArray(rule)) return rule;
			if (rule.type === 'logical' && Array.isArray(rule.rules)) {
				rule.rules = rule.rules.map((childRule: any) => migrateDnsRule(childRule, rcodeServerMap));
				return rule;
			}
			const serverTag = getDnsRuleServer(rule);
			if (serverTag && rcodeServerMap.has(serverTag)) {
				for (const key of ['server', 'strategy', 'disable_cache', 'rewrite_ttl', 'client_subnet', 'timeout']) delete rule[key];
				rule.action = 'predefined';
				rule.rcode = rcodeServerMap.get(serverTag);
			} else if (serverTag && !rule.action) rule.action = 'route';
			return rule;
		};

		if (Array.isArray(config.inbounds)) {
			for (const inbound of config.inbounds) {
				migrateSingboxTunInbound(inbound, toArray, ensureRouteObject);
			}
		}

		if (config?.route && typeof config.route === "object" && Array.isArray(config.route.rules)) {
			const patchRouteRule = (rule: any) => {
				rule = migrateRuleSetField(rule);
				if (rule?.type === "logical" && Array.isArray(rule.rules)) rule.rules = rule.rules.map(patchRouteRule);
				else if (rule && typeof rule === "object" && !Array.isArray(rule) && rule.outbound && !rule.action) rule.action = "route";
				return rule;
			};
			config.route.rules = config.route.rules.map(patchRouteRule);
		}

		const dns = config?.dns;
		if (dns && typeof dns === "object") {
			const legacyFakeIP = dns.fakeip && typeof dns.fakeip === "object" ? dns.fakeip : null;
			const rcodeServerMap = new Map<string, string>();
			let hasFakeIPServer = false;

			if (Array.isArray(dns.servers)) {
				const migratedServers: any[] = [];
				for (const originalServer of dns.servers) {
					if (!originalServer || typeof originalServer !== "object" || Array.isArray(originalServer)) {
						migratedServers.push(originalServer);
						continue;
					}

					const server = { ...originalServer };
					const rawAddress = typeof server.address === "string" ? server.address.trim() : "";
					const parsed = rawAddress ? parseSingboxDnsAddress(rawAddress) : null;

					if (parsed?.parsedAddress.type === "rcode") {
						const rcode = SINGBOX_RCODE_MAP[parsed.parsedRCode] || "NOERROR";
						if (typeof server.tag === "string" && server.tag) {
							rcodeServerMap.set(server.tag, rcode);
							rcodeServerMap.set(server.tag.startsWith("dns_") ? server.tag.slice(4) : `dns_${server.tag}`, rcode);
						}
						continue;
					}

					if (parsed) {
						delete server.address;
						Object.assign(server, parsed.parsedAddress);
					}
					if (server.address_resolver !== undefined && server.domain_resolver === undefined) server.domain_resolver = server.address_resolver;
					if (server.address_strategy !== undefined && server.domain_strategy === undefined) server.domain_strategy = server.address_strategy;
					delete server.address_resolver;
					delete server.address_strategy;
					if (server.detour === "DIRECT") delete server.detour;

					if (server.type === "fakeip") {
						hasFakeIPServer = true;
						if (legacyFakeIP) {
							for (const key of ["inet4_range", "inet6_range"]) {
								if (legacyFakeIP[key] !== undefined && server[key] === undefined) server[key] = legacyFakeIP[key];
							}
						}
					}
					migratedServers.push(server);
				}
				dns.servers = migratedServers;
			}

			if (legacyFakeIP && !hasFakeIPServer && legacyFakeIP.enabled !== false) {
				const fakeIPServer: Record<string, any> = { type: "fakeip", tag: "fakeip" };
				for (const rule of Array.isArray(dns.rules) ? dns.rules : []) {
					const serverTag = getDnsRuleServer(rule);
					if (serverTag && serverTag.toLowerCase().includes("fakeip")) {
						fakeIPServer.tag = serverTag;
						break;
					}
				}
				for (const key of ["inet4_range", "inet6_range"]) {
					if (legacyFakeIP[key] !== undefined) fakeIPServer[key] = legacyFakeIP[key];
				}
				if (Array.isArray(dns.servers)) dns.servers.push(fakeIPServer);
				else dns.servers = [fakeIPServer];
			}

			if (Array.isArray(dns.rules)) {
				const migratedRules: any[] = [];
				for (const rule of dns.rules) {
					const serverTag = getDnsRuleServer(rule);
					const outbound = toArray(rule?.outbound);
					const isOutboundAnyDNSRule =
						rule &&
						typeof rule === "object" &&
						!Array.isArray(rule) &&
						rule.type !== "logical" &&
						serverTag &&
						outbound.includes("any") &&
						Object.keys(rule).every((key) => SINGBOX_DNS_ROUTE_OPTION_FIELDS.has(key));
					if (isOutboundAnyDNSRule) {
						const route = ensureRouteObject();
						if (route.default_domain_resolver === undefined) {
							const resolver: Record<string, any> = { server: serverTag };
							for (const key of ["strategy", "disable_cache", "rewrite_ttl", "client_subnet", "timeout"]) {
								if (rule[key] !== undefined) resolver[key] = rule[key];
							}
							route.default_domain_resolver = Object.keys(resolver).length === 1 ? resolver.server : resolver;
						}
						continue;
					}
					migratedRules.push(migrateDnsRule(rule, rcodeServerMap));
				}
				dns.rules = migratedRules;
			}

			delete dns.fakeip;
			delete dns.independent_cache;
		}

		if (config?.route && typeof config.route === "object") {
			delete config.route.geoip;
			delete config.route.geosite;
		}
		if (config?.ntp?.detour === "DIRECT") delete config.ntp.detour;

		if (Array.isArray(config.outbounds)) {
			const outboundTags = new Set(config.outbounds.map((outbound: any) => outbound?.tag).filter(Boolean));
			const refsReject = (value: any): boolean =>
				value === "REJECT" ||
				(value && typeof value === "object" && (Array.isArray(value) ? value.some(refsReject) : Object.values(value).some(refsReject)));
			if (!outboundTags.has("REJECT") && refsReject({ outbounds: config.outbounds, route: config.route })) {
				config.outbounds.push({ type: "block", tag: "REJECT" });
			}
		}

		patchSingboxOutboundsTls(config.outbounds, uuid, fingerprint, echEnabled, ECH_SNI);

		return JSON.stringify(config, null, 2);
	} catch (e) {
		console.error("Singbox热补丁执行失败:", e);
		return JSON.stringify(JSON.parse(sb_json_text), null, 2);
	}
}

export function patchSurgeSubscription(content: any, url: any, configJson: any) {
	const lineText = content.includes('\r\n') ? content.split('\r\n') : content.split('\n');
	const fullNodePath = configJson.随机路径 ? randomizePath(configJson.完整节点路径) : configJson.完整节点路径;
	let outputText = "";
	for (const x of lineText) {
		if (x.includes('= tro' + 'jan,') && !x.includes('ws=true') && !x.includes('ws-path=')) {
			const sniPart = x.split("sni=")[1];
			if (!sniPart) {
				outputText += x + '\n';
				continue;
			}
			const host = sniPart.split(",")[0];
			const modifiedContent = `sni=${host}, skip-cert-verify=${configJson.跳过证书验证}`;
			const validContent = `sni=${host}, skip-cert-verify=${configJson.跳过证书验证}, ws=true, ws-path=${fullNodePath.replace(/,/g, '%2C')}, ws-headers=Host:"${host}"`;
			outputText += x.replaceAll(modifiedContent, validContent).replace("[", "").replace("]", "") + '\n';
		} else {
			outputText += x + '\n';
		}
	}

	outputText = `#!MANAGED-CONFIG ${url} interval=${configJson.优选订阅生成.SUBUpdateTime * 60 * 60} strict=false` + outputText.substring(outputText.indexOf('\n'));
	return outputText;
}

export function detectCarrier(request: any) {
	const cf = request?.cf;
	if (String(cf?.country || '').toLowerCase() !== 'cn') return 'cf';
	const orgName = String(cf?.asOrganization || '').toLowerCase();
	const matchedCarrier = CARRIER_KEYWORD_PATTERNS.find(({ pattern }) => pattern.test(orgName))?.code;
	return matchedCarrier || ASN_CARRIER_MAP[String(cf?.asn || '')] || 'cf';
}

export async function generateRandomIps(request: any, count = 16, selectedPort = -1) {
	const url = new URL(request.url);
	const queryCarrier = String(url.searchParams.get('cnIspCode') || '').toLowerCase();
	const carrierFileCode = ['ct', 'cu', 'cmcc', 'cf'].includes(queryCarrier) ? queryCarrier : detectCarrier(request);
	const cidrUrl = carrierFileCode === 'cf'
		? `https://raw.githubusercontent.com/${SIGNATURE_TOKENS[1]}/${SIGNATURE_TOKENS[1]}/main/CF-CIDR.txt`
		: `https://raw.githubusercontent.com/${SIGNATURE_TOKENS[1]}/${SIGNATURE_TOKENS[1]}/main/CF-CIDR/${carrierFileCode}.txt`;
	const cfname = CARRIER_NAME_MAP[carrierFileCode] || 'CF官方优选';

	let cidrList: string[];
	const cachedCidr = cidrListCache.get(cidrUrl);
	if (cachedCidr && Date.now() < cachedCidr.expiresAt) {
		cidrList = cachedCidr.list;
	} else {
		const controller = new AbortController();
		const timer = setTimeout(() => controller.abort(), 3000);
		try {
			const res = await fetch(cidrUrl, { signal: controller.signal });
			const parsed = res.ok ? normalizeToArray(await res.text()).filter((item) => item.includes('/')) : [];
			cidrList = parsed.length > 0 ? parsed : [...FALLBACK_CIDR_LIST];
			if (parsed.length > 0) {
				cidrListCache.set(cidrUrl, { list: cidrList, expiresAt: Date.now() + CIDR_CACHE_TTL_MS });
			}
		} catch {
			cidrList = [...FALLBACK_CIDR_LIST];
		} finally {
			clearTimeout(timer);
		}
	}

	const generateRandomIPFromCIDR = (cidr: string) => {
		const [baseIP, prefixLength] = cidr.split('/');
		const rawPrefix = parseInt(prefixLength, 10);
		const prefix = Number.isFinite(rawPrefix) ? Math.min(32, Math.max(0, rawPrefix)) : 24;
		const hostBits = 32 - prefix;
		const ipInt = baseIP.split('.').reduce((a, p, i) => a | ((parseInt(p, 10) & 0xff) << (24 - i * 8)), 0) >>> 0;
		const randomOffset = hostBits === 0 ? 0 : Math.floor(Math.random() * Math.pow(2, hostBits));
		const mask = hostBits === 32 ? 0 : (0xFFFFFFFF << hostBits) >>> 0;
		const randomIP = (((ipInt & mask) >>> 0) + randomOffset) >>> 0;
		return [(randomIP >>> 24) & 0xFF, (randomIP >>> 16) & 0xFF, (randomIP >>> 8) & 0xFF, randomIP & 0xFF].join('.');
	};
	const randomIPs = Array.from({ length: count }, (_, index) => {
		const ip = generateRandomIPFromCIDR(cidrList[Math.floor(Math.random() * cidrList.length)]);
		const targetPortParam = selectedPort === -1
			? CF_TLS_PORTS[Math.floor(Math.random() * CF_TLS_PORTS.length)]
			: selectedPort;
		return `${ip}:${targetPortParam}#${cfname}${index + 1}`;
	});
	return [randomIPs, randomIPs.join('\n')];
}

export async function fetchSubGeneratorData(subGenHost: any, uid = "000000") {
	let optimizedIps = [], extraNodeLinks = '', formattedHost = subGenHost.replace(/^sub:\/\//i, 'https://').split('#')[0].split('?')[0];
	if (!/^https?:\/\//i.test(formattedHost)) formattedHost = `https://${formattedHost}`;

	try {
		const url = new URL(formattedHost);
		formattedHost = url.origin;
	} catch (error) {
		optimizedIps.push(`127.0.0.1:1234#${subGenHost}优选订阅生成器格式化异常:${error.message}`);
		return [optimizedIps, extraNodeLinks];
	}

	const subGenUrl = `${formattedHost}/sub?host=example.com&uuid=00000000-0000-4000-8000-000000000000`;

	try {
		const response = await fetch(subGenUrl, {
			headers: { 'User-Agent': AGGREGATE_SUB_UA + ' Uid/0x' + uid + ' Version/' + EDT_VERSION_CODE }
		});

		if (!response.ok) {
			optimizedIps.push(`127.0.0.1:1234#${subGenHost}优选订阅生成器异常:${response.statusText}`);
			return [optimizedIps, extraNodeLinks];
		}

		const subGenResponseText = atob(await response.text());
		const subLines = subGenResponseText.includes('\r\n')
			? subGenResponseText.split('\r\n')
			: subGenResponseText.split('\n');

		for (const rowText of subLines) {
			if (!rowText.trim()) continue; // 跳过空行
			if (rowText.includes('00000000-0000-4000-8000-000000000000') && rowText.includes('example.com')) {
				// 这是优选IP行，提取 域名:端口#备注
				const addrMatch = rowText.match(/:\/\/[^@]+@([^?]+)/);
				if (addrMatch) {
					let hostPortStr = addrMatch[1], remarkText = ''; // 域名:端口 或 IP:端口
					const remarkMatch = rowText.match(/#(.+)$/);
					if (remarkMatch) remarkText = '#' + safeDecodeURIComponent(remarkMatch[1]);
					optimizedIps.push(hostPortStr + remarkText);
				}
			} else {
				extraNodeLinks += rowText + '\n';
			}
		}
	} catch (error) {
		optimizedIps.push(`127.0.0.1:1234#${subGenHost}优选订阅生成器异常:${getErrorMessage(error)}`);
	}

	return [optimizedIps, extraNodeLinks];
}

const IPV6_BARE_PATTERN = /^[^[\]]*:[^[\]]*:[^[\]]/;

function appendRemarkToIpItem(ipItem: string, apiRemarkName: string | null): string {
	if (!apiRemarkName) return ipItem;
	return ipItem.includes("#") ? `${ipItem} [${apiRemarkName}]` : `${ipItem}#[${apiRemarkName}]`;
}

function appendRemarkToSubLinks(linkText: string, apiRemarkName: string | null): string {
	if (!apiRemarkName) return linkText;
	return linkText.replace(/([a-z][a-z0-9+\-.]*:\/\/[^\r\n]*?)(\r?\n|$)/gi, (_match, link, lineEnd) => {
		const fullLink = link.includes("#")
			? `${link}${encodeURIComponent(` [${apiRemarkName}]`)}`
			: `${link}${encodeURIComponent(`#[${apiRemarkName}]`)}`;
		return `${fullLink}${lineEnd}`;
	});
}

function decodeResponseBuffer(buffer: ArrayBuffer, contentTypeHeader: string): string {
	const charset = contentTypeHeader.toLowerCase().match(/charset=([^\s;]+)/i)?.[1] || "";
	const decoders = charset.includes("gb") ? ["gb2312", "utf-8"] : ["utf-8", "gb2312"];

	for (const encoding of decoders) {
		try {
			const decoded = new TextDecoder(encoding).decode(buffer);
			if (decoded.length > 0 && !decoded.includes("\ufffd")) return decoded;
		} catch {}
	}
	return TEXT_DECODER.decode(buffer);
}

function tryDecodeBase64Text(rawText: string): string {
	const cleanText = rawText.replace(/\s/g, "");
	if (!cleanText || cleanText.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleanText)) {
		return rawText;
	}
	try {
		const binary = atob(cleanText);
		const bytes = new Uint8Array(binary.length);
		for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
		return TEXT_DECODER.decode(bytes);
	} catch {
		return rawText;
	}
}

function parseOptimizedPlainLines(
	lines: string[],
	port: string,
	apiRemarkName: string | null,
	useOptimizedAsProxyIp: boolean,
	results: Set<string>,
	proxyIpPool: Set<string>,
): void {
	for (const line of lines) {
		const hashIndex = line.indexOf("#");
		const hostPart = hashIndex > -1 ? line.substring(0, hashIndex) : line;
		const remark = hashIndex > -1 ? line.substring(hashIndex) : "";
		let hasPort = false;
		if (hostPart.startsWith("[")) {
			hasPort = /\]:(\d+)$/.test(hostPart);
		} else {
			const colonIndex = hostPart.lastIndexOf(":");
			hasPort = colonIndex > -1 && /^\d+$/.test(hostPart.substring(colonIndex + 1));
		}
		const ipItem = hasPort ? line : `${hostPart}:${port}${remark}`;
		results.add(appendRemarkToIpItem(ipItem, apiRemarkName));
		if (useOptimizedAsProxyIp) proxyIpPool.add(ipItem.split("#")[0]);
	}
}

function parseOptimizedCsvLines(
	lines: string[],
	port: string,
	apiRemarkName: string | null,
	useOptimizedAsProxyIp: boolean,
	results: Set<string>,
	proxyIpPool: Set<string>,
): void {
	const headers = lines[0].split(",").map((h) => h.trim());
	const dataLines = lines.slice(1);

	if (headers.includes("IP地址") && headers.includes("端口") && headers.includes("数据中心")) {
		const ipIdx = headers.indexOf("IP地址");
		const portIdx = headers.indexOf("端口");
		const remarkIdx = headers.indexOf("国家") > -1
			? headers.indexOf("国家")
			: headers.indexOf("城市") > -1
				? headers.indexOf("城市")
				: headers.indexOf("数据中心");
		const tlsIdx = headers.indexOf("TLS");

		for (const line of dataLines) {
			const cols = line.split(",").map((c) => c.trim());
			if (tlsIdx !== -1 && cols[tlsIdx]?.toLowerCase() !== "true") continue;
			const wrappedIP = IPV6_BARE_PATTERN.test(cols[ipIdx]) ? `[${cols[ipIdx]}]` : cols[ipIdx];
			const ipItem = `${wrappedIP}:${cols[portIdx]}#${cols[remarkIdx]}`;
			results.add(appendRemarkToIpItem(ipItem, apiRemarkName));
			if (useOptimizedAsProxyIp) proxyIpPool.add(`${wrappedIP}:${cols[portIdx]}`);
		}
		return;
	}

	if (headers.some((h) => h.includes("IP")) && headers.some((h) => h.includes("延迟")) && headers.some((h) => h.includes("下载速度"))) {
		const ipIdx = headers.findIndex((h) => h.includes("IP"));
		const delayIdx = headers.findIndex((h) => h.includes("延迟"));
		const speedIdx = headers.findIndex((h) => h.includes("下载速度"));

		for (const line of dataLines) {
			const cols = line.split(",").map((c) => c.trim());
			const wrappedIP = IPV6_BARE_PATTERN.test(cols[ipIdx]) ? `[${cols[ipIdx]}]` : cols[ipIdx];
			const ipItem = `${wrappedIP}:${port}#CF优选 ${cols[delayIdx]}ms ${cols[speedIdx]}MB/s`;
			results.add(appendRemarkToIpItem(ipItem, apiRemarkName));
			if (useOptimizedAsProxyIp) proxyIpPool.add(`${wrappedIP}:${port}`);
		}
	}
}

export async function fetchOptimizedIpApis(urls: any, defaultPort = "443", uid = "000000", timeoutMs = 3000) {
	if (!urls?.length) return [[], [], [], []];
	const results = new Set<string>();
	const proxyIpPool = new Set<string>();
	const subConverterTargetUrls: string[] = [];
	const plainSubLinksParts: string[] = [];

	await Promise.allSettled(
		urls.map(async (url: string) => {
			const hashIndex = url.indexOf("#");
			const urlWithoutHash = hashIndex > -1 ? url.substring(0, hashIndex) : url;
			const apiRemarkName = hashIndex > -1 ? safeDecodeURIComponent(url.substring(hashIndex + 1)) : null;
			const useOptimizedAsProxyIp = url.toLowerCase().includes("proxyip=true");

			if (urlWithoutHash.toLowerCase().startsWith("sub://")) {
				try {
					const [optimizedIps, extraNodeLinks] = await fetchSubGeneratorData(urlWithoutHash, uid);
					for (const ip of optimizedIps as string[]) {
						results.add(appendRemarkToIpItem(ip, apiRemarkName));
						if (useOptimizedAsProxyIp) proxyIpPool.add(ip.split("#")[0]);
					}
					if (typeof extraNodeLinks === "string" && extraNodeLinks) {
						plainSubLinksParts.push(appendRemarkToSubLinks(extraNodeLinks, apiRemarkName));
					}
				} catch {}
				return;
			}

			try {
				const controller = new AbortController();
				const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
				let response: Response;
				try {
					response = await fetch(urlWithoutHash, {
						signal: controller.signal,
						headers: { "User-Agent": `${AGGREGATE_SUB_UA} Uid/0x${uid} Version/${EDT_VERSION_CODE}` },
					});
				} finally {
					clearTimeout(timeoutId);
				}
				if (!response.ok) return;

				const buffer = await response.arrayBuffer();
				const text = decodeResponseBuffer(buffer, response.headers.get("content-type") || "");
				if (!text.trim()) return;

				const preprocessedSubText = tryDecodeBase64Text(text);
				if (preprocessedSubText.split("#")[0].includes("://")) {
					plainSubLinksParts.push(appendRemarkToSubLinks(preprocessedSubText, apiRemarkName));
					return;
				}

				const lines = text.trim().split("\n").map((l) => l.trim()).filter(Boolean);
				const isCSV = lines.length > 1 && lines[0].includes(",");
				const parsedUrl = new URL(urlWithoutHash);
				const port = parsedUrl.searchParams.get("port") || defaultPort;

				if (isCSV) {
					parseOptimizedCsvLines(lines, port, apiRemarkName, useOptimizedAsProxyIp, results, proxyIpPool);
				} else {
					parseOptimizedPlainLines(lines, port, apiRemarkName, useOptimizedAsProxyIp, results, proxyIpPool);
				}
			} catch {}
		}),
	);

	const plainSubLinksText = plainSubLinksParts.join("\n").trim();
	const linkList = plainSubLinksText ? [...new Set(plainSubLinksText.split(/\r?\n/).filter((line) => line.trim() !== ""))] : [];
	return [Array.from(results), linkList, subConverterTargetUrls, Array.from(proxyIpPool)];
}
