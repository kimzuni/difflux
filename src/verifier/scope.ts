import {
	type TargetScope,
} from "@/types/index.ts";



/** Broadest IPv4 CIDR prefix allowed for subnet scans (`/24`, max 256 addresses). */
export const MIN_ALLOWED_CIDR_PREFIX = 24;

/** Narrowest IPv4 CIDR prefix allowed (`/32`, single host). */
export const MAX_ALLOWED_CIDR_PREFIX = 32;

const CIDR_LIKE_PATTERN = /^(\d{1,3}(?:\.\d{1,3}){3})\/(-?\d+)$/;



/** Parsed IPv4 CIDR descriptor returned by `parseIpv4Cidr` and `assertValidScanCidr`. */
export interface ParsedIpv4Cidr {
	/** Canonical network CIDR notation (e.g., `"192.168.56.0/24"`). */
	cidr: string;
	/** Original IPv4 address portion supplied by the caller. */
	ip: string;
	/** Canonical masked network address (e.g., `"192.168.56.0"`). */
	network: string;
	/** Prefix length (`0..32`). */
	prefix: number;
	/** Total number of IPv4 addresses covered by the block. */
	hostCount: number;
}

/** Error thrown when an outbound URL or redirect escapes the authorized `TargetScope`. */
export class ScopeViolationError extends Error {
	readonly targetUrl: string;

	constructor(message: string, targetUrl: string) {
		super(message);
		this.name = "ScopeViolationError";
		this.targetUrl = targetUrl;
	}
}



function parseIpv4(ip: string): number | null {
	const parts = ip.split(".");
	if (parts.length !== 4) return null;
	let result = 0;
	for (const part of parts) {
		if (!/^\d{1,3}$/.test(part)) return null;
		const octet = Number.parseInt(part, 10);
		if (octet < 0 || octet > 255) return null;
		result = ((result << 8) | octet) >>> 0;
	}
	return result;
}

function formatIpv4(num: number): string {
	return [
		(num >>> 24) & 0xff,
		(num >>> 16) & 0xff,
		(num >>> 8) & 0xff,
		num & 0xff,
	].join(".");
}

/** Checks whether `raw` looks like a scheme-less IPv4 CIDR notation (`a.b.c.d/prefix`). */
export function isCidrTargetInput(raw: string): boolean {
	const trimmed = raw.trim();
	if (trimmed.includes("://")) return false;
	const match = CIDR_LIKE_PATTERN.exec(trimmed);
	return Boolean(match?.[1] && parseIpv4(match[1]) !== null);
}

/** Parses a scheme-less IPv4 CIDR string (`a.b.c.d/0..32`) into its canonical network representation. */
export function parseIpv4Cidr(raw: string): ParsedIpv4Cidr | null {
	const trimmed = raw.trim();
	const match = CIDR_LIKE_PATTERN.exec(trimmed);
	if (!match?.[1] || !match[2]) return null;

	const ipNum = parseIpv4(match[1]);
	const prefix = Number.parseInt(match[2], 10);
	if (ipNum === null || prefix < 0 || prefix > 32) {
		return null;
	}

	const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
	const network = formatIpv4((ipNum & mask) >>> 0);
	return {
		cidr: `${network}/${prefix}`,
		ip: match[1],
		network,
		prefix,
		hostCount: 2 ** (32 - prefix),
	};
}

/**
 * Validates that `raw` is an IPv4 CIDR strictly within `/24` to `/32` (max 256 addresses).
 * @throws {Error} If the CIDR is malformed or broader than `/24`.
 */
export function assertValidScanCidr(raw: string): ParsedIpv4Cidr {
	const parsed = parseIpv4Cidr(raw);
	if (!parsed) {
		throw new Error(`Invalid IPv4 CIDR notation "${raw}" (expected e.g. 192.168.56.0/24)`);
	}
	if (parsed.prefix < MIN_ALLOWED_CIDR_PREFIX) {
		throw new Error(
			`CIDR prefix /${parsed.prefix} in "${raw}" is too broad; only /${MIN_ALLOWED_CIDR_PREFIX} to /${MAX_ALLOWED_CIDR_PREFIX} subnets (max 256 addresses) are permitted`,
		);
	}
	return parsed;
}

function normalizeHost(rawHost: string): string {
	const lowered = rawHost.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
	if (lowered.startsWith("::ffff:")) {
		const mapped = lowered.slice(7);
		const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(mapped);
		if (hexMatch?.[1] && hexMatch[2]) {
			const hi = Number.parseInt(hexMatch[1], 16);
			const lo = Number.parseInt(hexMatch[2], 16);
			return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
		}
		if (parseIpv4(mapped) !== null) {
			return mapped;
		}
	}
	return lowered;
}

/** Checks whether an IPv4 address falls inside an IPv4 CIDR block or matches an exact IP. */
export function isIpInCidr(ip: string, cidr: string): boolean {
	const normalizedIp = normalizeHost(ip);
	const trimmedCidr = cidr.trim().toLowerCase();

	if (!trimmedCidr.includes("/")) {
		return normalizedIp === normalizeHost(trimmedCidr);
	}

	const [network, prefixRaw] = trimmedCidr.split("/");
	if (!network || !prefixRaw || !/^\d+$/.test(prefixRaw)) return false;

	const ipNum = parseIpv4(normalizedIp);
	const netNum = parseIpv4(network);
	const prefix = Number.parseInt(prefixRaw, 10);
	if (ipNum === null || netNum === null || prefix < 0 || prefix > 32) {
		return false;
	}

	const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
	return (ipNum & mask) === (netNum & mask);
}

function resolvePort(url: URL): number {
	if (url.port) {
		return Number.parseInt(url.port, 10);
	}
	return url.protocol === "https:" ? 443 : 80;
}

function isHostAllowed(host: string, scope: TargetScope): boolean {
	const normalizedHost = normalizeHost(host);

	for (const allowed of scope.allowedHosts) {
		const normalizedAllowed = normalizeHost(allowed);
		if (normalizedHost === normalizedAllowed) {
			return true;
		}
		if (scope.allowSubdomains && normalizedHost.endsWith(`.${normalizedAllowed}`)) {
			return true;
		}
	}

	for (const cidr of scope.allowedCidrs) {
		if (isIpInCidr(normalizedHost, cidr)) {
			return true;
		}
	}

	return false;
}

/**
 * Verifies that `targetUrl` stays within `allowedScope` before making an outbound request.
 * @throws {ScopeViolationError} If the protocol, host, CIDR, or port falls outside the scope.
 */
export function assertInScope(targetUrl: string, allowedScope: TargetScope): URL {
	let parsed: URL;
	try {
		parsed = new URL(targetUrl);
	} catch {
		throw new ScopeViolationError(`Invalid URL: "${targetUrl}"`, targetUrl);
	}

	if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
		throw new ScopeViolationError(`Disallowed protocol "${parsed.protocol}" in "${targetUrl}"`, targetUrl);
	}

	if (parsed.username || parsed.password) {
		throw new ScopeViolationError(`Embedded credentials are not permitted in "${targetUrl}"`, targetUrl);
	}

	if (!isHostAllowed(parsed.hostname, allowedScope)) {
		throw new ScopeViolationError(`Host "${parsed.hostname}" is outside allowed scope`, targetUrl);
	}

	if (allowedScope.allowedPorts.length > 0) {
		const port = resolvePort(parsed);
		if (!allowedScope.allowedPorts.includes(port)) {
			throw new ScopeViolationError(`Port ${port} is outside allowed ports [${allowedScope.allowedPorts.join(", ")}]`, targetUrl);
		}
	}

	return parsed;
}

/**
 * Resolves a `Location` redirect header against `baseUrl` and asserts the destination remains in scope.
 * @throws {ScopeViolationError} If the resolved redirect escapes `allowedScope`.
 */
export function assertRedirectInScope(
	baseUrl: string,
	locationHeader: string,
	allowedScope: TargetScope,
): URL {
	let resolved: URL;
	try {
		resolved = new URL(locationHeader, baseUrl);
	} catch {
		throw new ScopeViolationError(`Invalid redirect target: "${locationHeader}"`, locationHeader);
	}
	return assertInScope(resolved.toString(), allowedScope);
}
