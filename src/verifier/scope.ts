import {
	type TargetScope,
} from "@/types/index.ts";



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
