import {
	type EndpointNode,
	type ServiceNode,
	type VulnerabilityFinding,
} from "@/types/index.ts";



/** Result of mapping active findings to discovered endpoints with fallback for trailing-slash variants. */
export interface EndpointFindingMapping {
	byEndpointId: Map<string, VulnerabilityFinding[]>;
	unmappedFindings: VulnerabilityFinding[];
}

/** Result of assigning endpoint-unmapped findings to discovered services, hosts, or root fallback. */
export interface ServiceHostFindingMapping {
	byServiceKey: Map<string, VulnerabilityFinding[]>;
	byHost: Map<string, VulnerabilityFinding[]>;
	unmappedFindings: VulnerabilityFinding[];
}



/** Builds a normalized URL lookup key, optionally stripping trailing slashes from non-root paths. */
export function buildUrlKey(rawUrl: string, stripTrailingSlash: boolean): string {
	try {
		const parsed = new URL(rawUrl);
		const path = stripTrailingSlash && parsed.pathname.length > 1
			? parsed.pathname.replace(/\/+$/, "")
			: parsed.pathname;
		return `${parsed.origin}${path}`.toLowerCase();
	} catch {
		return rawUrl.trim().toLowerCase();
	}
}

function parseFindingHostPort(rawUrl: string): { host: string; port?: number } | null {
	const trimmed = rawUrl.trim();
	if (!trimmed) return null;
	const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
	try {
		const parsed = new URL(hasScheme ? trimmed : `http://${trimmed}`);
		const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
		const port = parsed.port
			? Number.parseInt(parsed.port, 10)
			: (hasScheme ? (parsed.protocol === "https:" ? 443 : 80) : undefined);
		return { host, port };
	} catch {
		return null;
	}
}

/** Returns the normalized `host:port` lookup key for a discovered `ServiceNode`. */
export function serviceLookupKey(host: string, port: number): string {
	return `${host.toLowerCase()}:${port}`;
}

/**
 * Maps active findings to matching endpoints using exact URL matching first,
 * falling back to trailing-slash-normalized matching only when no exact endpoint exists.
 */
export function mapFindingsToEndpoints(
	endpoints: EndpointNode[],
	findings: VulnerabilityFinding[],
): EndpointFindingMapping {
	const byEndpointId = new Map<string, VulnerabilityFinding[]>();
	const exactIndex = new Map<string, string[]>();
	const canonicalIndex = new Map<string, string[]>();

	for (const ep of endpoints) {
		byEndpointId.set(ep.id, []);
		const exactKey = buildUrlKey(ep.url, false);
		const exactList = exactIndex.get(exactKey) ?? [];
		exactList.push(ep.id);
		exactIndex.set(exactKey, exactList);

		const canonKey = buildUrlKey(ep.url, true);
		const canonList = canonicalIndex.get(canonKey) ?? [];
		canonList.push(ep.id);
		canonicalIndex.set(canonKey, canonList);
	}

	const unmappedFindings: VulnerabilityFinding[] = [];
	for (const finding of findings) {
		const exactMatches = exactIndex.get(buildUrlKey(finding.endpointUrl, false));
		if (exactMatches && exactMatches.length > 0) {
			for (const epId of exactMatches) {
				byEndpointId.get(epId)!.push(finding);
			}
			continue;
		}
		const canonMatches = canonicalIndex.get(buildUrlKey(finding.endpointUrl, true));
		if (canonMatches && canonMatches.length > 0) {
			byEndpointId.get(canonMatches[0]!)!.push(finding);
			continue;
		}
		unmappedFindings.push(finding);
	}

	return { byEndpointId, unmappedFindings };
}

/**
 * Classifies findings that did not match an HTTP `EndpointNode` into matching `host:port` services,
 * matching host buckets, or a root-level fallback when the host is unknown.
 */
export function mapUnmappedFindingsToServices(
	services: ServiceNode[],
	findings: VulnerabilityFinding[],
): ServiceHostFindingMapping {
	const byServiceKey = new Map<string, VulnerabilityFinding[]>();
	const byHost = new Map<string, VulnerabilityFinding[]>();

	for (const service of services) {
		byServiceKey.set(serviceLookupKey(service.host, service.port), []);
		const hostKey = service.host.toLowerCase();
		if (!byHost.has(hostKey)) byHost.set(hostKey, []);
	}

	const unmappedFindings: VulnerabilityFinding[] = [];
	for (const finding of findings) {
		const hp = parseFindingHostPort(finding.endpointUrl);
		const svcBucket = hp?.port !== undefined ? byServiceKey.get(serviceLookupKey(hp.host, hp.port)) : undefined;
		if (svcBucket) {
			svcBucket.push(finding);
			continue;
		}
		const hostBucket = hp ? byHost.get(hp.host) : undefined;
		if (hostBucket) {
			hostBucket.push(finding);
			continue;
		}
		unmappedFindings.push(finding);
	}

	return { byServiceKey, byHost, unmappedFindings };
}

/** Deduplicates repeated warnings (including per-probe skip messages) into concise `(xN)` entries. */
export function summarizeWarnings(warnings: string[]): string[] {
	const counts = new Map<string, number>();
	for (const raw of warnings) {
		const key = raw.replace(/^Probe\s+\S+\s+skipped:\s*/i, "Probe skipped: ");
		counts.set(key, (counts.get(key) ?? 0) + 1);
	}
	return [...counts.entries()].map(([msg, count]) => (count > 1 ? `${msg} (x${count})` : msg));
}
