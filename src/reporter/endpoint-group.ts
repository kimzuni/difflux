import {
	type EndpointNode,
	type VulnerabilityFinding,
} from "@/types/index.ts";



/** Grouped endpoints that share identical display results under a single terminal tree node. */
export interface DisplayEndpointGroup {
	method: EndpointNode["method"];
	displayPath: string;
	sources: EndpointNode["source"][];
	params: string[];
	statusCode?: number;
	findings: VulnerabilityFinding[];
}

/** Result of mapping active findings to discovered endpoints with fallback for trailing-slash variants. */
export interface EndpointFindingMapping {
	byEndpointId: Map<string, VulnerabilityFinding[]>;
	unmappedFindings: VulnerabilityFinding[];
}



function exactUrlKey(rawUrl: string): string {
	try {
		const parsed = new URL(rawUrl);
		return `${parsed.origin}${parsed.pathname}`.toLowerCase();
	} catch {
		return rawUrl.trim().toLowerCase();
	}
}

function canonicalUrlKey(rawUrl: string): string {
	try {
		const parsed = new URL(rawUrl);
		const normalizedPath = parsed.pathname.length > 1 ? parsed.pathname.replace(/\/+$/, "") : parsed.pathname;
		return `${parsed.origin}${normalizedPath}`.toLowerCase();
	} catch {
		return rawUrl.trim().toLowerCase();
	}
}

function canonicalPathOf(path: string): string {
	return path.length > 1 ? path.replace(/\/+$/, "") : path;
}

function collectSortedParams(endpoint: EndpointNode): string[] {
	return [...new Set([...endpoint.queryParams, ...endpoint.formFields])].sort();
}

/** Formats concise differential HTTP metrics for a finding when `evidence` is present. */
export function formatDiffSummary(finding: VulnerabilityFinding): string {
	if (!finding.evidence) return "";
	const { baseline, probeResponse, diff } = finding.evidence;
	const parts: string[] = [
		`${baseline.status}->${probeResponse.status}`,
		`${diff.lengthDelta >= 0 ? "+" : ""}${diff.lengthDelta}B`,
	];
	if (diff.reflectionMatched) {
		parts.push("reflected");
	}
	if (diff.matchedIndicators.length > 0) {
		parts.push(`indicators=${diff.matchedIndicators.slice(0, 2).join(",")}`);
	}
	if (diff.latencyDeltaMs >= 500) {
		parts.push(`+${Math.round(diff.latencyDeltaMs)}ms`);
	}
	return ` — ${parts.join(", ")}`;
}

function findingSignature(finding: VulnerabilityFinding): string {
	return [
		finding.status,
		finding.severity,
		finding.category,
		finding.source,
		finding.parameter ?? "",
		finding.title,
		formatDiffSummary(finding),
	].join("|");
}

/**
 * Compacts merged endpoint paths into a concise label indicating all included variants.
 * Pairs differing only by a trailing slash (e.g., `/secret` and `/secret/`) render as `/secret(/)`.
 */
export function formatMergedPaths(paths: string[]): string {
	const uniquePaths = [...new Set(paths)];
	const grouped = new Map<string, string[]>();

	for (const path of uniquePaths) {
		const base = canonicalPathOf(path);
		const variants = grouped.get(base) ?? [];
		variants.push(path);
		grouped.set(base, variants);
	}

	const formatted: string[] = [];
	for (const [base, variants] of grouped.entries()) {
		if (variants.length === 1) {
			formatted.push(variants[0]!);
			continue;
		}
		const hasBare = variants.includes(base);
		const suffixes = variants
			.filter((v) => v !== base)
			.map((v) => v.slice(base.length))
			.sort();
		if (hasBare && suffixes.length > 0) {
			formatted.push(`${base}(${suffixes.join(",")})`);
		} else {
			formatted.push(variants.join(", "));
		}
	}

	return formatted.join(", ");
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
		const exactKey = exactUrlKey(ep.url);
		const exactList = exactIndex.get(exactKey) ?? [];
		exactList.push(ep.id);
		exactIndex.set(exactKey, exactList);

		const canonKey = canonicalUrlKey(ep.url);
		const canonList = canonicalIndex.get(canonKey) ?? [];
		canonList.push(ep.id);
		canonicalIndex.set(canonKey, canonList);
	}

	const unmappedFindings: VulnerabilityFinding[] = [];
	for (const finding of findings) {
		const exactMatches = exactIndex.get(exactUrlKey(finding.endpointUrl));
		if (exactMatches && exactMatches.length > 0) {
			for (const epId of exactMatches) {
				byEndpointId.get(epId)!.push(finding);
			}
			continue;
		}
		const canonMatches = canonicalIndex.get(canonicalUrlKey(finding.endpointUrl));
		if (canonMatches && canonMatches.length > 0) {
			byEndpointId.get(canonMatches[0]!)!.push(finding);
			continue;
		}
		unmappedFindings.push(finding);
	}

	return { byEndpointId, unmappedFindings };
}

/**
 * Merges sibling endpoints that produce identical results (`method`, parameters, `statusCode`, and mapped findings)
 * into compact display groups while preserving distinct entries whenever results differ.
 */
export function groupEndpointsForDisplay(
	endpoints: EndpointNode[],
	findingsByEndpointId: Map<string, VulnerabilityFinding[]>,
): DisplayEndpointGroup[] {
	interface MutableGroup {
		method: EndpointNode["method"];
		paths: string[];
		sources: Set<EndpointNode["source"]>;
		params: string[];
		statusCode?: number;
		findings: VulnerabilityFinding[];
	}

	const groups = new Map<string, MutableGroup>();

	for (const endpoint of endpoints) {
		const findings = findingsByEndpointId.get(endpoint.id) ?? [];
		const sortedParams = collectSortedParams(endpoint);
		const findingSigs = findings.map(findingSignature).sort().join("\n");
		const resultKey = [
			endpoint.method,
			endpoint.statusCode === undefined ? "" : String(endpoint.statusCode),
			sortedParams.join(","),
			findingSigs,
		].join("\0");
		const groupKey = findings.length > 0
			? `with-findings\0${resultKey}`
			: `no-findings\0${canonicalUrlKey(endpoint.url)}\0${resultKey}`;

		const existing = groups.get(groupKey);
		if (!existing) {
			groups.set(groupKey, {
				method: endpoint.method,
				paths: [endpoint.path],
				sources: new Set([endpoint.source]),
				params: [...new Set([...endpoint.queryParams, ...endpoint.formFields])],
				statusCode: endpoint.statusCode,
				findings,
			});
			continue;
		}
		existing.paths.push(endpoint.path);
		existing.sources.add(endpoint.source);
	}

	return [...groups.values()].map((group) => ({
		method: group.method,
		displayPath: formatMergedPaths(group.paths),
		sources: [...group.sources],
		params: group.params,
		statusCode: group.statusCode,
		findings: group.findings,
	}));
}
