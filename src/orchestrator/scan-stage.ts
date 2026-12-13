import {
	z,
} from "zod";

import {
	buildNonHttpTargetPlans,
	buildNucleiHttpTargets,
	buildParameterizedDastUrls,
	DEFAULT_LOGIN_NUCLEI_TAGS,
	extractServiceMetadataFindings,
	type NucleiScanResult,
	resolveNucleiTags,
	runNucleiDastUrls,
	runNucleiNetworkScan,
	runNucleiScan,
} from "@/scanners/index.ts";
import {
	type AttackSurfaceGraph,
	type ScanConfig,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	createItemCache,
	type DebugLogger,
	type ItemCache,
	type SubprocessRunner,
	toCacheTarget,
	VulnerabilityFindingSchema,
} from "@/utils/index.ts";

import {
	discoverHttpBaseUrls,
} from "./recon-seeds.ts";



/** Warnings signalling partial nuclei output (timeouts or failures) that must not be cached. */
const PARTIAL_SCAN_WARNING = /timed out|failed|exited with code/i;

const CachedFindingsSchema = z.array(VulnerabilityFindingSchema);



/** Inputs for the `Scan` stage. */
export interface ScanStageContext {
	config: ScanConfig;
	/** Single URL target; `undefined` for CIDR scans. */
	targetUrl?: URL;
	scannerTimeoutMs?: number;
	runCmd: SubprocessRunner;
	log: DebugLogger;
	warnings: string[];
}

interface NucleiCacheItem {
	/** Item target (URL or `host:port`) that nuclei matches report back in `endpointUrl`. */
	target: string;
	key: unknown;
}



/** Drops repeated findings sharing source, category, endpoint, parameter, and title. */
export function deduplicateFindings(findings: VulnerabilityFinding[]): VulnerabilityFinding[] {
	const seen = new Set<string>();
	return findings.filter((finding) => {
		const key = `${finding.source}|${finding.category}|${finding.endpointUrl}|${finding.parameter ?? ""}|${finding.title}`;
		if (seen.has(key)) return false;
		seen.add(key);
		return true;
	});
}

/** Picks the item owning a nuclei match: the longest target contained in `endpointUrl`, then the same host, then the first item. */
export function resolveFindingOwner<T extends { target: string }>(endpointUrl: string, items: readonly T[]): T | undefined {
	const contained = items.filter((item) => endpointUrl.includes(item.target)).sort((a, b) => b.target.length - a.target.length)[0];
	if (contained) return contained;
	const host = toCacheTarget(endpointUrl);
	return items.find((item) => toCacheTarget(item.target) === host) ?? items[0];
}

/**
 * Serves each nuclei item (HTTP target, DAST URL, or `host:port` service) from its own `nuclei/` cache file, runs
 * nuclei once for the misses, and stores each miss's findings unless the run reported timeouts or failures.
 */
export async function runCachedNucleiItems(
	cache: ItemCache | undefined,
	label: string,
	items: NucleiCacheItem[],
	run: (missed: NucleiCacheItem[]) => Promise<NucleiScanResult>,
	log: DebugLogger,
): Promise<{ findings: VulnerabilityFinding[]; warnings: string[] }> {
	const findings: VulnerabilityFinding[] = [];
	const missed: NucleiCacheItem[] = [];
	for (const item of items) {
		const cached = await cache?.get("nuclei", toCacheTarget(item.target), item.key, CachedFindingsSchema);
		if (cached) findings.push(...cached);
		else missed.push(item);
	}
	if (cache && items.length > 0) log("Scan", `nuclei ${label} cache: hits=${items.length - missed.length}, scanning=${missed.length}`);
	if (items.length > 0 && missed.length === 0) return { findings, warnings: [] };

	const res = await run(missed);
	const partial = res.warnings.filter((w) => PARTIAL_SCAN_WARNING.test(w)).length;
	if (cache && partial > 0) log("Scan", `skipped nuclei ${label} cache save (${partial} timeout/failure warning(s))`);
	if (cache && partial === 0) {
		const owned = new Map<NucleiCacheItem, VulnerabilityFinding[]>(missed.map((item) => [item, []]));
		for (const finding of res.findings) {
			const owner = resolveFindingOwner(finding.endpointUrl, missed);
			if (owner) owned.get(owner)?.push(finding);
		}
		for (const [item, itemFindings] of owned) await cache.set("nuclei", toCacheTarget(item.target), item.key, itemFindings);
	}
	return { findings: [...findings, ...res.findings], warnings: res.warnings };
}

/** Runs the `Scan` stage: nuclei HTTP, network/SSL, and DAST scans with per-item caching, plus NSE metadata findings. */
export async function runScanStage(graph: AttackSurfaceGraph, ctx: ScanStageContext): Promise<VulnerabilityFinding[]> {
	const { config, scannerTimeoutMs, runCmd, log } = ctx;
	const cache = createItemCache(config.cache);
	const scanLog = log.bind(undefined, "Scan");
	const headerKey = { headers: config.headers, cookies: [...config.cookies].sort() };
	const baseHttpTargets = ctx.targetUrl ? [ctx.targetUrl.toString()] : discoverHttpBaseUrls(undefined, graph.services, config.scope);

	const extraHttpTags = config.scope.relaxPolicy ? DEFAULT_LOGIN_NUCLEI_TAGS : [];
	const httpTargets = buildNucleiHttpTargets(baseHttpTargets, graph.endpoints, undefined, config.scope);
	const tags = resolveNucleiTags(graph.technologies, graph.services, extraHttpTags);
	const httpItems = httpTargets.map((target) => ({ target, key: { kind: "http", target, tags, ...headerKey } }));
	if (httpItems.length === 0) log("Scan", "skipped nuclei HTTP scan (0 HTTP targets)");
	else if (extraHttpTags.length > 0) log("Scan", "default-login templates enabled (--no-probe-policy)");
	const http = await runCachedNucleiItems(cache, "HTTP", httpItems, (missed) => runNucleiScan(missed.map((m) => m.target), {
		timeoutMs: scannerTimeoutMs,
		technologies: graph.technologies,
		services: graph.services,
		tags: extraHttpTags,
		headers: config.headers,
		cookies: config.cookies,
		runCmd,
		log: scanLog,
	}), log);

	const plans = buildNonHttpTargetPlans(graph.services);
	const network = await runCachedNucleiItems(cache, "network/ssl", plans.map((plan) => ({ target: plan.target, key: { kind: "network", ...plan } })), (missed) => {
		const wanted = new Set(missed.map((m) => m.target));
		const services = graph.services.filter((svc) => !svc.isHttp && buildNonHttpTargetPlans([svc]).some((plan) => wanted.has(plan.target)));
		return runNucleiNetworkScan(services, { timeoutMs: scannerTimeoutMs, runCmd, log: scanLog });
	}, log);

	const dastUrls = buildParameterizedDastUrls(graph.endpoints);
	const dast = await runCachedNucleiItems(cache, "DAST", dastUrls.map((target) => ({ target, key: { kind: "dast", target, ...headerKey } })), (missed) => runNucleiDastUrls(missed.map((m) => m.target), {
		timeoutMs: scannerTimeoutMs,
		headers: config.headers,
		cookies: config.cookies,
		runCmd,
		log: scanLog,
	}), log);

	ctx.warnings.push(...http.warnings, ...network.warnings, ...dast.warnings);
	return deduplicateFindings([...http.findings, ...network.findings, ...dast.findings, ...extractServiceMetadataFindings(graph.services)]);
}
