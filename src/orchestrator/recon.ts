import {
	discoverAliveHosts,
	runFfufScan,
	runKatanaScan,
	runNmapScan,
} from "@/scanners/index.ts";
import {
	type EndpointNode,
	type ScanConfig,
	type ServiceNode,
} from "@/types/index.ts";
import {
	createDebugLogger,
	type DebugLogger,
	runSubprocess,
	shouldUseColor,
	type SubprocessRunner,
	withCommandLogging,
} from "@/utils/index.ts";
import {
	assertInScope,
} from "@/verifier/index.ts";

import {
	pruneReconCache,
	withReconCache,
} from "./cache.ts";
import {
	buildKatanaSeeds,
	discoverHttpBaseUrls,
	extractSubdirFuzzTargets,
} from "./recon-seeds.ts";



const SUBDIR_FFUF_MAX_TIME_SEC = 15;



/** Injectable dependencies for deterministic testing of `runReconStage` and `runCidrReconStage`. */
export interface ReconDependencies {
	runCmd?: SubprocessRunner;
	whichFn?: (binary: string) => string | null;
	fileExistsFn?: (path: string) => Promise<boolean>;
	wordlistFetchFn?: (url: string, init?: RequestInit) => Promise<Response>;
	localIps?: ReadonlySet<string>;
	/** Optional callback invoked before CIDR host discovery starts (for `/24`–`/31` ranges). */
	onHostsStart?: () => void;
	/** Optional callback invoked with alive host IPs discovered during CIDR host enumeration. */
	onHostsDiscovered?: (hosts: string[]) => void;
	/** Optional callback invoked when per-host port/web recon begins after host discovery. */
	onReconStart?: () => void;
	debugLog?: DebugLogger;
}

/** Combined service and endpoint outputs returned by the `Recon` pipeline stage. */
export interface ReconStageResult {
	services: ServiceNode[];
	endpoints: EndpointNode[];
	activeHosts?: string[];
	skippedHosts?: string[];
	/** Number of targets or CIDR hosts served from the per-target `Recon` cache. */
	cachedTargets?: number;
	warnings: string[];
}



function resolveReconLogger(config: ScanConfig, deps: ReconDependencies): DebugLogger {
	return deps.debugLog ?? createDebugLogger(
		config.outputMode === "verbose",
		console.error,
		shouldUseColor({ noColor: config.noColor }),
	);
}

function withReconCommandLogging(deps: ReconDependencies, log: DebugLogger): ReconDependencies {
	return { ...deps, runCmd: withCommandLogging(deps.runCmd ?? runSubprocess, log, "Recon") };
}

async function pruneExpiredCache(config: ScanConfig, log: DebugLogger): Promise<void> {
	if (!config.cache) return;
	const removed = await pruneReconCache(config.cache);
	if (removed > 0) log("Recon", `Recon cache pruned ${removed} expired or invalid file(s) in ${config.cache.dir}`);
}

function runReconNmap(targetHost: string, config: ScanConfig, scannerTimeoutMs: number | undefined, deps: ReconDependencies, log: DebugLogger) {
	const nmap = config.nmap;
	if (nmap?.mode === "skip") {
		log("Recon", `skipped nmap for ${targetHost} (--skip-nmap)`);
		return Promise.resolve({ services: [], warnings: [] });
	}
	if (nmap?.mode === "full") return runNmapScan(targetHost, { timeoutMs: scannerTimeoutMs, ports: "-", runCmd: deps.runCmd });
	if (nmap?.mode === "custom") return runNmapScan(targetHost, { timeoutMs: scannerTimeoutMs, ports: nmap.ports, runCmd: deps.runCmd });
	return runNmapScan(targetHost, { timeoutMs: scannerTimeoutMs, topPorts: nmap?.topPorts ?? 1_000, runCmd: deps.runCmd });
}

async function runWebDiscoveryForUrls(
	httpBaseUrls: string[],
	config: ScanConfig,
	scannerTimeoutMs: number | undefined,
	deps: ReconDependencies,
	log: DebugLogger,
): Promise<{ endpoints: EndpointNode[]; warnings: string[] }> {
	if (httpBaseUrls.length === 0) return { endpoints: [], warnings: [] };

	const warnings: string[] = [];
	const ffufEndpoints: EndpointNode[] = [];
	const runFfufTarget = async (baseUrl: string, maxTimeSec?: number): Promise<EndpointNode[]> => {
		const startMs = performance.now();
		const ffufRes = await runFfufScan(baseUrl, {
			wordlistPath: config.wordlistPath,
			maxTimeSec,
			timeoutMs: scannerTimeoutMs,
			headers: config.headers,
			cookies: config.cookies,
			whichFn: deps.whichFn,
			fileExistsFn: deps.fileExistsFn,
			fetchFn: deps.wordlistFetchFn,
			runCmd: deps.runCmd,
		});
		warnings.push(...ffufRes.warnings);
		ffufEndpoints.push(...ffufRes.endpoints);
		if (ffufRes.skipped) log("Recon", `skipped ffuf for ${baseUrl}`);
		else log("Recon", `ffuf completed for ${baseUrl}: paths=${ffufRes.endpoints.length}`, performance.now() - startMs);
		return ffufRes.endpoints;
	};

	if (config.noFuzz) {
		log("Recon", "skipped ffuf hidden path discovery (--no-fuzz)");
	} else {
		const firstPass: EndpointNode[] = [];
		for (const baseUrl of httpBaseUrls) firstPass.push(...await runFfufTarget(baseUrl));
		const subdirTargets = extractSubdirFuzzTargets(httpBaseUrls, firstPass, config.scope);
		for (const subdir of subdirTargets) await runFfufTarget(subdir, SUBDIR_FFUF_MAX_TIME_SEC);
	}

	const katanaSeeds = buildKatanaSeeds(httpBaseUrls, ffufEndpoints, config.scope);
	const katanaStartMs = performance.now();
	const katanaRes = await runKatanaScan(katanaSeeds, { timeoutMs: scannerTimeoutMs, headers: config.headers, cookies: config.cookies, runCmd: deps.runCmd });
	warnings.push(...katanaRes.warnings);
	const inScopeKatana = katanaRes.endpoints.filter((ep) => {
		try {
			assertInScope(ep.url, config.scope);
			return true;
		} catch {
			return false;
		}
	});
	log("Recon", `katana completed for ${katanaSeeds.length} seed(s): endpoints=${inScopeKatana.length}, outOfScopeDropped=${katanaRes.endpoints.length - inScopeKatana.length}`, performance.now() - katanaStartMs);
	return { endpoints: [...ffufEndpoints, ...inScopeKatana], warnings };
}

/** Executes the chained `nmap -> ffuf -> katana` recon stage for a single `targetUrl`. */
export async function runReconStage(targetUrl: URL, config: ScanConfig, scannerTimeoutMs: number | undefined, rawDeps: ReconDependencies = {}): Promise<ReconStageResult> {
	const log = resolveReconLogger(config, rawDeps);
	const deps = withReconCommandLogging(rawDeps, log);
	const startMs = performance.now();
	await pruneExpiredCache(config, log);

	const res = await withReconCache(config, `url:${targetUrl.toString()}`, log, async () => {
		const nmapRes = await runReconNmap(targetUrl.hostname, config, scannerTimeoutMs, deps, log);
		if (config.nmap?.mode !== "skip") log("Recon", `nmap completed for ${targetUrl.hostname}: services=${nmapRes.services.length}`, performance.now() - startMs);
		const httpBaseUrls = discoverHttpBaseUrls(targetUrl, nmapRes.services, config.scope);
		const webRes = await runWebDiscoveryForUrls(httpBaseUrls, config, scannerTimeoutMs, deps, log);
		return { services: nmapRes.services, endpoints: webRes.endpoints, warnings: [...nmapRes.warnings, ...webRes.warnings] };
	});
	log("Recon", `Completed: services=${res.services.length}, endpoints=${res.endpoints.length}${res.cached ? " (cached)" : ""}`, performance.now() - startMs);
	return { services: res.services, endpoints: res.endpoints, cachedTargets: res.cached ? 1 : 0, warnings: res.warnings };
}

/**
 * Enumerates the scan targets for `--ping-only`: alive hosts via `nmap -sn` when `config.targetCidr` is set,
 * or the single `config.target` unchanged otherwise.
 */
export async function discoverScanTargetHosts(config: ScanConfig, scannerTimeoutMs: number | undefined, rawDeps: ReconDependencies = {}): Promise<{ hosts: string[]; warnings: string[] }> {
	if (!config.targetCidr) return { hosts: [config.target], warnings: [] };

	const log = resolveReconLogger(config, rawDeps);
	const deps = withReconCommandLogging(rawDeps, log);
	const startMs = performance.now();
	deps.onHostsStart?.();
	const discovery = await discoverAliveHosts(config.targetCidr, { timeoutMs: scannerTimeoutMs, localIps: deps.localIps, runCmd: deps.runCmd });
	const hostListText = discovery.hosts.length > 0 ? `: ${discovery.hosts.join(", ")}` : "";
	log("Recon", `nmap host discovery completed for ${discovery.cidr}: alive=${discovery.hosts.length}${hostListText}, excludedLocal=${discovery.excludedLocalHosts.length}`, performance.now() - startMs);
	deps.onHostsDiscovered?.(discovery.hosts);
	return { hosts: discovery.hosts, warnings: discovery.warnings };
}

/** Discovers alive hosts within `cidr` (`nmap -sn`), skips portless hosts, and runs `ffuf -> katana` on HTTP services. */
export async function runCidrReconStage(cidr: string, config: ScanConfig, scannerTimeoutMs: number | undefined, rawDeps: ReconDependencies = {}): Promise<ReconStageResult> {
	const log = resolveReconLogger(config, rawDeps);
	const deps = withReconCommandLogging(rawDeps, log);
	const warnings: string[] = [];
	const startMs = performance.now();
	await pruneExpiredCache(config, log);

	deps.onHostsStart?.();
	const discovery = await discoverAliveHosts(cidr, { timeoutMs: scannerTimeoutMs, localIps: deps.localIps, runCmd: deps.runCmd });
	warnings.push(...discovery.warnings);
	const hostListText = discovery.hosts.length > 0 ? `: ${discovery.hosts.join(", ")}` : "";
	log("Recon", `nmap host discovery completed for ${discovery.cidr}: alive=${discovery.hosts.length}${hostListText}, excludedLocal=${discovery.excludedLocalHosts.length}`, performance.now() - startMs);
	deps.onHostsDiscovered?.(discovery.hosts);
	deps.onReconStart?.();

	const services: ServiceNode[] = [];
	const endpoints: EndpointNode[] = [];
	const activeHosts: string[] = [];
	const skippedHosts: string[] = [];
	let cachedTargets = 0;

	for (const hostIp of discovery.hosts) {
		const hostRes = await withReconCache(config, `host:${hostIp}`, log, async () => {
			const hostStartMs = performance.now();
			const nmapRes = await runReconNmap(hostIp, config, scannerTimeoutMs, deps, log);
			if (config.nmap?.mode !== "skip") log("Recon", `nmap completed for ${hostIp}: services=${nmapRes.services.length}`, performance.now() - hostStartMs);
			if (nmapRes.services.length === 0) return { services: [], endpoints: [], warnings: nmapRes.warnings };
			const httpBaseUrls = discoverHttpBaseUrls(undefined, nmapRes.services, config.scope);
			const webRes = await runWebDiscoveryForUrls(httpBaseUrls, config, scannerTimeoutMs, deps, log);
			return { services: nmapRes.services, endpoints: webRes.endpoints, warnings: [...nmapRes.warnings, ...webRes.warnings] };
		});
		warnings.push(...hostRes.warnings);
		if (hostRes.cached) cachedTargets++;

		if (hostRes.services.length === 0) {
			skippedHosts.push(hostIp);
			log("Recon", `skipped host ${hostIp} (0 open ports)`);
			continue;
		}

		activeHosts.push(hostIp);
		services.push(...hostRes.services);
		endpoints.push(...hostRes.endpoints);
	}

	log("Recon", `CIDR recon completed: activeHosts=${activeHosts.length}, skippedHosts=${skippedHosts.length}, cachedHosts=${cachedTargets}, services=${services.length}, endpoints=${endpoints.length}`, performance.now() - startMs);
	return { services, endpoints, activeHosts, skippedHosts, cachedTargets, warnings };
}
