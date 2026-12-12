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
	type TargetScope,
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
	assertRedirectInScope,
} from "@/verifier/index.ts";



const DEFAULT_MAX_KATANA_SEEDS = 50;
const DEFAULT_MAX_SUBDIR_FUZZ = 3;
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

function runReconNmap(targetHost: string, config: ScanConfig, scannerTimeoutMs: number, deps: ReconDependencies, log: DebugLogger) {
	const nmap = config.nmap;
	if (nmap?.mode === "skip") {
		log("Recon", `skipped nmap for ${targetHost} (--skip-nmap)`);
		return Promise.resolve({ services: [], warnings: [] });
	}
	if (nmap?.mode === "full") return runNmapScan(targetHost, { timeoutMs: scannerTimeoutMs, ports: "-", runCmd: deps.runCmd });
	if (nmap?.mode === "custom") return runNmapScan(targetHost, { timeoutMs: scannerTimeoutMs, ports: nmap.ports, runCmd: deps.runCmd });
	return runNmapScan(targetHost, { timeoutMs: scannerTimeoutMs, topPorts: nmap?.topPorts ?? 1_000, runCmd: deps.runCmd });
}

/** Derives deduplicated in-scope HTTP/HTTPS base URLs from `nmap`-discovered services and an optional seed URL. */
export function discoverHttpBaseUrls(
	targetUrl: URL | undefined,
	services: ServiceNode[],
	scope: TargetScope,
): string[] {
	const urls = new Set<string>(targetUrl ? [targetUrl.toString()] : []);

	for (const svc of services) {
		if (!svc.isHttp) continue;
		const scheme = svc.scheme ?? "http";
		const isDefaultPort = (scheme === "http" && svc.port === 80) || (scheme === "https" && svc.port === 443);
		const candidate = isDefaultPort ? `${scheme}://${svc.host}/` : `${scheme}://${svc.host}:${svc.port}/`;
		try {
			urls.add(assertInScope(candidate, scope).toString());
		} catch {
			// Skip services whose resolved host or port falls outside the authorized TargetScope.
		}
	}

	return [...urls];
}

/** Combines base HTTP URLs with `ffuf`-discovered paths and in-scope redirects into bounded `katana` seeds. */
export function buildKatanaSeeds(
	httpBaseUrls: string[],
	ffufEndpoints: EndpointNode[],
	scope: TargetScope,
	maxSeeds = DEFAULT_MAX_KATANA_SEEDS,
): string[] {
	const seeds: string[] = [];
	const seen = new Set<string>();

	const tryAdd = (rawUrl: string): void => {
		if (seeds.length >= maxSeeds) return;
		try {
			const normalized = assertInScope(rawUrl, scope).toString();
			if (!seen.has(normalized)) {
				seen.add(normalized);
				seeds.push(normalized);
			}
		} catch {
			// Ignore out-of-scope URLs.
		}
	};

	for (const base of httpBaseUrls) {
		tryAdd(base);
	}

	for (const ep of ffufEndpoints) {
		tryAdd(ep.url);
		const location = ep.headers.location;
		if (location) {
			try {
				tryAdd(assertRedirectInScope(ep.url, location, scope).toString());
			} catch {
				// Ignore out-of-scope redirects.
			}
		}
	}

	return seeds;
}

/** Extracts up to `maxTargets` in-scope subdirectory URLs discovered by the initial `ffuf` pass for 2nd-level fuzzing. */
export function extractSubdirFuzzTargets(
	httpBaseUrls: string[],
	ffufEndpoints: EndpointNode[],
	scope: TargetScope,
	maxTargets = DEFAULT_MAX_SUBDIR_FUZZ,
): string[] {
	const seen = new Set(httpBaseUrls.map((u) => u.replace(/\/+$/, "").toLowerCase()));
	const targets: string[] = [];

	const tryAdd = (rawUrl: string): void => {
		if (targets.length >= maxTargets) return;
		try {
			const parsed = assertInScope(rawUrl, scope);
			if (parsed.pathname === "/" || /\.[a-z0-9]{1,6}$/i.test(parsed.pathname)) return;
			const normalized = `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}/`;
			const key = normalized.replace(/\/+$/, "").toLowerCase();
			if (!seen.has(key)) {
				seen.add(key);
				targets.push(normalized);
			}
		} catch {
			// Ignore out-of-scope subdirectory targets.
		}
	};

	for (const ep of ffufEndpoints) {
		const location = ep.headers.location;
		if (location) {
			try {
				const resolved = assertRedirectInScope(ep.url, location, scope);
				if (resolved.pathname.endsWith("/")) tryAdd(resolved.toString());
			} catch {
				// Ignore out-of-scope redirects.
			}
		}
		if (ep.statusCode === 200 || ep.statusCode === 403) tryAdd(ep.url);
	}
	return targets;
}

async function runWebDiscoveryForUrls(
	httpBaseUrls: string[],
	config: ScanConfig,
	scannerTimeoutMs: number,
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
export async function runReconStage(targetUrl: URL, config: ScanConfig, scannerTimeoutMs: number, rawDeps: ReconDependencies = {}): Promise<ReconStageResult> {
	const log = resolveReconLogger(config, rawDeps);
	const deps = withReconCommandLogging(rawDeps, log);
	const warnings: string[] = [];
	const startMs = performance.now();

	const nmapRes = await runReconNmap(targetUrl.hostname, config, scannerTimeoutMs, deps, log);
	if (config.nmap?.mode !== "skip") log("Recon", `nmap completed for ${targetUrl.hostname}: services=${nmapRes.services.length}`, performance.now() - startMs);
	warnings.push(...nmapRes.warnings);

	const httpBaseUrls = discoverHttpBaseUrls(targetUrl, nmapRes.services, config.scope);
	const webRes = await runWebDiscoveryForUrls(httpBaseUrls, config, scannerTimeoutMs, deps, log);
	warnings.push(...webRes.warnings);
	log("Recon", `Completed: services=${nmapRes.services.length}, endpoints=${webRes.endpoints.length}`, performance.now() - startMs);
	return { services: nmapRes.services, endpoints: webRes.endpoints, warnings };
}

/** Discovers alive hosts within `cidr` (`nmap -sn`), skips portless hosts, and runs `ffuf -> katana` on HTTP services. */
export async function runCidrReconStage(cidr: string, config: ScanConfig, scannerTimeoutMs: number, rawDeps: ReconDependencies = {}): Promise<ReconStageResult> {
	const log = resolveReconLogger(config, rawDeps);
	const deps = withReconCommandLogging(rawDeps, log);
	const warnings: string[] = [];
	const startMs = performance.now();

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

	for (const hostIp of discovery.hosts) {
		const hostStartMs = performance.now();
		const nmapRes = await runReconNmap(hostIp, config, scannerTimeoutMs, deps, log);
		warnings.push(...nmapRes.warnings);
		if (config.nmap?.mode !== "skip") log("Recon", `nmap completed for ${hostIp}: services=${nmapRes.services.length}`, performance.now() - hostStartMs);

		if (nmapRes.services.length === 0) {
			skippedHosts.push(hostIp);
			log("Recon", `skipped host ${hostIp} (0 open ports)`);
			continue;
		}

		activeHosts.push(hostIp);
		services.push(...nmapRes.services);
		const httpBaseUrls = discoverHttpBaseUrls(undefined, nmapRes.services, config.scope);
		const webRes = await runWebDiscoveryForUrls(httpBaseUrls, config, scannerTimeoutMs, deps, log);
		warnings.push(...webRes.warnings);
		endpoints.push(...webRes.endpoints);
	}

	log("Recon", `CIDR recon completed: activeHosts=${activeHosts.length}, skippedHosts=${skippedHosts.length}, services=${services.length}, endpoints=${endpoints.length}`, performance.now() - startMs);
	return { services, endpoints, activeHosts, skippedHosts, warnings };
}
